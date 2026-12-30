// Ghidra project reader: naming rules, property files, the local file systems
// (IndexedV1, IndexedV0, journal replay, mangled), the project view, lock detection,
// archives and recent projects, on hand-built projects. tools/oracle/project/parity.py
// compares real projects with Ghidra's own reader.

#include <doctest/doctest.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

#include "geryon/base/paths.hh"
#include "geryon/project/archive.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/ghidra_preferences.hh"
#include "geryon/project/lock.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project.hh"
#include "geryon/project/user_data.hh"
#include "geryon/project/properties.hh"
#include "geryon/project/recent.hh"
#include "test_support.hh"
#include "zip.hh"         // libs/project/src: the archive reader
#include "zip_writer.hh"  // and writer

using namespace geryon;
using namespace geryon::project;
using geryon::test::TempDir;
namespace fs = std::filesystem;

namespace {

std::string prp(const std::vector<std::tuple<std::string, std::string, std::string>>& entries) {
  std::string s = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FILE_INFO>\n    <BASIC_INFO>\n";
  for (const auto& [n, t, v] : entries) {
    s += "        <STATE NAME=\"" + n + "\" TYPE=\"" + t + "\" VALUE=\"" + v + "\" />\n";
  }
  return s + "    </BASIC_INFO>\n</FILE_INFO>\n";
}

std::string program_prp(const std::string& name, const std::string& id, const std::string& type = "Program",
                        int file_type = 0) {
  return prp({{"CONTENT_TYPE", "string", type},
              {"FILE_ID", "string", id},
              {"FILE_TYPE", "int", std::to_string(file_type)},
              {"READ_ONLY", "boolean", "false"},
              {"NAME", "string", name}});
}

constexpr const char* kTrailer = "NEXT-ID:10\nMD5:d41d8cd98f00b204e9800998ecf8427e\n";

/// An idata directory: items are (folder, name, storage, prp content, db versions).
struct Item {
  std::string folder, name, storage, prp;
  std::vector<int> versions = {1};
};

void write_indexed(const TempDir& d, const std::string& root, const std::vector<std::string>& folders,
                   const std::vector<Item>& items, int version = 1, std::string trailer = kTrailer) {
  std::string index = version == 1 ? "VERSION=1\n" : "";
  for (const auto& f : folders) {
    index += f + "\n";
    for (const auto& it : items) {
      if (it.folder != f) continue;
      index += "  " + it.storage + ":" + it.name;
      if (version == 1) index += ":id-" + it.storage;
      index += "\n";
    }
  }
  index += trailer;
  d.write(root + "/~index.dat", index);
  for (const auto& it : items) {
    const std::string dir = root + "/" + it.storage.substr(it.storage.size() - 3, 2);
    d.write(dir + "/" + it.storage + ".prp", it.prp);
    for (int v : it.versions) d.write(dir + "/~" + it.storage + ".db/db." + std::to_string(v) + ".gbf", std::string(512 * v, 'x'));
  }
}

/// A minimal ZIP writer for archive tests (deflated entries, central directory, end record).
class ZipWriter {
 public:
  void add(const std::string& name, const std::string& data, bool symlink = false, bool bad_crc = false) {
    std::string comp = data;
    std::uint16_t method = 0;
    if (!data.empty()) {
      z_stream zs{};
      deflateInit2(&zs, Z_BEST_SPEED, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
      comp.assign(deflateBound(&zs, static_cast<uLong>(data.size())), '\0');
      zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data()));
      zs.avail_in = static_cast<uInt>(data.size());
      zs.next_out = reinterpret_cast<Bytef*>(comp.data());
      zs.avail_out = static_cast<uInt>(comp.size());
      deflate(&zs, Z_FINISH);
      comp.resize(zs.total_out);
      deflateEnd(&zs);
      method = 8;
    }
    auto crc = static_cast<std::uint32_t>(crc32(0, reinterpret_cast<const Bytef*>(data.data()), static_cast<uInt>(data.size())));
    if (bad_crc) crc ^= 1;
    const auto offset = static_cast<std::uint32_t>(body_.size());
    body_ += le(0x04034b50, 4) + le(20, 2) + le(0x0800, 2) + le(method, 2) + le(0, 4) + le(crc, 4) +
             le(static_cast<std::uint32_t>(comp.size()), 4) + le(static_cast<std::uint32_t>(data.size()), 4) +
             le(static_cast<std::uint32_t>(name.size()), 2) + le(0, 2) + name + comp;
    const std::uint32_t mode = symlink ? 0120777 : 0100644;
    central_ += le(0x02014b50, 4) + le(0x031e, 2) + le(20, 2) + le(0x0800, 2) + le(method, 2) + le(0, 4) +
                le(crc, 4) + le(static_cast<std::uint32_t>(comp.size()), 4) +
                le(static_cast<std::uint32_t>(data.size()), 4) + le(static_cast<std::uint32_t>(name.size()), 2) +
                le(0, 2) + le(0, 2) + le(0, 2) + le(0, 2) + le(mode << 16, 4) + le(offset, 4) + name;
    ++count_;
  }
  [[nodiscard]] std::string finish() const {
    return body_ + central_ + le(0x06054b50, 4) + le(0, 2) + le(0, 2) + le(count_, 2) + le(count_, 2) +
           le(static_cast<std::uint32_t>(central_.size()), 4) + le(static_cast<std::uint32_t>(body_.size()), 4) + le(0, 2);
  }

 private:
  static std::string le(std::uint32_t v, int n) {
    std::string s;
    for (int i = 0; i < n; ++i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
    return s;
  }
  std::string body_, central_;
  std::uint32_t count_ = 0;
};

void add_project_entries(ZipWriter& z, const std::string& name) {
  z.add(name + ".gpr", "");
  z.add("JAR_FORMAT", "");
  z.add("idata/~index.dat", std::string("VERSION=1\n/\n  00000000:prog:id-0\n") + kTrailer);
  z.add("idata/00/00000000.prp", program_prp("prog", "id-0"));
  z.add("idata/00/~00000000.db/db.1.gbf", std::string(1024, 'g'));
  z.add("user/~index.dat", std::string("VERSION=1\n/\n") + kTrailer);
}

}  // namespace

TEST_CASE("Ghidra's naming rules") {
  CHECK(check_name("my project"));
  CHECK(check_name("Ünïcødé 日本語 (1) [x] ~@-_.+="));
  CHECK_FALSE(check_name(""));
  CHECK_FALSE(check_name("   "));
  CHECK_FALSE(check_name(".hidden"));
  CHECK_FALSE(check_name("a,b"));
  CHECK_FALSE(check_name("a/b"));
  CHECK_FALSE(check_name("smile ✓"));  // not a letter or digit
  CHECK(check_project_location("/home/someone/projects"));
  CHECK_FALSE(check_project_location("/home/someone/.cache/x"));
  CHECK_FALSE(check_project_location("/home/someone/my,dir"));

  CHECK(check_item_name("Ünïcødé ßæøÿ ¿¡ñ !#$%&,;^{} ="));
  CHECK_FALSE(check_item_name("日本語"));
  CHECK_FALSE(check_item_name("a|b"));
  CHECK_FALSE(check_item_name("it's"));
  CHECK_FALSE(check_item_name(".ghidra.tmp"));
  CHECK_FALSE(check_item_name(""));
  CHECK(check_item_name(std::string(254, 'a')));
  CHECK_FALSE(check_item_name(std::string(255, 'a')));

  CHECK(mangle("Hello_World") == "_hello___world");
  CHECK(demangle("_hello___world") == "Hello_World");
  CHECK(mangle("Ünï") == "_ünï");
  CHECK(demangle(mangle("ÀÉÎ x_Y")) == "ÀÉÎ x_Y");
}

TEST_CASE("property files") {
  auto p = PropertyFile::parse(prp({{"S", "string", "a &amp; &lt;b&gt; &quot;c&quot;"},
                                    {"I", "int", "-42"},
                                    {"L", "long", "9000000000"},
                                    {"B", "boolean", "TRUE"},
                                    {"BadI", "int", "12x"}}));
  REQUIRE(p);
  CHECK(p->get_string("S", "") == "a & <b> \"c\"");
  CHECK(p->get_int("I", 0) == -42);
  CHECK(p->get_long("L", 0) == 9000000000LL);
  CHECK(p->get_bool("B", false));
  CHECK(p->get_int("BadI", 7) == 7);       // unparsable: the default
  CHECK(p->get_int("S", 7) == 7);          // wrong type: the default
  CHECK(p->get_string("I", "d") == "d");
  CHECK(p->get_int("Missing", 3) == 3);
  CHECK_FALSE(PropertyFile::parse("<FILE_INFO><BASIC_INFO>"));
  CHECK_FALSE(PropertyFile::parse("<OTHER/>"));
  CHECK_FALSE(PropertyFile::parse("<FILE_INFO><STATE NAME=\"x\"/></FILE_INFO>"));

  const auto j = parse_java_properties(
      "# comment\n! also\nUsername=alice\nHost\\ name : box\\:1\n"
      "multi = one \\\n    two\nuni=caf\\u00e9 \\ud83d\\ude00\nempty\n  key2\tvalue2\n");
  CHECK(j.at("Username") == "alice");
  CHECK(j.at("Host name") == "box:1");
  CHECK(j.at("multi") == "one two");
  CHECK(j.at("uni") == "café 😀");
  CHECK(j.at("empty").empty());
  CHECK(j.at("key2") == "value2");
  CHECK_FALSE(j.contains("# comment"));
}

TEST_CASE("indexed file systems") {
  TempDir d;
  write_indexed(d, "idata", {"/", "/a", "/a/b"},
                {{"/", "top", "00000000", program_prp("top", "f0"), {1, 3}},
                 {"/a/b", "deep", "00000011", program_prp("deep", "f1")},
                 {"/a", ".ghidra.tmp", "00000012", program_prp(".ghidra.tmp", "f2")},
                 {"/a", "link", "00000013",
                  prp({{"CONTENT_TYPE", "string", "FolderLink"}, {"FILE_TYPE", "int", "2"},
                       {"TEXT", "string", "/a/b"}, {"FILE_ID", "string", "f3"}})}});
  auto fs1 = LocalFileSystem::open(d.path() / "idata");
  REQUIRE_MESSAGE(fs1, (fs1 ? "" : fs1.error().message));
  CHECK((*fs1)->kind() == FsKind::IndexedV1);
  CHECK(*(*fs1)->folder_names("/") == std::vector<std::string>{"a"});
  CHECK(*(*fs1)->item_names("/a") == std::vector<std::string>{"link"});
  CHECK(*(*fs1)->item_names("/a", true) == std::vector<std::string>{".ghidra.tmp", "link"});
  auto top = (*fs1)->item("/", "top");
  REQUIRE(top);
  CHECK(top->kind == ItemKind::Database);
  CHECK(top->version == 3);    // the highest db.N.gbf
  CHECK(top->length == 1536);  // its size
  CHECK(top->file_id == "f0");
  CHECK((*fs1)->indexed_file_id("/", "top") == "id-00000000");
  auto link = (*fs1)->item("/a", "link");
  REQUIRE(link);
  CHECK(link->kind == ItemKind::Link);
  CHECK(link->text == "/a/b");
  CHECK(link->version == 1);
  CHECK_FALSE((*fs1)->item_names("/nope"));

  SUBCASE("V0 index") {
    TempDir v0;
    write_indexed(v0, "idata", {"/"}, {{"/", "p", "00000000", program_prp("p", "f0")}}, 0);
    auto f = LocalFileSystem::open(v0.path() / "idata");
    REQUIRE(f);
    CHECK((*f)->kind() == FsKind::IndexedV0);
    CHECK((*f)->item("/", "p")->file_id == "f0");
    CHECK_FALSE((*f)->indexed_file_id("/", "p"));
  }
  SUBCASE("damaged indexes are refused") {
    TempDir bad;
    write_indexed(bad, "md5", {"/"}, {}, 1, "NEXT-ID:1\nMD5:0123\n");
    CHECK_FALSE(LocalFileSystem::open(bad.path() / "md5"));
    write_indexed(bad, "noid", {"/"}, {}, 1, "MD5:d41d8cd98f00b204e9800998ecf8427e\n");
    CHECK_FALSE(LocalFileSystem::open(bad.path() / "noid"));
    bad.write("orphan/~index.dat", std::string("VERSION=1\n/a/b\n") + kTrailer);
    CHECK_FALSE(LocalFileSystem::open(bad.path() / "orphan"));
    bad.write("newer/~index.dat", std::string("VERSION=2\n/\n") + kTrailer);
    CHECK_FALSE(LocalFileSystem::open(bad.path() / "newer"));
    bad.write("empty/~index.dat", "");
    CHECK_FALSE(LocalFileSystem::open(bad.path() / "empty"));
    bad.write("lost/00/00000000.prp", program_prp("x", "y"));
    CHECK_FALSE(LocalFileSystem::open(bad.path() / "lost"));  // storage without an index
    bad.write("odd/~stray", "");
    CHECK_FALSE(LocalFileSystem::open(bad.path() / "odd"));
  }
  SUBCASE("damaged items") {
    TempDir dm;
    write_indexed(dm, "idata", {"/"},
                  {{"/", "bad", "00000000", "<FILE_INFO>"},
                   {"/", "gone", "00000001", program_prp("gone", "g")},
                   {"/", "untyped", "00000002", prp({{"FILE_ID", "string", "u"}})},
                   {"/", "nodb", "00000003", program_prp("nodb", "n"), {}},
                   {"/", "odd", "00000004", program_prp("odd", "o", "Program", 7)}});
    fs::remove(dm.path() / "idata/00/00000001.prp");
    auto f = LocalFileSystem::open(dm.path() / "idata");
    REQUIRE(f);
    auto bad = (*f)->item("/", "bad");
    REQUIRE(bad);
    CHECK(bad->content_type == "Unknown-File");
    CHECK(bad->file_type == -1);
    CHECK((*f)->item("/", "gone").error().code == Errc::NotFound);
    CHECK((*f)->item("/", "untyped").error().code == Errc::NotFound);
    CHECK((*f)->item("/", "nodb")->kind == ItemKind::Unknown);
    CHECK((*f)->item("/", "odd")->kind == ItemKind::Unknown);
  }
}

TEST_CASE("the index journal replays in memory") {
  TempDir d;
  write_indexed(d, "idata", {"/", "/a"}, {{"/a", "x", "00000000", program_prp("x", "f0")}});
  d.write("idata/~journal.dat",
          "FADD:/b\nFADD:/c/d\nIADD:00000001:/b/y\nIMV:/a/x:/b/x2\nIDSET:/b/x2:new-id\n"
          "FMV:/c:/b/c2\nFDEL:/a\nIDEL:/b/y\n");
  write_indexed(d, "unused", {"/"}, {});
  auto f = LocalFileSystem::open(d.path() / "idata");
  REQUIRE_MESSAGE(f, (f ? "" : f.error().message));
  CHECK(*(*f)->folder_names("/") == std::vector<std::string>{"b"});
  CHECK(*(*f)->folder_names("/b") == std::vector<std::string>{"c2"});
  CHECK(*(*f)->folder_names("/b/c2") == std::vector<std::string>{"d"});
  CHECK(*(*f)->item_names("/b") == std::vector<std::string>{"x2"});
  CHECK((*f)->indexed_file_id("/b", "x2") == "new-id");
  CHECK((*f)->item("/b", "x2")->file_id == "f0");  // still the same storage

  for (const char* bad : {"IDEL:/nope\n", "FADD:/a\n", "FMV:/a:/a/inside\n", "WHAT:/x\n", "IMV:/a/x\n"}) {
    CAPTURE(bad);
    d.write("idata/~journal.dat", bad);
    CHECK_FALSE(LocalFileSystem::open(d.path() / "idata"));
  }
}

TEST_CASE("the mangled (pre-index) file system") {
  TempDir d;
  d.write("idata/_my _folder/_prog.prp", program_prp("Prog", "m0"));
  d.write("idata/_my _folder/~_prog.db/db.2.gbf", std::string(100, 'm'));
  d.write("idata/_my _folder/Bad.prp", program_prp("Bad", "x"));  // upper case: not a mangled name
  d.write("idata/~~tilde/a.prp", program_prp("a", "t"));
  d.write("idata/~~tilde/~a.db/db.1.gbf", "x");
  auto f = LocalFileSystem::open(d.path() / "idata");
  REQUIRE_MESSAGE(f, (f ? "" : f.error().message));
  CHECK((*f)->kind() == FsKind::Mangled);
  CHECK(*(*f)->folder_names("/") == std::vector<std::string>{"My Folder", "~tilde"});
  CHECK(*(*f)->item_names("/My Folder") == std::vector<std::string>{"Prog"});
  auto p = (*f)->item("/My Folder", "Prog");
  REQUIRE(p);
  CHECK(p->version == 2);
  CHECK(p->length == 100);
  CHECK((*f)->item("/~tilde", "a")->kind == ItemKind::Database);
}

TEST_CASE("projects: locators, owner and the merged view") {
  TempDir d;
  d.write("proj.gpr", "");
  d.write("proj.rep/project.prp", prp({{"OWNER", "string", "alice"}}));
  write_indexed(d, "proj.rep/idata", {"/", "/f"},
                {{"/f", "p", "00000000", program_prp("p", "f0")},
                 {"/f", "broken", "00000001", "<FILE_INFO>"},
                 {"/f", "ext", "00000002",
                  prp({{"CONTENT_TYPE", "string", "ProgramLink"}, {"FILE_TYPE", "int", "2"},
                       {"TEXT", "string", "ghidra://host/repo/p"}})}});
  write_indexed(d, "proj.rep/versioned", {"/", "/f", "/v"},
                {{"/f", "p", "00000000", program_prp("p", "f0"), {1, 2, 4}},
                 {"/v", "only", "00000001", program_prp("only", "v1")}});
  write_indexed(d, "proj.rep/user", {"/"},
                {{"/", "udf_f0", "00000000", program_prp("udf_f0", "u0", "ProgramUserData")}});
  for (const auto& form : {d.path() / "proj.gpr", d.path() / "proj.rep", d.path() / "proj"}) {
    auto l = Locator::from_path(form);
    REQUIRE(l);
    CHECK(l->name == "proj");
    CHECK(l->dir == d.path());
  }
  CHECK_FALSE(Locator::from_path(d.path() / "other"));
  auto p = Project::open(*Locator::from_path(d.path() / "proj.gpr"));
  REQUIRE_MESSAGE(p, (p ? "" : p.error().message));
  CHECK((*p)->owner() == "alice");
  CHECK((*p)->lock().state == LockInfo::State::None);
  CHECK(*(*p)->folders("/") == std::vector<std::string>{"f", "v"});
  auto files = (*p)->files("/f");
  REQUIRE(files);
  REQUIRE(files->size() == 2);  // the unreadable item is left out, as Ghidra does
  CHECK((*files)[0].name == "ext");
  REQUIRE((*files)[0].link);
  CHECK((*files)[0].link->external);
  CHECK_FALSE((*files)[0].link->folder);
  CHECK((*files)[1].name == "p");
  CHECK((*files)[1].versioned);
  CHECK((*files)[1].latest_version == 4);
  CHECK((*files)[1].item.version == 1);  // the private copy's
  CHECK((*(*p)->files("/v"))[0].name == "only");
  auto user = (*p)->user_data((*files)[1]);  // p's file id is f0
  REQUIRE(user);
  CHECK(user->content_type == "ProgramUserData");
  CHECK_FALSE((*p)->user_data((*files)[0]));  // the link has no file id
  int folders = 0;
  REQUIRE((*p)->walk([&](std::string_view, const std::vector<FileEntry>&) { ++folders; }));
  CHECK(folders == 3);
}

TEST_CASE("Ghidra's project lock is detected, never taken") {
  TempDir d;
  d.write("p.gpr", "");
  write_indexed(d, "p.rep/idata", {"/"}, {});
  const Locator loc{d.path(), "p"};
  CHECK(inspect_lock(loc).state == LockInfo::State::None);

  d.write("p.lock", "#Ghidra lock\n<META>\\ Supports\\ File\\ Channel\\ Locking=File Lock\nUsername=bob\n");
  auto file_lock = inspect_lock(loc);
  CHECK(file_lock.state == LockInfo::State::Held);
  CHECK(file_lock.type == "File Lock");
  CHECK(file_lock.properties.at("Username") == "bob");

  d.write("p.lock", "<META>\\ Supports\\ File\\ Channel\\ Locking=Channel Lock\nUsername=bob\nHostname=box\n");
  d.write("p.lock~", "");
  CHECK(inspect_lock(loc).state == LockInfo::State::Stale);  // nobody holds the channel lock

  // A child process holds the channel lock (fcntl locks don't conflict within a process).
  int ready[2];
  REQUIRE(::pipe(ready) == 0);
  const pid_t child = ::fork();
  if (child == 0) {
    const int fd = ::open((d.path() / "p.lock~").c_str(), O_RDWR);
    struct flock fl {};
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    ::fcntl(fd, F_SETLK, &fl);
    (void)!::write(ready[1], "x", 1);
    ::pause();
    ::_exit(0);
  }
  char c;
  REQUIRE(::read(ready[0], &c, 1) == 1);
  auto held = inspect_lock(loc);
  ::kill(child, SIGKILL);
  ::waitpid(child, nullptr, 0);
  ::close(ready[0]);
  ::close(ready[1]);
  CHECK(held.state == LockInfo::State::Held);
  REQUIRE(held.pid);
  CHECK(*held.pid == child);
  CHECK(describe_lock(held).find("bob@box") != std::string::npos);
}

TEST_CASE("project archives (.gar)") {
  TempDir d;
  ZipWriter good;
  add_project_entries(good, "Archived");
  good.add("project.prp", prp({{"OWNER", "string", "someone-else"}}));  // skipped: owner is reset
  good.add("idata/.properties", "old");                                 // skipped anywhere
  good.add("save/state.xml", "old");                                    // skipped at the root
  good.add("idata/other.gpr", "");                                      // markers skipped anywhere
  d.write("good.gar", good.finish());

  auto info = inspect_archive(d.path() / "good.gar");
  REQUIRE_MESSAGE(info, (info ? "" : info.error().message));
  CHECK(info->project_name == "Archived");
  CHECK(info->programs == 1);
  CHECK(is_archive(d.path() / "good.gar"));

  auto loc = restore_archive(d.path() / "good.gar", {.dir = d.path() / "out", .name = "", .owner = "me", .max_size = 1 << 20});
  REQUIRE_MESSAGE(loc, (loc ? "" : loc.error().message));
  CHECK(loc->exists());
  CHECK_FALSE(fs::exists(loc->rep() / "idata/.properties"));
  CHECK_FALSE(fs::exists(loc->rep() / "save"));
  CHECK_FALSE(fs::exists(loc->rep() / "idata/other.gpr"));
  auto p = Project::open(*loc);
  REQUIRE(p);
  CHECK((*p)->owner() == "me");
  CHECK_FALSE((*p)->user_data((*(*p)->files("/"))[0]));  // the archive's user fs is empty
  CHECK((*(*p)->files("/"))[0].item.length == 1024);
  CHECK_FALSE(restore_archive(d.path() / "good.gar", {.dir = d.path() / "out", .name = "", .owner = "", .max_size = 1 << 20}));
  CHECK_FALSE(restore_archive(d.path() / "good.gar", {.dir = d.path() / ".hidden", .name = "", .owner = "", .max_size = 1 << 20}));
  CHECK_FALSE(restore_archive(d.path() / "good.gar", {.dir = d.path() / "small", .name = "", .owner = "", .max_size = 100}));
  CHECK_FALSE(fs::exists(d.path() / "small/Archived.rep"));  // nothing left behind

  fs::path browsed;
  {
    auto view = ArchiveView::open(d.path() / "good.gar", d.path() / "cache");
    REQUIRE_MESSAGE(view, (view ? "" : view.error().message));
    CHECK((*view)->project().locator().name == "Archived");
    browsed = (*view)->project().locator().dir;
    CHECK(fs::exists(browsed));
  }
  CHECK_FALSE(fs::exists(browsed));

  auto restore_fails = [&](const char* name, auto&& add) {
    CAPTURE(name);
    ZipWriter z;
    add_project_entries(z, "P");
    add(z);
    d.write(std::string(name) + ".gar", z.finish());
    CHECK_FALSE(restore_archive(d.path() / (std::string(name) + ".gar"),
                                {.dir = d.path() / name, .name = "", .owner = "", .max_size = 1 << 20}));
    CHECK_FALSE(fs::exists(d.path() / name / "P.rep"));
  };
  restore_fails("dotdot", [](ZipWriter& z) { z.add("idata/../escape", "x"); });
  restore_fails("percent", [](ZipWriter& z) { z.add("idata/50%", "x"); });
  restore_fails("nonascii", [](ZipWriter& z) { z.add("idata/é", "x"); });
  restore_fails("symlink", [](ZipWriter& z) { z.add("idata/link", "/etc/passwd", true); });
  restore_fails("crc", [](ZipWriter& z) { z.add("idata/data", "payload", false, true); });

  ZipWriter no_marker;
  no_marker.add("P.gpr", "");
  d.write("nomarker.gar", no_marker.finish());
  CHECK_FALSE(inspect_archive(d.path() / "nomarker.gar"));
  d.write("junk.gar", "not a zip at all");
  CHECK_FALSE(is_archive(d.path() / "junk.gar"));
}

namespace {

/// A ZIP's central directory as the tests read it: names, flags, extras and sizes, the comment.
struct CentralEntry {
  std::string name;
  std::uint16_t version = 0, flags = 0, method = 0;
  std::string extra;
  std::uint64_t size = 0;
};
struct Central {
  std::vector<CentralEntry> entries;
  std::string comment;
  std::string first_local_extra;
};
std::uint64_t rd(const std::string& b, std::size_t at, int n) {
  std::uint64_t v = 0;
  for (int i = n - 1; i >= 0; --i) v = (v << 8) | static_cast<unsigned char>(b.at(at + static_cast<std::size_t>(i)));
  return v;
}
Central read_central(const fs::path& zip) {
  std::ifstream in(zip, std::ios::binary);
  const std::string b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  Central c;
  const std::size_t eocd = b.rfind(std::string("PK\x05\x06", 4));
  REQUIRE(eocd != std::string::npos);
  c.comment = b.substr(eocd + 22, rd(b, eocd + 20, 2));
  std::size_t at = rd(b, eocd + 16, 4);
  const std::uint64_t count = rd(b, eocd + 10, 2);
  for (std::uint64_t i = 0; i < count; ++i) {
    REQUIRE(rd(b, at, 4) == 0x02014b50);
    CentralEntry e;
    e.version = static_cast<std::uint16_t>(rd(b, at + 6, 2));
    e.flags = static_cast<std::uint16_t>(rd(b, at + 8, 2));
    e.method = static_cast<std::uint16_t>(rd(b, at + 10, 2));
    e.size = rd(b, at + 24, 4);
    const std::size_t n = rd(b, at + 28, 2), x = rd(b, at + 30, 2), k = rd(b, at + 32, 2);
    e.name = b.substr(at + 46, n);
    e.extra = b.substr(at + 46 + n, x);
    c.entries.push_back(std::move(e));
    at += 46 + n + x + k;
  }
  c.first_local_extra = b.substr(30 + rd(b, 26, 2), rd(b, 28, 2));
  return c;
}

}  // namespace

TEST_CASE("Archive Project writes Ghidra's .gar, the sidecar's program data under save/, and restore puts it back") {
  TempDir d;
  ZipWriter src;
  add_project_entries(src, "Archived");
  d.write("src.gar", src.finish());
  auto loc = restore_archive(d.path() / "src.gar", {.dir = d.path() / "proj", .name = "", .owner = "me", .max_size = 1 << 20});
  REQUIRE_MESSAGE(loc, (loc ? "" : loc.error().message));
  d.write("proj/Archived.rep/idata/00/00000000.ulock", "held");  // a program's lock: never archived
  const fs::path side = loc->sidecar();
  d.write(side / "provenance/0.json", R"({"names": {}})");
  d.write(side / "ui/programs/id-0.json", "{}");
  d.write(side / "ui/layout.bin", "layout");
  d.write(side / "ai/audit.jsonl", "{}\n");
  d.write(side / "settings.toml", "[ui]\n");
  d.write(side / "scripts/x.py", "print(1)\n");
  d.write(side / "provenance/50%.json", "{}");  // a name Ghidra wouldn't restore: left out

  auto done = archive_project(*loc, d.path() / "a.gar");
  REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
  CHECK(done->sidecar_entries == 2);
  CHECK(done->programs == 1);
  CHECK(done->archive_size == fs::file_size(d.path() / "a.gar"));
  // As ArchiveTask writes it: the comment, the .gpr first with the JAR magic, then JAR_FORMAT,
  // the .rep's folders' files, every entry deflated with UTF-8 names and sizes after the data.
  const Central c = read_central(d.path() / "a.gar");
  CHECK(c.comment == "Ghidra archive file for Archived project.");
  REQUIRE(c.entries.size() == done->entries);
  REQUIRE(c.entries.size() >= 4);
  CHECK(c.entries[0].name == "Archived.gpr");
  CHECK(c.entries[0].extra == std::string("\xfe\xca\x00\x00", 4));
  CHECK(c.first_local_extra == std::string("\xfe\xca\x00\x00", 4));
  CHECK(c.entries[1].name == "JAR_FORMAT");
  CHECK(c.entries[1].extra.empty());
  std::vector<std::string> names;
  for (const CentralEntry& e : c.entries) {
    CHECK(e.flags == 0x0808);
    CHECK(e.method == 8);
    CHECK(e.version == 20);
    names.push_back(e.name);
  }
  CHECK(std::ranges::find(names, "idata/00/~00000000.db/db.1.gbf") != names.end());
  CHECK(std::ranges::find(names, "user/~index.dat") != names.end());
  CHECK(std::ranges::find(names, "idata/00/00000000.ulock") == names.end());
  CHECK(std::ranges::find(names, "project.prp") == names.end());  // root files aren't folders'
  CHECK(std::ranges::find(names, "save/geryon/provenance/0.json") != names.end());
  CHECK(std::ranges::find(names, "save/geryon/ui/programs/id-0.json") != names.end());
  CHECK(names.back().starts_with("save/geryon/"));
  for (const char* left : {"save/geryon/ai/audit.jsonl", "save/geryon/settings.toml", "save/geryon/scripts/x.py", "save/geryon/ui/layout.bin", "save/geryon/provenance/50%.json"}) {
    CAPTURE(left);
    CHECK(std::ranges::find(names, left) == names.end());
  }
  auto info = inspect_archive(d.path() / "a.gar");
  REQUIRE(info);
  CHECK(info->project_name == "Archived");
  CHECK(info->sidecar_parts == std::vector<std::string>{"provenance", "windows"});

  // Geryon's restore puts the parts back; Ghidra's (save/ skipped) is restore with none.
  auto back = restore_archive(d.path() / "a.gar", {.dir = d.path() / "back", .name = "", .owner = "me", .max_size = 1 << 20});
  REQUIRE_MESSAGE(back, (back ? "" : back.error().message));
  CHECK(fs::exists(back->sidecar() / "provenance/0.json"));
  CHECK(fs::exists(back->sidecar() / "ui/programs/id-0.json"));
  CHECK_FALSE(fs::exists(back->rep() / "save"));
  auto reopened = Project::open(*back);
  REQUIRE(reopened);
  CHECK((*(*reopened)->files("/"))[0].item.length == 1024);
  auto plain = restore_archive(d.path() / "a.gar", {.dir = d.path() / "plain", .name = "", .owner = "me", .max_size = 1 << 20, .sidecar_parts = {}});
  REQUIRE(plain);
  CHECK_FALSE(fs::exists(plain->sidecar()));

  // The parts are the setting's: code and the rest only when asked, and put back only when asked.
  auto more = archive_project(*loc, d.path() / "b.gar", {.sidecar_parts = {"provenance", "settings", "scripts"}});
  REQUIRE(more);
  CHECK(more->sidecar_entries == 3);
  auto narrow = restore_archive(d.path() / "b.gar", {.dir = d.path() / "narrow", .name = "", .owner = "me", .max_size = 1 << 20});
  REQUIRE(narrow);
  CHECK(fs::exists(narrow->sidecar() / "provenance/0.json"));
  CHECK_FALSE(fs::exists(narrow->sidecar() / "scripts/x.py"));
  CHECK_FALSE(fs::exists(narrow->sidecar() / "settings.toml"));
  auto wide = restore_archive(d.path() / "b.gar", {.dir = d.path() / "wide", .name = "", .owner = "me", .max_size = 1 << 20, .sidecar_parts = {"settings"}});
  REQUIRE(wide);
  CHECK(fs::exists(wide->sidecar() / "settings.toml"));
  CHECK_FALSE(fs::exists(wide->sidecar() / "provenance"));
  // A sidecar already there (a project once of this name) isn't mixed with the archive's.
  d.write("stale/Archived.geryon/kept.txt", "mine");
  auto stale = restore_archive(d.path() / "a.gar", {.dir = d.path() / "stale", .name = "", .owner = "me", .max_size = 1 << 20});
  REQUIRE(stale);
  CHECK_FALSE(fs::exists(stale->sidecar() / "provenance"));
  CHECK(fs::exists(stale->sidecar() / "kept.txt"));

  CHECK_FALSE(archive_project(*loc, d.path() / "c.gar", {.sidecar_parts = {"nonsense"}}));
  CHECK_FALSE(archive_project(*loc, d.path() / "a.gar"));  // there already
  CHECK(archive_project(*loc, d.path() / "a.gar", {.overwrite = true}));
  CHECK_FALSE(archive_project(*loc, loc->rep() / "inside.gar"));
  CHECK_FALSE(archive_project(*loc, side / "inside.gar"));
  {
    // Refused while something else has the project open for writing (Ghidra; here, this process).
    auto held = ProjectLock::acquire(*loc);
    REQUIRE(held);
    auto refused = archive_project(*loc, d.path() / "held.gar");
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code == Errc::Locked);
    CHECK(archive_project(*loc, d.path() / "held.gar", {.lock_held = true}));
  }
  // Stopped part-way, nothing is left: no archive, no partial file beside it.
  auto stopped = archive_project(*loc, d.path() / "stopped.gar", {.progress = [](std::uint64_t, std::uint64_t) { return false; }});
  REQUIRE_FALSE(stopped);
  CHECK(stopped.error().code == Errc::Canceled);
  for (const auto& e : fs::directory_iterator(d.path())) {
    CAPTURE(e.path());
    CHECK(e.path().filename().string().find(".part-") == std::string::npos);
  }
  CHECK_FALSE(fs::exists(d.path() / "stopped.gar"));
  const std::string name = default_archive_name(*loc);
  CHECK(name.starts_with("Archived_"));
  CHECK(name.ends_with(".gar"));
  CHECK(name.size() == std::string("Archived_2026_11_28.gar").size());
}

TEST_CASE("the archive writer goes to ZIP64 past 65535 entries, as Java's does, and reads back") {
  TempDir d;
  auto w = detail::ZipWriter::create(d.path() / "many.zip");
  REQUIRE(w);
  const std::vector<std::byte> one{std::byte{'x'}};
  for (int i = 0; i < 70000; ++i) REQUIRE((*w)->add("e/" + std::to_string(i), one, 0));
  REQUIRE((*w)->finish("many"));
  auto r = detail::ZipReader::open(d.path() / "many.zip");
  REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  REQUIRE((*r)->entries().size() == 70000);
  CHECK((*r)->entries()[69999].name == "e/69999");
  std::uint64_t budget = 16;
  REQUIRE((*r)->extract((*r)->entries()[12345], d.path() / "one", budget));
  std::ifstream in(d.path() / "one");
  CHECK(std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()) == "x");
}

TEST_CASE("a project archive made on Windows, its entries named with backslashes, restores as Ghidra restores it") {
  // Ghidra's JarWriter names entries with File.separator; its restore reads them through
  // FSUtilities.splitPath, which takes a backslash for a slash.
  TempDir d;
  ZipWriter z;
  z.add("Win.gpr", "");
  z.add("JAR_FORMAT", "");
  z.add("idata\\~index.dat", std::string("VERSION=1\n/\n  00000000:prog:id-0\n") + kTrailer);
  z.add("idata\\00\\00000000.prp", program_prp("prog", "id-0"));
  z.add("idata\\00\\~00000000.db\\db.1.gbf", std::string(1024, 'g'));
  z.add("user\\~index.dat", std::string("VERSION=1\n/\n") + kTrailer);
  z.add("idata\\.properties", "old");  // skipped anywhere, as with slashes
  d.write("win.gar", z.finish());
  auto loc = restore_archive(d.path() / "win.gar", {.dir = d.path() / "out", .name = "", .owner = "me", .max_size = 1 << 20});
  REQUIRE_MESSAGE(loc, (loc ? "" : loc.error().message));
  CHECK(fs::exists(loc->rep() / "idata" / "00" / "~00000000.db" / "db.1.gbf"));
  CHECK_FALSE(fs::exists(loc->rep() / "idata" / ".properties"));
  auto p = Project::open(*loc);
  REQUIRE(p);
  CHECK((*(*p)->files("/"))[0].item.length == 1024);
  // A backslash is still no way out of the project.
  ZipWriter escape;
  add_project_entries(escape, "P");
  escape.add("idata\\..\\..\\escape", "x");
  d.write("escape.gar", escape.finish());
  CHECK_FALSE(restore_archive(d.path() / "escape.gar", {.dir = d.path() / "esc", .name = "", .owner = "", .max_size = 1 << 20}));
  CHECK_FALSE(fs::exists(d.path() / "esc" / "P.rep"));
}

TEST_CASE("recent projects: Geryon's list and Ghidra's") {
  TempDir d;
  for (const char* n : {"a", "b", "c"}) {
    d.write(std::string(n) + ".gpr", "");
    write_indexed(d, std::string(n) + ".rep/idata", {"/"}, {});
  }
  RecentProjects r(d.path() / "state/recent-projects", 2);
  r.load();
  CHECK(r.entries().empty());
  REQUIRE(r.remember({d.path(), "a"}, 1));
  REQUIRE(r.remember({d.path(), "b"}, 2));
  REQUIRE(r.remember({d.path(), "a"}, 3));  // moves to the front
  REQUIRE(r.remember({d.path(), "c"}, 4));  // the limit drops the oldest
  RecentProjects again(d.path() / "state/recent-projects", 2);
  again.load();
  REQUIRE(again.entries().size() == 2);
  CHECK(again.entries()[0].locator.name == "c");
  CHECK(again.entries()[1].locator.name == "a");
  CHECK(again.entries()[1].opened_ms == 3);
  REQUIRE(again.forget({d.path(), "c"}));
  CHECK(again.entries().size() == 1);

  const std::string base = d.path().string();
  d.write("prefs", "RecentProjects=" + base + "/a;" + base + "/missing;relative/b;" + base + "/b.gpr;;" + base +
                       "/c\nLastOpenedProject=" + base + "/a\n");
  const auto ghidra = ghidra_recent_projects(d.path() / "prefs");
  REQUIRE(ghidra.size() == 2);
  CHECK(ghidra[0].name == "a");
  CHECK(ghidra[1].name == "c");
  CHECK(ghidra_recent_projects(d.path() / "absent").empty());

  {
    test::ScopedEnv xdg("XDG_CONFIG_HOME", std::nullopt);
    CHECK(ghidra_settings_dir("ghidra", "12.2", "PUBLIC") == paths::home() / ".config/ghidra/ghidra_12.2_PUBLIC");
  }
  {
    test::ScopedEnv xdg("XDG_CONFIG_HOME", "/elsewhere/config");
    CHECK(ghidra_settings_dir("ghidra", "12.2", "PUBLIC") ==
          fs::path("/elsewhere/config") / (current_user_name() + "-ghidra") / "ghidra_12.2_PUBLIC");
  }
}

TEST_CASE("Ghidra's preferences, a previous release's for what its own lacks") {
  TempDir d;
  test::ScopedEnv home("HOME", (d.path() / "home").string());
  const fs::path root = d.path() / "config/ghidra";
  const auto prefs = [&](const std::string& dir, const std::string& text, int age_hours) {
    d.write("config/ghidra/" + dir + "/preferences", text);
    fs::last_write_time(root / dir / "preferences", fs::file_time_type::clock::now() - std::chrono::hours(age_hours));
  };
  prefs("ghidra_12.2_PUBLIC", "Mine=12.2\n", 0);
  prefs("ghidra_12.1_PUBLIC", "Mine=12.1\nOld=12.1\n", 30);
  prefs("ghidra_12.0_PUBLIC", "Old=12.0\n", 20);   // written after 12.1's: the previous one
  prefs("ghidra_12.3_DEV", "Old=dev\n", 1);         // another release
  prefs("ghidra_11.9_PUBLIC-Test", "Old=test\n", 2);  // a test directory
  prefs("ghidra_x_PUBLIC", "Old=bad\n", 3);          // no version
  d.write("home/.ghidra/.ghidra_11.0_PUBLIC/preferences", "Old=legacy\n");
  fs::last_write_time(d.path() / "home/.ghidra/.ghidra_11.0_PUBLIC/preferences", fs::file_time_type::clock::now() - std::chrono::hours(40));
  const GhidraPreferences p = GhidraPreferences::load(root / "ghidra_12.2_PUBLIC");
  CHECK(p.get("Mine") == "12.2");
  CHECK(p.get("Old") == "12.0");
  CHECK_FALSE(p.get("Old", false));
  CHECK_FALSE(p.get("Absent"));
  REQUIRE(p.previous_file());
  CHECK(*p.previous_file() == root / "ghidra_12.0_PUBLIC/preferences");
  // With only the legacy one left, it's the previous one.
  fs::remove_all(root / "ghidra_12.0_PUBLIC");
  fs::remove_all(root / "ghidra_12.1_PUBLIC");
  CHECK(GhidraPreferences::load(root / "ghidra_12.2_PUBLIC").get("Old") == "legacy");
  CHECK_FALSE(GhidraPreferences::load(d.path() / "none/ghidra_12.2_PUBLIC").get("Mine"));
}

// --- Writing ------------------------------------------------------------------------

namespace {

std::string read_text(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), {}};
}

constexpr const char* kEmptyIndex = "VERSION=1\n/\nNEXT-ID:0\nMD5:d41d8cd98f00b204e9800998ecf8427e\n";

/// A writable project with two programs (one in /a) and the first one's user data.
project::Locator project_with_items(const TempDir& d) {
  d.write("P.gpr", "");
  d.write("P.rep/project.prp", prp({{"OWNER", "string", project::current_user_name()}}));
  write_indexed(d, "P.rep/idata", {"/", "/a"},
                {{"/", "one", "00000001", program_prp("one", "id-00000001")},
                 {"/a", "two", "00000002", program_prp("two", "id-00000002")}});
  write_indexed(d, "P.rep/user", {"/"}, {{"/", "udf_id-00000001", "00000003", program_prp("udf_id-00000001", "u1", "ProgramUserData")}});
  return {d.path(), "P"};
}

}  // namespace

TEST_CASE("new projects are laid out as Ghidra lays them out") {
  TempDir d;
  const project::Locator loc{d.path(), "Made"};
  auto p = project::Project::create(loc);
  REQUIRE_MESSAGE(p, (p ? "" : p.error().message));
  CHECK((*p)->writable());
  CHECK(std::filesystem::exists(loc.marker()));
  // What Ghidra 12.2 wrote for a fresh project, byte for byte.
  for (const char* fs : {"idata", "user", "versioned"}) CHECK(read_text(loc.rep() / fs / "~index.dat") == kEmptyIndex);
  auto owner = project::PropertyFile::read(loc.rep() / "project.prp");
  REQUIRE(owner);
  CHECK(owner->get_string("OWNER", "") == project::current_user_name());
  // The lock is Ghidra's channel lock, and this process won't take it twice.
  auto lock = project::read_java_properties(loc.lock_file());
  REQUIRE(lock);
  CHECK(lock->at("<META> Supports File Channel Locking") == "Channel Lock");
  CHECK(std::filesystem::exists(loc.lock_file().string() + "~"));
  CHECK(project::Project::open_for_write(loc).error().code == Errc::Locked);
  // Creating over an existing project, or with a bad name, fails before touching anything.
  CHECK(!project::Project::create(loc));
  CHECK(!project::Project::create({d.path(), ".hidden"}));
  p->reset();
  CHECK(!std::filesystem::exists(loc.lock_file()));
  CHECK(!std::filesystem::exists(loc.lock_file().string() + "~"));
}

TEST_CASE("folders are created, renamed, moved and deleted in the index") {
  TempDir d;
  auto p = project::Project::create({d.path(), "F"});
  REQUIRE(p);
  REQUIRE((*p)->create_folder("/", "a"));
  REQUIRE((*p)->create_folder("/a", "b"));
  REQUIRE((*p)->create_folder("/a", "b"));  // already there: fine, as in Java
  CHECK(read_text(d.path() / "F.rep/idata/~index.dat") ==
        "VERSION=1\n/\n/a\n/a/b\nNEXT-ID:0\nMD5:d41d8cd98f00b204e9800998ecf8427e\n");
  CHECK(std::filesystem::exists(d.path() / "F.rep/idata/~index.bak"));
  REQUIRE((*p)->rename("/a/b", "c"));
  REQUIRE((*p)->create_folder("/", "z"));
  REQUIRE((*p)->move("/a/c", "/z"));
  CHECK((*p)->move("/z", "/z/c").error().message.find("into itself") != std::string::npos);
  CHECK(!(*p)->create_folder("/", "bad/name"));
  CHECK(!(*p)->create_folder("/", ""));
  REQUIRE((*p)->delete_folder("/z"));
  auto folders = (*p)->folders("/");
  REQUIRE(folders);
  CHECK(*folders == std::vector<std::string>{"a"});
}

TEST_CASE("files are renamed, moved and deleted as Ghidra does") {
  TempDir d;
  const project::Locator loc = project_with_items(d);
  auto p = project::Project::open_for_write(loc);
  REQUIRE_MESSAGE(p, (p ? "" : p.error().message));
  REQUIRE((*p)->rename("/one", "uno"));
  // The storage stays; the property file gets the new NAME (and PARENT).
  auto moved = project::PropertyFile::read(d.path() / "P.rep/idata/00/00000001.prp");
  REQUIRE(moved);
  CHECK(moved->get_string("NAME", "") == "uno");
  CHECK(moved->get_string("PARENT", "") == "/");
  CHECK(moved->get_string("FILE_ID", "") == "id-00000001");
  REQUIRE((*p)->move("/uno", "/a"));
  CHECK(project::PropertyFile::read(d.path() / "P.rep/idata/00/00000001.prp")->get_string("PARENT", "") == "/a");
  CHECK(!(*p)->rename("/a/uno", "two"));  // taken
  // A renamed folder carries its items' parent paths with it.
  REQUIRE((*p)->rename("/a", "b"));
  CHECK(project::PropertyFile::read(d.path() / "P.rep/idata/00/00000002.prp")->get_string("PARENT", "") == "/b");
  // Deleting a file removes its storage and its per-user data.
  REQUIRE((*p)->delete_file("/b/uno"));
  CHECK(!std::filesystem::exists(d.path() / "P.rep/idata/00/00000001.prp"));
  CHECK(!std::filesystem::exists(d.path() / "P.rep/idata/00/~00000001.db"));
  CHECK(!(*p)->file_system("user")->item("/", "udf_id-00000001"));
  // A folder goes with everything in it.
  REQUIRE((*p)->delete_folder("/b"));
  CHECK(!std::filesystem::exists(d.path() / "P.rep/idata/00/00000002.prp"));
  p->reset();
  // Read back from disk, as Ghidra would.
  auto again = project::Project::open(loc);
  REQUIRE(again);
  auto files = (*again)->files("/");
  REQUIRE(files);
  CHECK(files->empty());
  CHECK((*again)->folders("/")->empty());
}

TEST_CASE("link files are written as Ghidra's createLinkFile writes them") {
  TempDir d;
  auto p = project::Project::create({d.path(), "L"});
  REQUIRE_MESSAGE(p, (p ? "" : p.error().message));
  REQUIRE((*p)->create_folder("/", "usr"));
  REQUIRE((*p)->create_folder("/usr", "lib"));
  // A folder link, relative to its folder: /lib -> usr/lib, as a mirrored /lib symlink makes it.
  auto folder = (*p)->create_link_file("/", "lib", "/usr/lib", true, true);
  REQUIRE_MESSAGE(folder, (folder ? "" : folder.error().message));
  CHECK(folder->link->path == "usr/lib");
  CHECK(folder->item.content_type == "FolderLink");
  auto props = project::PropertyFile::read(folder->item.property_file);
  REQUIRE(props);
  CHECK(props->get_int("FILE_TYPE", -1) == 2);
  CHECK(props->get_string("TEXT", "") == "usr/lib");
  CHECK_FALSE(props->get_bool("READ_ONLY", true));
  // A program link keeps the file's own name; one into a sibling folder climbs out of its own.
  auto program = (*p)->create_link_file("/usr/lib", "libz.so.1", "/usr/lib/libz.so.1.3", true, false);
  REQUIRE(program);
  CHECK(program->link->path == "libz.so.1.3");
  CHECK(program->item.content_type == "ProgramLink");
  auto across = (*p)->create_link_file("/usr/lib", "up", "/opt/x", true, false);
  REQUIRE(across);
  CHECK(across->link->path == "../../opt/x");
  // Not relative: the normalized absolute path. A name that's taken gets ".1", as getUniqueName does.
  auto absolute = (*p)->create_link_file("/usr/lib", "libz.so.1", "/usr/./lib/../lib/libz.so.1.3", false, false);
  REQUIRE(absolute);
  CHECK(absolute->name == "libz.so.1.1");
  CHECK(absolute->link->path == "/usr/lib/libz.so.1.3");
  CHECK_FALSE((*p)->create_link_file("/", "bad", "/usr/lib/", false, false));  // a file link to a folder path
  // Lookups go through the links: /lib is /usr/lib, and a program link is what it points to.
  CHECK((*p)->real_folder("/lib") == std::optional<std::string>{"/usr/lib"});
  CHECK_FALSE((*p)->real_folder("/lib/nothing"));
  REQUIRE((*p)->create_database_file("/usr/lib", "libz.so.1.3", "Program"));
  const auto through = (*p)->real_file("/lib/libz.so.1");
  REQUIRE(through);
  CHECK(through->path == "/usr/lib/libz.so.1.3");
  CHECK_FALSE((*p)->real_file("/lib/up"));  // its target isn't there
  p->reset();
  // Read back, the links are links.
  auto again = project::Project::open({d.path(), "L"});
  REQUIRE(again);
  auto files = (*again)->files("/");
  REQUIRE(files);
  REQUIRE(files->size() == 1);
  REQUIRE(files->front().link);
  CHECK(files->front().link->folder);
  CHECK(files->front().link->path == "usr/lib");
}

TEST_CASE("Geryon writes only what Ghidra would let it") {
  TempDir d;
  const project::Locator loc = project_with_items(d);
  d.write("P.rep/project.prp", prp({{"OWNER", "string", "someone-else"}}));
  auto p = project::Project::open_for_write(loc);
  REQUIRE(!p);
  CHECK(p.error().code == Errc::PermissionDenied);
  CHECK(!std::filesystem::exists(loc.lock_file()));  // the refused open let go of the lock
  // A read-only project refuses edits.
  auto ro = project::Project::open(loc);
  REQUIRE(ro);
  CHECK((*ro)->create_folder("/", "x").error().code == Errc::PermissionDenied);
}

TEST_CASE("a damaged index is rebuilt from the item property files") {
  TempDir d;
  const project::Locator loc = project_with_items(d);
  // Property files as Ghidra writes them carry NAME and PARENT; the helper's lack PARENT.
  for (const auto& [storage, name, parent] : {std::tuple{"00000001", "one", "/"}, std::tuple{"00000002", "two", "/a/deep"}}) {
    auto pf = project::PropertyFile::read(d.path() / "P.rep/idata/00" / (std::string(storage) + ".prp"));
    REQUIRE(pf);
    pf->put_string("PARENT", parent);
    REQUIRE(pf->write(d.path() / "P.rep/idata/00" / (std::string(storage) + ".prp")));
  }
  d.write("P.rep/idata/~index.dat", "VERSION=1\n/\ngarbage");
  CHECK(!project::Project::open(loc));
  auto problems = project::Project::rebuild_damaged_indexes(loc);
  REQUIRE_MESSAGE(problems, (problems ? "" : problems.error().message));
  CHECK(problems->empty());
  CHECK(read_text(d.path() / "P.rep/idata/~index.dat") ==
        "VERSION=1\n/\n  00000001:one:id-00000001\n/a\n/a/deep\n  00000002:two:id-00000002\n"
        "NEXT-ID:3\nMD5:d41d8cd98f00b204e9800998ecf8427e\n");
  CHECK(!std::filesystem::exists(loc.lock_file()));
  auto p = project::Project::open(loc);
  REQUIRE(p);
  CHECK((*p)->files("/a/deep")->size() == 1);
}

TEST_CASE("a whole project is renamed and moved") {
  TempDir d;
  const project::Locator loc = project_with_items(d);
  std::filesystem::create_directories(d.path() / "elsewhere");
  const project::Locator to{d.path() / "elsewhere", "Renamed"};
  d.write("P.geryon/ui/layout.bin", "layout");
  REQUIRE(project::Project::relocate(loc, to));
  CHECK(read_text(to.sidecar() / "ui/layout.bin") == "layout");  // the sidecar moves with it
  CHECK(!loc.exists());
  CHECK(!std::filesystem::exists(loc.rep()));
  CHECK(!std::filesystem::exists(loc.lock_file()));
  auto p = project::Project::open(to);
  REQUIRE(p);
  CHECK((*p)->files("/")->size() == 1);
  CHECK(!project::Project::relocate(to, {d.path(), ".bad"}));
  // Not over another project, and not while it is open for writing.
  REQUIRE(project::Project::create({d.path(), "Other"}));
  CHECK(!project::Project::relocate(to, {d.path(), "Other"}));
  auto held = project::Project::open_for_write(to);
  REQUIRE(held);
  CHECK(project::Project::relocate(to, {d.path(), "Third"}).error().code == Errc::Locked);
}

TEST_CASE("only private files can be changed, and a kept version comes back") {
  TempDir d;
  auto p = project::Project::create(project::Locator{d.path(), "keep"});
  REQUIRE(p);
  project::FileEntry file;
  file.path = "/a";
  file.name = "a";
  file.item.kind = project::ItemKind::Database;
  file.item.file_id = "abc";
  file.item.data_dir = d.path() / "item.db";
  std::filesystem::create_directories(file.item.data_dir);
  CHECK_FALSE((*p)->why_read_only(file).has_value());

  project::FileEntry versioned = file;
  versioned.versioned = true;
  CHECK((*p)->why_read_only(versioned).has_value());
  project::FileEntry checkout = file;
  checkout.item.checkout_id = 7;
  CHECK((*p)->why_read_only(checkout).has_value());
  project::FileEntry marked = file;
  marked.item.read_only = true;
  CHECK((*p)->why_read_only(marked).has_value());
  auto reader = project::Project::open((*p)->locator());
  REQUIRE(reader);
  CHECK((*reader)->why_read_only(file).has_value());  // no lock

  const auto write = [](const std::filesystem::path& path, const std::string& text) { std::ofstream(path, std::ios::binary) << text; };
  const std::filesystem::path backups = (*p)->backup_dir(file);
  CHECK(backups == (*p)->locator().sidecar() / "backups" / "abc");
  std::filesystem::create_directories(backups);
  write(file.item.data_dir / "db.3.gbf", "three");
  write(file.item.data_dir / "snapshotA.grf", "stale");
  write(backups / "db.2.gbf", "two");
  CHECK((*p)->backups(file) == std::vector<int>{2});
  CHECK_FALSE((*p)->restore_backup(file, 9));
  REQUIRE((*p)->restore_backup(file, 2));
  const auto read = [](const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
  };
  CHECK(read(file.item.data_dir / "db.4.gbf") == "two");
  CHECK_FALSE(std::filesystem::exists(file.item.data_dir / "db.3.gbf"));
  CHECK_FALSE(std::filesystem::exists(file.item.data_dir / "snapshotA.grf"));
  CHECK((*p)->backups(file) == std::vector<int>{2, 3});  // what was current can come back too
}

TEST_CASE("a file archive's update lock is Ghidra's LockFile: named, held, renewed and taken over as Ghidra's") {
  TempDir dir;
  const std::filesystem::path gdt = dir.path() / "Mine.gdt";
  // PackedDatabase.getUpdateLock: the mangled file name, ".ulock".
  CHECK(geryon::project::FileLock::lock_path(gdt, "u") == dir.path() / "_mine.gdt.ulock");
  CHECK(geryon::project::FileLock::lock_path(gdt, "") == dir.path() / "_mine.gdt.lock");
  {
    auto held = geryon::project::FileLock::acquire(gdt, "u");
    REQUIRE(held);
    const std::filesystem::path path = (*held)->path();
    REQUIRE(std::filesystem::exists(path));
    // LockFile.setLockOwner: "<user> <number>".
    std::ifstream in(path);
    std::string user, number;
    in >> user >> number;
    CHECK(user == geryon::project::current_user_name());
    CHECK(!number.empty());
    CHECK(geryon::project::FileLock::holder(gdt, "u") == user);
    auto again = geryon::project::FileLock::acquire(gdt, "u");
    REQUIRE(!again);
    CHECK(again.error().code == geryon::Errc::Locked);
    CHECK(again.error().message.find(user) != std::string::npos);
    // The other kind of lock is another file.
    CHECK(geryon::project::FileLock::acquire(gdt, ""));
  }
  CHECK(!std::filesystem::exists(dir.path() / "_mine.gdt.ulock"));
  CHECK(!geryon::project::FileLock::holder(gdt, "u"));
  // One whose lease ran out (a Ghidra that crashed) is taken over; Ghidra's own, renewed, isn't.
  dir.write("_mine.gdt.ulock", "ghidrauser 12345");
  CHECK(geryon::project::FileLock::holder(gdt, "u") == std::string("ghidrauser"));
  auto refused = geryon::project::FileLock::acquire(gdt, "u");
  REQUIRE(!refused);
  CHECK(refused.error().message.find("ghidrauser") != std::string::npos);
  const auto old = std::chrono::system_clock::now() - std::chrono::seconds(20);
  const timespec times[2] = {{std::chrono::system_clock::to_time_t(old), 0}, {std::chrono::system_clock::to_time_t(old), 0}};
  REQUIRE(::utimensat(AT_FDCWD, (dir.path() / "_mine.gdt.ulock").c_str(), times, 0) == 0);
  CHECK(!geryon::project::FileLock::holder(gdt, "u"));
  {
    auto taken = geryon::project::FileLock::acquire(gdt, "u");
    REQUIRE(taken);
    // A lock someone else took over meanwhile stays theirs when this one goes.
    dir.write("_mine.gdt.ulock", "someone 1");
  }
  CHECK(std::filesystem::exists(dir.path() / "_mine.gdt.ulock"));
}

TEST_CASE("Ghidra's per-user program data gives its source transforms and last location") {
  auto read = project::read_user_data(std::filesystem::path(GERYON_TESTS_DIR) / "data/user_data/udf.db/db.1.gbf");
  REQUIRE_MESSAGE(read, (read ? "" : read.error().message));
  REQUIRE(read->files.size() == 1);
  CHECK(read->files.front().id_type == "NONE");
  CHECK(read->files.front().identifier.empty());
  CHECK(read->files.front().path == "/build/src/hello.c");
  CHECK(read->files.front().target == "/home/me/src/hello.c");
  REQUIRE(read->directories.size() == 1);
  CHECK(read->directories.front() == std::pair<std::string, std::string>{"/build/", "/home/me/checkout/"});
  CHECK(read->last_address == "00101149");
  // The transformer's order: the longest directory first; a path with '#' in it kept whole.
  const project::UserData parsed = project::parse_user_data({{"USER_DIRECTORY_TRANSFORM_/a/", "/x/"}, {"USER_DIRECTORY_TRANSFORM_/a/b/", "/y/"},
                                                             {"USER_FILE_TRANSFORM_MD5#00ff#/p/q#r.c", "/z.c"}});
  CHECK(parsed.directories.front().first == "/a/b/");
  REQUIRE(parsed.files.size() == 1);
  CHECK(parsed.files.front().identifier == "00ff");
  CHECK(parsed.files.front().path == "/p/q#r.c");
  // Resolving: the file's own transform, then the longest directory, then the path itself.
  project::SourcePathMaps maps{read->files, read->directories, true};
  maps.directories.emplace_back("/build/src/", "/elsewhere/");
  CHECK(project::resolve_source_path(maps, "/build/src/hello.c") == "/home/me/src/hello.c");
  CHECK(project::resolve_source_path(maps, "/build/src/other.c") == "/elsewhere/other.c");
  CHECK(project::resolve_source_path(maps, "/build/include/x.h") == "/home/me/checkout/include/x.h");
  CHECK(project::resolve_source_path(maps, "/usr/include/stdio.h") == "/usr/include/stdio.h");
  maps.use_existing_path = false;
  CHECK_FALSE(project::resolve_source_path(maps, "/usr/include/stdio.h"));
}

TEST_CASE("a program's source maps: Geryon's own transforms from its window state, Ghidra's, then sources.path_map") {
  TempDir dir;
  const std::filesystem::path state = dir.path() / "ui/programs/abc.json";
  std::filesystem::create_directories(state.parent_path());
  {
    std::ofstream out(state);
    out << R"({"program_trees":{"tree":"Program Tree"},"source_transforms":{"/build/src/hello.c":"/mine/hello.c","/odd":7}})";
  }
  const auto own = project::own_source_transforms(state);
  REQUIRE(own.size() == 1);  // a value that isn't a path is left out
  CHECK(own.front().path == "/build/src/hello.c");
  CHECK(own.front().target == "/mine/hello.c");
  CHECK(project::own_source_transforms(dir.path() / "missing.json").empty());
  {
    std::ofstream out(dir.path() / "bad.json");
    out << "{not json";
  }
  CHECK(project::own_source_transforms(dir.path() / "bad.json").empty());
  auto ghidra = project::read_user_data(std::filesystem::path(GERYON_TESTS_DIR) / "data/user_data/udf.db/db.1.gbf");
  REQUIRE(ghidra);
  ghidra->files.push_back({"MD5", "00ff", "/build/src/hashed.c", "/by-hash/hashed.c"});
  const project::SourcePathMaps maps = project::source_path_maps(own, *ghidra, {"/usr/include=/sysroot/include", "bad", "=/x"}, true);
  // Geryon's own transform wins over Ghidra's of the same file.
  CHECK(project::resolve_source_path(maps, "/build/src/hello.c") == "/mine/hello.c");
  CHECK(project::resolve_source_path(maps, "/build/include/x.h") == "/home/me/checkout/include/x.h");
  CHECK(project::resolve_source_path(maps, "/usr/include/stdio.h") == "/sysroot/include/stdio.h");
  // A file's id as the program keeps it: SourceFileIdType's index and the bytes, as hex.
  const unsigned char md5[] = {0x00, 0xff};
  CHECK(project::resolve_source_file(maps, "/build/src/hashed.c", 3, md5) == "/by-hash/hashed.c");
  CHECK(project::resolve_source_file(maps, "/build/src/hashed.c", 0, {}) == "/home/me/checkout/src/hashed.c");
}
