// The common containers: what mount_archive lists and opens, for archives made
// here from known bytes by libarchive's writer.

#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include <archive.h>
#include <archive_entry.h>
#include <zlib.h>

#include "geryon/base/hash.hh"
#include "geryon/loaders/container.hh"
#include "test_support.hh"

namespace loaders = geryon::loaders;

namespace {

struct Item {
  std::string path;
  std::string data;
  unsigned type = AE_IFREG;
  std::string link{};  ///< a symbolic link's target
  bool hard = false;  ///< `link` is a hard link's
};

std::vector<std::byte> bytes_of(std::string_view s) {
  std::vector<std::byte> out(s.size());
  std::ranges::transform(s, out.begin(), [](char c) { return static_cast<std::byte>(c); });
  return out;
}

std::string text_of(std::span<const std::byte> b) {
  std::string out(b.size(), '\0');
  std::ranges::transform(b, out.begin(), [](std::byte x) { return static_cast<char>(x); });
  return out;
}

/// An archive of `items` as libarchive writes it: `format` (ARCHIVE_FORMAT_*), under `filters`.
std::vector<std::byte> archive_of(int format, const std::vector<int>& filters, const std::vector<Item>& items, const char* options = nullptr,
                                  const char* passphrase = nullptr) {
  archive* a = archive_write_new();
  REQUIRE(archive_write_set_format(a, format) == ARCHIVE_OK);
  for (const int f : filters) REQUIRE(archive_write_add_filter(a, f) == ARCHIVE_OK);
  if (options != nullptr) REQUIRE(archive_write_set_options(a, options) == ARCHIVE_OK);
  if (passphrase != nullptr) REQUIRE(archive_write_set_passphrase(a, passphrase) == ARCHIVE_OK);
  std::vector<std::byte> out(8 << 20);
  std::size_t used = 0;
  REQUIRE(archive_write_open_memory(a, out.data(), out.size(), &used) == ARCHIVE_OK);
  for (const Item& item : items) {
    archive_entry* e = archive_entry_new();
    archive_entry_set_pathname(e, item.path.c_str());
    archive_entry_set_filetype(e, item.type);
    archive_entry_set_perm(e, item.type == AE_IFDIR ? 0755 : 0644);
    if (item.hard) {
      archive_entry_set_hardlink(e, item.link.c_str());
      archive_entry_set_size(e, 0);
    } else {
      if (item.type == AE_IFLNK) archive_entry_set_symlink(e, item.link.c_str());
      archive_entry_set_size(e, item.type == AE_IFREG ? static_cast<la_int64_t>(item.data.size()) : 0);
    }
    INFO(archive_error_string(a));
    REQUIRE(archive_write_header(a, e) >= ARCHIVE_WARN);
    if (item.type == AE_IFREG && !item.hard && !item.data.empty()) REQUIRE(archive_write_data(a, item.data.data(), item.data.size()) == static_cast<la_ssize_t>(item.data.size()));
    archive_entry_free(e);
  }
  REQUIRE(archive_write_close(a) == ARCHIVE_OK);
  archive_write_free(a);
  out.resize(used);
  return out;
}

loaders::ByteProvider file_of(std::vector<std::byte> bytes, const std::string& name) {
  return loaders::ByteProvider::from_bytes(std::move(bytes), name, std::filesystem::path("/samples") / name);
}

/// Every file's path and what opening it gives (its bytes, or the error), depth first.
std::vector<std::string> listing(const loaders::Container& c) {
  std::vector<std::string> out;
  std::function<void(const loaders::Container::Entry&)> walk = [&](const loaders::Container::Entry& dir) {
    for (const std::size_t i : dir.listing) {
      const loaders::Container::Entry& e = c.entry(i);
      if (e.directory) {
        out.push_back(e.path + "/");
        walk(e);
        continue;
      }
      try {
        out.push_back(e.path + "=" + text_of(c.open(e).bytes()));
      } catch (const loaders::IoError& err) {
        out.push_back(e.path + " !" + err.what());
      }
    }
  };
  walk(c.root());
  return out;
}

}  // namespace

TEST_CASE("a tar lists its files at normalized paths, links resolved and a repeated path's last kept") {
  const auto tar = archive_of(ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, {}, {
                                                                         {"./a.txt", "hello"},
                                                                         {"dir/", "", AE_IFDIR},
                                                                         {"dir/b.txt", "bee"},
                                                                         {"dir/../c.txt", "sea"},
                                                                         {"/abs/d.txt", "dee"},
                                                                         {"dir/hard", "", AE_IFREG, "a.txt", true},
                                                                         {"dir/sym", "", AE_IFLNK, "../a.txt"},
                                                                         {"dir/nowhere", "", AE_IFLNK, "../missing"},
                                                                         {"dir/pipe", "", AE_IFIFO},
                                                                         {"dir/b.txt", "bee again"},
                                                                     });
  const auto c = loaders::mount_archive(file_of(tar, "t.tar"));
  REQUIRE(c.has_value());
  CHECK(c->type() == "tar");
  CHECK(listing(*c) == std::vector<std::string>{
                           "/a.txt=hello",
                           "/abs/",
                           "/abs/d.txt=dee",
                           "/c.txt=sea",
                           "/dir/",
                           "/dir/b.txt=bee again",
                           "/dir/hard=hello",
                           "/dir/nowhere !/dir/nowhere links to ../missing, which isn't in the archive",
                           "/dir/pipe !/dir/pipe is a device, a FIFO or a socket: it has no bytes",
                           "/dir/sym=hello",
                       });
  const loaders::Container::Entry* sym = c->lookup("/dir/sym", [](std::string_view a, std::string_view b) { return a.compare(b); });
  REQUIRE(sym != nullptr);
  CHECK(sym->link == "../a.txt");
  // Its FSRL, under the file's, each level with its MD5 once opened.
  CHECK(c->fsrl(*sym) == c->root_fsrl() + "/dir/sym");
  CHECK(c->root_fsrl().starts_with("file:///samples/t.tar?MD5="));
  CHECK(c->root_fsrl().ends_with("|tar://"));
}

TEST_CASE("compressed tars, cpio and 7z archives list and open as the plain tar does") {
  const std::vector<Item> items = {{"x/one", "1"}, {"x/two", std::string(70000, 'z')}, {"three", "3"}};
  const std::vector<std::string> expected = {"/three=3", "/x/", "/x/one=1", "/x/two=" + std::string(70000, 'z')};
  for (const int filter : {ARCHIVE_FILTER_GZIP, ARCHIVE_FILTER_BZIP2, ARCHIVE_FILTER_XZ, ARCHIVE_FILTER_ZSTD}) {
    INFO(filter);
    const auto c = loaders::mount_archive(file_of(archive_of(ARCHIVE_FORMAT_TAR_GNUTAR, {filter}, items), "t.tar.x"));
    REQUIRE(c.has_value());
    CHECK(c->type() == "tar");
    CHECK(listing(*c) == expected);
  }
  const auto cpio = loaders::mount_archive(file_of(archive_of(ARCHIVE_FORMAT_CPIO_SVR4_NOCRC, {}, items), "t.cpio"));
  REQUIRE(cpio.has_value());
  CHECK(cpio->type() == "cpio");
  CHECK(listing(*cpio) == expected);
  const auto seven = loaders::mount_archive(file_of(archive_of(ARCHIVE_FORMAT_7ZIP, {}, items, "7zip:compression=lzma2"), "t.7z"));
  REQUIRE(seven.has_value());
  CHECK(seven->type() == "7zip");
  CHECK(listing(*seven) == expected);
}

TEST_CASE("a zip's stored, deflated and encrypted files; one appended to a program leaves it a program") {
  const std::vector<Item> items = {{"plain.txt", "stored or deflated"}, {"d/big.bin", std::string(5000, 'q')}};
  for (const char* method : {"zip:compression=store", "zip:compression=deflate"}) {
    INFO(method);
    const auto zip = archive_of(ARCHIVE_FORMAT_ZIP, {}, items, method);
    const auto c = loaders::mount_archive(file_of(zip, "t.zip"));
    REQUIRE(c.has_value());
    CHECK(c->type() == "zip");
    CHECK(listing(*c) == std::vector<std::string>{"/d/", "/d/big.bin=" + std::string(5000, 'q'), "/plain.txt=stored or deflated"});
    // After a program's bytes (a self-extracting installer), it isn't the zip that's imported.
    std::vector<std::byte> sfx = bytes_of(std::string("\x7f" "ELF") + std::string(4092, '\0'));
    sfx.insert(sfx.end(), zip.begin(), zip.end());
    CHECK_FALSE(loaders::mount_archive(file_of(sfx, "installer")).has_value());
  }
  const auto locked = loaders::mount_archive(file_of(archive_of(ARCHIVE_FORMAT_ZIP, {}, items, "zip:encryption=zipcrypt", "secret"), "locked.zip"));
  REQUIRE(locked.has_value());
  const loaders::Container::Entry& plain = locked->entry(locked->root().listing.back());
  CHECK(plain.name == "plain.txt");
  CHECK(plain.encrypted);
  CHECK_THROWS_WITH_AS((void)locked->open(plain), doctest::Contains("/plain.txt is encrypted"), loaders::IoError);
}

TEST_CASE("a compressed file holds its payload, named as its decompressor names it") {
  const struct {
    int filter;
    const char* type;
    const char* file;
    const char* payload;
  } cases[] = {
      {ARCHIVE_FILTER_GZIP, "gzip", "fw.bin.gz", "/fw.bin"},
      {ARCHIVE_FILTER_GZIP, "gzip", "image.tgz", "/image.tar"},
      {ARCHIVE_FILTER_BZIP2, "bzip2", "fw.bin.bz2", "/fw.bin"},
      {ARCHIVE_FILTER_XZ, "xz", "vmlinux.xz", "/vmlinux"},
      {ARCHIVE_FILTER_ZSTD, "zstd", "mod.ko.zst", "/mod.ko"},
      {ARCHIVE_FILTER_ZSTD, "zstd", "noext", "/noext.out"},
  };
  for (const auto& k : cases) {
    INFO(k.file);
    const auto c = loaders::mount_archive(file_of(archive_of(ARCHIVE_FORMAT_RAW, {k.filter}, {{"data", "the payload\n"}}), k.file));
    REQUIRE(c.has_value());
    CHECK(c->type() == k.type);
    CHECK(listing(*c) == std::vector<std::string>{std::string(k.payload) + "=the payload\n"});
  }
}

TEST_CASE("a container in a container opens in place, its FSRL under its container's") {
  const auto zip = archive_of(ARCHIVE_FORMAT_ZIP, {}, {{"inner/deep.txt", "deep"}});
  const auto outer = loaders::mount_archive(file_of(archive_of(ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, {ARCHIVE_FILTER_GZIP}, {{"pkg/in.zip", text_of(zip)}}), "o.tgz"));
  REQUIRE(outer.has_value());
  const loaders::Container::Entry* member = outer->lookup("/pkg/in.zip", [](std::string_view a, std::string_view b) { return a.compare(b); });
  REQUIRE(member != nullptr);
  const loaders::ByteProvider in_zip = outer->open(*member);
  const auto inner = loaders::probe_container(in_zip);
  REQUIRE(inner.has_value());
  CHECK(inner->type() == "zip");
  CHECK(listing(*inner) == std::vector<std::string>{"/inner/", "/inner/deep.txt=deep"});
  const std::string fsrl = inner->fsrl(inner->entry(inner->entry(inner->root().listing.front()).listing.front()));
  CHECK(fsrl.starts_with("file:///samples/o.tgz?MD5="));
  CHECK(fsrl.find("|tar:///pkg/in.zip?MD5=") != std::string::npos);
  CHECK(fsrl.ends_with("|zip:///inner/deep.txt"));
}

TEST_CASE("a damaged archive lists what came before the damage; what isn't a container is none") {
  const auto tar = archive_of(ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, {}, {{"first", std::string(600, 'a')}, {"second", "b"}});
  std::vector<std::byte> cut(tar.begin(), tar.begin() + 1024 + 512 + 100);  // into the second's header
  loaders::MessageLog log;
  const auto c = loaders::mount_archive(file_of(cut, "cut.tar"), &log);
  REQUIRE(c.has_value());
  CHECK(listing(*c) == std::vector<std::string>{"/first=" + std::string(600, 'a')});
  CHECK(log.text().find("cut.tar: ") != std::string::npos);
  CHECK_FALSE(loaders::mount_archive(file_of(bytes_of("just some text, not a container\n"), "notes.txt")).has_value());
  CHECK_FALSE(loaders::mount_archive(file_of(bytes_of(std::string("\x7f" "ELF\x02\x01\x01") + std::string(200, '\0')), "prog")).has_value());
}

TEST_CASE("a path walks into nested containers as folders; an FSRL finds the same file, its MD5s checked") {
  const auto zip = archive_of(ARCHIVE_FORMAT_ZIP, {}, {{"bin/tool", "\x7f" "ELF and the rest"}});
  const auto outer = file_of(archive_of(ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, {ARCHIVE_FILTER_XZ}, {{"pkg/in.zip", text_of(zip)}, {"readme", "hi"}}), "o.txz");
  auto deep = loaders::locate(outer, "/pkg/in.zip/bin/tool");
  REQUIRE_MESSAGE(deep, (deep ? "" : deep.error().message));
  CHECK(deep->containers.size() == 2);
  CHECK(deep->containers.back()->type() == "zip");
  REQUIRE(deep->file.has_value());
  CHECK(text_of(deep->file->bytes()) == "\x7f" "ELF and the rest");
  CHECK(loaders::file_kind(deep->file->bytes()) == "elf");
  // A slash after a container's file is what's in it; without, the file itself.
  auto inside = loaders::locate(outer, "/pkg/in.zip/");
  REQUIRE(inside);
  CHECK(inside->entry->directory);
  CHECK(inside->containers.back()->type() == "zip");
  auto itself = loaders::locate(outer, "/pkg/in.zip");
  REQUIRE(itself);
  REQUIRE(itself->file.has_value());
  CHECK(loaders::file_kind(itself->file->bytes()) == "zip");
  CHECK(loaders::locate(outer, "/pkg/missing").error().message == "/pkg/missing isn't there");
  CHECK(loaders::locate(outer, "/readme/more").error().message == "/readme isn't a container");
  // The same file by its FSRL, read from disk; a changed MD5 is refused.
  const geryon::test::TempDir dir;
  dir.write("o.txz", text_of(outer.bytes()));
  const std::filesystem::path disk = dir.path() / "o.txz";
  const std::string fsrl = "file://" + disk.string() + "?MD5=" + geryon::md5_hex(outer.bytes()) + "|tar:///pkg/in.zip?MD5=" +
                           geryon::md5_hex(itself->file->bytes()) + "|zip:///bin/tool";
  auto again = loaders::locate_fsrl(fsrl);
  REQUIRE_MESSAGE(again, (again ? "" : again.error().message));
  REQUIRE(again->file.has_value());
  CHECK(text_of(again->file->bytes()) == "\x7f" "ELF and the rest");
  std::string changed = fsrl;
  changed.replace(changed.find("?MD5=") + 5, 1, changed[changed.find("?MD5=") + 5] == '0' ? "1" : "0");
  CHECK(loaders::locate_fsrl(changed).error().message.find("has changed") != std::string::npos);
  CHECK(loaders::locate_fsrl("file://" + disk.string() + "|zip:///x").error().message.ends_with("opens as tar, not zip"));
}

TEST_CASE("the session's passwords open an encrypted zip's files") {
  const auto locked = loaders::mount_archive(file_of(archive_of(ARCHIVE_FORMAT_ZIP, {}, {{"secret.txt", "the contents"}}, "zip:encryption=aes256", "pw-two"), "aes.zip"));
  REQUIRE(locked.has_value());
  const loaders::Container::Entry& secret = locked->entry(locked->root().listing.front());
  CHECK(secret.encrypted);
  CHECK_THROWS_AS((void)locked->open(secret), loaders::IoError);
  loaders::add_container_passwords({"pw-one", "pw-two"});
  CHECK(text_of(locked->open(secret).bytes()) == "the contents");
  // Clear Cached Passwords: forgotten, the file is locked again.
  loaders::clear_container_passwords();
  CHECK_THROWS_AS((void)locked->open(secret), loaders::IoError);
}

TEST_CASE("a wrong password that passes a zip's one-byte check doesn't keep the right one from opening the file") {
  const std::string contents = "the contents, long enough to run past a peek";
  for (const char* method : {"zip:compression=store,zip:encryption=zipcrypt", "zip:compression=deflate,zip:encryption=zipcrypt"}) {
    INFO(method);
    const auto zip = archive_of(ARCHIVE_FORMAT_ZIP, {}, {{"secret.txt", contents}}, method, "right");
    // Traditional zip encryption checks a password by one byte, so about one wrong password in 256
    // passes: one of those, found by asking libarchive with it alone.
    std::string fooling;
    for (int i = 0; i < 20000 && fooling.empty(); ++i) {
      const std::string candidate = "wrong-" + std::to_string(i);
      archive* a = archive_read_new();
      archive_read_support_format_zip(a);
      archive_read_add_passphrase(a, candidate.c_str());
      archive_entry* e = nullptr;
      if (archive_read_open_memory(a, zip.data(), zip.size()) == ARCHIVE_OK && archive_read_next_header(a, &e) == ARCHIVE_OK) {
        std::array<char, 8> b{};
        const char* why = archive_read_data(a, b.data(), b.size()) < 0 ? archive_error_string(a) : nullptr;
        if (why == nullptr || std::string_view(why) != "Incorrect passphrase") fooling = candidate;
      }
      archive_read_free(a);
    }
    REQUIRE_FALSE(fooling.empty());
    const auto locked = loaders::mount_archive(file_of(zip, "locked.zip"));
    REQUIRE(locked.has_value());
    const std::size_t at = locked->root().listing.front();
    const loaders::Container::Entry& secret = locked->entry(at);
    REQUIRE(secret.encrypted);
    // Offered first, the wrong one passes the check; the right one still opens the file, and its first bytes are its own.
    loaders::add_container_passwords({fooling, "right"});
    CHECK(text_of(locked->open(secret).bytes()) == contents);
    CHECK(text_of(locked->peek(secret, 12)) == contents.substr(0, 12));
    CHECK(text_of(locked->peek_all(12).at(at)) == contents.substr(0, 12));
    loaders::clear_container_passwords();
  }
}

TEST_CASE("a file's kind is told by its first bytes, pictures among them") {
  const auto kind = [](std::string_view b) { return std::string(loaders::file_kind(bytes_of(b))); };
  CHECK(kind("\x89PNG\r\n\x1a\n\0\0\0\rIHDR") == "png");
  CHECK(kind("\xff\xd8\xff\xe0\0\x10JFIF") == "jpeg");
  CHECK(kind("GIF89a\x01\0\x01\0") == "gif");
  // A BMP: "BM", then its DIB header's size (40) at 14.
  CHECK(kind(std::string_view("BM\x46\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0\x01\0\0\0\x01\0\0\0", 26)) == "bmp");
  CHECK(kind("BMW is a text file") == "text");
  CHECK(kind("plain words\n") == "text");
  CHECK(kind(std::string_view("\0\x01\x02", 3)) == "data");
}

TEST_CASE("every file's first bytes come in one pass, a link's its target's (for their kinds)") {
  const auto c = loaders::mount_archive(file_of(archive_of(ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, {ARCHIVE_FILTER_GZIP},
                                                           {{"a/prog", "\x7f" "ELF..."}, {"a/text", "plain words"}, {"a/to-prog", "", AE_IFLNK, "prog"}, {"a/d/", "", AE_IFDIR}}),
                                                "k.tgz"));
  REQUIRE(c.has_value());
  const std::vector<std::vector<std::byte>> first = c->peek_all(4);
  std::map<std::string, std::string> kinds;
  for (std::size_t i = 0; i < first.size(); ++i) {
    if (!c->entry(i).directory) kinds[c->entry(i).path] = text_of(first[i]);
  }
  CHECK(kinds == std::map<std::string, std::string>{{"/a/prog", "\x7f" "ELF"}, {"/a/text", "plai"}, {"/a/to-prog", "\x7f" "ELF"}});
  CHECK(text_of(c->peek(*c->lookup("/a/text", [](std::string_view a, std::string_view b) { return a.compare(b); }), 5)) == "plain");
}

TEST_CASE("a compressed archive is unpacked once into the unpack cache, used again, and pruned to its limits") {
  namespace fs = std::filesystem;
  const geryon::test::TempDir dir;
  const fs::path cache_dir = dir.path() / "containers";
  const auto cached = [&] {
    std::vector<std::string> out;
    std::error_code ec;
    for (fs::directory_iterator it(cache_dir, ec), end; !ec && it != end; it.increment(ec)) out.push_back(it->path().filename().string());
    std::ranges::sort(out);
    return out;
  };
  const std::vector<Item> items = {{"a/one.txt", "first file"}, {"a/two.txt", std::string(5000, 'x')}, {"b/three", "third"}};
  const std::vector<std::byte> tgz = archive_of(ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, {ARCHIVE_FILTER_GZIP}, items);
  const std::vector<std::byte> tar = archive_of(ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, {}, items);
  loaders::UnpackCache cache;
  cache.dir = cache_dir;
  cache.in_memory = 0;  // everything past nothing goes to the cache
  loaders::set_unpack_cache(cache);
  {
    const auto c = loaders::mount_archive(file_of(tgz, "t.tgz"));
    REQUIRE(c.has_value());
    CHECK(listing(*c) == std::vector<std::string>{"/a/", "/a/one.txt=first file", "/a/two.txt=" + std::string(5000, 'x'), "/b/", "/b/three=third"});
    // The tar it unpacks to, kept by the gzip's MD5.
    const std::string key = geryon::md5_hex(tgz) + ".unpacked";
    REQUIRE(cached() == std::vector<std::string>{key});
    CHECK(fs::file_size(cache_dir / key) == tar.size());
    // Mounted again, the same file is used.
    const auto again = loaders::mount_archive(file_of(tgz, "t.tgz"));
    REQUIRE(again.has_value());
    CHECK(listing(*again) == listing(*c));
    CHECK(cached() == std::vector<std::string>{key});
  }
  // A compressed file's payload: its size known once it's unpacked, its bytes those kept.
  const std::string payload(70000, 'p');
  const std::vector<std::byte> gz = archive_of(ARCHIVE_FORMAT_RAW, {ARCHIVE_FILTER_GZIP}, {{"data", payload}});
  {
    const auto c = loaders::mount_archive(file_of(gz, "data.gz"));
    REQUIRE(c.has_value());
    const loaders::Container::Entry& data = c->entry(c->root().listing.front());
    CHECK(data.size_known);
    CHECK(data.length == payload.size());
    CHECK(text_of(c->open(data).bytes()) == payload);
    CHECK(text_of(c->peek(data, 4)) == "pppp");
    CHECK(cached().size() == 2);
  }
  // Pruned: one unused past its days goes, a stale part file goes, and past the size the least
  // recently used go first.
  const fs::path tar_key = cache_dir / (geryon::md5_hex(tgz) + ".unpacked");
  const fs::path gz_key = cache_dir / (geryon::md5_hex(gz) + ".unpacked");
  fs::last_write_time(tar_key, fs::file_time_type::clock::now() - std::chrono::hours(24 * 8));
  {
    std::ofstream(cache_dir / "x.1.1.part") << "left";
  }
  fs::last_write_time(cache_dir / "x.1.1.part", fs::file_time_type::clock::now() - std::chrono::hours(48));
  loaders::prune_unpack_cache(cache);
  CHECK(cached() == std::vector<std::string>{gz_key.filename().string()});
  (void)loaders::mount_archive(file_of(tgz, "t.tgz"));
  CHECK(cached().size() == 2);
  fs::last_write_time(gz_key, fs::file_time_type::clock::now() - std::chrono::hours(1));
  cache.max_bytes = fs::file_size(tar_key);
  loaders::prune_unpack_cache(cache);
  CHECK(cached() == std::vector<std::string>{tar_key.filename().string()});
  // What unpacks to more than the cache holds is read from its compressed bytes, nothing kept.
  cache.max_bytes = 1000;
  loaders::set_unpack_cache(cache);
  CHECK(cached().empty());
  {
    const auto c = loaders::mount_archive(file_of(tgz, "t.tgz"));
    REQUIRE(c.has_value());
    CHECK(listing(*c).size() == 5);
    CHECK(cached().empty());
  }
  loaders::set_unpack_cache(std::nullopt);
}

/// A cabinet as symstore /compress writes a `.pd_` (tools/oracle/cab.py's): one folder of `names`
/// holding `data` each, stored or MSZIP (each 32 KiB block deflated on its own, the 32 KiB before
/// it its dictionary), the checksums 0.
std::vector<std::byte> cabinet(const std::vector<std::pair<std::string, std::string>>& files, bool mszip) {
  std::string all;
  for (const auto& f : files) all += f.second;
  std::vector<std::string> blocks;
  for (std::size_t at = 0; at < std::max<std::size_t>(all.size(), 1); at += 32768) {
    const std::string chunk = all.substr(at, 32768);
    std::string packed = chunk;
    if (mszip) {
      z_stream z{};
      REQUIRE(deflateInit2(&z, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) == Z_OK);
      const std::string history = all.substr(at >= 32768 ? at - 32768 : 0, std::min<std::size_t>(at, 32768));
      if (!history.empty()) deflateSetDictionary(&z, reinterpret_cast<const Bytef*>(history.data()), static_cast<uInt>(history.size()));
      std::string out(deflateBound(&z, chunk.size()) + 16, '\0');
      z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(chunk.data()));
      z.avail_in = static_cast<uInt>(chunk.size());
      z.next_out = reinterpret_cast<Bytef*>(out.data());
      z.avail_out = static_cast<uInt>(out.size());
      REQUIRE(deflate(&z, Z_FINISH) == Z_STREAM_END);
      out.resize(z.total_out);
      deflateEnd(&z);
      packed = "CK" + out;
    }
    std::string b;
    const auto put = [&](std::uint64_t v, int n) {
      for (int i = 0; i < n; ++i) b.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
    };
    put(0, 4), put(packed.size(), 2), put(chunk.size(), 2);
    blocks.push_back(b + packed);
  }
  std::string f;
  const auto put = [&](std::uint64_t v, int n) {
    for (int i = 0; i < n; ++i) f.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
  };
  std::size_t names = 0;
  for (const auto& file : files) names += 16 + file.first.size() + 1;
  const std::size_t data_at = 36 + 8 + names;
  std::size_t total = data_at;
  for (const std::string& b : blocks) total += b.size();
  f += "MSCF";
  put(0, 4), put(total, 4), put(0, 4), put(36 + 8, 4), put(0, 4), put(3, 1), put(1, 1), put(1, 2), put(files.size(), 2), put(0, 2), put(0x1234, 2), put(0, 2);
  put(data_at, 4), put(blocks.size(), 2), put(mszip ? 1 : 0, 2);
  std::size_t offset = 0;
  for (const auto& [name, data] : files) {
    put(data.size(), 4), put(offset, 4), put(0, 2), put(0x5821, 2), put(0x6000, 2), put(0x20, 2);
    f += name + '\0';
    offset += data.size();
  }
  for (const std::string& b : blocks) f += b;
  return bytes_of(f);
}

TEST_CASE("a symbol store's .pd_ unpacks once into the unpack cache, as extractSingletonCabToFile does but not into the store") {
  namespace fs = std::filesystem;
  const geryon::test::TempDir dir;
  const auto write = [&](const std::string& name, const std::vector<std::byte>& bytes) {
    std::ofstream(dir.path() / name, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return dir.path() / name;
  };
  const auto read = [](const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  };
  // Over 32 KiB, so MSZIP's later blocks reach back into the ones before them.
  std::string pdb;
  for (int i = 0; pdb.size() < 100000; ++i) pdb += "Microsoft C/C++ MSF 7.00 record " + std::to_string(i % 97) + "\n";
  const fs::path stored = write("stored.pd_", cabinet({{"stored.pdb", pdb}}, false));
  const fs::path packed = write("packed.pd_", cabinet({{"packed.pdb", pdb}}, true));
  const fs::path two = write("two.pd_", cabinet({{"a.pdb", "a"}, {"b.pdb", "b"}}, false));

  // No unpack cache: nowhere to put it.
  loaders::set_unpack_cache(std::nullopt);
  CHECK_FALSE(loaders::unpack_singleton_cab(stored).has_value());

  loaders::UnpackCache cache;
  cache.dir = dir.path() / "containers";
  loaders::set_unpack_cache(cache);
  for (const fs::path& cab : {stored, packed}) {
    const auto unpacked = loaders::unpack_singleton_cab(cab);
    REQUIRE_MESSAGE(unpacked.has_value(), (unpacked ? "" : unpacked.error().message));
    const std::string md5 = geryon::md5_hex(bytes_of(read(cab)));
    CHECK(*unpacked == cache.dir / "pdb" / md5 / (cab.stem().string() + ".pdb"));
    CHECK(read(*unpacked) == pdb);
    // Again: the same file, not unpacked a second time.
    fs::last_write_time(*unpacked, fs::file_time_type::clock::now() - std::chrono::hours(5));
    const auto again = loaders::unpack_singleton_cab(cab);
    REQUIRE(again.has_value());
    CHECK(*again == *unpacked);
    CHECK(fs::last_write_time(*again) < fs::file_time_type::clock::now() - std::chrono::hours(4));
  }
  // Not one file: "Unable to find file to extract".
  const auto refused = loaders::unpack_singleton_cab(two);
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().message.find("Unable to find file to extract") != std::string::npos);
  // Kept by the cache's limits: one unused past its days goes.
  const fs::path old = cache.dir / "pdb" / geryon::md5_hex(bytes_of(read(stored)));
  fs::last_write_time(old, fs::file_time_type::clock::now() - std::chrono::hours(24 * 8));
  loaders::prune_unpack_cache(cache);
  CHECK_FALSE(fs::exists(old));
  CHECK(fs::exists(cache.dir / "pdb" / geryon::md5_hex(bytes_of(read(packed)))));
  loaders::set_unpack_cache(std::nullopt);
}

TEST_CASE("a file of an uncompressed tar or cpio archive is a view of the archive's bytes, not a copy") {
  for (const int format : {ARCHIVE_FORMAT_TAR_PAX_RESTRICTED, ARCHIVE_FORMAT_CPIO_SVR4_NOCRC}) {
    const loaders::ByteProvider archive = file_of(archive_of(format, {}, {{"d/a.bin", std::string(3000, 'a')}, {"d/b.bin", "bee"}, {"d/c", "", AE_IFLNK, "b.bin"}}), "v.ar");
    const auto c = loaders::mount_archive(archive);
    REQUIRE(c.has_value());
    const std::span<const std::byte> whole = archive.bytes();
    for (const char* path : {"/d/a.bin", "/d/b.bin", "/d/c"}) {
      CAPTURE(path);
      const loaders::Container::Entry* e = c->lookup(path, [](std::string_view a, std::string_view b) { return a.compare(b); });
      REQUIRE(e != nullptr);
      const loaders::ByteProvider file = c->open(*e);
      CHECK(file.bytes().data() >= whole.data());
      CHECK(file.bytes().data() + file.length() <= whole.data() + whole.size());
    }
    CHECK(text_of(c->open(*c->lookup("/d/c", [](std::string_view a, std::string_view b) { return a.compare(b); })).bytes()) == "bee");
  }
}
