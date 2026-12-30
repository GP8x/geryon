#include <doctest/doctest.h>

#include <cmath>
#include <cstdio>
#include <limits>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <thread>

#include "geryon/base/confine.hh"
#include "geryon/base/error.hh"
#include "geryon/base/file.hh"
#include "geryon/base/java_char.hh"
#include "geryon/base/java_uri.hh"
#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/base/process.hh"
#include "geryon/base/strings.hh"
#include "geryon/base/version.hh"
#include "test_support.hh"

using namespace geryon;

TEST_CASE("strings: trim, split, lower, bool") {
  CHECK(trim("  a b \t\n") == "a b");
  CHECK(trim("") == "");
  CHECK(split("a,b,,c", ',') == std::vector<std::string_view>{"a", "b", "", "c"});
  CHECK(split("", ',') == std::vector<std::string_view>{""});
  CHECK(to_lower("AbC") == "abc");
  CHECK(parse_bool("Yes") == true);
  CHECK(parse_bool(" off ") == false);
  CHECK(parse_bool("1") == true);
  CHECK_FALSE(parse_bool("maybe").has_value());
}

TEST_CASE("strings: glob") {
  CHECK(glob_match("ghidra*", "ghidra_12.2_PUBLIC"));
  CHECK(glob_match("*", ""));
  CHECK(glob_match("g?idra", "ghidra"));
  CHECK(glob_match("a*b*c", "a-x-b-y-c"));
  CHECK_FALSE(glob_match("ghidra*", "xghidra"));
  CHECK_FALSE(glob_match("a*b", "a-x-c"));
}

TEST_CASE("version: parse and compare") {
  auto v = Version::parse("12.2");
  REQUIRE(v);
  CHECK(v->major == 12);
  CHECK(v->minor == 2);
  CHECK(v->components == 2);
  CHECK(v->to_string() == "12.2");
  CHECK(*Version::parse("12.2") == *Version::parse("12.2.0"));
  CHECK(*Version::parse("12.10") > *Version::parse("12.9"));
  CHECK(*Version::parse("12.2.1") > *Version::parse("12.2"));
  CHECK_FALSE(Version::parse("12.x").has_value());
  CHECK_FALSE(Version::parse("").has_value());
  CHECK_FALSE(Version::parse("1.2.3.4").has_value());
  CHECK_FALSE(geryon_version().empty());
}

TEST_CASE("errors carry a category and message") {
  Result<int> r = fail(Errc::NotFound, "thing");
  REQUIRE_FALSE(r);
  CHECK(r.error().to_string() == "not found: thing");
}

TEST_CASE("files: atomic write and read back") {
  test::TempDir dir;
  const auto file = dir.path() / "nested" / "out.txt";
  REQUIRE(write_file_atomic(file, "hello\n"));
  CHECK(*read_text_file(file) == "hello\n");
  REQUIRE(write_file_atomic(file, "replaced"));
  CHECK(*read_text_file(file) == "replaced");
  // No temporary files left behind.
  int n = 0;
  for ([[maybe_unused]] const auto& e : std::filesystem::directory_iterator(file.parent_path())) ++n;
  CHECK(n == 1);
  auto missing = read_text_file(dir.path() / "nope");
  REQUIRE_FALSE(missing);
  CHECK(missing.error().code == Errc::NotFound);
}

TEST_CASE("paths: XDG variables and fallbacks") {
  test::TempDir dir;
  {
    test::ScopedEnv home("HOME", dir.path().string());
    test::ScopedEnv xdg("XDG_CONFIG_HOME", std::nullopt);
    CHECK(paths::config_home() == dir.path() / ".config");
    CHECK(paths::user_config_dir() == dir.path() / ".config" / "geryon");
    CHECK(paths::expand_user("~/x") == dir.path() / "x");
    CHECK(paths::expand_user("/abs") == std::filesystem::path("/abs"));
  }
  {
    test::ScopedEnv xdg("XDG_CONFIG_HOME", (dir.path() / "cfg").string());
    CHECK(paths::config_home() == dir.path() / "cfg");
  }
  {
    test::ScopedEnv relative("XDG_CONFIG_HOME", "relative/ignored");  // spec: ignore relative
    test::ScopedEnv home("HOME", dir.path().string());
    CHECK(paths::config_home() == dir.path() / ".config");
  }
  {
    test::ScopedEnv sys("GERYON_SYSTEM_CONFIG_DIR", (dir.path() / "etc").string());
    CHECK(paths::system_config_dir() == dir.path() / "etc");
  }
}

TEST_CASE("process: capture output and exit codes") {
  auto ok = run_capture({"sh", "-c", "echo out; echo err >&2; exit 3"}, std::chrono::seconds(10));
  REQUIRE(ok);
  CHECK(ok->exit_code == 3);
  CHECK(ok->output.find("out") != std::string::npos);
  CHECK(ok->output.find("err") != std::string::npos);
  CHECK_FALSE(ok->timed_out);

  auto slow = run_capture({"sleep", "5"}, std::chrono::milliseconds(200));
  REQUIRE(slow);
  CHECK(slow->timed_out);

  auto missing = run_capture({"geryon-definitely-not-a-program"}, std::chrono::seconds(1));
  REQUIRE_FALSE(missing);
  CHECK(missing.error().code == Errc::NotFound);
}

TEST_CASE("process: spawn runs a program on the pipes given, its errors to nowhere; 127 if it can't run") {
  int to[2], from[2];
  REQUIRE(::pipe2(to, O_CLOEXEC) == 0);
  REQUIRE(::pipe2(from, O_CLOEXEC) == 0);
  auto pid = spawn({"/bin/sh", "-c", "read x; echo \"got $x\"; echo noise >&2"}, to[0], from[1]);
  ::close(to[0]);
  ::close(from[1]);
  REQUIRE(pid);
  REQUIRE(::write(to[1], "hi\n", 3) == 3);
  ::close(to[1]);
  std::string out;
  char buffer[256];
  for (ssize_t n; (n = ::read(from[0], buffer, sizeof(buffer))) > 0;) out.append(buffer, static_cast<std::size_t>(n));
  ::close(from[0]);
  int status = 0;
  REQUIRE(::waitpid(*pid, &status, 0) == *pid);
  CHECK(WIFEXITED(status));
  CHECK(WEXITSTATUS(status) == 0);
  CHECK(out == "got hi\n");
  // A program that isn't there: the child ends as exec's failure says.
  auto missing = spawn({"/nonexistent/geryon-test-program"}, -1, -1);
  REQUIRE(missing);
  REQUIRE(::waitpid(*missing, &status, 0) == *missing);
  CHECK(WIFEXITED(status));
  CHECK(WEXITSTATUS(status) == 127);
  CHECK_FALSE(spawn({}, -1, -1));
}

TEST_CASE("process: the CPUs there are to use are those the thread may run on, as taskset limits them") {
  CHECK(usable_cpus() >= 1);
#ifdef __linux__
  cpu_set_t all;
  REQUIRE(::sched_getaffinity(0, sizeof(all), &all) == 0);
  CHECK(usable_cpus() == CPU_COUNT(&all));
  // On a thread of its own limited to one of them, as `taskset -c N` would start a process.
  int limited = 0;
  std::thread([&] {
    cpu_set_t one;
    CPU_ZERO(&one);
    for (int c = 0; c < CPU_SETSIZE; ++c) {
      if (CPU_ISSET(c, &all)) {
        CPU_SET(c, &one);
        break;
      }
    }
    if (::sched_setaffinity(0, sizeof(one), &one) == 0) limited = usable_cpus();
  }).join();
  CHECK(limited == 1);
#endif
}

TEST_CASE("java_char: BigInteger(String, radix) and Double.parseDouble take what Java takes") {
  using namespace geryon::java_char;
  const auto big = [](std::u16string_view s, int radix) -> std::optional<std::string> {
    auto v = parse_big_integer(s, radix);
    if (!v) return std::nullopt;
    std::string out = v->negative ? "-" : "";
    for (const std::uint8_t b : v->magnitude) {
      char buf[3];
      std::snprintf(buf, sizeof buf, "%02x", b);
      out += buf;
    }
    return out;
  };
  CHECK(big(u"2A", 16) == "2a");
  CHECK(big(u"-1", 16) == "-01");
  CHECK(big(u"+FF", 16) == "ff");
  CHECK(big(u"0", 10) == "");
  CHECK(big(u"-0", 10) == "");  // BigInteger.ZERO has no sign
  CHECK(big(u"65536", 10) == "010000");
  CHECK(big(u"١٢", 10) == "0c");  // Arabic-Indic digits are digits to Character.digit
  CHECK(big(u"Ａ", 16) == "0a");        // and so are fullwidth letters
  CHECK_FALSE(big(u"", 16));
  CHECK_FALSE(big(u"-", 16));
  CHECK_FALSE(big(u"1-", 16));
  CHECK_FALSE(big(u"+-1", 16));
  CHECK_FALSE(big(u"0x10", 16));
  CHECK_FALSE(big(u"12", 2));
  CHECK_FALSE(big(u" 1", 10));
  CHECK(parse_big_integer(std::u16string(200, u'F'), 16, 8)->huge);

  CHECK(parse_double(u"1.5") == 1.5);
  CHECK(parse_double(u" 2.5\t") == 2.5);
  CHECK(parse_double(u"-0x1.8p1") == -3.0);
  CHECK(parse_double(u"1e3d") == 1000.0);
  CHECK(parse_double(u".5") == 0.5);
  CHECK(parse_double(u"5.") == 5.0);
  CHECK(parse_double(u"1e400") == std::numeric_limits<double>::infinity());
  CHECK(parse_double(u"-1e-400") == 0.0);
  CHECK(std::signbit(*parse_double(u"-1e-400")));
  CHECK(std::isnan(*parse_double(u"NaN")));
  CHECK(parse_double(u"-Infinity") == -std::numeric_limits<double>::infinity());
  for (const std::u16string_view bad : {u"", u"inf", u"nan", u"1e", u".", u"0x1.8", u"1.5ff", u"1_0", u"1,5", u"١", u"0x", u"0x1p", u"Infinityf"}) {
    CHECK_FALSE(parse_double(bad));
  }
}

TEST_CASE("java_char: Java's Unicode classes and scripts") {
  using namespace geryon::java_char;
  CHECK(is_letter_or_digit(U'a'));
  CHECK_FALSE(is_letter_or_digit(U' '));
  CHECK(to_upper(U'a') == U'A');
  CHECK(unicode_script(U'A') == "LATIN");
  CHECK(unicode_script(U' ') == "COMMON");
  CHECK(unicode_script(0x4e2d) == "HAN");       // 中
  CHECK(unicode_script(0x0416) == "CYRILLIC");  // Ж
  CHECK(unicode_script(0x0301) == "INHERITED");  // a combining acute accent
  CHECK(unicode_script(0x0378) == "UNKNOWN");   // unassigned
  CHECK(unicode_script(0x110000) == "UNKNOWN");
}

TEST_CASE("java_char: Character.digit and Integer.parseInt") {
  using namespace geryon::java_char;
  CHECK(digit(u'7', 10) == 7);
  CHECK(digit(u'f', 16) == 15);
  CHECK(digit(u'g', 16) == -1);
  CHECK(digit(0x0663, 10) == 3);    // an Arabic-Indic three
  CHECK(digit(0xFF21, 16) == 10);   // a fullwidth A
  CHECK(parse_integer(u"7fffffff", 16, false) == 0x7fffffff);
  CHECK_FALSE(parse_integer(u"80000000", 16, false));
  CHECK(parse_integer(u"-80000000", 16, false) == -0x80000000LL);
  CHECK(parse_integer(u"+1c", 16, false) == 0x1c);
  CHECK_FALSE(parse_integer(u"", 16, false));
  CHECK_FALSE(parse_integer(u"-", 16, false));
  CHECK(parse_integer(u"１٢", 10, false) == 12);  // a fullwidth one, then an Arabic-Indic two
  CHECK(utf16("a\xc3\xa9\xf0\x9f\x98\x80") == u"aé\U0001F600");
  CHECK(utf16("\xff") == u"�");
}

TEST_CASE("log levels parse") {
  CHECK(parse_log_level("WARN") == LogLevel::Warn);
  CHECK(parse_log_level("off") == LogLevel::Off);
  CHECK_FALSE(parse_log_level("loud").has_value());
}

namespace {

/// Runs `body` in a confined child and says how it ended: its exit status, or 128 + its signal.
template <typename Body>
int run_confined(const geryon::Confinement& confinement, Body body) {
  const pid_t pid = ::fork();
  REQUIRE(pid >= 0);
  if (pid == 0) {
    if (!confinement.enter()) ::_exit(99);
    ::_exit(body());
  }
  int status = 0;
  ::waitpid(pid, &status, 0);
  return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
}

}  // namespace

TEST_CASE("a confined child can read what it's given and nothing else") {
  const auto dir = std::filesystem::temp_directory_path() / ("geryon-confine-" + std::to_string(::getpid()));
  std::filesystem::create_directories(dir / "allowed");
  std::ofstream(dir / "allowed" / "file") << "x";
  std::ofstream(dir / "secret") << "x";
  auto confinement = geryon::Confinement::prepare({{dir / "allowed", "/lib", "/usr/lib"}, 0});
  REQUIRE(confinement);
  if (!confinement->landlocked()) {
    MESSAGE("no Landlock here: files aren't confined");
  } else {
    const auto can_read = [&](const std::filesystem::path& path) {
      return run_confined(*confinement, [&] {
        const int fd = ::open(path.c_str(), O_RDONLY);
        return fd >= 0 ? 0 : 1;
      });
    };
    CHECK(can_read(dir / "allowed" / "file") == 0);
    // From a place in it too: how x86-64's ld.so reads libc's program headers.
    CHECK(run_confined(*confinement, [&] {
      char c = 0;
      const int fd = ::open((dir / "allowed" / "file").c_str(), O_RDONLY);
      return ::pread(fd, &c, 1, 0) == 1 && c == 'x' ? 0 : 1;
    }) == 0);
    CHECK(can_read(dir / "secret") == 1);
    CHECK(can_read("/etc/passwd") == 1);
    CHECK(run_confined(*confinement, [&] {
      const int fd = ::open((dir / "allowed" / "new").c_str(), O_WRONLY | O_CREAT, 0600);
      return fd >= 0 ? 0 : 1;
    }) == 1);
  }
  std::filesystem::remove_all(dir);
}

TEST_CASE("forbidden system calls kill a confined child") {
  auto confinement = geryon::Confinement::prepare({{"/lib", "/usr/lib"}, 0});
  REQUIRE(confinement);
  constexpr int kKilled = 128 + SIGSYS;
  CHECK(run_confined(*confinement, [] { return 0; }) == 0);
  CHECK(run_confined(*confinement, [] { return ::socket(AF_INET, SOCK_STREAM, 0) >= 0 ? 0 : 1; }) == kKilled);
  CHECK(run_confined(*confinement, [] { return ::socket(AF_UNIX, SOCK_STREAM, 0) >= 0 ? 0 : 1; }) == kKilled);
  CHECK(run_confined(*confinement, [] { return static_cast<int>(::syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0) >= 0); }) == kKilled);
  CHECK(run_confined(*confinement, [] { return static_cast<int>(::syscall(SYS_ptrace, 0, 0, 0, 0)); }) == kKilled);
  CHECK(run_confined(*confinement, [] { return static_cast<int>(::syscall(SYS_setuid, 0)); }) == kKilled);
  CHECK(run_confined(*confinement, [] { return static_cast<int>(::syscall(SYS_memfd_create, "x", 0)); }) == kKilled);
}

TEST_CASE("a confined child can't run anything else") {
  auto confinement = geryon::Confinement::prepare({{"/usr/lib", "/lib"}, 0});
  REQUIRE(confinement);
  if (!confinement->landlocked()) return;
  CHECK(run_confined(*confinement, [] {
    char* const argv[] = {const_cast<char*>("/bin/sh"), const_cast<char*>("-c"), const_cast<char*>("exit 7"), nullptr};
    ::execv("/usr/bin/sh", argv);
    return errno == EACCES ? 3 : 4;
  }) == 3);
}

TEST_CASE("a confined child keeps to its memory limit") {
  auto confinement = geryon::Confinement::prepare({{}, std::uint64_t{256} * 1024 * 1024});
  REQUIRE(confinement);
  CHECK(run_confined(*confinement, [] {
    void* p = ::mmap(nullptr, std::size_t{512} * 1024 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? 0 : 1;
  }) == 0);
}

// What new URI("file", null, path, null).normalize().getPath() gave each, under JDK 26.
TEST_CASE("file URI paths normalize as java.net.URI does") {
  using geryon::java_uri::normalized_file_path;
  const auto path = [](std::string_view in) { return normalized_file_path(in).value_or("<error>"); };
  const auto error = [](std::string_view in) {
    auto r = normalized_file_path(in);
    return r ? std::string("<ok>") : r.error().message;
  };
  CHECK(path("/a/b.c") == "/a/b.c");
  CHECK(path("/a/./b/../c.c") == "/a/c.c");
  CHECK(path("/a/b/..") == "/a/");
  CHECK(path("/a/.") == "/a/");
  CHECK(path("/..") == "/..");
  CHECK(path("/a/../../b") == "/../b");
  CHECK(path("/a//b.c") == "/a/b.c");
  CHECK(path("/a/b/..c") == "/a/b/..c");
  CHECK(path("/a%20b.c") == "/a%20b.c");
  CHECK(path("/a?b#c.c") == "/a?b#c.c");
  CHECK(path("/a\u00a0b.c") == "/a\u00a0b.c");
  CHECK(path(std::string_view("/a\0b", 4)) == std::string("/a\0b", 4));
  // A leading "//" is an authority, a server's, and not part of the path.
  CHECK(path("//a") == "");
  CHECK(path("//a/b.c") == "/b.c");
  CHECK(path("///a.c") == "/a.c");
  CHECK(path("//a:b@c/d.c") == "/d.c");
  CHECK(path("//1.2.3.4/x.c") == "/x.c");
  CHECK(path("//a:0000000000080/x") == "/x");
  CHECK(error("a/b.c") == "Relative path in absolute URI: file:a/b.c");
  CHECK(error("C:\\foo\\bar.c") == "Relative path in absolute URI: file:C:%5Cfoo%5Cbar.c");
  CHECK(error("rel\u00a0x") == "Relative path in absolute URI: file:rel%C2%A0x");
  CHECK(error("rel%x") == "Relative path in absolute URI: file:rel%25x");
  CHECK(error("//") == "Expected authority at index 7: file://");
  CHECK(error("//a%41/b.c") == "Illegal character in hostname at index 8: file://a%2541/b.c");
  CHECK(error("//1.2.3/x") == "Illegal character in hostname at index 11: file://1.2.3/x");
  CHECK(error("//a:x/b") == "Illegal character in port number at index 9: file://a:x/b");
  CHECK(error("//a:99999999999/x") == "Malformed port number at index 9: file://a:99999999999/x");
  // Java's index counts UTF-16 units: the emoji is two.
  CHECK(error("//\U0001F600@a-/x") == "Illegal character in hostname at index 11: file://\U0001F600@a-/x");
}

TEST_CASE("blank is Java's whitespace") {
  using geryon::java_char::is_blank;
  CHECK(is_blank(""));
  CHECK(is_blank(" \t\n\u2028\u3000"));
  CHECK_FALSE(is_blank("\u00a0"));  // a non-breaking space isn't whitespace
  CHECK_FALSE(is_blank("\u2007"));
  CHECK_FALSE(is_blank(" a "));
}
