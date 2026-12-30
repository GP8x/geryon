// Go's readers in libs/formats (formats::golang): versions, symbol names, the API snapshots and
// their patches, and the build info, each as Ghidra 12.2's Java reads them.

#include <doctest/doctest.h>

#include <cstdint>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/golang/api_snapshot.hh"
#include "geryon/formats/golang/build_info.hh"
#include "geryon/formats/golang/symbol_name.hh"
#include "geryon/formats/golang/version.hh"

using namespace geryon;
using namespace geryon::formats::golang;

TEST_CASE("GoVer parses as Java's does") {
  CHECK(GoVer::parse("1.25.0") == GoVer{1, 25, 0});
  CHECK(GoVer::parse("1.21") == GoVer{1, 21, 0});
  CHECK(GoVer::parse_wildcard_patch("1.21") == GoVer{1, 21, -1});
  CHECK(GoVer::parse("1.22rc1") == GoVer{1, 22, 0});  // from the first other character on, dropped
  CHECK(GoVer::parse("go1.20").is_invalid());
  CHECK(GoVer::parse("1").is_invalid());
  CHECK(GoVer::parse("1..2").is_invalid());
  CHECK(GoVer::parse("1.27.3").str() == "1.27.3");
  CHECK(GoVer::parse_wildcard_patch("1.21").str() == "1.21");
  CHECK(GoVer{1, 21, -1}.compare(GoVer{1, 21, 5}) == 0);
  CHECK(GoVer{1, 20, 9}.compare(GoVer{1, 21, 0}) < 0);
}

TEST_CASE("GoVerRange and GoVerSet") {
  const GoVerRange supported = GoVerRange::parse("1.15-1.26");
  CHECK(supported.contains(GoVer::parse("1.25.0")));
  CHECK(supported.contains(GoVer::parse("1.26.10")));
  CHECK_FALSE(supported.contains(GoVer::parse("1.27.3")));
  CHECK(GoVerRange::parse("1.17+").contains(GoVer::parse("1.30.0")));
  CHECK_FALSE(GoVerRange::parse("1.17+").contains(GoVer::parse("1.16.9")));
  CHECK(GoVerRange::parse("-1.25").contains(GoVer::parse("1.2.0")));
  CHECK_FALSE(GoVerRange::parse("-1.25").contains(GoVer::parse("1.26.0")));
  CHECK(GoVerRange::parse("1.18").contains(GoVer::parse("1.18.7")));
  CHECK(GoVerRange::parse("").is_empty());
  CHECK(GoVerRange::parse("-").is_empty());

  auto set = GoVerSet::parse("-1.16, 1.18-1.19");
  REQUIRE(set);
  CHECK(set->contains(GoVer::parse("1.10.0")));
  CHECK_FALSE(set->contains(GoVer::parse("1.17.0")));
  CHECK(set->contains(GoVer::parse("1.19.4")));
  CHECK(GoVerSet::parse(" ALL ")->contains(GoVer::parse("1.99.0")));
  CHECK_FALSE(GoVerSet::parse("1.16-, 1.18"));   // a range after an open end
  CHECK_FALSE(GoVerSet::parse("1.16, -1.18"));   // an open start after the first
}

TEST_CASE("GoSymbolName takes function names apart") {
  const SymbolName m = SymbolName::parse("github.com/foo/bar.(*Thing).Method");
  CHECK(m.package_path == "github.com/foo/bar");
  CHECK(m.package_name == "bar");
  CHECK(m.receiver == "*Thing");
  CHECK(m.base_name == "Method");
  CHECK(m.type == SymbolNameType::Func);
  CHECK(m.stripped_symbol_string() == "github.com/foo/bar.(*Thing).Method");

  const SymbolName closure = SymbolName::parse("main.main.func1");
  CHECK(closure.base_name == "main.func1");
  CHECK(closure.type == SymbolNameType::AnonFunc);
  CHECK(is_closure(*closure.type));
  CHECK(SymbolName::parse("main.(*T).Close-fm").type == SymbolNameType::MethodWrapper);
  CHECK(SymbolName::parse("main.foo.gowrap2").type == SymbolNameType::GoWrapper);
  CHECK(SymbolName::parse("main.foo.deferwrap1").type == SymbolNameType::DeferWrapper);
  CHECK(SymbolName::parse("main.foo.deferwrap1.1").type == SymbolNameType::Unknown);  // only the last part counts
  CHECK(SymbolName::parse("main.foo.bar7").type == SymbolNameType::Unknown);

  const SymbolName generic = SymbolName::parse("slices.Sort[go.shape.int]");
  CHECK(generic.base_name == "Sort");
  CHECK(generic.generics == "go.shape.int");
  CHECK(generic.shapeless_generics() == "int");

  const SymbolName eq = SymbolName::parse("type:.eq.main.T");
  CHECK(eq.prefix == "type:.eq.");
  CHECK(eq.base_name == "main.T");
  CHECK(eq.type_prefix_sub_keyword() == "eq");

  const SymbolName middot = SymbolName::parse("runtime\xc2\xb7" "foo");
  CHECK(middot.package_path == "runtime");
  CHECK(middot.str() == "runtime\xc2\xb7" "foo");

  CHECK(SymbolName::parse("go:buildid").is_unparsed());
  CHECK(SymbolName::parse("nodots").is_unparsed());

  const SymbolName nonptr = SymbolName::parse("main.T.String");
  CHECK(nonptr.is_non_ptr_receiver_candidate());
  const auto as_method = nonptr.as_non_ptr_receiver();
  REQUIRE(as_method);
  CHECK(as_method->receiver == "T");
  CHECK(as_method->base_name == "String");
}

TEST_CASE("GoSymbolName takes type names apart") {
  const SymbolName t = SymbolName::parse_type_name("[]*github.com/foo/bar.Thing");
  CHECK(t.prefix == "[]*");
  CHECK(t.package_path == "github.com/foo/bar");
  CHECK(t.base_name == "Thing");
  CHECK(t.str() == "[]*github.com/foo/bar.Thing");
  const SymbolName local = SymbolName::parse_type_name("bar.Thing", std::string("github.com/foo/bar"));
  CHECK(local.package_path == "github.com/foo/bar");
  CHECK(local.str() == "github.com/foo/bar.Thing");
  const SymbolName anon = SymbolName::parse_type_name("struct { F uintptr; X0 *main.T }");
  CHECK(anon.package_path == "");
  CHECK(anon.is_anon_type());
  const SymbolName map = SymbolName::parse_type_name("map[string]int");
  CHECK(map.str() == "map[string]int");
  CHECK(split_nested("a,b[c,d],e", ',') == std::vector<std::string>{"a", "b[c,d]", "e"});
  CHECK(split_nested("a,b]c", ',') == std::vector<std::string>{"a,b]c"});
}

TEST_CASE("API snapshots keep the arches asked for, in order") {
  const std::string json = R"({
    "all": {"Funcs": {"fmt.Println": {"Params": [{"Name": "a", "DataType": "[]any"}], "Results": [{"Name": "n", "DataType": "int"}, {"Name": "err", "DataType": "error"}], "Flags": 1}},
            "Types": {"runtime.slice": {"Kind": "struct", "Fields": [{"Name": "array", "DataType": "unsafe.Pointer"}]},
                      "error": {"Kind": "iface"}, "weird": {"Kind": "mystery"}, "main.Alias": {"Kind": "alias", "Target": "int"}}},
    "linux-arm64": {"Funcs": {"fmt.Println": {"Params": [], "Flags": 8}}, "Types": {}},
    "windows": {"Funcs": {"os.Exit": {}}, "Types": {}}
  })";
  auto snap = read_api_snapshot(json, arch_search_order("arm64", "linux"), GoVer::parse("1.25.0"));
  REQUIRE(snap);
  CHECK_FALSE(snap->is_invalid());
  REQUIRE(snap->arches().size() == 2);
  CHECK(snap->arches()[0].first == "linux-arm64");
  const FuncDef* f = snap->funcdef("fmt.Println");
  REQUIRE(f != nullptr);
  CHECK((f->flags & func_flags::kNoReturn) != 0);  // the first arch's
  CHECK(snap->funcdef("os.Exit") == nullptr);       // windows was left out
  REQUIRE(snap->type_def("runtime.slice") != nullptr);
  CHECK(snap->type_def("runtime.slice")->kind == TypeDef::Kind::Struct);
  CHECK(snap->type_def("weird") == nullptr);
  CHECK(snap->type_def("main.Alias")->target == "int");

  auto all = read_api_snapshot(json, {"all"}, GoVer::parse("1.25.0"));
  REQUIRE(all);
  const FuncDef* println = all->funcdef("fmt.Println");
  REQUIRE(println != nullptr);
  CHECK(println->definition_string(SymbolName::parse("fmt.Println")) == "func fmt.Println(a []any) (n int, err error)");
  CHECK_FALSE(read_api_snapshot("[1]", {"all"}, GoVer::parse("1.25.0")));
  CHECK_FALSE(read_api_snapshot(R"({"all": {"Funcs": {"x": {"Params": 5}}}})", {"all"}, GoVer::parse("1.25.0")));
}

TEST_CASE("JSON patches apply as JsonPatchApplier applies them") {
  const std::string base = R"({"all": {"Funcs": {"a.F": {"Flags": 1}, "a.G": {}}, "List": [1, 2, 3]}})";
  const std::string diff =
      "@ [\"all\", \"Funcs\", \"a.F\"]\n"
      "- {\"Flags\": 1}\n"
      "+ {\"Flags\": 8}\n"
      "@ [\"all\", \"Funcs\", \"a.H\"]\n"
      "+ {\"Flags\": 2}\n"
      "@ [\"all\", \"List\", 1]\n"
      "- 2\n"
      "+ 7\n"
      "+ 8\n";
  auto patched = apply_json_patch(base, diff);
  REQUIRE(patched);
  auto snap = read_api_snapshot(*patched, {"all"}, GoVer::parse("1.24.3"));
  REQUIRE(snap);
  CHECK(snap->funcdef("a.F")->flags == 8);
  CHECK(snap->funcdef("a.H")->flags == 2);
  CHECK(snap->funcdef("a.G") != nullptr);
  CHECK(patched->find("[1,7,8,3]") != std::string::npos);
  CHECK_FALSE(apply_json_patch(base, "nonsense\n"));
  CHECK_FALSE(apply_json_patch(base, "@ [\"none\", \"x\", \"y\"]\n+ 1\n"));
  // An index past a long (the fuzzer's): refused, not converted.
  CHECK_FALSE(apply_json_patch(base, "@ [\"all\", \"List\", 99999999999999999999999999]\n- 2\n"));
  CHECK_FALSE(apply_json_patch(base, "@ [\"all\", \"List\", 99999999999999999999999999, \"x\"]\n- 2\n"));
}

TEST_CASE("The inline build info of Go 1.18 on") {
  std::vector<std::byte> b;
  const auto put = [&](std::string_view s) {
    for (const char c : s) b.push_back(static_cast<std::byte>(c));
  };
  put("\xff Go buildinf:");
  b.push_back(std::byte{8});
  b.push_back(std::byte{2});  // inline strings, little-endian
  b.resize(32);
  const std::string version = "go1.25.0";
  b.push_back(static_cast<std::byte>(version.size()));
  put(version);
  std::string module = "path\tmain\nmod\tmain\t(devel)\t\ndep\tgolang.org/x/sys\tv0.1.0\th1:x\nbuild\tGOARCH=arm64\nbuild\tGOOS=linux\n";
  const std::uint8_t start[] = {0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6};
  const std::uint8_t end[] = {0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2};
  for (std::size_t n = module.size() + 32;;) {  // its LEB128 length
    const auto low = static_cast<std::uint8_t>(n & 0x7f);
    n >>= 7;
    b.push_back(static_cast<std::byte>(n != 0 ? low | 0x80 : low));
    if (n == 0) break;
  }
  for (const std::uint8_t x : start) b.push_back(static_cast<std::byte>(x));
  put(module);
  for (const std::uint8_t x : end) b.push_back(static_cast<std::byte>(x));
  const formats::ByteProvider p = formats::ByteProvider::from_bytes(b, "bi");
  formats::BinaryReader r(p, true);
  const BuildInfo info = read_build_info(r, true, Memory{});
  CHECK(info.version == "1.25.0");
  CHECK(info.pointer_size == 8);
  CHECK(info.path == "main");
  REQUIRE(info.module);
  CHECK(info.module->version == "(devel)");
  REQUIRE(info.dependencies.size() == 1);
  CHECK(info.dependencies[0].sum == "h1:x");
  CHECK(info.setting("GOARCH") == "arm64");
  CHECK_FALSE(info.setting("CGO_ENABLED"));
  CHECK(find_build_info(b, 512) == 0);
  REQUIRE(info.layout);
  CHECK(info.layout->path.starts_with("/golang/GoBuildInfo_inline_"));
}
