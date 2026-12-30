// The demanglers' parsers. tools/oracle/demangle-check.py holds them against Ghidra's over the
// symbols of whole libraries; these are the shapes they have to tell apart.

#include <doctest/doctest.h>

#include <functional>
#include <string>
#include <utility>

#include "geryon/demangle/gnu.hh"
#include "geryon/demangle/microsoft.hh"
#include "geryon/demangle/rust.hh"

using namespace geryon::demangle;

namespace {

NodePtr parse(std::string_view mangled, const std::string& text) { return parse_gnu(mangled, text, false, {}); }

}  // namespace

TEST_CASE("a demangled function gives its name, namespace, return and parameters") {
  NodePtr f = parse("_ZN2NS3Foo3barEiPKc", "NS::Foo::bar(int, char const*)");
  REQUIRE(f->kind == Kind::Function);
  CHECK(f->name() == "bar");
  CHECK(f->ns->namespace_string() == "NS::Foo");
  REQUIRE(f->parameters.size() == 2);
  CHECK(f->parameters[0]->signature() == "int");
  CHECK(f->parameters[1]->signature() == "char const *");
  CHECK(f->return_type->name() == "undefined");
  CHECK(f->plate_comment() == "NS::Foo::bar(int, char const*)");
}

TEST_CASE("the shapes of data types") {
  NodePtr f = parse("x", "f(unsigned long, long long, std::vector<int, std::allocator<int> >&, int (*)(char), short (&) [7])");
  REQUIRE(f->parameters.size() == 5);
  CHECK(f->parameters[0]->is_unsigned);
  CHECK(f->parameters[0]->name() == "long");
  CHECK(f->parameters[1]->demangled_name == "long long");
  CHECK(f->parameters[2]->signature() == "std::vector<int,std::allocator<int>> &");
  CHECK(f->parameters[3]->kind == Kind::FunctionPointer);
  CHECK(f->parameters[3]->signature() == "int (*)(char)");
  CHECK(f->parameters[4]->lvalue_ref);
  CHECK(f->parameters[4]->array_dimensions == 1);
}

TEST_CASE("operators keep their characters out of template parsing") {
  NodePtr shift = parse("x", "NS::operator<<(NS::Foo const&, int)");
  CHECK(shift->name() == "operator<<");
  CHECK(shift->overloaded_operator);
  NodePtr less = parse("x", "bool operator< <int>(Foo<int> const&, Foo<int> const&)");
  CHECK(less->name() == "operator<");
  CHECK(less->has_template);
  NodePtr conversion = parse("x", "Foo::operator std::string() const");
  CHECK(conversion->name() == "operator.cast.to.string");
  NodePtr created = parse("x", "operator new[](unsigned long)");
  CHECK(created->name() == "operator.new[]");
  CHECK(created->return_type->pointer_levels == 1);
}

TEST_CASE("the special prefixes") {
  NodePtr vtable = parse("_ZTV3Foo", "vtable for Foo");
  REQUIRE(vtable->kind == Kind::AddressTable);
  CHECK(vtable->name() == "vtable");
  CHECK(vtable->ns->name() == "Foo");
  NodePtr name = parse("_ZTS3Foo", "typeinfo name for Foo");
  REQUIRE(name->kind == Kind::String);
  CHECK(name->name() == "typeinfo-name");
  NodePtr thunk = parse("_ZThn8_N3Foo3barEv", "non-virtual thunk to Foo::bar()");
  REQUIRE(thunk->kind == Kind::Thunk);
  CHECK(thunk->thunked->convention == "__thiscall");
  CHECK_FALSE(thunk->covariant_return);
  NodePtr cold = parse("_Z1fv.cold", "f() [clone .cold]");
  CHECK(cold->kind == Kind::Label);
}

TEST_CASE("lambdas and things inside functions") {
  NodePtr lambda = parse("x", "foo()::{lambda(int)#1}::operator()(int) const");
  CHECK(lambda->name() == "operator()");
  CHECK(lambda->ns->name() == "{lambda(int)#1}");
  NodePtr local = parse("_ZZ3foovE1x", "foo()::x");
  REQUIRE(local->kind == Kind::Variable);
  CHECK(local->name() == "x");
  CHECK(local->ns->namespace_string() == "foo()");
}

TEST_CASE("what Java throws on is an error here") {
  CHECK_THROWS_AS((void)parse("x", "   "), ParseError);
  CHECK_THROWS_AS((void)parse("_ZThn8_1x", "non-virtual thunk to x"), ParseError);
}

TEST_CASE("text made to take for ever gives up") {
  // From the fuzzer: every ":()" can start a function pointer, and each of those tries the rest.
  std::string text = " :()$$(";
  for (int i = 0; i < 4; ++i) text += "\xa9\x1a :()\x1a\xca\xf1" "7>$$ :()$$()";
  try {
    (void)parse("x", text);
  } catch (const ParseError&) {
  }
}

TEST_CASE("names are looked at before they're sent") {
  const GnuOptions options;
  CHECK(gnu_request("_ZN3FooC1Ev", options) == "_ZN3FooC1Ev");
  CHECK(gnu_request("__ZN3FooC1Ev", options) == "_ZN3FooC1Ev");
  CHECK(gnu_request("_GLOBAL__sub_I__Z1fv", options) == "_Z1fv");
  CHECK(gnu_request("foo@GLIBC_2.17", options).empty());
  CHECK(gnu_request("___isoc99_scanf", options).empty());
  CHECK(gnu_request("DW.ref._ZTIi", options) == "_ZTIi");
}

TEST_CASE("signature spaces") {
  CHECK(strip_signature_spaces("a *, b &, c ( d )") == "a*,b&,c (d)");
  CHECK(parse_symbol_path("a::b<c::d>::e") == std::vector<std::string>{"a", "b<c::d>", "e"});
}

TEST_CASE("a Microsoft name's function, with what its text and its parts say") {
  MicrosoftOptions options;
  options.architecture_size = 64;
  NodePtr f = parse_microsoft("?foo@ns@@YAHPEBDH@Z", options);
  REQUIRE(f != nullptr);
  REQUIRE(f->kind == Kind::Function);
  CHECK(f->name() == "foo");
  CHECK(f->ns->namespace_string() == "ns");
  CHECK(f->convention == "__cdecl");
  CHECK(f->signature_source_imported);
  CHECK(f->plate_comment() == "int __cdecl ns::foo(char const * __ptr64,int)");
  REQUIRE(f->parameters.size() == 2);
  CHECK(f->parameters[0]->signature() == "char const * __ptr64");
}

TEST_CASE("a Microsoft member function with no calling convention of its own is a thiscall") {
  MicrosoftOptions options;
  options.architecture_size = 64;
  NodePtr f = parse_microsoft("?get@?$Box@H@@QEBAHXZ", options);
  REQUIRE(f != nullptr);
  CHECK(f->ns->namespace_string() == "Box<int>");
  CHECK(f->convention == "__thiscall");
  CHECK(f->visibility == "public");
  CHECK(f->trailing_const);
  CHECK(f->trailing_pointer64);
}

TEST_CASE("Microsoft data, strings and tables") {
  const MicrosoftOptions options;
  NodePtr x = parse_microsoft("?x@@3HA", options);
  REQUIRE(x != nullptr);
  CHECK(x->kind == Kind::Variable);
  CHECK(x->datatype->signature() == "int");
  NodePtr text = parse_microsoft("??_C@_0BB@KPKJOPIF@hello?5world?$CB?$AA@", options);
  REQUIRE(text != nullptr);
  CHECK(text->kind == Kind::String);
  CHECK(text->text == "hello world!");
  NodePtr table = parse_microsoft("??_7A@@6B@", options);
  REQUIRE(table != nullptr);
  CHECK(table->name() == "`vftable'");
  CHECK(table->is_const);
}

TEST_CASE("a plain C name only says anything as a function") {
  MicrosoftOptions options;
  CHECK(parse_microsoft("_foo@8", options) == nullptr);
  options.interpret_as_function = true;
  NodePtr f = parse_microsoft("_foo@8", options);
  REQUIRE(f != nullptr);
  CHECK(f->name() == "foo");
  CHECK(f->convention == "__stdcall");
  CHECK(f->signature_source_default);
  CHECK(parse_microsoft("printf", options) == nullptr);
}

TEST_CASE("names that aren't, and names built to hurt") {
  const MicrosoftOptions options;
  CHECK(parse_microsoft("?", options) == nullptr);
  CHECK(parse_microsoft("?foo@@", options) != nullptr);
  CHECK(parse_microsoft("??_C@_1BB@a@b@", options) == nullptr);
  // Too deep for Java's stack, and for a thread's here.
  std::string deep = "?x@@3";
  for (int i = 0; i < 200000; ++i) deep += "PEA";
  deep += "HEA";
  CHECK_THROWS_AS((void)parse_microsoft(deep, options), ParseError);
}

TEST_CASE("an RTTI type name demangles as a type, and tells a failure from nothing") {
  MicrosoftOptions options;
  options.architecture_size = 64;
  const MicrosoftResult shape = demangle_microsoft_type(".?AVShape@geometry@@", options);
  REQUIRE(shape.node != nullptr);
  CHECK_FALSE(shape.failed);
  CHECK(shape.node->kind == Kind::DataType);
  CHECK(shape.node->is_class);
  CHECK(shape.node->name() == "Shape");
  CHECK(shape.node->namespace_string() == "geometry::Shape");
  CHECK(shape.node->original == "class geometry::Shape");
  const MicrosoftResult named = demangle_microsoft_type(".?AUNamed@geometry@@", options);
  REQUIRE(named.node != nullptr);
  CHECK(named.node->is_struct);
  CHECK(named.node->original == "struct geometry::Named");
  // A thrown int's descriptor: a type, but neither a class nor a struct.
  const MicrosoftResult integer = demangle_microsoft_type(".H", options);
  REQUIRE(integer.node != nullptr);
  CHECK_FALSE(integer.node->is_class);
  CHECK_FALSE(integer.node->is_struct);
  CHECK(demangle_microsoft_type(" ", options).failed);
  CHECK(demangle_microsoft_type(".?AVShape@geometry@@x", options).failed);  // characters remain
  // demangle: a plain name is nothing, a broken one a failure.
  CHECK_FALSE(demangle_microsoft("vftable", options).failed);
  CHECK(demangle_microsoft("vftable", options).node == nullptr);
  CHECK(demangle_microsoft("?foo@@", options).node != nullptr);
  const MicrosoftResult table = demangle_microsoft("??_7Shape@geometry@@6B@", options);
  REQUIRE(table.node != nullptr);
  CHECK(table.node->name() == "`vftable'");
}

// ---- Rust (RustDemanglerV0Test, RustDemanglerLegacyTest and Java's quirks) ----

namespace {

std::string v0(std::string_view mangled, bool alternate = true) {
  const auto out = rust_v0(mangled, alternate);
  return out ? java_utf8(*out) : std::string("<null>");
}
std::string legacy(std::string_view mangled) {
  const auto out = rust_legacy(mangled);
  return out ? java_utf8(*out) : std::string("<null>");
}
std::string thrown(const std::function<void()>& f) {
  try {
    f();
  } catch (const ParseError& e) {
    return e.what();
  }
  return "<nothing>";
}

}  // namespace

TEST_CASE("Rust v0: Ghidra's upstream cases") {
  CHECK(v0("_RNvC6_123foo3bar") == "123foo::bar");
  CHECK(v0("_RC4f128", false) == "f128");
  CHECK(v0("_RNqCs4fqI2P2rA04_11utf8_identsu30____7hkackfecea1cbdathfdh9hlq6y") == "utf8_idents::საჭმელად_გემრიელი_სადილი");
  CHECK(v0("_RNCNCNgCs6DXkGYLi8lr_2cc5spawn00B5_") == "cc::spawn::{closure#0}::{closure#0}");
  CHECK(v0("_RNCINkXs25_NgCsbmNqQUJIY6D_4core5sliceINyB9_4IterhENuNgNoBb_4iter8iterator8Iterator9rpositionNCNgNpB9_6memchr7memrchrs_0E0Bb_") ==
        "<core::slice::Iter<u8> as core::iter::iterator::Iterator>::rposition::<core::slice::memchr::memrchr::{closure#1}>::{closure#0}");
  CHECK(v0("_RINbNbCskIICzLVDPPb_5alloc5alloc8box_freeDINbNiB4_5boxed5FnBoxuEp6OutputuEL_ECs1iopQbuBiw2_3std") ==
        "alloc::alloc::box_free::<dyn alloc::boxed::FnBox<(), Output = ()>>");
  CHECK(v0("_RMC0WmRm1_m9_") == "<u32 is 1..=9>");
  CHECK(v0("_RMC0WmORm1_m2_Rm5_m6_E") == "<u32 is 1..=2 | 5..=6>");
  CHECK(v0("_RMC0WmORm1_m2_Rm5_m6_", false) == "<null>");
  CHECK(v0("_RMC0INtC8arrayvec8ArrayVechKj7b_E") == "<arrayvec::ArrayVec<u8, 123>>");
  CHECK(v0("_RIC0Kj7b_E", false) == "::<123usize>");
  CHECK(v0("_RIC0Koff00ff00ff00ff00ff_E", false) == "::<0xff00ff00ff00ff00ffu128>");
  CHECK(v0("_RIC0Kanb_E", false) == "::<-11i8>");
  CHECK(v0("_RIC0Kc2202_E") == "::<'∂'>");
  CHECK(v0("_RIC0Kca_E") == "::<'\\n'>");
  CHECK(v0("_RIC0Ke090a_E") == "::<{*\"\\t\\n\"}>");
  CHECK(v0("_RIC0KRe27_E") == "::<\"'\">");
  CHECK(v0("_RIC0KRRRe_E") == "::<{&&\"\"}>");
  CHECK(v0("_RIC0KQAEE") == "::<{&mut []}>");
  CHECK(v0("_RIC0KTj0_EE") == "::<{(0,)}>");
  CHECK(v0("_RIC0KVNtC3foo3BarS1sRe616263_2chc78_5sliceRAh1_h2_h3_EEE") == "::<{foo::Bar { s: \"abc\", ch: 'x', slice: &[1, 2, 3] }}>");
  CHECK(v0("_RMC0TTTTTTpB8_EB7_EB6_EB5_EB4_EB3_E").size() == 318);  // 2^6 placeholders
  CHECK(v0("_RC3foo.llvm.9D1C9369") == "foo");
  CHECK(v0("_RC3foo.llvm.9D1C9369@@16") == "foo");
  CHECK(v0("_RNvNtNtNtNtCs92dm3009vxr_4rand4rngs7adapter9reseeding4fork23FORK_HANDLER_REGISTERED.0.0") ==
        "rand::rngs::adapter::reseeding::fork::FORK_HANDLER_REGISTERED.0.0");
  CHECK(v0("_RINvCs7qp2U7fqm6G_7mycrate7exampleFG0_RL1_hRL0_tEuEB2_") == "mycrate::example::<for<'a, 'b> fn(&'a u8, &'b u16)>");
  CHECK(v0("_RNvMsr_NtCs3ssYzQotkvD_3std4pathNtB5_7PathBuf3newCs15kBYyAo9fc_7mycrate") == "<std::path::PathBuf>::new");
  CHECK(v0("_RINvMsY_NtCseXNvpPnDBDp_3std4pathNtB6_4Path3neweECs7qp2U7fqm6G_7mycrate") == "<std::path::Path>::new::<str>");
}

TEST_CASE("Rust v0: the recursion limit") {
  // Too deep in the dry run: nothing (early-recursion-limit.txt's kind).
  CHECK(v0("_RIC0" + std::string(600, 'T') + "p" + std::string(601, 'E'), false) == "<null>");
  // Too deep only in printing, through backrefs: Java's message.
  CHECK(v0("RNSIB_E3Vecjunk", false) == "{recursion limit reached}");
  CHECK(v0("_RNvBaZl8N0y58M7_3bar", false) == "{recursion limit reached}");  // an offset of 2^63 + 3: a loop
  std::string leaves = "_RIC0p", expected = "::<_";
  for (int i = 0; i < 1000; ++i) {
    leaves += "Rp";
    expected += ", &_";
  }
  CHECK(v0(leaves + "E") == expected + ">");
}

TEST_CASE("Rust v0: Java's arithmetic") {
  // Values of 2^63 and more print as negative longs.
  CHECK(v0("_RIC0Kjffffffffffffffff_E", false) == "::<-1usize>");
  CHECK(v0("_RNCNvC3foo3barsZZZZZZZZZZZ_0", false) == "<null>");  // past 2^64
  CHECK(v0("_RNCNvC3foo3bars7zzzzzzzzzz_0").find("{closure#") != std::string::npos);
  // A backref offset of 2^63 or more passes the signed check and lands at its low 32 bits.
  CHECK(thrown([] { (void)rust_v0("_RNvBaZl8N2TpLne_3bar"); }) == "Index -2147483643 out of bounds for length 19");
  // Punycode whose delta is -1 to Java's long.
  CHECK(thrown([] { (void)rust_v0("_RCu21ab_pp124498107776961m"); }) == "Index: -1, Size: 2");
  CHECK(v0("_RCu21ab_np124498107776961m") == "punycode{ab-np124498107776961m}");
  // An identifier length that wraps Java's int sum.
  CHECK(thrown([] { (void)rust_v0("_RC2147483647_"); }) == "Range [12, -2147483637) out of bounds for length 12");
  // A char const that's a surrogate is a lone unit; its UTF-8 is Java's '?'.
  CHECK(v0("_RIC0Kcd800_E") == "::<'?'>");
}

TEST_CASE("Rust v0: an expansion Java would run out of memory on stops") {
  std::string symbol = "_RMC0" + std::string(30, 'T') + "p";
  const auto base62 = [](int n) {
    static constexpr std::string_view kDigits = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    return std::string(1, kDigits[static_cast<std::size_t>(n - 1)]) + "_";
  };
  for (int i = 30; i > 0; --i) symbol += "B" + base62(i + 3) + "E";
  CHECK(thrown([&] { (void)rust_v0(symbol); }) == "Java heap space");
}

TEST_CASE("Rust legacy: Ghidra's cases") {
  CHECK(legacy("_ZN151_$LT$alloc..boxed..Box$LT$alloc..boxed..FnBox$LT$A$C$$u20$Output$u3d$R$GT$$u20$$u2b$$u20$$u27$a$GT$$u20$as$u20$core..ops..function..FnOnce$LT$A$GT$$GT$9call_once17h69e8f44b3723e1caE") ==
        "<alloc::boxed::Box<alloc::boxed::FnBox<A, Output=R> + 'a> as core::ops::function::FnOnce<A>>::call_once");
  CHECK(legacy("_ZN88_$LT$core..result..Result$LT$$u21$$C$$u20$E$GT$$u20$as$u20$std..process..Termination$GT$6report17hfc41d0da4a40b3e8E") ==
        "<core::result::Result<!, E> as std::process::Termination>::report");
  CHECK(legacy("_ZN3foo3bar3bazE") == "foo::bar::baz");
  CHECK(legacy("_ZN7unicode12$u2202$valueE") == "unicode::∂value");
  const std::pair<std::string_view, std::string_view> kFunctions[] = {
      {"_ZN43_$LT$char$u20$as$u20$core..fmt..Display$GT$3fmt17h31c4c24bbd08aa24E", "__rustcall <char_as_core::fmt::Display>::fmt(void)"},
      {"_ZN4core6option13expect_failed17h09b982639336e7eaE", "__rustcall core::option::expect_failed(void)"},
      {"_ZN3std4path10Components7as_path17h3cc3e688e3107704E", "__rustcall std::path::Components::as_path(void)"},
      {"_ZN3std6thread7current17h20e47a880e55afd5E", "__rustcall std::thread::current(void)"}};
  for (const auto& [mangled, shown] : kFunctions) {
    const NodePtr f = demangle_rust(mangled, {});
    REQUIRE(f != nullptr);
    CHECK(f->kind == Kind::Function);
    CHECK(f->signature_source_default);
    CHECK(f->signature() == shown);
  }
}

TEST_CASE("Rust legacy: Java's quirks") {
  CHECK(legacy("_ZN17h0123456789abcdefE") == "h0123456789abcdef");  // a lone hash stays
  CHECK(legacy("_ZN3foo17h0123456789ABCDEFE") == "foo::h0123456789ABCDEF");
  CHECK(legacy("ZN3foo3barE") == "foo::bar");
  CHECK(legacy("_ZN5$u-1$E") == "\uffff");  // Integer.parseInt takes a sign, and the value is cut to a char
  CHECK(legacy("_ZN14$ud83d$$ude00$E") == "😀");    // two escapes that make a pair
  CHECK(legacy("_ZN7$ud800$E") == "?");
  CHECK(thrown([] { (void)rust_legacy("_ZN6foo$u$E"); }) == "For input string: \"\" under radix 16");
  CHECK(thrown([] { (void)rust_legacy("_ZN6a$XX$bE"); }) == "Index 6 out of bounds for length 6");
  CHECK(thrown([] { (void)rust_legacy("_ZN2147483647xE"); }) == "Range [10, -2147483639) out of bounds for length 12");
  CHECK(legacy("_ZN99999999999xE") == "<null>");  // a NumberFormatException Java catches
}

TEST_CASE("Rust demangler: the parser and the options") {
  RustOptions options;
  CHECK(demangle_rust("ZN3foo3barE", options) == nullptr);  // not a known pattern
  options.only_known_patterns = false;
  REQUIRE(demangle_rust("ZN3foo3barE", options) != nullptr);
  options.format = RustFormat::V0;
  CHECK(demangle_rust("_ZN3foo3barE", options) == nullptr);
  options.format = RustFormat::Auto;
  options.apply_calling_convention = false;
  const NodePtr f = demangle_rust("_RNvXsV_NtCscuN2HtZYDVi_4core3fmtRhNtB5_5Debug3fmtCsL39EUhRVRM_5tests", options);
  REQUIRE(f != nullptr);
  CHECK_FALSE(f->convention.has_value());
  CHECK(f->name() == "fmt");
  CHECK(f->ns->namespace_string() == "<&u8_as_core[918e54342397e48e]::fmt::Debug>");
  // Spaces between words in <> and () become '_', the others go.
  const NodePtr g = demangle_rust("_ZN14foo<a b (c d)>3barE", options);
  REQUIRE(g != nullptr);
  CHECK(g->ns->name() == "foo<a_b(c_d)>");
  CHECK(thrown([] { (void)demangle_rust("_ZN1 E", {}); }) == "Pathname cannot be empty!");
  CHECK(thrown([] { (void)demangle_rust("_ZN7$u2000$3fooE", {}); }) == "Name cannot be blank");
  CHECK_FALSE(rust_format_available(RustFormat::V0, true));
  CHECK(rust_format_available(RustFormat::Legacy, true));
}
