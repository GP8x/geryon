#!/usr/bin/env python3
"""The standards mode's predefined macro sets, from the compilers on this machine.

A compiler predefines dozens of macros (`__GNUC__`, `__x86_64__`, `_MSC_VER`, `__SIZEOF_LONG__`)
that system headers test. Each set here is what one compiler defines for one target with
`-dM -E` on nothing, in C17 mode: GCC's from the cross compilers installed for Linux targets,
MSVC's from clang targeting *-pc-windows-msvc (clang's own macros taken out, as MSVC hasn't
them), Clang's for the Mac targets and for the processors no GCC here builds for. Written as
libs/cparse/src/gen/predefines.inc, sorted, so a regenerated file differs only where a
compiler does:

    python3 -I tools/build/make_predefines.py                 # write it
    python3 -I tools/build/make_predefines.py --check         # say whether it's current

Each set says the Ghidra processor, endianness and size it's for, and its compiler: "gcc",
"msvc" or "clang". Standard library only, besides the compilers.
"""

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
OUT = REPO / "libs" / "cparse" / "src" / "gen" / "predefines.inc"

# id, compiler kind, command, Ghidra processor, endian, size, what it is.
SETS = [
    ("gcc-x86_64-linux", "gcc", ["x86_64-linux-gnu-gcc"], "x86", "LE", 64, "GCC for x86-64 Linux"),
    ("gcc-i686-linux", "gcc", ["i686-linux-gnu-gcc"], "x86", "LE", 32, "GCC for 32-bit x86 Linux"),
    ("gcc-aarch64-linux", "gcc", ["aarch64-linux-gnu-gcc"], "AARCH64", "LE", 64, "GCC for AArch64 Linux"),
    ("gcc-arm-linux", "gcc", ["arm-linux-gnueabihf-gcc"], "ARM", "LE", 32, "GCC for 32-bit ARM Linux (hard float)"),
    ("gcc-x86_64-mingw", "gcc", ["x86_64-w64-mingw32-gcc"], "x86", "LE", 64, "mingw-w64's GCC for x86-64 Windows"),
    ("gcc-i686-mingw", "gcc", ["i686-w64-mingw32-gcc"], "x86", "LE", 32, "mingw-w64's GCC for 32-bit x86 Windows"),
    ("msvc-x86_64", "msvc", ["clang", "--target=x86_64-pc-windows-msvc", "-fms-compatibility-version=19.29"], "x86", "LE", 64,
     "MSVC 19.29 (Visual Studio 2019) for x64, as clang defines it"),
    ("msvc-i686", "msvc", ["clang", "--target=i686-pc-windows-msvc", "-fms-compatibility-version=19.29"], "x86", "LE", 32,
     "MSVC 19.29 (Visual Studio 2019) for x86, as clang defines it"),
    ("msvc-aarch64", "msvc", ["clang", "--target=aarch64-pc-windows-msvc", "-fms-compatibility-version=19.29"], "AARCH64", "LE", 64,
     "MSVC 19.29 (Visual Studio 2019) for ARM64, as clang defines it"),
    ("clang-x86_64-macos", "clang", ["clang", "--target=x86_64-apple-macosx10.9"], "x86", "LE", 64, "Apple clang's for x86-64 macOS"),
    ("clang-i386-macos", "clang", ["clang", "--target=i386-apple-macosx10.5"], "x86", "LE", 32, "Apple clang's for 32-bit x86 macOS"),
    ("clang-arm64-macos", "clang", ["clang", "--target=arm64-apple-macosx11"], "AARCH64", "LE", 64, "Apple clang's for arm64 macOS"),
    ("clang-mips-linux", "clang", ["clang", "--target=mips-linux-gnu"], "MIPS", "BE", 32, "Clang for big-endian MIPS Linux"),
    ("clang-mipsel-linux", "clang", ["clang", "--target=mipsel-linux-gnu"], "MIPS", "LE", 32, "Clang for little-endian MIPS Linux"),
    ("clang-mips64-linux", "clang", ["clang", "--target=mips64-linux-gnuabi64"], "MIPS", "BE", 64, "Clang for MIPS64 Linux"),
    ("clang-ppc-linux", "clang", ["clang", "--target=powerpc-linux-gnu"], "PowerPC", "BE", 32, "Clang for 32-bit PowerPC Linux"),
    ("clang-ppc64-linux", "clang", ["clang", "--target=powerpc64-linux-gnu"], "PowerPC", "BE", 64, "Clang for 64-bit PowerPC Linux"),
    ("clang-ppc64le-linux", "clang", ["clang", "--target=powerpc64le-linux-gnu"], "PowerPC", "LE", 64, "Clang for little-endian PowerPC64 Linux"),
    ("clang-riscv32", "clang", ["clang", "--target=riscv32-unknown-elf"], "RISCV", "LE", 32, "Clang for RV32 (bare metal)"),
    ("clang-riscv64-linux", "clang", ["clang", "--target=riscv64-linux-gnu"], "RISCV", "LE", 64, "Clang for RV64 Linux"),
    ("clang-sparc-linux", "clang", ["clang", "--target=sparc-linux-gnu"], "sparc", "BE", 32, "Clang for SPARC Linux"),
    ("clang-sparcv9-linux", "clang", ["clang", "--target=sparcv9-linux-gnu"], "sparc", "BE", 64, "Clang for SPARC v9 Linux"),
    ("clang-m68k-linux", "clang", ["clang", "--target=m68k-linux-gnu"], "68000", "BE", 32, "Clang for m68k Linux"),
    ("clang-avr", "clang", ["clang", "--target=avr"], "avr8", "LE", 16, "Clang for AVR"),
    ("clang-msp430", "clang", ["clang", "--target=msp430"], "TI_MSP430", "LE", 16, "Clang for MSP430"),
    ("clang-hexagon", "clang", ["clang", "--target=hexagon"], "Hexagon", "LE", 32, "Clang for Hexagon"),
    ("clang-loongarch64-linux", "clang", ["clang", "--target=loongarch64-linux-gnu"], "Loongarch", "LE", 64, "Clang for LoongArch64 Linux"),
]

# What MSVC itself doesn't define, which clang standing in for it does.
MSVC_DROP = re.compile(r"^(__clang|__llvm__|__GNUC|__GCC_|__GXX|__VERSION__|__OBJC|__STDC_UTF_|__OPENCL|__NO_MATH_ERRNO__)")


def version(cmd: list[str]) -> str:
    out = subprocess.run([cmd[0], "--version"], capture_output=True, text=True, check=True).stdout
    return out.splitlines()[0].strip()


def defines(kind: str, cmd: list[str]) -> list[tuple[str, str]]:
    run = subprocess.run(cmd + ["-x", "c", "-std=c17" if kind != "gcc" else "-std=gnu17", "-dM", "-E", "-"],
                         input="", capture_output=True, text=True, check=True)
    out = []
    for line in run.stdout.splitlines():
        m = re.match(r"#define (\S+)(?: (.*))?$", line)
        if not m:
            continue
        name, value = m.group(1), m.group(2) or ""
        if kind == "msvc" and MSVC_DROP.match(name):
            continue
        out.append((name, value))
    return sorted(out)


# What __has_feature, __has_extension, __has_attribute, __has_c_attribute and __has_builtin are
# asked about in headers: each compiler is asked about each, and the set keeps those it has.
FEATURES = """address_sanitizer arc_cf_code_audited assume_nonnull attribute_analyzer_noreturn attribute_availability
attribute_availability_app_extension attribute_availability_driverkit attribute_availability_in_templates
attribute_availability_tvos attribute_availability_watchos attribute_availability_with_message
attribute_availability_with_replacement attribute_availability_with_strict attribute_availability_with_version_underscores
attribute_cf_consumed attribute_cf_returns_not_retained attribute_cf_returns_on_parameters attribute_cf_returns_retained
attribute_deprecated_with_message attribute_deprecated_with_replacement attribute_diagnose_if_objc attribute_ext_vector_type
attribute_ns_consumed attribute_ns_consumes_self attribute_ns_returns_not_retained attribute_ns_returns_retained
attribute_objc_ivar_unused attribute_objc_method_family attribute_overloadable attribute_unavailable_with_message
attribute_unused_on_fields blocks c_alignas c_alignof c_atomic c_fixed_enum c_generic_selections c_static_assert
c_thread_local dataflow_sanitizer define_target_os_macros enumerator_attributes hwaddress_sanitizer memory_sanitizer
modules nullability nullability_nullable_result nullability_on_arrays nullability_on_classes objc_arc objc_arc_fields
objc_arc_weak objc_array_literals objc_bool objc_boxed_expressions objc_boxed_nsvalue_expressions objc_c_static_assert
objc_class_property objc_default_synthesize_properties objc_dictionary_literals objc_fixed_enum objc_generics
objc_generics_variance objc_instancetype objc_kindof objc_modules objc_nonfragile_abi objc_property_explicit_atomic
objc_protocol_qualifier_mangling objc_subscripting objc_weak_class ownership_holds ownership_returns ownership_takes
pragma_clang_attribute_external_declaration ptrauth_calls ptrauth_intrinsics ptrauth_returns safe_stack swiftasynccc
thread_sanitizer tls undefined_behavior_sanitizer""".split()
ATTRIBUTES = """access alias aligned alloc_align alloc_size always_inline artificial assume_aligned availability blocks cdecl
cf_returns_retained cleanup cold common const constructor copy counted_by deprecated designated_init destructor
diagnose_if enable_if enum_extensibility error externally_visible fallthrough fastcall fd_arg flag_enum flatten format
format_arg gcc_struct gnu_inline hot ifunc leaf malloc may_alias maybe_unused minsize mode ms_abi ms_struct naked
no_instrument_function no_sanitize no_stack_protector nocf_check nodiscard noinline noipa nonnull nonstring noreturn
nothrow ns_returns_retained null_terminated_string_arg objc_root_class optimize overloadable packed pass_object_size
preserve_all preserve_most pure regcall regparm retain returns_nonnull returns_twice section sentinel stdcall
swift_name swift_private sysv_abi target target_clones thiscall tls_model transparent_union unavailable unused used
vector_size vectorcall visibility warn_if_not_aligned warn_unused_result warning weak weakref xray_always_instrument""".split()
C_ATTRIBUTES = "deprecated fallthrough maybe_unused nodiscard noreturn unsequenced reproducible".split()
BUILTINS = """__builtin_add_overflow __builtin_alloca __builtin_assume __builtin_assume_aligned __builtin_bswap16 __builtin_bswap32
__builtin_bswap64 __builtin_choose_expr __builtin_clz __builtin_clzll __builtin_constant_p __builtin_convertvector
__builtin_ctz __builtin_ctzll __builtin_debugtrap __builtin_dynamic_object_size __builtin_expect __builtin_ffs
__builtin_huge_val __builtin_huge_valf __builtin_inf __builtin_inff __builtin_is_constant_evaluated __builtin_isnan
__builtin_memcpy __builtin_memset __builtin_mul_overflow __builtin_nan __builtin_nanf __builtin_object_size
__builtin_offsetof __builtin_popcount __builtin_popcountll __builtin_prefetch __builtin_shufflevector __builtin_strlen
__builtin_sub_overflow __builtin_trap __builtin_types_compatible_p __builtin_unreachable __builtin_va_arg_pack
__builtin_va_arg_pack_len __has_builtin __is_identifier __sync_synchronize __atomic_load_n""".split()


def asks(kind: str, cmd: list[str], operator: str, names: list[str]) -> list[str]:
    """The names `operator` holds for, as the compiler says."""
    lines = [f"#if defined({operator})", ""]
    for n in names:
        lines.append(f"#if {operator}({n})\nhas {n}\n#endif")
    lines.append("#endif")
    run = subprocess.run(cmd + ["-x", "c", "-std=c17" if kind != "gcc" else "-std=gnu17", "-E", "-P", "-w", "-"],
                         input="\n".join(lines) + "\n", capture_output=True, text=True)
    return sorted(line.split()[1] for line in run.stdout.splitlines() if line.startswith("has "))


# The layout facts a set carries: each type's size, its alignment as a structure's member,
# and _Alignof, as the compiler has them; then how it lays out bit-fields and enums.
FACT_TYPES = [("bool", "_Bool", None), ("char", "char", None), ("short", "short", None), ("int", "int", None),
              ("long", "long", None), ("llong", "long long", None), ("float", "float", None), ("double", "double", None),
              ("ldouble", "long double", None), ("ptr", "void *", None), ("fptr", "void (*)(void)", None),
              ("int128", "__int128", "__SIZEOF_INT128__"), ("float16", "_Float16", "__FLT16_MAX__"),
              ("wchar", "__WCHAR_TYPE__", "__WCHAR_TYPE__")]
FACT_PROBES = [
    # Under GCC's rules a bit-field shares its storage with what's before it; under MSVC's a change
    # of type starts a new unit: 4 against 8.
    ("bits_types", "struct { char a : 1; int b : 1; }"),
    # A zero-width bit-field after a plain member: GCC aligns what follows (5), MSVC ignores it (2).
    ("bits_zero", "struct { char a; int : 0; char b; }"),
    ("enum", "enum { GY_A }"),
    ("enum_big", "enum { GY_B = 0x7fffffffffffffffLL }"),
]


def facts(kind: str, cmd: list[str]) -> str:
    """name=size:member_alignment:alignof for each type, then the probes' sizes, as the compiler has them."""
    src = []
    values = []
    names = []
    for name, ctype, guard in FACT_TYPES:
        src.append(f"#if {'defined(' + guard + ')' if guard else '1'}\ntypedef __typeof__({ctype}) gy_t_{name};\n"
                   f"struct gy_{name} {{ char c; gy_t_{name} t; }};\n"
                   f"#define GY_{name} sizeof(gy_t_{name}), __builtin_offsetof(struct gy_{name}, t), _Alignof(gy_t_{name})\n"
                   f"#else\n#define GY_{name} 0, 0, 0\n#endif")
        values.append(f"GY_{name}")
        names.append(name)
    for name, decl in FACT_PROBES:
        values.append(f"sizeof({decl})")
    src.append("const unsigned long gy_facts[] = { " + ", ".join(values) + " };")
    run = subprocess.run(cmd + ["-x", "c", "-std=gnu17" if kind == "gcc" else "-std=c17", "-S", "-O0", "-w", "-o", "-", "-"],
                         input="\n".join(src) + "\n", capture_output=True, text=True, check=True)
    lines = run.stdout.splitlines()
    start = next(i for i, l in enumerate(lines) if re.match(r"^_?gy_facts:", l.strip()))
    numbers = []
    for line in lines[start + 1:]:
        m = re.match(r"\s*\.(?:quad|long|word|4byte|8byte|int|dword|xword|short|2byte|half|hword)\s+(\d+)", line)
        if not m:
            if numbers:
                break
            continue
        numbers.append(int(m.group(1)))
    out = []
    for i, name in enumerate(names):
        size, member, align = numbers[3 * i:3 * i + 3]
        out.append(f"{name}={size}:{member}:{align}")
    for j, (name, _) in enumerate(FACT_PROBES):
        out.append(f"{name}={numbers[3 * len(names) + j]}")
    return " ".join(out)


def raw(text: str) -> str:
    assert ")pd\"" not in text
    return 'R"pd(' + text + ')pd"'


def generate() -> str:
    lines = ["// The standards mode's predefined macro sets. Generated by tools/build/make_predefines.py from",
             "// the compilers named; don't edit. Each set: id, compiler kind, Ghidra processor, endian, size, what it",
             "// is, where it came from, its #define lines, and the names its __has_feature, __has_extension,",
             "// __has_attribute, __has_c_attribute and __has_builtin hold for (each operator defined only with some),",
             "// and its layout facts: each type's size:member alignment:_Alignof, and probes of its bit-field and enum rules.",
             "// clang-format off",
             "inline const PredefinedSet kPredefinedSets[] = {"]  # const: clang's constexpr step limit stops at the strings
    for sid, kind, cmd, processor, endian, size, what in SETS:
        if shutil.which(cmd[0]) is None:
            raise SystemExit(f"{cmd[0]} isn't here: the sets are made from every compiler they name")
        text = "".join(f"#define {n} {v}\n" if v else f"#define {n}\n" for n, v in defines(kind, cmd))
        source = " ".join(cmd) + ": " + version(cmd)
        # What the __has_ operators say: MSVC has none of them but __has_include.
        known = {}
        for op, names in (("__has_feature", FEATURES), ("__has_extension", FEATURES), ("__has_attribute", ATTRIBUTES),
                          ("__has_c_attribute", C_ATTRIBUTES), ("__has_builtin", BUILTINS)):
            known[op] = [] if kind == "msvc" else asks(kind, cmd, op, names)
        lines.append(f'    {{"{sid}", "{kind}", "{processor}", "{endian}", {size}, "{what}", "{source}",')
        lines.append(f"     {raw(text)},")
        lines.append("     " + ", ".join(f'"{" ".join(known[op])}"' for op in ("__has_feature", "__has_extension", "__has_attribute",
                                                                              "__has_c_attribute", "__has_builtin")) + ",")
        lines.append(f'     "{facts(kind, cmd)}"}},')
    lines.append("};")
    lines.append("// clang-format on")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="say whether the file is current, writing nothing")
    args = ap.parse_args()
    text = generate()
    if args.check:
        current = OUT.exists() and OUT.read_text() == text
        print("current" if current else f"{OUT} is out of date: run tools/build/make_predefines.py")
        return 0 if current else 1
    OUT.write_text(text)
    print(f"{len(SETS)} sets in {OUT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
