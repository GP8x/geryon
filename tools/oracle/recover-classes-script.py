#!/usr/bin/env python3
"""Writes the oracle's copy of Ghidra's RecoverClassesFromRTTIScript.

Usage:
  recover-classes-script.py OUT_DIR [--ghidra DIR] [--timeout SECONDS]

Copies the install's Decompiler/ghidra_scripts/RecoverClassesFromRTTIScript.java and its
classrecovery package into OUT_DIR as GeryonRecoverClassesFromRTTIScript.java and the package
geryonclassrecovery (so Ghidra compiles it beside the install's own script without a clash), with
these changes, which make a run repeatable and change nothing it stores:
- every HashMap and HashSet the package makes keyed by an object that hashes by identity
  (RecoveredClass, Function, a class's Namespace, the GCC typeinfo classes: FunctionDB and
  GhidraClassDB don't define hashCode) is a LinkedHashMap or LinkedHashSet, and Collectors.toSet()
  a LinkedHashSet: such a map's order (which decides list orders, a multiple inheritance's parent
  and the operator-delete pick) changes from run to run; insertion order doesn't. Maps keyed by an
  Address, Integer or String keep HashMap's order, which is the same each run, as stock Ghidra's;
- the decompiler's timeout is TIMEOUT seconds (default 600) rather than the options' default, so a
  loaded machine doesn't change what is decompiled;
- Ghidra's slips that Geryon fixes are fixed here the same way, so the programs they stop
  can be compared: an RTTI label made twice at one address (the class hierarchy descriptors' and a
  class's base class array's, which clang-cl programs have) counts once, where Java throws "More
  than one Base Class Array", and a class isn't listed twice when two of its descriptors are found;
- createUndefinedFunctions stops where no function can be made before a reference (or the same one
  is made again), where Java retries for ever (as Geryon does);
- the purecall and atexit functions found are the run's own: Java keeps them in static fields, so
  a run on a second program in one Ghidra session uses the first's (in a headless batch, a program
  closed since: "File is closed" in fixupPurecallFunctionDefs; as Geryon's are per run);
- an older non-PIE ELF maps .rodata with its code's permissions: its blocks aren't code (as
  Geryon's code_block), where Java skips every typeinfo there and takes data pointers into it for
  function pointers;
- a zero pointer inside a vftable's data is a null slot: isNullPointer reads only data
  that starts at the address, so Java drops an array's null elements and the slots after them move
  up (an abstract Itanium class's destructor slots: its vftable structure misplaces every member);
  where a class's virtual functions are read as functions, or a vftable structure's comments, a
  null slot is passed over, where Java would throw; and it is numbered as a slot, as Java's
  nameVfunctions and the child lookups number it (Java's structure numbers the slots after it one
  short, so a pure slot took another slot's signature and name); zeros after a vftable's last
  function aren't slots (padding, or the next vtable's offsets);
- a slot holding the Itanium ABI's __cxa_deleted_virtual is named and commented as a deleted
  function, as a pure one is ("<class> deleted virtual function #n"), and no child's signature is
  looked for (Java takes it for the class's own function);
- the special typeinfos' and vtables' address ranges end at their last byte: Java's
  AddressSet.add(start, start + length) goes one past, so a typeinfo just after a special one
  (i686 MinGW's) is taken for part of it and its class lost;
- a MinGW auto-import fixup's label (__fu<n>_, ld's at a field it patches: a typeinfo's vptr where
  libstdc++ is a DLL) isn't taken for a typeinfo's name, as a .rdata$ section label isn't;
- a vftable slot's comment has no leading space where its function is in no class (purecall,
  __cxa_deleted_virtual: " Animal pure virtual function #4");
- the Function ID cleanup is off (removeBadFIDSymbols returns at once), as Geryon leaves it out:
  symbols a Function ID match named stay, so nothing that cleanup does or reports happens;
- the console printing stays off, as in the install's copy;
- with GERYON_CLASS_TRACE=FILE in the environment, the class model the script ends with is written
  to FILE, a JSON line a class (GeryonTrace, a class added to the package), to compare with
  Geryon's before anything is stored; with GERYON_CLASS_TRACE_STEPS set too, also after each step
  of the Windows recoverer's processConstructorAndDestructors, to FILE.<nn>-<step>.
Run headless with `-scriptPath OUT_DIR -postScript GeryonRecoverClassesFromRTTIScript.java`.
Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

SCRIPT = "RecoverClassesFromRTTIScript"
PACKAGE = "classrecovery"
NEW_SCRIPT = "GeryonRecoverClassesFromRTTIScript"
NEW_PACKAGE = "geryonclassrecovery"


TRACE_CALL = """		writeGeryonTrace(recoveredClasses);

		if (BOOKMARK_FOUND_FUNCTIONS) {"""

TRACE = r"""
	// Added by tools/oracle/recover-classes-script.py: the class model, a JSON line a class.
	private void writeGeryonTrace(List<RecoveredClass> classes) throws Exception {
		String file = System.getenv("GERYON_CLASS_TRACE");
		if (file == null || file.isEmpty()) {
			return;
		}
		GeryonTrace.write(classes, file);
	}
"""

GERYON_TRACE_CLASS = r"""package geryonclassrecovery;

// Added by tools/oracle/recover-classes-script.py: the class model as JSON lines, written at the
// end of a run (GERYON_CLASS_TRACE) and, with GERYON_CLASS_TRACE_STEPS, after each step of the
// recoverer's processConstructorAndDestructors to FILE.<step>.
import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Function;

public class GeryonTrace {
	/** The program's execute set, less .rodata (an older non-PIE ELF maps it with its code). */
	public static ghidra.program.model.address.AddressSetView codeSet(ghidra.program.model.listing.Program program) {
		ghidra.program.model.address.AddressSet set =
			new ghidra.program.model.address.AddressSet(program.getMemory().getExecuteSet());
		for (ghidra.program.model.mem.MemoryBlock b : program.getMemory().getBlocks()) {
			if (b.getName().equals(".rodata") || b.getName().startsWith(".rodata.")) {
				set.delete(b.getStart(), b.getEnd());
			}
		}
		return set;
	}

	/** The first symbol at each address (an RTTI label made twice at one place is one). */
	public static List<ghidra.program.model.symbol.Symbol> byAddress(List<ghidra.program.model.symbol.Symbol> symbols) {
		List<ghidra.program.model.symbol.Symbol> out = new ArrayList<>();
		Set<Address> seen = new HashSet<>();
		for (ghidra.program.model.symbol.Symbol s : symbols) {
			if (seen.add(s.getAddress())) {
				out.add(s);
			}
		}
		return out;
	}

	public static void step(List<RecoveredClass> classes, String step) {
		String file = System.getenv("GERYON_CLASS_TRACE");
		if (file == null || file.isEmpty() || System.getenv("GERYON_CLASS_TRACE_STEPS") == null) {
			return;
		}
		try {
			write(classes, file + "." + step);
		}
		catch (Exception e) {
			throw new RuntimeException(e);
		}
	}

	/** With GERYON_CLASS_TRACE_STEPS: each structure merged into a class's members, to FILE.members. */
	public static void member(RecoveredClass c, Function function, Structure structure,
			ghidra.program.model.data.NoisyStructureBuilder componentMap) {
		String file = System.getenv("GERYON_CLASS_TRACE");
		if (file == null || file.isEmpty() || System.getenv("GERYON_CLASS_TRACE_STEPS") == null) {
			return;
		}
		com.google.gson.Gson gson = new com.google.gson.GsonBuilder().disableHtmlEscaping().serializeNulls().create();
		Map<String, Object> r = new LinkedHashMap<>();
		r.put("class", c.getClassNamespace().getName(true));
		r.put("function", function.getEntryPoint().toString());
		r.put("size", structure.getLength());
		List<Object> fields = new ArrayList<>();
		for (ghidra.program.model.data.DataTypeComponent m : structure.getDefinedComponents()) {
			fields.add(List.of(m.getOffset(), m.getLength(), m.getDataType().getPathName()));
		}
		r.put("fields", fields);
		List<Object> map = new ArrayList<>();
		Iterator<Map.Entry<Long, ghidra.program.model.data.DataType>> it = componentMap.iterator();
		while (it.hasNext()) {
			Map.Entry<Long, ghidra.program.model.data.DataType> e = it.next();
			map.add(List.of(e.getKey(), e.getValue().getPathName()));
		}
		r.put("map", map);
		try (java.io.FileWriter w = new java.io.FileWriter(file + ".members", true)) {
			w.write(gson.toJson(r) + "\n");
		}
		catch (java.io.IOException e) {
			throw new RuntimeException(e);
		}
	}

	public static void write(List<RecoveredClass> classes, String file) throws Exception {
		com.google.gson.Gson gson = new com.google.gson.GsonBuilder().disableHtmlEscaping().serializeNulls().create();
		try (java.io.PrintWriter w = new java.io.PrintWriter(new java.io.File(file), "UTF-8")) {
			for (RecoveredClass c : classes) {
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("class", c.getClassNamespace().getName(true));
				r.put("category", c.getClassPath().getPath());
				List<Object> parents = new ArrayList<>();
				for (RecoveredClass p : c.getParentList()) {
					parents.add(p.getClassNamespace().getName(true));
				}
				r.put("parents", parents);
				List<Object> bases = new ArrayList<>();
				for (Map.Entry<RecoveredClass, Boolean> e : c.getParentToBaseTypeMap().entrySet()) {
					bases.add(List.of(e.getKey().getClassNamespace().getName(true), e.getValue() != null && e.getValue()));
				}
				r.put("base_types", bases);
				r.put("hierarchy", names(c.getClassHierarchy()));
				r.put("children", names(c.getChildClasses()));
				List<Object> direct = new ArrayList<>();
				for (Map.Entry<RecoveredClass, List<RecoveredClass>> e : c.getClassHierarchyMap().entrySet()) {
					direct.add(List.of(e.getKey().getClassNamespace().getName(true), names(e.getValue())));
				}
				r.put("hierarchy_map", direct);
				List<Object> vftables = new ArrayList<>();
				for (Address a : c.getVftableAddresses()) {
					Map<String, Object> v = new LinkedHashMap<>();
					v.put("a", a.toString());
					RecoveredClass base = c.getVftableBaseClass(a);
					v.put("base", base == null ? null : base.getClassNamespace().getName(true));
					v.put("slots", entries(c.getVirtualFunctions(a)));
					vftables.add(v);
				}
				r.put("vftables", vftables);
				Map<String, Object> offsets = new java.util.TreeMap<>();
				for (Map.Entry<Integer, Address> e : c.getClassOffsetToVftableMap().entrySet()) {
					offsets.put(Integer.toString(e.getKey()), e.getValue().toString());
				}
				r.put("vftable_offsets", offsets);
				Map<String, Object> order = new java.util.TreeMap<>();
				for (Map.Entry<Integer, Address> e : c.getOrderToVftableMap().entrySet()) {
					order.put(Integer.toString(e.getKey()), e.getValue().toString());
				}
				r.put("vftable_order", order);
				r.put("vbtable", c.getVbtableAddress() == null ? null : c.getVbtableAddress().toString());
				r.put("vbtable_offset", c.getVbtableOffset());
				r.put("flags", List.of(c.hasVftable(), c.hasSingleInheritance(), c.hasMultipleInheritance(),
					c.hasMultipleVirtualInheritance(), c.inheritsVirtualAncestor(), c.isDiamondShaped(), c.isPublicClass()));
				r.put("constructors", entries(c.getConstructorList()));
				r.put("inlined_constructors", entries(c.getInlinedConstructorList()));
				r.put("destructors", entries(c.getDestructorList()));
				r.put("inlined_destructors", entries(c.getInlinedDestructorList()));
				r.put("nonthis_destructors", entries(c.getNonThisDestructors()));
				r.put("deleting_destructors", entries(c.getDeletingDestructors()));
				r.put("clones", entries(c.getCloneFunctions()));
				r.put("vbase_destructor", c.getVBaseDestructor() == null ? null : c.getVBaseDestructor().getEntryPoint().toString());
				r.put("indeterminate", entries(c.getIndeterminateList()));
				r.put("indeterminate_inline", entries(c.getIndeterminateInlineList()));
				r.put("cd_functions", entries(c.getConstructorOrDestructorFunctions()));
				List<Object> members = new ArrayList<>();
				Structure s = c.getComputedClassStructure();
				if (s != null) {
					for (ghidra.program.model.data.DataTypeComponent m : s.getDefinedComponents()) {
						members.add(List.of(m.getOffset(), m.getLength(), m.getDataType().getPathName(),
							m.getFieldName() == null ? "" : m.getFieldName()));
					}
				}
				r.put("members", members);
				w.println(gson.toJson(r));
			}
		}
	}

	private static List<Object> names(List<RecoveredClass> classes) {
		List<Object> out = new ArrayList<>();
		if (classes != null) {
			for (RecoveredClass c : classes) {
				out.add(c.getClassNamespace().getName(true));
			}
		}
		return out;
	}

	private static List<Object> entries(List<Function> functions) {
		List<Object> out = new ArrayList<>();
		if (functions != null) {
			for (Function f : functions) {
				out.add(f == null ? null : f.getEntryPoint().toString());
			}
		}
		return out;
	}
}
"""

# The calls processConstructorAndDestructors makes, each followed by a trace of the model.
STEP_METHOD = "private void processConstructorAndDestructors(List<RecoveredClass> recoveredClasses)"
STEP_CALL = re.compile(r"^(\t\t)([a-zA-Z]+)\((recoveredClasses|recoveredClasses, allVftables|allVftables)\);$", re.M)


def add_step_traces(text: str) -> tuple[str, int]:
    start = text.find(STEP_METHOD)
    if start < 0:
        return text, 0
    end = text.find("\n\t}\n", start)
    body = text[start:end]
    n = 0

    def traced(m: re.Match) -> str:
        nonlocal n
        n += 1
        return f"{m.group(0)}\n{m.group(1)}GeryonTrace.step(recoveredClasses, \"{n:02d}-{m.group(2)}\");"

    body = STEP_CALL.sub(traced, body)
    return text[:start] + body + text[end:], n



def ghidra_install(arg: str | None) -> pathlib.Path:
    if arg:
        return pathlib.Path(arg).expanduser().resolve()
    installs = sorted(pathlib.Path("/opt").glob("ghidra_*"))
    if not installs:
        raise SystemExit("no Ghidra install under /opt: give --ghidra")
    return installs[-1]


# Key types that hash by identity: the script's own classes, FunctionDB (its hashCode is
# DatabaseObject's, which is Object's) and GhidraClassDB (none of its own).
IDENTITY_KEYS = {"RecoveredClass", "Function", "Namespace", "BaseTypeinfo", "GccTypeinfo", "GccTypeinfoRef", "Vtable"}
DECLARED = re.compile(r"\b(?:Map|HashMap|LinkedHashMap|Set|HashSet|LinkedHashSet)\s*<\s*([A-Za-z_][A-Za-z0-9_]*)")


def ordered_identity_collections(text: str) -> tuple[str, int, int, int]:
    """`new HashMap<K…` and `new HashSet<K…` with K an identity-hashed type made Linked*; a diamond's
    K is the declared type's in the statement before it, else (a set copied from a list of
    functions) taken as identity-keyed."""
    out, pos, n_map, n_set, kept = [], 0, 0, 0, 0
    for m in re.finditer(r"\bnew\s+Hash(Map|Set)\s*<\s*([A-Za-z_][A-Za-z0-9_]*)?", text):
        kind, key = m.group(1), m.group(2)
        if key is None:
            start = max(text.rfind(";", 0, m.start()), text.rfind("{", 0, m.start()), text.rfind("}", 0, m.start()))
            declared = DECLARED.findall(text[start + 1:m.start()])
            key = declared[0] if declared else None
        if key is not None and key not in IDENTITY_KEYS:
            kept += 1
            continue
        out.append(text[pos:m.start()])
        out.append(m.group(0).replace("new Hash", "new LinkedHash", 1))
        pos = m.end()
        if kind == "Map":
            n_map += 1
        else:
            n_set += 1
    out.append(text[pos:])
    return "".join(out), n_map, n_set, kept


def patch(text: str, timeout: int) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}

    def sub(pattern: str, repl: str, name: str) -> None:
        nonlocal text
        text, n = re.subn(pattern, repl, text)
        counts[name] = counts.get(name, 0) + n

    sub(r"\bpackage\s+" + PACKAGE + r"\s*;", f"package {NEW_PACKAGE};", "package")
    sub(r"\bimport\s+" + PACKAGE + r"\.", f"import {NEW_PACKAGE}.", "import")
    sub(r"\b" + SCRIPT + r"\b", NEW_SCRIPT, "script name")
    text, n_map, n_set, kept = ordered_identity_collections(text)
    counts["HashMap"] = counts.get("HashMap", 0) + n_map
    counts["HashSet"] = counts.get("HashSet", 0) + n_set
    counts["kept"] = counts.get("kept", 0) + kept
    sub(r"Collectors\.toSet\(\)", "Collectors.toCollection(LinkedHashSet::new)", "toSet")
    sub(r"decompInterface\.getOptions\(\)\.getDefaultTimeout\(\)", str(timeout), "timeout")
    sub(r"extendedFlatAPI\.getListOfSymbolsByNameInNamespace\(\s*RTTI_BASE_CLASS_ARRAY_LABEL, recoveredClass\.getClassNamespace\(\), false\)",
        "GeryonTrace.byAddress(extendedFlatAPI.getListOfSymbolsByNameInNamespace(RTTI_BASE_CLASS_ARRAY_LABEL, recoveredClass.getClassNamespace(), false))",
        "base class arrays")
    sub(r"extendedFlatAPI\.getListOfSymbolsInAddressSet\(\s*getInitializedMemory\(\), RTTI_CLASS_HIERARCHY_DESCRIPTOR_LABEL, false\)",
        "GeryonTrace.byAddress(extendedFlatAPI.getListOfSymbolsInAddressSet(getInitializedMemory(), RTTI_CLASS_HIERARCHY_DESCRIPTOR_LABEL, false))",
        "descriptors")
    sub(r"\n(\t+)recoveredClasses\.add\(classesWithVftablesInNamespace\.get\(0\)\);",
        r"\n\1if (!recoveredClasses.contains(classesWithVftablesInNamespace.get(0))) {\n\1\trecoveredClasses.add(classesWithVftablesInNamespace.get(0));\n\1}",
        "listed once")
    sub(r"(while \(!functionBody\.contains\(address\)\) \{\s*)newFunction = createFunctionBefore\(address, filler\);\s*if \(newFunction == null\) \{\s*continue;\s*\}",
        r"\1Function previous = newFunction;\n\t\t\t\tnewFunction = createFunctionBefore(address, filler);\n\t\t\t\tif (newFunction == null || newFunction.equals(previous)) {\n\t\t\t\t\tbreak; // Java retries for ever\n\t\t\t\t}",
        "no endless retry")
    sub(r"private static Function (purecall|atexit) = null;", r"private Function \1 = null; // the run's own, not another program's",
        "per-run purecall and atexit")
    sub(r"program\.getMemory\(\)\.getExecuteSet\(\)", "GeryonTrace.codeSet(program)", "code memory")
    sub(r"if \(allowNullFunctionPtrs && extendedFlatAPI\.isNullPointer\(functionPointerAddress\)\) \{",
        "if (allowNullFunctionPtrs && (extendedFlatAPI.isNullPointer(functionPointerAddress) ||\n\t\t\t\textendedFlatAPI.hasNumZeros(functionPointerAddress, defaultPointerSize))) { // as Geryon does",
        "null slots")
    # ...and where Java reads a class's virtual functions as functions, a null slot is passed over
    # (findVftableDestructors drops them first, as Geryon's does).
    sub(r"List<Function> virtualFunctions =\n(\t+)recoveredClass\.getVirtualFunctions\(vftableAddress\);",
        r"List<Function> virtualFunctions = new ArrayList<Function>(\n\1recoveredClass.getVirtualFunctions(vftableAddress));\n\1virtualFunctions.removeIf(java.util.Objects::isNull); // as Geryon does",
        "null slots")
    sub(r"(for \(Function vfunction : allVirtualFunctions\) \{\n\n(\t+)monitor\.checkCancelled\(\);)",
        r"\1\n\2if (vfunction == null) {\n\2\tcontinue; // as Geryon does\n\2}", "null slots")
    sub(r"(for \(Function vfunction : vfunctions\) \{\n(\t+)monitor\.checkCancelled\(\);)(\n\n\t+// get the map of addresses in vfunction)",
        r"\1\n\2if (vfunction == null) {\n\2\tcontinue; // as Geryon does\n\2}\3", "null slots")
    sub(r"(\n(\t+)Function vfunction =\n\t+childVirtualFunctionsForGivenParent\.get\(virtualFunctionNumber - 1\);)",
        r"\1\n\2if (vfunction == null) {\n\2\tcontinue; // as Geryon does\n\2}", "null slots")
    sub(r"(\n(\t+)int entryNumber = tableEntry\+\+;)", r"\1\n\2if (vfunction == null) {\n\2\tcontinue; // as Geryon does\n\2}", "null slots")
    sub(r"(\n(\t+)vftableStruct\.add\(nullPointer, \"null pointer\", null\);)",
        r"\1\n\2vfunctionNumber++; // a null slot is a slot", "null slots")
    sub(r"\n\t\treturn virtualFunctionList;\n\n\t\}\n\n\tpublic Data createVftableArray",
        "\n\t\twhile (!virtualFunctionList.isEmpty() && virtualFunctionList.get(virtualFunctionList.size() - 1) == null) {\n"
        "\t\t\tvirtualFunctionList.remove(virtualFunctionList.size() - 1); // trailing zeros aren't slots\n"
        "\t\t}\n\t\treturn virtualFunctionList;\n\n\t}\n\n\tpublic Data createVftableArray", "null slots")
    sub(r"if \(component\.getComment\(\)\.contains\(\"pure\"\)\) \{",
        'if (component.getComment() != null && component.getComment().contains("pure")) { // as Geryon does', "null slots")
    sub(r'\n(\t+)if \(nameField\.contains\("purecall"\) \|\| nameField\.contains\("pure_virtual"\)\) \{',
        r'\n\1boolean deletedVirtual = nameField.contains("deleted_virtual"); // as Geryon does\n\1if (nameField.contains("purecall") || nameField.contains("pure_virtual") || deletedVirtual) {',
        "deleted virtual")
    sub(r"// get function sig from a child class\n(\t+)Function childVirtualFunction =\s*getChildVirtualFunction\(recoveredClass, vfunctionNumber\);",
        r"// get function sig from a child class\n\1Function childVirtualFunction = deletedVirtual ? null :\n\1\tgetChildVirtualFunction(recoveredClass, vfunctionNumber);",
        "deleted virtual")
    sub(r'comment = recoveredClass\.getName\(\) \+ " pure " \+ comment;',
        'comment = recoveredClass.getName() + (deletedVirtual ? " deleted " : " pure ") + comment;', "deleted virtual")
    sub(r"addrSet\.add\(data\.getAddress\(\), data\.getAddress\(\)\.add\(data\.getLength\(\)\)\);",
        "addrSet.add(data.getAddress(), data.getAddress().add(data.getLength() - 1)); // as Geryon does", "inclusive ends")
    sub(r"addrSet\.add\((\w+_vtable), \1\.add\(vtableSize\)\);", r"addrSet.add(\1, \1.add(vtableSize - 1)); // as Geryon does", "inclusive ends")
    sub(r"Address end = start\.add\(defaultPointerSize\);", "Address end = start.add(defaultPointerSize - 1); // as Geryon does", "inclusive ends")
    sub(r"end = start\.add\(specialTypeinfoLen\);", "end = start.add(specialTypeinfoLen - 1); // as Geryon does", "inclusive ends")
    sub(r"typeinfoSymbol\.getName\(\)\.startsWith\(\"\.rdata\$\"\)\) \{",
        'typeinfoSymbol.getName().startsWith(".rdata$") || typeinfoSymbol.getName().matches("__fu[0-9]+_.*")) { // as Geryon does', "fixup labels")
    sub(r"classCommentPrefix \+ \" \" \+ comment\);", 'classCommentPrefix.isEmpty() ? comment : classCommentPrefix + " " + comment); // as Geryon does',
        "comment prefix")
    sub(r"(private void removeBadFIDSymbols\(Namespace namespace, String name, Function function\)\s*throws[^{]*\{)",
        r"\1\n\t\tif (true) {\n\t\t\treturn; // no Function ID cleanup\n\t\t}", "no FID cleanup")
    return text, counts


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out")
    ap.add_argument("--ghidra")
    ap.add_argument("--timeout", type=int, default=600)
    args = ap.parse_args()
    scripts = ghidra_install(args.ghidra) / "Ghidra" / "Features" / "Decompiler" / "ghidra_scripts"
    out = pathlib.Path(args.out).resolve()
    (out / NEW_PACKAGE).mkdir(parents=True, exist_ok=True)
    total: dict[str, int] = {}
    sources = [(scripts / f"{SCRIPT}.java", out / f"{NEW_SCRIPT}.java")]
    sources += [(f, out / NEW_PACKAGE / f.name) for f in sorted((scripts / PACKAGE).glob("*.java"))]
    for src, dst in sources:
        text, counts = patch(src.read_text(encoding="utf-8"), args.timeout)
        if "import java.util.*;" not in text and ("LinkedHashMap" in text or "LinkedHashSet" in text):
            text = text.replace("import java.util.", "import java.util.LinkedHashMap;\nimport java.util.LinkedHashSet;\nimport java.util.", 1)
        if src.name == f"{SCRIPT}.java":
            call_at = "\n\t\tif (BOOKMARK_FOUND_FUNCTIONS) {"
            if text.count(call_at) != 1 or text.rstrip().endswith("}") is False:
                print("the script isn't what this expects", file=sys.stderr)
                return 1
            text = text.replace(call_at, "\n" + TRACE_CALL, 1)
            end = text.rstrip().rfind("}")
            text = text[:end] + TRACE + "}\n"
        if src.name == "RecoveredClassHelper.java":
            hook = "\t\t\t\t\trecoveredClass.updateClassMemberStructure(structure);\n"
            if text.count(hook) == 1:
                text = text.replace(hook, "\t\t\t\t\tGeryonTrace.member(recoveredClass, function, structure, componentMap);\n" + hook)
                total["member traces"] = total.get("member traces", 0) + 1
        if src.name == "RTTIWindowsClassRecoverer.java":
            text, steps = add_step_traces(text)
            total["step traces"] = total.get("step traces", 0) + steps
        dst.write_text(text, encoding="utf-8")
        for k, v in counts.items():
            total[k] = total.get(k, 0) + v
    (out / NEW_PACKAGE / "GeryonTrace.java").write_text(GERYON_TRACE_CLASS, encoding="utf-8")
    print(f"{len(sources)} files to {out}: " + ", ".join(f"{k} {v}" for k, v in total.items()))
    if total.get("package", 0) != len(sources) - 1 or not total.get("timeout") or total.get("no FID cleanup") != 1 \
            or total.get("base class arrays") != 3 or total.get("descriptors") != 1 or total.get("listed once") != 1 \
            or total.get("no endless retry") != 1 or total.get("code memory") != 4 \
            or total.get("null slots") != 9 or total.get("deleted virtual") != 3 \
            or total.get("inclusive ends") != 8 or total.get("fixup labels") != 1 or total.get("comment prefix") != 1:
        print("the install's sources aren't what this expects", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
