// Geryon test oracle: dumps the current program as canonical JSONL.
//
// Run by tools/oracle/make-golden.py through analyzeHeadless, as a -preScript (phase=import,
// before auto-analysis) and as a -postScript (phase=analyzed). Writes
// <out>/<sha256>/<phase>.jsonl.gz, one record per line; the record format is documented in
// tools/oracle/README.md. Output is deterministic: no timestamps, paths or random ids.
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPOutputStream;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import db.DBRecord;
import db.RecordIterator;
import db.Table;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.symbol.LabelHistory;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BitFieldDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.SourceArchive;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CodeUnitFormat;
import ghidra.program.model.listing.CodeUnitFormatOptions;
import ghidra.program.model.listing.CommentHistory;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.Group;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.listing.ProgramFragment;
import ghidra.program.model.listing.ProgramModule;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.sourcemap.SourceFileManager;
import ghidra.program.model.sourcemap.SourceMapEntry;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.EquateReference;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.util.IntPropertyMap;
import ghidra.program.model.util.LongPropertyMap;
import ghidra.program.model.util.PropertyMap;
import ghidra.program.model.util.PropertyMapManager;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.program.model.util.VoidPropertyMap;
import ghidra.util.NumericUtilities;

public class OracleDump extends GhidraScript {

	/** Program options that vary between runs or machines and so are left out. */
	private static final Set<String> VOLATILE_OPTIONS =
		Set.of("Date Created", "Executable Location", "FSRL", "Created With Ghidra Version");

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
	private Writer out;
	private long records;
	private CodeUnitFormat cuf;
	private boolean treeDetail;
	private boolean symDetail;

	@Override
	public void run() throws Exception {
		Map<String, String> args = parseArgs(getScriptArgs());
		String phase = args.getOrDefault("phase", "analyzed");
		File root = new File(args.get("out"));
		String sha = snapshotSha(args.get("names"));
		File dir = new File(root, sha);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		cuf = new CodeUnitFormat(new CodeUnitFormatOptions());
		File file = new File(dir, phase + ".jsonl.gz");
		File tmp = new File(dir, phase + ".jsonl.gz.tmp");
		long start = System.currentTimeMillis();
		try (Writer w = new OutputStreamWriter(new GZIPOutputStream(new FileOutputStream(tmp)),
			StandardCharsets.UTF_8)) {
			out = w;
			section("program", () -> dumpProgram(phase));
			section("blocks", this::dumpBlocks);
			section("instructions", this::dumpInstructions);
			section("data", this::dumpData);
			symDetail = "1".equals(args.get("symdetail"));
			section("symbols", this::dumpSymbols);
			section("namespaces", this::dumpNamespaces);
			section("functions", this::dumpFunctions);
			section("references", this::dumpReferences);
			section("entries", this::dumpEntryPoints);
			section("types", this::dumpTypes);
			section("comments", this::dumpComments);
			section("comment history", this::dumpCommentHistory);
			if ("1".equals(args.get("labelhist"))) {
				section("label history", this::dumpLabelHistory);
			}
			if ("1".equals(args.get("settings"))) {
				section("settings", this::dumpSettings);
			}
			section("bookmarks", this::dumpBookmarks);
			section("equates", this::dumpEquates);
			section("tags", this::dumpTags);
			section("relocations", this::dumpRelocations);
			treeDetail = "1".equals(args.get("treedetail"));
			section("tree", this::dumpTree);
			section("context", this::dumpContext);
			allOptionLists = "1".equals(args.get("optionlists"));
			section("options", this::dumpOptions);
			section("properties", this::dumpPropertyMaps);
			section("colors", this::dumpColors);
			section("sources", this::dumpSourceFiles);
		}
		if (!tmp.renameTo(file)) {
			throw new IllegalStateException("cannot rename " + tmp + " to " + file);
		}
		Map<String, Object> meta = new LinkedHashMap<>();
		meta.put("phase", phase);
		meta.put("program", currentProgram.getName());
		meta.put("records", records);
		meta.put("ms", System.currentTimeMillis() - start);
		writeText(new File(dir, phase + ".meta.json"), gson.toJson(meta) + "\n");
	}

	// --- sections --------------------------------------------------------------------------

	private void dumpProgram(String phase) throws Exception {
		Map<String, Object> r = rec("program");
		r.put("phase", phase);
		r.put("name", currentProgram.getName());
		r.put("language", currentProgram.getLanguageID().getIdAsString());
		r.put("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());
		r.put("image_base", a(currentProgram.getImageBase()));
		r.put("format", currentProgram.getExecutableFormat());
		r.put("sha256", currentProgram.getExecutableSHA256());
		r.put("pointer_size", currentProgram.getDefaultPointerSize());
		r.put("big_endian", currentProgram.getLanguage().isBigEndian());
		emit(r);
	}

	private void dumpBlocks() throws Exception {
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			Map<String, Object> r = rec("block");
			r.put("name", b.getName());
			r.put("start", a(b.getStart()));
			r.put("end", a(b.getEnd()));
			r.put("size", b.getSize());
			r.put("perm", (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-"));
			r.put("init", b.isInitialized());
			r.put("type", b.getType().name());
			r.put("overlay", b.isOverlay());
			r.put("volatile", b.isVolatile());
			r.put("artificial", b.isArtificial());
			r.put("source", b.getSourceName());
			r.put("comment", b.getComment());
			List<Map<String, Object>> layers = new ArrayList<>();
			for (MemoryBlockSourceInfo info : b.getSourceInfos()) {
				Map<String, Object> l = new LinkedHashMap<>();
				l.put("start", a(info.getMinAddress()));
				l.put("len", info.getLength());
				info.getFileBytes().ifPresent(fb -> {
					l.put("file", fb.getFilename());
					l.put("offset", info.getFileBytesOffset());
				});
				info.getMappedRange().ifPresent(mr -> l.put("mapped", a(mr.getMinAddress())));
				info.getByteMappingScheme().ifPresent(bms -> l.put("scheme", bms.toString()));
				layers.add(l);
			}
			r.put("sources", layers);
			r.put("sha256", b.isInitialized() ? blockDigest(b) : null);
			emit(r);
		}
		for (FileBytes fb : currentProgram.getMemory().getAllFileBytes()) {
			Map<String, Object> r = rec("filebytes");
			r.put("name", fb.getFilename());
			r.put("offset", fb.getFileOffset());
			r.put("size", fb.getSize());
			r.put("original_sha256", fileBytesDigest(fb, false));
			r.put("modified_sha256", fileBytesDigest(fb, true));
			emit(r);
		}
	}

	private static String blockDigest(MemoryBlock b) throws Exception {
		MessageDigest md = MessageDigest.getInstance("SHA-256");
		byte[] buf = new byte[1 << 16];
		long size = b.getSize();
		Address start = b.getStart();
		for (long off = 0; off < size; off += buf.length) {
			int n = (int) Math.min(buf.length, size - off);
			int got = b.getBytes(start.add(off), buf, 0, n);
			md.update(buf, 0, got);
			if (got < n) {
				break;
			}
		}
		return NumericUtilities.convertBytesToString(md.digest());
	}

	private static String fileBytesDigest(FileBytes fb, boolean modified) throws Exception {
		MessageDigest md = MessageDigest.getInstance("SHA-256");
		byte[] buf = new byte[1 << 16];
		long size = fb.getSize();
		for (long off = 0; off < size; off += buf.length) {
			int n = (int) Math.min(buf.length, size - off);
			int got = modified ? fb.getModifiedBytes(off, buf, 0, n) : fb.getOriginalBytes(off, buf, 0, n);
			md.update(buf, 0, got);
			if (got < n) {
				break;
			}
		}
		return NumericUtilities.convertBytesToString(md.digest());
	}

	private void dumpInstructions() throws Exception {
		InstructionIterator it = currentProgram.getListing().getInstructions(true);
		while (it.hasNext() && !monitor.isCancelled()) {
			Instruction insn = it.next();
			Map<String, Object> r = rec("insn");
			r.put("a", a(insn.getAddress()));
			r.put("len", insn.getLength());
			r.put("bytes", NumericUtilities.convertBytesToString(insn.getBytes()));
			r.put("mnemonic", cuf.getMnemonicRepresentation(insn));
			List<String> ops = new ArrayList<>();
			for (int i = 0; i < insn.getNumOperands(); i++) {
				ops.add(cuf.getOperandRepresentationString(insn, i));
			}
			r.put("operands", ops);
			r.put("text", insn.toString());
			if (insn.isFallThroughOverridden()) {
				r.put("fallthrough", a(insn.getFallThrough()));
			}
			if (insn.getFlowOverride() != null && !"NONE".equals(insn.getFlowOverride().name())) {
				r.put("flow_override", insn.getFlowOverride().name());
			}
			emit(r);
		}
	}

	private void dumpData() throws Exception {
		DataIterator it = currentProgram.getListing().getDefinedData(true);
		while (it.hasNext() && !monitor.isCancelled()) {
			Data d = it.next();
			Map<String, Object> r = rec("data");
			r.put("a", a(d.getAddress()));
			r.put("len", d.getLength());
			r.put("type", d.getDataType().getPathName());
			r.put("value", d.getDefaultValueRepresentation());
			emit(r);
		}
	}

	/**
	 * Stored settings (the type edit's and edit check's): each data item's and component's
	 * instance settings (Data.getNames, explicit ones only, once a settings address), each type's
	 * default settings and each structure or union member's (Settings.getNames).
	 */
	private void dumpSettings() throws Exception {
		Set<String> seen = new HashSet<>();
		DataIterator it = currentProgram.getListing().getDefinedData(true);
		while (it.hasNext() && !monitor.isCancelled()) {
			dumpInstanceSettings(it.next(), seen, 0);
		}
		List<DataType> types = new ArrayList<>();
		currentProgram.getDataTypeManager().getAllDataTypes().forEachRemaining(types::add);
		types.sort(Comparator.comparing(DataType::getPathName));
		for (DataType dt : types) {
			emitSettings(dt.getDefaultSettings(), dt.getPathName(), null);
			if (dt instanceof Composite c) {
				for (DataTypeComponent comp : c.getDefinedComponents()) {
					emitSettings(comp.getDefaultSettings(), dt.getPathName(), comp.getOrdinal());
				}
			}
		}
	}

	private void dumpInstanceSettings(Data d, Set<String> seen, int depth) throws Exception {
		for (String name : d.getNames()) {
			// Array elements share the outermost array's: once an address and name.
			String key = a(d.getAddress()) + "|" + name;
			Object value = d.getValue(name);
			if (!seen.add(key + "|" + value)) {
				continue;
			}
			Map<String, Object> r = rec("setting");
			r.put("a", a(d.getAddress()));
			r.put("name", name);
			r.put("value", value instanceof byte[] ? null : value);
			emit(r);
		}
		if (depth > 4) {
			return;
		}
		int n = Math.min(d.getNumComponents(), 64);
		for (int i = 0; i < n; i++) {
			Data c = d.getComponent(i);
			if (c != null) {
				dumpInstanceSettings(c, seen, depth + 1);
			}
		}
	}

	private void emitSettings(ghidra.docking.settings.Settings s, String type, Integer ordinal) throws Exception {
		if (s == null) {
			return;
		}
		String[] names = s.getNames();
		Arrays.sort(names);
		for (String name : names) {
			Map<String, Object> r = rec("setting");
			r.put("type", type);
			if (ordinal != null) {
				r.put("ordinal", ordinal);
			}
			r.put("name", name);
			Object value = s.getValue(name);
			r.put("value", value instanceof byte[] ? null : value);
			emit(r);
		}
	}

	private void dumpSymbols() throws Exception {
		List<Map<String, Object>> rows = new ArrayList<>();
		SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(false);
		while (it.hasNext() && !monitor.isCancelled()) {
			Symbol s = it.next();
			Map<String, Object> r = rec("symbol");
			r.put("id", s.getID());
			r.put("name", s.getName());
			r.put("path", s.getName(true));
			r.put("a", a(s.getAddress()));
			r.put("kind", s.getSymbolType().toString());
			r.put("source", s.getSource().name());
			r.put("primary", s.isPrimary());
			r.put("external", s.isExternal());
			r.put("global", s.isGlobal());
			if (symDetail) { // with symdetail=1 (edit-check): pins, libraries' programs, external locations
				r.put("pinned", s.isPinned());
				if (s.getSymbolType() == SymbolType.LIBRARY) {
					r.put("library_path",
						currentProgram.getExternalManager().getExternalLibraryPath(s.getName()));
					r.put("library_ordinal", currentProgram.getExternalManager().getLibraryOrdinal(s.getName()));
				}
				ExternalLocation loc = s.isExternal() ? currentProgram.getExternalManager().getExternalLocation(s) : null;
				if (loc != null) {
					r.put("original", loc.getOriginalImportedName());
					r.put("ext_address", loc.getAddress() == null ? null : loc.getAddress().toString());
				}
			}
			rows.add(r);
		}
		rows.sort(Comparator.comparing((Map<String, Object> m) -> (String) m.get("a"))
				.thenComparing(m -> (String) m.get("path")));
		for (Map<String, Object> r : rows) {
			emit(r);
		}
	}

	/**
	 * Namespaces, classes and libraries: they have no address, so the symbols above leave them
	 * out. The global namespace comes first, always, so a dump made before this section (none) can
	 * be told from a program that has no namespace of its own; the rest by path, then id.
	 */
	private void dumpNamespaces() throws Exception {
		Map<String, Object> global = rec("namespace");
		global.put("id", 0L);
		global.put("name", "Global");
		global.put("path", "Global");
		global.put("kind", "Global");
		global.put("source", "DEFAULT");
		global.put("external", false);
		emit(global);
		List<Map<String, Object>> rows = new ArrayList<>();
		SymbolIterator it = currentProgram.getSymbolTable().getDefinedSymbols();
		while (it.hasNext() && !monitor.isCancelled()) {
			Symbol s = it.next();
			SymbolType type = s.getSymbolType();
			if (type != SymbolType.NAMESPACE && type != SymbolType.CLASS && type != SymbolType.LIBRARY) {
				continue;
			}
			Map<String, Object> r = rec("namespace");
			r.put("id", s.getID());
			r.put("name", s.getName());
			r.put("path", s.getName(true));
			r.put("kind", type.toString());
			r.put("source", s.getSource().name());
			r.put("external", s.isExternal());
			rows.add(r);
		}
		rows.sort(Comparator.comparing((Map<String, Object> m) -> (String) m.get("path"))
				.thenComparing(m -> (Long) m.get("id")));
		for (Map<String, Object> r : rows) {
			emit(r);
		}
	}

	private void dumpFunctions() throws Exception {
		List<Function> all = new ArrayList<>();
		currentProgram.getFunctionManager().getFunctions(true).forEach(all::add);
		currentProgram.getFunctionManager().getExternalFunctions().forEach(all::add);
		for (Function f : all) {
			if (monitor.isCancelled()) {
				break;
			}
			Map<String, Object> r = rec("function");
			r.put("entry", a(f.getEntryPoint()));
			r.put("name", f.getName());
			r.put("path", f.getName(true));
			r.put("external", f.isExternal());
			r.put("signature", f.getPrototypeString(false, true));
			r.put("convention", f.getCallingConventionName());
			r.put("return_type", f.getReturnType().getPathName());
			r.put("return_storage", f.getReturn().getVariableStorage().toString());
			List<Map<String, Object>> params = new ArrayList<>();
			for (Parameter p : f.getParameters()) {
				Map<String, Object> pm = new LinkedHashMap<>();
				pm.put("ordinal", p.getOrdinal());
				pm.put("name", p.getName());
				pm.put("type", p.getDataType().getPathName());
				pm.put("storage", p.getVariableStorage().toString());
				pm.put("source", p.getSource().name());
				params.add(pm);
			}
			r.put("params", params);
			List<Map<String, Object>> locals = new ArrayList<>();
			for (Variable v : f.getLocalVariables()) {
				Map<String, Object> vm = new LinkedHashMap<>();
				vm.put("name", v.getName());
				vm.put("type", v.getDataType().getPathName());
				vm.put("storage", v.getVariableStorage().toString());
				vm.put("first_use", v.getFirstUseOffset());
				vm.put("source", v.getSource().name());
				locals.add(vm);
			}
			locals.sort(Comparator.comparing((Map<String, Object> m) -> (String) m.get("storage"))
					.thenComparing(m -> (String) m.get("name")));
			r.put("locals", locals);
			r.put("body", ranges(f.getBody()));
			Function thunked = f.getThunkedFunction(false);
			r.put("thunk_of", thunked == null ? null : a(thunked.getEntryPoint()));
			r.put("noreturn", f.hasNoReturn());
			r.put("inline", f.isInline());
			r.put("varargs", f.hasVarArgs());
			r.put("custom_storage", f.hasCustomVariableStorage());
			r.put("signature_source", f.getSignatureSource().toString());
			r.put("call_fixup", f.getCallFixup());
			r.put("purge", f.getStackPurgeSize());
			List<String> tags = new ArrayList<>();
			for (FunctionTag t : f.getTags()) {
				tags.add(t.getName());
			}
			Collections.sort(tags);
			r.put("tags", tags);
			StackFrame frame = f.getStackFrame();
			Map<String, Object> fm = new LinkedHashMap<>();
			fm.put("size", frame.getFrameSize());
			fm.put("local_size", frame.getLocalSize());
			fm.put("param_offset", frame.getParameterOffset());
			fm.put("return_offset", frame.getReturnAddressOffset());
			r.put("frame", fm);
			emit(r);
		}
	}

	private void dumpReferences() throws Exception {
		ReferenceManager rm = currentProgram.getReferenceManager();
		AddressIterator it = rm.getReferenceSourceIterator(currentProgram.getMemory(), true);
		List<Address> sources = new ArrayList<>();
		it.forEach(sources::add);
		// External and stack references originate from memory addresses too, so this covers all.
		for (Address from : sources) {
			if (monitor.isCancelled()) {
				break;
			}
			Reference[] refs = rm.getReferencesFrom(from);
			Arrays.sort(refs, Comparator.comparing((Reference x) -> a(x.getToAddress()))
					.thenComparingInt(Reference::getOperandIndex)
					.thenComparing(x -> x.getReferenceType().getName()));
			for (Reference ref : refs) {
				Map<String, Object> r = rec("ref");
				r.put("from", a(from));
				r.put("to", a(ref.getToAddress()));
				r.put("type", ref.getReferenceType().getName());
				r.put("op", ref.getOperandIndex());
				r.put("source", ref.getSource().name());
				r.put("primary", ref.isPrimary());
				String kind = ref.isExternalReference() ? "external"
						: ref.isStackReference() ? "stack"
								: ref.isRegisterReference() ? "register"
										: ref.isOffsetReference() ? "offset"
												: ref.isShiftedReference() ? "shifted" : "memory";
				r.put("kind", kind);
				if (symDetail && ref.getSymbolID() >= 0) { // the label it shows (Set Operand Label)
					Symbol tied = currentProgram.getSymbolTable().getSymbol(ref.getSymbolID());
					r.put("symbol", tied != null ? tied.getName(true) : Long.toString(ref.getSymbolID()));
				}
				if (ref instanceof ExternalReference ext) {
					ExternalLocation loc = ext.getExternalLocation();
					r.put("library", loc.getLibraryName());
					r.put("label", loc.getLabel());
				}
				emit(r);
			}
		}
	}

	private void dumpEntryPoints() throws Exception {
		List<String> entries = new ArrayList<>();
		currentProgram.getSymbolTable().getExternalEntryPointIterator().forEach(x -> entries.add(a(x)));
		Collections.sort(entries);
		for (String e : entries) {
			Map<String, Object> r = rec("entry");
			r.put("a", e);
			emit(r);
		}
	}

	private void dumpTypes() throws Exception {
		List<DataType> types = new ArrayList<>();
		currentProgram.getDataTypeManager().getAllDataTypes().forEachRemaining(types::add);
		types.sort(Comparator.comparing(DataType::getPathName));
		for (DataType dt : types) {
			if (monitor.isCancelled()) {
				break;
			}
			Map<String, Object> r = rec("type");
			r.put("path", dt.getPathName());
			r.put("kind", typeKind(dt));
			r.put("len", dt.getLength());
			r.put("align", dt.getAlignment());
			SourceArchive src = dt.getSourceArchive();
			r.put("source_archive", src == null ? null : src.getName());
			if (dt instanceof Composite c) {
				r.put("packing", c.getPackingType().name());
				List<Map<String, Object>> comps = new ArrayList<>();
				for (DataTypeComponent comp : c.getDefinedComponents()) {
					Map<String, Object> cm = new LinkedHashMap<>();
					cm.put("offset", comp.getOffset());
					cm.put("len", comp.getLength());
					cm.put("name", comp.getFieldName());
					cm.put("type", comp.getDataType().getPathName());
					if (comp.isBitFieldComponent() && comp.getDataType() instanceof BitFieldDataType bf) {
						cm.put("bit_offset", bf.getBitOffset());
						cm.put("bit_size", bf.getBitSize());
					}
					cm.put("comment", comp.getComment());
					comps.add(cm);
				}
				r.put("components", comps);
			}
			else if (dt instanceof Enum e) {
				Map<String, Object> values = new LinkedHashMap<>();
				List<String> names = new ArrayList<>(Arrays.asList(e.getNames()));
				Collections.sort(names);
				for (String n : names) {
					values.put(n, e.getValue(n));
				}
				r.put("values", values);
			}
			else if (dt instanceof TypeDef td) {
				r.put("base", td.getDataType().getPathName());
			}
			else if (dt instanceof Pointer p) {
				r.put("target", p.getDataType() == null ? null : p.getDataType().getPathName());
			}
			else if (dt instanceof Array arr) {
				r.put("element", arr.getDataType().getPathName());
				r.put("count", arr.getNumElements());
			}
			else if (dt instanceof FunctionDefinition fd) {
				r.put("prototype", fd.getPrototypeString(true));
			}
			emit(r);
		}
	}

	private void dumpComments() throws Exception {
		Listing listing = currentProgram.getListing();
		AddressIterator it = listing.getCommentAddressIterator(currentProgram.getMemory(), true);
		while (it.hasNext() && !monitor.isCancelled()) {
			Address addr = it.next();
			for (CommentType type : CommentType.values()) {
				String text = listing.getComment(type, addr);
				if (text == null) {
					continue;
				}
				Map<String, Object> r = rec("comment");
				r.put("a", a(addr));
				r.put("kind", type.name());
				r.put("text", text);
				emit(r);
			}
		}
	}

	/**
	 * Comment history (Listing.getCommentHistory), for every address and comment type the
	 * history table holds, newest first as Ghidra returns it.
	 */
	private void dumpCommentHistory() throws Exception {
		ProgramDB program = (ProgramDB) currentProgram;
		Table table = program.getDBHandle().getTable("Comment History");
		if (table == null) {
			return;
		}
		Map<String, Map.Entry<Address, CommentType>> keys = new java.util.TreeMap<>();
		RecordIterator it = table.iterator();
		while (it.hasNext() && !monitor.isCancelled()) {
			DBRecord rec = it.next();
			Address addr = program.getAddressMap().decodeAddress(rec.getLongValue(0));
			CommentType type = CommentType.values()[rec.getByteValue(1)];
			keys.put(a(addr) + "/" + type.ordinal(), Map.entry(addr, type));
		}
		Listing listing = currentProgram.getListing();
		for (Map.Entry<Address, CommentType> k : keys.values()) {
			CommentHistory[] history = listing.getCommentHistory(k.getKey(), k.getValue());
			for (int i = 0; i < history.length; i++) {
				Map<String, Object> r = rec("comhist");
				r.put("a", a(k.getKey()));
				r.put("kind", k.getValue().name());
				r.put("i", i);
				r.put("user", history[i].getUserName());
				r.put("date", history[i].getModificationDate().getTime());
				r.put("text", history[i].getComments());
				emit(r);
			}
		}
	}

	/**
	 * Label history (SymbolTable.getLabelHistory), in the table's order: only with labelhist=1,
	 * which import-check's Add To Program snapshots ask for.
	 */
	private void dumpLabelHistory() throws Exception {
		Iterator<LabelHistory> it = currentProgram.getSymbolTable().getLabelHistory();
		while (it.hasNext() && !monitor.isCancelled()) {
			LabelHistory h = it.next();
			Map<String, Object> r = rec("labelhist");
			r.put("a", a(h.getAddress()));
			byte action = h.getActionID();
			r.put("action", action == LabelHistory.ADD ? "ADD" : action == LabelHistory.REMOVE ? "REMOVE" : "RENAME");
			r.put("label", h.getLabelString());
			r.put("user", h.getUserName());
			r.put("date", h.getModificationDate().getTime());
			emit(r);
		}
	}

	private void dumpBookmarks() throws Exception {
		List<Bookmark> marks = new ArrayList<>();
		Iterator<Bookmark> it = currentProgram.getBookmarkManager().getBookmarksIterator();
		it.forEachRemaining(marks::add);
		marks.sort(Comparator.comparing((Bookmark b) -> a(b.getAddress()))
				.thenComparing(Bookmark::getTypeString)
				.thenComparing(Bookmark::getCategory)
				.thenComparing(Bookmark::getComment));
		for (Bookmark b : marks) {
			Map<String, Object> r = rec("bookmark");
			r.put("a", a(b.getAddress()));
			r.put("type", b.getTypeString());
			r.put("category", b.getCategory());
			r.put("comment", b.getComment());
			emit(r);
		}
	}

	private void dumpEquates() throws Exception {
		List<Equate> equates = new ArrayList<>();
		currentProgram.getEquateTable().getEquates().forEachRemaining(equates::add);
		equates.sort(Comparator.comparing(Equate::getName));
		for (Equate e : equates) {
			Map<String, Object> r = rec("equate");
			r.put("name", e.getName());
			r.put("value", e.getValue());
			List<List<Object>> refs = new ArrayList<>();
			for (EquateReference ref : e.getReferences()) {
				refs.add(List.of(a(ref.getAddress()), (int) ref.getOpIndex()));
			}
			refs.sort(Comparator.comparing((List<Object> l) -> (String) l.get(0))
					.thenComparing(l -> (Integer) l.get(1)));
			r.put("refs", refs);
			emit(r);
		}
	}

	private void dumpTags() throws Exception {
		List<FunctionTag> tags = new ArrayList<FunctionTag>(
			currentProgram.getFunctionManager().getFunctionTagManager().getAllFunctionTags());
		tags.sort(Comparator.comparing(FunctionTag::getName));
		for (FunctionTag t : tags) {
			Map<String, Object> r = rec("tag");
			r.put("name", t.getName());
			r.put("comment", t.getComment());
			emit(r);
		}
	}

	private void dumpRelocations() throws Exception {
		Iterator<Relocation> it = currentProgram.getRelocationTable().getRelocations();
		while (it.hasNext() && !monitor.isCancelled()) {
			Relocation rel = it.next();
			Map<String, Object> r = rec("reloc");
			r.put("a", a(rel.getAddress()));
			r.put("type", rel.getType());
			long[] vals = rel.getValues();
			List<String> values = null;
			if (vals != null) {
				values = new ArrayList<>();
				for (long v : vals) {
					values.add(Long.toHexString(v));
				}
			}
			r.put("values", values);
			byte[] bytes = rel.getBytes();
			r.put("bytes", bytes == null ? null : NumericUtilities.convertBytesToString(bytes));
			r.put("symbol", rel.getSymbolName());
			r.put("status", rel.getStatus().name());
			r.put("len", rel.getLength());
			emit(r);
		}
	}

	private void dumpPropertyMaps() throws Exception {
		PropertyMapManager mgr = currentProgram.getUsrPropertyManager();
		List<String> names = new ArrayList<>();
		mgr.propertyManagers().forEachRemaining(names::add);
		Collections.sort(names);
		for (String name : names) {
			PropertyMap<?> map = mgr.getPropertyMap(name);
			String kind = map instanceof IntPropertyMap ? "int"
					: map instanceof LongPropertyMap ? "long"
							: map instanceof StringPropertyMap ? "string"
									: map instanceof VoidPropertyMap ? "void" : "object";
			AddressIterator it = map.getPropertyIterator();
			while (it.hasNext() && !monitor.isCancelled()) {
				Address addr = it.next();
				Map<String, Object> r = rec("prop");
				r.put("map", name);
				r.put("kind", kind);
				r.put("a", a(addr));
				// An object map's value is a Saveable, whose text is Object.toString's (a hash) for
				// most classes: only its address is compared.
				Object v = kind.equals("void") || kind.equals("object") ? null : map.get(addr);
				r.put("value", v);
				emit(r);
			}
		}
	}

	// IntRangeMapDB's ranges of LISTING_COLOR, which Ghidra only gives out by value.
	private void dumpColors() throws Exception {
		ghidra.program.database.IntRangeMap map = currentProgram.getIntRangeMap("LISTING_COLOR");
		if (map == null) {
			return;
		}
		for (ghidra.program.model.address.AddressRange range : map.getAddressSet()) {
			Address at = range.getMinAddress();
			while (at != null && at.compareTo(range.getMaxAddress()) <= 0) {
				int value = map.getValue(at);
				ghidra.program.model.address.AddressRange part = map.getAddressSet(value).getRangeContaining(at);
				Map<String, Object> r = rec("color");
				r.put("first", a(part.getMinAddress()));
				r.put("last", a(part.getMaxAddress()));
				r.put("rgba", value);
				emit(r);
				at = part.getMaxAddress().next();
			}
		}
	}

	private void dumpSourceFiles() throws Exception {
		SourceFileManager mgr = currentProgram.getSourceFileManager();
		List<SourceFile> files = new ArrayList<>(mgr.getAllSourceFiles());
		files.sort(Comparator.comparing(SourceFile::getPath));
		for (SourceFile f : files) {
			Map<String, Object> r = rec("srcfile");
			r.put("path", f.getPath());
			r.put("id_type", f.getIdType().name());
			r.put("id", f.getIdAsString());
			emit(r);
		}
		Address min = currentProgram.getMinAddress();
		if (min == null) {
			return;
		}
		for (SourceMapEntry e : mgr.getSourceMapEntryIterator(min, true)) {
			Map<String, Object> r = rec("srcmap");
			r.put("file", e.getSourceFile().getPath());
			r.put("line", e.getLineNumber());
			r.put("a", a(e.getBaseAddress()));
			r.put("len", e.getLength());
			emit(r);
		}
	}

	private void dumpTree() throws Exception {
		Listing listing = currentProgram.getListing();
		String[] names = listing.getTreeNames();
		Arrays.sort(names);
		for (String tree : names) {
			ProgramModule root = listing.getRootModule(tree);
			if (treeDetail) { // with treedetail=1: folders, comments, order and counts too
				Map<String, Object> r = rec("tree");
				r.put("name", tree);
				r.put("modification", root.getModificationNumber());
				emit(r);
				emitModule(tree, root, "/");
			}
			walkModule(tree, root, "/");
		}
	}

	private void emitModule(String tree, ProgramModule module, String path) throws Exception {
		Map<String, Object> r = rec("module");
		r.put("tree", tree);
		r.put("path", path);
		r.put("comment", module.getComment());
		r.put("count", module.getNumChildren());
		List<String> children = new ArrayList<>();
		for (Group child : module.getChildren()) {
			children.add(child.getName());
		}
		r.put("children", children);
		emit(r);
	}

	private void walkModule(String tree, ProgramModule module, String path) throws Exception {
		for (Group child : module.getChildren()) {
			String childPath = path + child.getName();
			if (child instanceof ProgramModule m) {
				if (treeDetail) {
					emitModule(tree, m, childPath + "/");
				}
				walkModule(tree, m, childPath + "/");
			}
			else if (child instanceof ProgramFragment frag) {
				Map<String, Object> r = rec("fragment");
				r.put("tree", tree);
				r.put("path", childPath);
				r.put("ranges", ranges(frag));
				if (treeDetail) {
					r.put("comment", frag.getComment());
				}
				emit(r);
			}
		}
	}

	private void dumpContext() throws Exception {
		ProgramContext ctx = currentProgram.getProgramContext();
		List<Register> regs = new ArrayList<>(Arrays.asList(ctx.getRegistersWithValues()));
		regs.sort(Comparator.comparing(Register::getName));
		for (Register reg : regs) {
			List<List<String>> values = new ArrayList<>();
			for (AddressRange range : ctx.getRegisterValueAddressRanges(reg)) {
				RegisterValue v = ctx.getRegisterValue(reg, range.getMinAddress());
				if (v == null || !v.hasAnyValue()) {
					continue;
				}
				values.add(List.of(a(range.getMinAddress()), a(range.getMaxAddress()),
					v.getUnsignedValueIgnoreMask().toString(16)));
			}
			if (values.isEmpty()) {
				continue;
			}
			Map<String, Object> r = rec("context");
			r.put("register", reg.getName());
			r.put("ranges", values);
			emit(r);
		}
	}

	/** With optionlists=1, every option list the program stores (Decompiler, Specification Extensions …). */
	private boolean allOptionLists = false;

	private void dumpOptions() throws Exception {
		List<String> lists = new ArrayList<>(List.of(Program.PROGRAM_INFO, Program.ANALYSIS_PROPERTIES));
		if (allOptionLists) {
			for (String list : currentProgram.getOptionsNames()) {
				if (!lists.contains(list)) {
					lists.add(list);
				}
			}
			Collections.sort(lists.subList(2, lists.size()));
		}
		for (String list : lists) {
			Options opts = currentProgram.getOptions(list);
			List<String> names = new ArrayList<>(opts.getOptionNames());
			Collections.sort(names);
			for (String name : names) {
				if (VOLATILE_OPTIONS.contains(name) || name.startsWith("Analysis Times")) {
					continue; // run-dependent: dates, paths, timings
				}
				Object value = opts.getObject(name, null);
				Map<String, Object> r = rec("option");
				r.put("list", list);
				r.put("name", name);
				r.put("value", value == null ? null : String.valueOf(value));
				emit(r);
			}
		}
	}

	// --- helpers ---------------------------------------------------------------------------

	private interface Section {
		void dump() throws Exception;
	}

	/** Runs one section; a failure is recorded and the dump carries on with the next. */
	private void section(String name, Section s) throws Exception {
		try {
			s.dump();
		}
		catch (Exception e) {
			Map<String, Object> r = rec("error");
			r.put("section", name);
			r.put("message", e.getClass().getSimpleName() + ": " + e.getMessage());
			emit(r);
		}
	}

	private static Map<String, Object> rec(String type) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("t", type);
		return m;
	}

	private void emit(Map<String, Object> r) throws Exception {
		out.write(gson.toJson(r));
		out.write('\n');
		records++;
	}

	/** Canonical address: "<space>:<hex offset>", with signed decimal offsets for the stack. */
	private static String a(Address addr) {
		if (addr == null) {
			return null;
		}
		var space = addr.getAddressSpace();
		long off = addr.getOffset();
		return space.getName() + ":" +
			(space.isStackSpace() ? Long.toString(off) : Long.toUnsignedString(off, 16));
	}

	private static List<List<String>> ranges(AddressSetView set) {
		List<List<String>> out = new ArrayList<>();
		for (AddressRange r : set) {
			out.add(List.of(a(r.getMinAddress()), a(r.getMaxAddress())));
		}
		return out;
	}

	private static String typeKind(DataType dt) {
		if (dt instanceof ghidra.program.model.data.Structure) {
			return "struct";
		}
		if (dt instanceof ghidra.program.model.data.Union) {
			return "union";
		}
		if (dt instanceof Enum) {
			return "enum";
		}
		if (dt instanceof TypeDef) {
			return "typedef";
		}
		if (dt instanceof Pointer) {
			return "pointer";
		}
		if (dt instanceof Array) {
			return "array";
		}
		if (dt instanceof FunctionDefinition) {
			return "function";
		}
		return "builtin";
	}

	private static Map<String, String> parseArgs(String[] args) {
		Map<String, String> m = new LinkedHashMap<>();
		for (String arg : args) {
			int eq = arg.indexOf('=');
			if (eq > 0) {
				m.put(arg.substring(0, eq), arg.substring(eq + 1));
			}
		}
		if (!m.containsKey("out")) {
			throw new IllegalArgumentException("usage: OracleDump.java phase=<import|analyzed> out=<dir>");
		}
		return m;
	}

	private static void writeText(File f, String text) throws Exception {
		try (Writer w = new OutputStreamWriter(new FileOutputStream(f), StandardCharsets.UTF_8)) {
			w.write(text);
		}
	}

	/**
	 * The snapshot's directory name: the sha256 the corpus knows the program's file by, from
	 * names=FILE ("name\tsha256" lines) for an import whose Executable SHA256 isn't its file's
	 * (an XML import takes the exported program's), else the program's own.
	 */
	private String snapshotSha(String names) throws java.io.IOException {
		if (names != null) {
			for (String line : java.nio.file.Files.readAllLines(java.nio.file.Paths.get(names))) {
				int tab = line.indexOf('\t');
				if (tab > 0 && line.substring(0, tab).equals(currentProgram.getName())) {
					return line.substring(tab + 1);
				}
			}
		}
		return currentProgram.getExecutableSHA256();
	}
}
