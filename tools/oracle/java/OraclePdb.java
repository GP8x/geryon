// What Ghidra's PDB reader makes of .pdb files, as JSON lines like `geryon-cli pdb`'s, for
// tools/oracle/pdb-check.py: the header, the type and item records (each one's class and text),
// the symbol records of the symbol records stream and of each module (by stream and offset), what
// MsSymbolIterator walks, the global and public symbols' hash records and maps, and each module's
// line information (its C11Lines, its C13 sections with their toString and dump, and what each
// kind's filtered iterator finds).
//@category Oracle

import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.format.pdb2.pdbreader.AbstractPdb;
import ghidra.app.util.bin.format.pdb2.pdbreader.C11Lines;
import ghidra.app.util.bin.format.pdb2.pdbreader.C13Section;
import ghidra.app.util.bin.format.pdb2.pdbreader.C13SectionIterator;
import ghidra.app.util.bin.format.pdb2.pdbreader.FileChecksumsC13Section;
import ghidra.app.util.bin.format.pdb2.pdbreader.IlLinesC13Section;
import ghidra.app.util.bin.format.pdb2.pdbreader.InlineeLinesC13Section;
import ghidra.app.util.bin.format.pdb2.pdbreader.LinesC13Section;
import ghidra.app.util.bin.format.pdb2.pdbreader.Module;
import ghidra.app.util.bin.format.pdb2.pdbreader.ModuleInformation;
import ghidra.app.util.bin.format.pdb2.pdbreader.MsSymbolIterator;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbByteReader;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbDebugInfo;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbException;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbParser;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbReaderOptions;
import ghidra.app.util.bin.format.pdb2.pdbreader.RecordCategory;
import ghidra.app.util.bin.format.pdb2.pdbreader.PublicSymbolInformation;
import ghidra.app.util.bin.format.pdb2.pdbreader.RecordNumber;
import ghidra.app.util.bin.format.pdb2.pdbreader.SymbolRecords;
import ghidra.app.util.bin.format.pdb2.pdbreader.TypeProgramInterface;
import ghidra.app.util.bin.format.pdb2.pdbreader.symbol.AbstractMsSymbol;
import ghidra.app.util.bin.format.pdb2.pdbreader.type.AbstractMsType;
import ghidra.util.task.TaskMonitor;

public class OraclePdb extends GhidraScript {
	private Gson gson = new GsonBuilder().disableHtmlEscaping().create();

	@Override
	public void run() throws Exception {
		String list = null;
		String out = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("pdbs=")) {
				list = arg.substring(5);
			}
			else if (arg.startsWith("out=")) {
				out = arg.substring(4);
			}
		}
		// One output file for each input, by its line number.
		List<String> files = Files.readAllLines(Path.of(list), StandardCharsets.UTF_8);
		for (int i = 0; i < files.size(); i++) {
			try (PrintWriter writer = new PrintWriter(Path.of(out, i + ".jsonl").toFile(), StandardCharsets.UTF_8)) {
				dump(files.get(i), writer);
			}
		}
	}

	private void line(PrintWriter writer, Map<String, Object> j) {
		writer.println(gson.toJson(j));
	}

	private void dump(String file, PrintWriter writer) {
		try (AbstractPdb pdb = PdbParser.parse(file, new PdbReaderOptions(), monitor)) {
			pdb.deserialize();
			Map<String, Object> h = new LinkedHashMap<>();
			h.put("t", "header");
			h.put("version", pdb.getVersionNumber());
			h.put("signature", pdb.getSignature());
			h.put("age", pdb.getAge());
			if (pdb.getGuid() != null) {
				h.put("guid", pdb.getGuid().toString());
			}
			line(writer, h);
			types(pdb, pdb.getTypeProgramInterface(), RecordCategory.TYPE, writer);
			types(pdb, pdb.getItemProgramInterface(), RecordCategory.ITEM, writer);
			symbols(pdb, writer);
		}
		catch (PdbException e) {
			Map<String, Object> j = new LinkedHashMap<>();
			j.put("t", "error");
			j.put("error", "PdbException: " + e.getMessage());
			line(writer, j);
		}
		catch (Exception e) {
			Map<String, Object> j = new LinkedHashMap<>();
			j.put("t", "error");
			j.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
			line(writer, j);
		}
	}

	private void types(AbstractPdb pdb, TypeProgramInterface tpi, RecordCategory category,
			PrintWriter writer) {
		if (tpi == null) {
			return;
		}
		Map<String, Object> h = new LinkedHashMap<>();
		h.put("t", category == RecordCategory.TYPE ? "tpi" : "ipi");
		h.put("min", tpi.getTypeIndexMin());
		h.put("max", tpi.getTypeIndexMaxExclusive());
		line(writer, h);
		for (int n = tpi.getTypeIndexMin(); n < tpi.getTypeIndexMaxExclusive(); n++) {
			RecordNumber number = RecordNumber.make(category, n);
			Map<String, Object> j = new LinkedHashMap<>();
			j.put("t", "type");
			j.put("n", number.toString());
			try {
				AbstractMsType record = pdb.getTypeRecord(number);
				j.put("class", record.getClass().getSimpleName());
				j.put("text", record.toString());
			}
			catch (RuntimeException e) {
				j.put("error", e.getClass().getSimpleName());
			}
			line(writer, j);
		}
	}

	/** A read that may throw anything. */
	private interface Read<T> {
		T get() throws Exception;
	}

	/** What a read let out, as geryon-cli writes it: a PdbException's message, else the class. */
	private static String errorText(Throwable e) {
		if (e instanceof InvocationTargetException && e.getCause() != null) {
			e = e.getCause();
		}
		if (e instanceof PdbException) {
			return "PdbException: " + e.getMessage();
		}
		return e.getClass().getSimpleName();
	}

	@SuppressWarnings("unchecked")
	private void symbols(AbstractPdb pdb, PrintWriter writer) throws Exception {
		PdbDebugInfo dbi = pdb.getDebugInfo();
		if (dbi == null) {
			return;
		}
		// The symbol records stream's records and each module's (getSymbolsByOffset and
		// getModuleSymbolsByOffset are protected).
		SymbolRecords records = dbi.getSymbolRecords();
		Method all = SymbolRecords.class.getDeclaredMethod("getSymbolsByOffset");
		all.setAccessible(true);
		Method byModule = SymbolRecords.class.getDeclaredMethod("getModuleSymbolsByOffset", int.class);
		byModule.setAccessible(true);
		symbolStream(dbi.getSymbolRecordsStreamNumber(),
			() -> (Map<Long, AbstractMsSymbol>) all.invoke(records), writer);
		List<ModuleInformation> infos = dbi.getModuleInformationList();
		for (int i = 0; i < infos.size(); i++) {
			final int module = i;
			symbolStream(infos.get(i).getStreamNumberDebugInformation(),
				() -> (Map<Long, AbstractMsSymbol>) byModule.invoke(records, module), writer);
		}
		// MsSymbolIterator over the symbol records stream (module 0) and each module (from 1).
		iterate(0, () -> dbi.getSymbolIterator(), writer);
		for (int m = 1; m <= dbi.getNumModules(); m++) {
			final int module = m;
			iterate(m, () -> dbi.getSymbolIterator(module), writer);
		}
		// The hash records' symbol offsets, in order, and the publics' maps.
		offsets("global", () -> dbi.getGlobalSymbolInformation().getModifiedHashRecordSymbolOffsets(),
			writer);
		PublicSymbolInformation psi = dbi.getPublicSymbolInformation();
		offsets("public", () -> psi.getModifiedHashRecordSymbolOffsets(), writer);
		offsets("address", () -> psi.getAddressMapSymbolOffsets(), writer);
		Map<String, Object> j = new LinkedHashMap<>();
		j.put("t", "psi");
		j.put("thunks", psi.getNumThunks());
		j.put("thunk_size", psi.getThunkSize());
		j.put("thunk_section", psi.getThunkTableSection());
		j.put("thunk_offset", psi.getThunkTableOffset());
		j.put("thunk_length", psi.getThunkTableLength());
		j.put("sections", psi.getNumSections());
		pairs(j, "thunk_map", () -> psi.getThunkTargetOffsetsByTableOffset());
		pairs(j, "section_map", () -> psi.getAbsoluteOffsetsBySectionNumber());
		line(writer, j);
		lines(dbi, writer);
	}

	/**
	 * Each module's line information (from 1): its C11Lines where it has some; each C13 section in
	 * order, walked by findAndParse (the iterator's hasNext would drop the PdbException that ends
	 * a walk) over the module's C13 reader, with the file checksums' offsets; and how many sections
	 * each kind's filtered iterator finds. The dumps and the reader are package-private.
	 */
	private void lines(PdbDebugInfo dbi, PrintWriter writer) throws Exception {
		Method c11Dump = C11Lines.class.getDeclaredMethod("dump", Writer.class, TaskMonitor.class);
		c11Dump.setAccessible(true);
		Method c13Dump = C13Section.class.getDeclaredMethod("dump", Writer.class, TaskMonitor.class);
		c13Dump.setAccessible(true);
		Method c13Reader = Module.class.getDeclaredMethod("getC13LinesReader");
		c13Reader.setAccessible(true);
		Field byOffset = FileChecksumsC13Section.class.getDeclaredField("fileChecksumsByOffset");
		byOffset.setAccessible(true);
		List<Class<? extends C13Section>> kinds = List.of(FileChecksumsC13Section.class,
			LinesC13Section.class, IlLinesC13Section.class, InlineeLinesC13Section.class);
		for (int m = 1; m <= dbi.getNumModules(); m++) {
			Module module = dbi.getModule(m);
			Map<String, Object> c11 = new LinkedHashMap<>();
			c11.put("t", "c11");
			c11.put("module", m);
			boolean any = false;
			try {
				C11Lines lines = module.getLineInformation();
				if (lines != null) {
					any = true;
					c11.put("class", lines.getClass().getSimpleName());
					c11.put("text", lines.toString());
					StringWriter dump = new StringWriter();
					c11Dump.invoke(lines, dump, monitor);
					c11.put("dump", dump.toString());
				}
			}
			catch (Exception e) {
				any = true;
				c11.put("error", errorText(e));
			}
			if (any) {
				line(writer, c11);
			}
			int count = 0;
			String error = null;
			try {
				PdbByteReader reader = (PdbByteReader) c13Reader.invoke(module);
				C13SectionIterator<C13Section> it =
					new C13SectionIterator<>(reader, C13Section.class, true, monitor);
				C13Section section;
				while ((section = it.findAndParse()) != null) {
					Map<String, Object> j = new LinkedHashMap<>();
					j.put("t", "c13");
					j.put("module", m);
					j.put("n", count++);
					j.put("class", section.getClass().getSimpleName());
					try {
						j.put("text", section.toString());
					}
					catch (RuntimeException e) {
						j.put("text_error", e.getClass().getSimpleName());
					}
					StringWriter dump = new StringWriter();
					c13Dump.invoke(section, dump, monitor);
					j.put("dump", dump.toString());
					if (section instanceof FileChecksumsC13Section) {
						Map<Integer, Object> offsets = new TreeMap<>();
						for (Map.Entry<?, ?> e : ((Map<?, ?>) byOffset.get(section)).entrySet()) {
							offsets.put((Integer) e.getKey(), e.getValue());
						}
						j.put("offsets", new ArrayList<>(offsets.keySet()));
					}
					line(writer, j);
				}
			}
			catch (Exception e) {
				error = errorText(e);
			}
			Map<String, Object> end = new LinkedHashMap<>();
			end.put("t", "c13_end");
			end.put("module", m);
			end.put("count", count);
			if (error != null) {
				end.put("error", error);
			}
			line(writer, end);
			for (Class<? extends C13Section> kind : kinds) {
				int found = 0;
				Map<String, Object> j = new LinkedHashMap<>();
				j.put("t", "c13_filter");
				j.put("module", m);
				j.put("class", kind.getSimpleName());
				try {
					C13SectionIterator<? extends C13Section> it =
						module.getC13SectionFilteredIterator(kind);
					for (; it.hasNext(); found++) {
						it.next();
					}
				}
				catch (Exception e) {
					j.put("error", errorText(e));
				}
				j.put("count", found);
				line(writer, j);
			}
		}
	}

	private void symbolStream(int stream, Read<Map<Long, AbstractMsSymbol>> read,
			PrintWriter writer) {
		Map<Long, AbstractMsSymbol> symbols;
		try {
			symbols = read.get();
		}
		catch (Exception e) {
			Map<String, Object> j = new LinkedHashMap<>();
			j.put("t", "symbol_error");
			j.put("stream", stream);
			j.put("error", errorText(e));
			line(writer, j);
			return;
		}
		for (Map.Entry<Long, AbstractMsSymbol> entry : symbols.entrySet()) {
			Map<String, Object> j = new LinkedHashMap<>();
			j.put("t", "symbol");
			j.put("stream", stream);
			j.put("offset", entry.getKey());
			try {
				j.put("class", entry.getValue().getClass().getSimpleName());
				j.put("text", entry.getValue().toString());
			}
			catch (RuntimeException e) {
				j.put("error", e.getClass().getSimpleName());
			}
			line(writer, j);
		}
	}

	private void iterate(int module, Read<MsSymbolIterator> make, PrintWriter writer) {
		Map<String, Object> j = new LinkedHashMap<>();
		j.put("t", "iter");
		j.put("module", module);
		List<Long> offsets = new ArrayList<>();
		List<String> classes = new ArrayList<>();
		String error = null;
		try {
			MsSymbolIterator it = make.get();
			while (it.hasNext()) {
				classes.add(it.next().getClass().getSimpleName());
				offsets.add(it.getCurrentOffset());
			}
		}
		catch (Exception e) {
			error = errorText(e);
		}
		j.put("offsets", offsets);
		j.put("classes", classes);
		if (error != null) {
			j.put("error", error);
		}
		line(writer, j);
	}

	private void offsets(String tag, Read<List<Long>> read, PrintWriter writer) {
		List<Long> values;
		try {
			values = read.get();
		}
		catch (Exception e) {
			Map<String, Object> j = new LinkedHashMap<>();
			j.put("t", tag + "_error");
			j.put("error", errorText(e));
			line(writer, j);
			return;
		}
		for (Long v : values) {
			Map<String, Object> j = new LinkedHashMap<>();
			j.put("t", tag);
			j.put("offset", v);
			line(writer, j);
		}
	}

	private void pairs(Map<String, Object> j, String key, Read<Map<Integer, Integer>> read) {
		try {
			List<List<Integer>> list = new ArrayList<>();
			for (Map.Entry<Integer, Integer> e : new TreeMap<>(read.get()).entrySet()) {
				list.add(List.of(e.getKey(), e.getValue()));
			}
			j.put(key, list);
		}
		catch (Exception e) {
			j.put(key + "_error", errorText(e));
		}
	}
}
