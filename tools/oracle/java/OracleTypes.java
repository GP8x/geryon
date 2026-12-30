// Geryon test oracle: a data type archive's types as Ghidra holds them, for
// tools/oracle/types/parity.py. Each archive named in `files` is opened read-only as
// FileDataTypeManager opens one, and written to <out>/<name>.jsonl:
//
//   {"t":"archive", "name", "language", "compiler"}       the program architecture, if it has one
//   {"t":"org", ...}                                      its DataOrganization
//   {"t":"category", "path"}                              every category, the root's "/" too
//   {"t":"type", "path", "kind", "len", "align", "source_archive", ...}   every type getAllDataTypes
//                                                         lists, with what its kind holds
//
// Records come in path order; parity.py compares them as JSON, keyed by path.
//
// With create=PATH, it first makes the archives that file names, a line each: "<path.gdt>" for
// createFileArchive(file), or "<path.gdt> <language id> <compiler spec id>" for one with that
// architecture; each is saved and closed as made, for the archive writer's checks.
//
// With apply=PATH, it then applies ChangeSets of type ops to archives, a line each: "<path.gdt>
// <changes.jsonl>". Each archive is opened for update, each item applied in a transaction of its
// own (rolled back if it throws), and the archive saved; <out>/<name>.applied.jsonl says, an item
// a line, {"i", "ok", "error"} (the exception's message). The type edit check's oracle.
//
// With parse=PATH, it parses C headers into new archives as the Parse C Source dialog's "Parse to
// File" does, a job a JSON line: {"name", "files", "includes", "options", "language", "compiler"}
// (parseJob). The C parser's oracle.
//
// With capture=PATH, it captures the program's functions into archives as the Data Types panel's
// Capture Function Data Types does, a "<path.gdt>" a line: each opened for update, given
// CaptureFunctionDataTypesCmd over the program's memory, and saved (capture-check.py).
//
// Run through analyzeHeadless as a -preScript of any import (it doesn't look at the program,
// save for capture=).
// Arguments: [create=PATH] [apply=PATH] [parse=PATH] [capture=PATH] files=PATH out=DIR
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.cmd.function.CaptureFunctionDataTypesCmd;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.app.plugin.core.compositeeditor.CompositeViewerDataTypeManager;
import ghidra.program.database.DataTypeArchiveDB;
import ghidra.program.database.data.DataTypeManagerDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.DataTypeArchive;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.data.DataTypeParser;
import ghidra.docking.settings.Settings;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.ProgramArchitecture;

public class OracleTypes extends GhidraScript {

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

	@Override
	public void run() throws Exception {
		String files = null;
		String out = null;
		String create = null;
		String apply = null;
		String projectNew = null;
		String projectFiles = null;
		String parse = null;
		String capture = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("create=")) {
				create = a.substring(7);
			}
			else if (a.startsWith("projectnew=")) {
				projectNew = a.substring(11);
			}
			else if (a.startsWith("projectfiles=")) {
				projectFiles = a.substring(13);
			}
			else if (a.startsWith("apply=")) {
				apply = a.substring(6);
			}
			else if (a.startsWith("parse=")) {
				parse = a.substring(6);
			}
			else if (a.startsWith("capture=")) {
				capture = a.substring(8);
			}
			else if (a.startsWith("files=")) {
				files = a.substring(6);
			}
			else if (a.startsWith("out=")) {
				out = a.substring(4);
			}
		}
		if (files == null || out == null) {
			throw new IllegalArgumentException("usage: OracleTypes.java files=<list> out=<dir>");
		}
		File dir = new File(out);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		if (create != null) {
			for (String line : Files.readAllLines(new File(create).toPath())) {
				String[] parts = line.trim().split("\\s+");
				if (parts[0].isEmpty()) {
					continue;
				}
				File gdt = new File(parts[0]);
				FileDataTypeManager made = parts.length >= 3
						? FileDataTypeManager.createFileArchive(gdt, new LanguageID(parts[1]),
							new CompilerSpecID(parts[2]))
						: FileDataTypeManager.createFileArchive(gdt);
				try {
					made.save();
				}
				finally {
					made.close();
				}
			}
		}
		if (projectNew != null) {
			// Project archives: "<name> [<language id> <compiler spec id>]" a line, made in
			// this project's root folder as the New Data Type Archive action makes them.
			DomainFolder root = state.getProject().getProjectData().getRootFolder();
			for (String line : Files.readAllLines(new File(projectNew).toPath())) {
				String[] parts = line.trim().split("\\s+");
				if (parts[0].isEmpty()) {
					continue;
				}
				DataTypeArchiveDB archive = new DataTypeArchiveDB(root, parts[0], this);
				try {
					if (parts.length >= 3) {
						Language language = DefaultLanguageService.getLanguageService()
								.getLanguage(new LanguageID(parts[1]));
						// Within a transaction of its own: headless, the events its own transaction
						// flushes on ending would be flushed while it holds its lock.
						int tx = archive.startTransaction("Set program architecture");
						try {
							archive.getDataTypeManager().setProgramArchitecture(language,
								new CompilerSpecID(parts[2]), StandAloneDataTypeManager.LanguageUpdateOption.CLEAR, monitor);
						}
						finally {
							archive.endTransaction(tx, true);
						}
						archive.save("Set program architecture", monitor);
					}
				}
				finally {
					archive.release(this);
				}
			}
		}
		if (projectFiles != null) {
			// Project archives dumped, "<project path> <out name>" a line.
			for (String line : Files.readAllLines(new File(projectFiles).toPath())) {
				String[] parts = line.trim().split("\\s+");
				if (parts.length < 2) {
					continue;
				}
				DomainFile df = state.getProject().getProjectData().getFile(parts[0]);
				if (df == null) {
					throw new IllegalArgumentException("no project file " + parts[0]);
				}
				DataTypeArchive archive = (DataTypeArchive) df.getDomainObject(this, false, false, monitor);
				try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, parts[1] + ".jsonl")),
					StandardCharsets.UTF_8)) {
					dump(archive.getDataTypeManager(), w);
				}
				finally {
					archive.release(this);
				}
			}
		}
		if (apply != null) {
			for (String line : Files.readAllLines(new File(apply).toPath())) {
				String[] parts = line.trim().split("\\s+");
				if (parts.length < 2) {
					continue;
				}
				File gdt = new File(parts[0]);
				String name = gdt.getName().replaceFirst("\\.gdt$", "");
				try (Writer w = new OutputStreamWriter(
					new FileOutputStream(new File(dir, name + ".applied.jsonl")), StandardCharsets.UTF_8)) {
					applyAll(gdt, new File(parts[1]), w);
				}
			}
		}
		if (parse != null) {
			for (String line : Files.readAllLines(new File(parse).toPath())) {
				if (!line.isBlank()) {
					parseJob(JsonParser.parseString(line).getAsJsonObject(), dir);
				}
			}
		}
		if (capture != null) {
			for (String line : Files.readAllLines(new File(capture).toPath())) {
				if (line.isBlank()) {
					continue;
				}
				FileDataTypeManager dtm = FileDataTypeManager.openFileArchive(new File(line.trim()), true);
				try {
					CaptureFunctionDataTypesCmd cmd =
						new CaptureFunctionDataTypesCmd(dtm, currentProgram.getMemory(), c -> {
							// Nothing to say
						});
					if (!cmd.applyTo(currentProgram, monitor)) {
						throw new IllegalStateException("capture failed: " + cmd.getStatusMsg());
					}
					dtm.save();
				}
				finally {
					dtm.close();
				}
			}
		}
		for (String path : Files.readAllLines(new File(files).toPath())) {
			if (path.isBlank()) {
				continue;
			}
			File gdt = new File(path);
			String name = gdt.getName().replaceFirst("\\.gdt$", "");
			try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, name + ".jsonl")),
				StandardCharsets.UTF_8)) {
				FileDataTypeManager dtm = FileDataTypeManager.openFileArchive(gdt, false);
				try {
					dump(dtm, w);
				}
				finally {
					dtm.close();
				}
			}
		}
	}

	// --- apply: ChangeSet type ops through Ghidra's own API ---------------------------------------

	/**
	 * An archive opened for update with its root category's types loaded, as the Data Types tree
	 * loads them: a built-in is known by its id (getID) only once it's been loaded, and
	 * blockDataTypeRemoval needs that of the integer a bit-field keeps, so what's stored decides
	 * and not what this session happens to have read.
	 */
	private static FileDataTypeManager openForUpdate(File gdt) throws Exception {
		FileDataTypeManager dtm = FileDataTypeManager.openFileArchive(gdt, true);
		dtm.getRootCategory().getDataTypes();
		return dtm;
	}

	private void applyAll(File gdt, File changes, Writer w) throws Exception {
		FileDataTypeManager dtm = openForUpdate(gdt);
		try {
			int i = 0;
			for (String line : Files.readAllLines(changes.toPath())) {
				if (line.isBlank()) {
					continue;
				}
				JsonObject item = JsonParser.parseString(line).getAsJsonObject();
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("i", i++);
				int tx = dtm.startTransaction(item.get("op").getAsString());
				boolean ok = false;
				try {
					applyOne(dtm, item);
					ok = true;
					r.put("ok", true);
				}
				catch (Exception e) {
					r.put("ok", false);
					r.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
				}
				finally {
					dtm.endTransaction(tx, ok);
				}
				emit(w, r);
				// Each item's change times a millisecond apart at least, as geryon-cli spaces them
				// (sync states compare them).
				Thread.sleep(2);
				if (!ok) {
					// What a failed edit leaves in memory outlives its rollback: replaceDataType marks
					// the type it replaces as being deleted (deleteStarted), and if the replace then
					// fails, that type's DB object ignores replacements of its members for the rest of
					// the session. Only what's stored carries over, as after a reopen.
					dtm.save();
					dtm.close();
					dtm = openForUpdate(gdt);
				}
			}
			dtm.save();
		}
		finally {
			dtm.close();
		}
	}

	private static String str(JsonObject o, String key) {
		JsonElement e = o.get(key);
		return e == null || e.isJsonNull() ? null : e.getAsString();
	}

	private static int num(JsonObject o, String key, int otherwise) {
		JsonElement e = o.get(key);
		return e == null || e.isJsonNull() ? otherwise : e.getAsInt();
	}

	/**
	 * A type as written, as Geryon's parse_type reads it: a path or a name (in the archive or
	 * built in), then pointers and array dimensions, made here as DataTypeParser makes them.
	 */
	/** Where a type editor's copy finds what it hasn't (type_edit): its original's manager. */
	private static DataTypeManager fallback;

	/** The types a type refers to: members (a bit-field's base), what a pointer, array or
	 * typedef names, a function definition's return and arguments; by value, only what's laid out. */
	private static List<DataType> referred(DataType dt, boolean byValue) {
		List<DataType> out = new ArrayList<>();
		java.util.function.Consumer<DataType> add = t -> {
			if (t == null || t == DataType.DEFAULT) {
				return;
			}
			if (t instanceof BitFieldDataType bf) {
				DataType base = bf.getBaseDataType();
				if (base != null && base != DataType.DEFAULT) {
					out.add(base);
				}
				return;
			}
			out.add(t);
		};
		if (dt instanceof Composite c) {
			for (DataTypeComponent dtc : c.getDefinedComponents()) {
				add.accept(dtc.getDataType());
			}
		}
		else if (dt instanceof Pointer p) {
			if (!byValue) {
				add.accept(p.getDataType());
			}
		}
		else if (dt instanceof Array a) {
			add.accept(a.getDataType());
		}
		else if (dt instanceof TypeDef t) {
			add.accept(t.getDataType());
		}
		else if (dt instanceof FunctionDefinition f && !byValue) {
			add.accept(f.getReturnType());
			for (ParameterDefinition p : f.getArguments()) {
				add.accept(p.getDataType());
			}
		}
		return out;
	}

	/** A structure's or union's layout, as Geryon compares a nested one with its original. */
	private static String layoutPrint(Composite c) {
		CompositeInternal ci = (CompositeInternal) c;
		boolean union = c instanceof Union;
		StringBuilder b = new StringBuilder();
		b.append(union ? 1 : 0).append('|').append(c.isZeroLength() ? 0 : c.getLength()).append('|')
				.append(ci.getStoredPackingValue()).append('|').append(ci.getStoredMinimumAlignment())
				.append('|').append(c.getNumComponents());
		for (DataTypeComponent dtc : c.getDefinedComponents()) {
			b.append('\n').append(dtc.getOrdinal()).append(':').append(union ? 0 : dtc.getOffset())
					.append(':').append(dtc.getLength()).append(':');
			DataType dt = dtc.getDataType();
			if (dt instanceof BitFieldDataType bf) {
				DataType base = bf.getBaseDataType();
				b.append("bits:").append(base == null ? "undefined" : base.getPathName()).append(':')
						.append(bf.getBitSize()).append(':').append(bf.getBitOffset());
			}
			else {
				b.append(dt == DataType.DEFAULT ? "undefined" : dt.getPathName());
			}
			b.append(':').append(dtc.getFieldName() == null ? "\u0001" : dtc.getFieldName());
			b.append(':').append(dtc.getComment() == null ? "\u0001" : dtc.getComment());
		}
		return b.toString();
	}

	/** The original a type of the copy came from while it's still that one: the original's
	 * type at its path, of its kind and identity. (The view's own IDMap knows only what it resolved
	 * as the original's objects; a type typed or dropped is cloned in first, and Geryon's copy
	 * knows those too.) */
	private static DataType originalOf(CompositeViewerDataTypeManager<?> view, Composite viewComposite,
			Composite original, DataType dt) {
		if (dt == viewComposite) {
			return original;
		}
		if (dt.getDataTypeManager() != view) {
			return null;
		}
		DataType o = view.getOriginalDataTypeManager().getDataType(dt.getDataTypePath());
		if (o == null || o.getClass() != dt.getClass() || o.getUniversalID() == null ||
			!o.getUniversalID().equals(dt.getUniversalID())) {
			return null;
		}
		return o;
	}

	/** Geryon's TypeView.changed_nested: each the copy's and the original's, innermost first. */
	private static List<Composite[]> changedNested(CompositeViewerDataTypeManager<?> view, Composite viewComposite) {
		Map<Long, DataType> reached = new LinkedHashMap<>();
		java.util.ArrayDeque<DataType> todo = new java.util.ArrayDeque<>();
		todo.push(viewComposite);
		while (!todo.isEmpty()) {
			DataType dt = todo.pop();
			long id = view.getID(dt);
			if (reached.containsKey(id)) {
				continue;
			}
			reached.put(id, dt);
			for (DataType next : referred(dt, false)) {
				todo.push(next);
			}
		}
		Map<Long, Composite> changed = new java.util.TreeMap<>();
		Map<Long, Composite> mine = new LinkedHashMap<>();
		for (Map.Entry<Long, DataType> e : reached.entrySet()) {
			DataType dt = e.getValue();
			if (dt == viewComposite || !(dt instanceof Composite c)) {
				continue;
			}
			DataType o = originalOf(view, viewComposite, null, dt);
			if (!(o instanceof Composite oc)) {
				continue;
			}
			if (!layoutPrint(c).equals(layoutPrint(oc))) {
				changed.put(e.getKey(), oc);
				mine.put(e.getKey(), c);
			}
		}
		List<Composite[]> out = new ArrayList<>();
		if (changed.isEmpty()) {
			return out;
		}
		Set<Long> visited = new HashSet<>();
		java.util.function.Consumer<DataType>[] visit = new java.util.function.Consumer[1];
		visit[0] = dt -> {
			long id = view.getID(dt);
			if (!visited.add(id)) {
				return;
			}
			for (DataType inner : referred(dt, true)) {
				visit[0].accept(inner);
			}
			if (changed.containsKey(id)) {
				out.add(new Composite[] { mine.get(id), changed.get(id) });
			}
		};
		visit[0].accept(viewComposite);
		for (Long id : changed.keySet()) {
			if (!visited.contains(id)) {
				visit[0].accept(mine.get(id));
			}
		}
		return out;
	}

	private static DataType parse(DataTypeManager dtm, String text) throws Exception {
		String t = text.trim();
		int end = t.length();
		while (end > 0 && (t.charAt(end - 1) == '*' || t.charAt(end - 1) == ']' || t.charAt(end - 1) == ' ')) {
			if (t.charAt(end - 1) == ']') {
				end = t.lastIndexOf('[', end - 1);
				if (end < 0) {
					throw new IllegalArgumentException("no data type called " + text);
				}
			}
			else {
				end--;
			}
		}
		String base = t.substring(0, end).trim();
		DataType dt = base.startsWith("/") ? dtm.getDataType(base)
				: new DataTypeParser(dtm, dtm, null, DataTypeParser.AllowedDataTypes.ALL).parse(base);
		if (dt == null && fallback != null && fallback != dtm && base.startsWith("/")) {
			// A type editor's copy: a type it hasn't is its original manager's, cloned into it as
			// the editors clone what's typed or dropped (setComponentDataType's clone(viewDTM)).
			DataType o = fallback.getDataType(base);
			if (o != null) {
				dt = dtm.resolve(o.clone(dtm), null);
			}
		}
		if (dt == null) {
			throw new IllegalArgumentException("no data type called " + text);
		}
		String rest = t.substring(end);
		if (rest.isBlank()) {
			return dt;
		}
		// The decorations as DataTypeParser applies them (a group of dimensions reversed), on the
		// base found above.
		return new DataTypeParser(dtm, dtm, null, DataTypeParser.AllowedDataTypes.ALL)
				.parse(dt.getName() + rest, dt);
	}

	private static CategoryPath categoryOf(String path) {
		int slash = path.lastIndexOf('/');
		return slash <= 0 ? CategoryPath.ROOT : new CategoryPath(path.substring(0, slash));
	}

	private static String nameOf(String path) {
		return path.substring(path.lastIndexOf('/') + 1);
	}

	/** What a type_define item makes, before it's resolved (Geryon's Resolver::of). */
	private static DataType defined(DataTypeManager dtm, JsonObject item) throws Exception {
		String kind = str(item, "kind");
		String path = str(item, "path");
		CategoryPath cat = categoryOf(path);
		String name = nameOf(path);
		String description = str(item, "description");
		switch (kind) {
			case "enum": {
				EnumDataType e = new EnumDataType(cat, name, num(item, "length", 0), dtm);
				if (item.has("values")) {
					for (JsonElement v : item.getAsJsonArray("values")) {
						JsonObject o = v.getAsJsonObject();
						String comment = str(o, "comment");
						e.add(str(o, "name"), o.get("value").getAsLong(), comment);
					}
				}
				if (description != null) {
					e.setDescription(description);
				}
				return e;
			}
			case "typedef":
				return new TypedefDataType(cat, name,
					item.has("type") ? parse(dtm, str(item, "type")) : DataType.DEFAULT, dtm);
			case "function": {
				FunctionDefinitionDataType f = new FunctionDefinitionDataType(cat, name, dtm);
				if (description != null) {
					f.setComment(description);
				}
				return f;
			}
			default:
				break;
		}
		boolean union = kind.equals("union");
		int packing = num(item, "packing", -1);
		Composite c = union ? new UnionDataType(cat, name, dtm)
				: new StructureDataType(cat, name, num(item, "length", 0), dtm);
		if (description != null) {
			c.setDescription(description);
		}
		if (packing >= 0) {
			c.setPackingEnabled(true);
			if (packing > 0) {
				c.setExplicitPackingValue(packing);
			}
		}
		if (item.has("members")) {
			for (JsonElement v : item.getAsJsonArray("members")) {
				JsonObject m = v.getAsJsonObject();
				DataType dt = parse(dtm, str(m, "type"));
				String field = str(m, "name");
				String comment = str(m, "comment");
				if (m.has("bits")) {
					c.addBitField(dt, m.get("bits").getAsInt(), field, comment);
					continue;
				}
				if (!union && m.has("offset")) {
					if (packing >= 0) {
						throw new IllegalArgumentException(
							"a packed structure's components have no offsets");
					}
					int end = c.isNotYetDefined() ? 0 : c.getLength();
					int offset = m.get("offset").getAsInt();
					if (offset < end) {
						throw new IllegalArgumentException(
							"a component of " + name + " overlaps the one before it");
					}
					if (offset > end) {
						((Structure) c).growStructure(offset - end);
					}
				}
				c.add(dt, num(m, "length", -1), field, comment);
			}
		}
		return c;
	}

	private static DataType stored(DataTypeManager dtm, JsonObject item, String key) throws Exception {
		DataType dt = parse(dtm, str(item, key));
		if (dt.getDataTypeManager() != dtm) {
			throw new IllegalArgumentException("no stored data type " + str(item, key));
		}
		return dt;
	}

	private void applyOne(DataTypeManager dtm, JsonObject item) throws Exception {
		String op = str(item, "op");
		switch (op) {
			case "type_define":
				dtm.resolve(defined(dtm, item), null);
				return;
			case "type_resolve":
				dtm.resolve(parse(dtm, str(item, "type")), null);
				return;
			case "type_member_replace":
				if (item.has("ordinal")) {
					((Structure) stored(dtm, item, "type")).replace(item.get("ordinal").getAsInt(),
						parse(dtm, str(item, "member")), num(item, "length", -1), str(item, "name"),
						str(item, "comment"));
					return;
				}
				((Structure) stored(dtm, item, "type")).replaceAtOffset(item.get("offset").getAsInt(),
					parse(dtm, str(item, "member")), num(item, "length", -1), str(item, "name"),
					str(item, "comment"));
				return;
			case "type_member_edit": {
				// DataTypeComponent.setFieldName, then setComment: a key left out stays.
				DataTypeComponent dtc = ((Composite) stored(dtm, item, "type"))
						.getComponent(item.get("ordinal").getAsInt());
				if (item.has("name")) {
					dtc = dtc.setFieldName(item.get("name").isJsonNull() ? null : str(item, "name"));
				}
				if (item.has("comment")) {
					dtc.setComment(item.get("comment").isJsonNull() ? null : str(item, "comment"));
				}
				return;
			}
			case "type_member_fit":
				stored(dtm, item, "type").dataTypeSizeChanged(parse(dtm, str(item, "member")));
				return;
			case "type_member_add":
				((Composite) stored(dtm, item, "type")).add(parse(dtm, str(item, "member")),
					num(item, "length", -1), str(item, "name"), str(item, "comment"));
				return;
			default:
				applyMore(dtm, item, op);
		}
	}

	/**
	 * removeCategory takes the categories below one first in its subcategory map's order, which
	 * comes of what the session has done with that map (when it was read, what was added since):
	 * here they go depth first by name, as Geryon takes them, each with its own types.
	 */
	private void removeBelow(Category category) {
		Category[] below = category.getCategories();
		Arrays.sort(below, Comparator.comparing(Category::getName));
		for (Category c : below) {
			removeBelow(c);
			category.removeCategory(c.getName(), monitor);
		}
	}

	/** The archives copies take types from (type_copy, category_copy), opened once. */
	private final Map<String, DataTypeManager> sources = new LinkedHashMap<>();

	private DataTypeManager source(String file) throws Exception {
		DataTypeManager open = sources.get(file);
		if (open == null) {
			open = FileDataTypeManager.openFileArchive(new File(file), false);
			sources.put(file, open);
		}
		return open;
	}

	private static DataTypeConflictHandler handlerOf(JsonObject item) {
		String named = str(item, "handler");
		if (named == null) {
			return DataTypeConflictHandler.DEFAULT_HANDLER;
		}
		switch (named) {
			case "replace":
				return DataTypeConflictHandler.REPLACE_HANDLER;
			case "keep":
				return DataTypeConflictHandler.KEEP_HANDLER;
			case "replace_empty":
				return DataTypeConflictHandler.REPLACE_EMPTY_STRUCTS_OR_RENAME_AND_ADD_HANDLER;
			default:
				return DataTypeConflictHandler.DEFAULT_HANDLER;
		}
	}

	/** DataTypeTreeCopyMoveTask.renameAsCopy: Copy_N_of_, the first N free in the category. */
	private static void renameAsCopy(Category to, DataType dt) throws Exception {
		java.util.regex.Matcher m = java.util.regex.Pattern.compile("Copy_(?:\\d+_)*of_(.*)").matcher(dt.getName());
		String base = m.matches() ? m.group(1) : dt.getName();
		String name = null;
		for (int i = 1; i < 100; i++) {
			name = String.format("Copy_%d_of_" + base, i);
			if (to.getDataType(name) == null) {
				break;
			}
		}
		dt.setName(name);
	}

	/**
	 * CategoryDB.copyCategory, its lists by name: what it takes them in comes of its maps' order,
	 * which the session decides (as removeBelow's does), and Geryon takes them by name.
	 */
	private void copyCategory(DataTypeManager dtm, Category into, Category category, DataTypeConflictHandler handler, boolean same)
			throws Exception {
		Category made = into.createCategory(category.getName());
		Category[] below = category.getCategories();
		Arrays.sort(below, Comparator.comparing(Category::getName));
		for (Category c : below) {
			copyCategory(dtm, made, c, handler, same);
		}
		DataType[] types = category.getDataTypes();
		Arrays.sort(types, Comparator.comparing(DataType::getName));
		for (DataType dt : types) {
			made.addDataType(same ? dt.copy(dtm) : dt.clone(dtm), handler);
		}
	}

	/** The remaining ops. */
	private void applyMore(DataTypeManager dtm, JsonObject item, String op) throws Exception {
		switch (op) {
			case "type_function_signature": {
				// DTMEditFunctionSignatureDialog.applyChanges on what FunctionSignatureParser parsed:
				// a FunctionDefinitionDataType of the name, its return, its arguments (each a
				// ParameterDefinitionImpl, no comment) and varargs; then the dialog's convention and
				// no-return.
				FunctionDefinitionDataType parsed = new FunctionDefinitionDataType(str(item, "name"), dtm);
				parsed.setReturnType(parse(dtm, str(item, "return")));
				List<ParameterDefinition> args = new ArrayList<>();
				if (item.has("params")) {
					for (JsonElement v : item.getAsJsonArray("params")) {
						JsonObject p = v.getAsJsonObject();
						args.add(new ParameterDefinitionImpl(str(p, "name"), parse(dtm, str(p, "type")), null));
					}
				}
				parsed.setArguments(args.toArray(new ParameterDefinition[0]));
				parsed.setVarArgs(item.has("varargs") && item.get("varargs").getAsBoolean());
				String cc = item.has("convention") ? str(item, "convention").trim() : "";
				if (cc.isEmpty() || cc.equals("unknown")) {
					cc = null;
				}
				boolean noReturn = item.has("noreturn") && item.get("noreturn").getAsBoolean();
				try {
					parsed.setCallingConvention(cc);
				}
				catch (ghidra.util.exception.InvalidInputException e) {
					throw new IllegalArgumentException("Unknown calling convention specified: " + cc);
				}
				parsed.setNoReturn(noReturn);
				if (!item.has("type")) {
					parsed.setSourceArchive(dtm.getLocalSourceArchive());
					parsed.setCategoryPath(new CategoryPath(item.has("category") ? str(item, "category") : "/"));
					dtm.addDataType(parsed, DataTypeConflictHandler.REPLACE_HANDLER);
					return;
				}
				FunctionDefinition fd = (FunctionDefinition) stored(dtm, item, "type");
				try {
					String newName = parsed.getName();
					if (!fd.getName().equals(newName)) {
						fd.setName(newName);
					}
					fd.setArguments(parsed.getArguments());
					if (!java.util.Objects.equals(cc, fd.getCallingConventionName())) {
						fd.setCallingConvention(cc);
					}
					fd.setReturnType(parsed.getReturnType());
					fd.setVarArgs(parsed.hasVarArgs());
					fd.setNoReturn(noReturn);
				}
				catch (ghidra.util.InvalidNameException | ghidra.util.exception.DuplicateNameException e) {
					// "Unexpected Exception", logged: the rest isn't applied.
				}
				return;
			}
			case "type_edit": {
				// A type editor's Apply: CompositeViewerDataTypeManager over the type (or a new
				// one), the edits made in it, then CompEditorModel.apply.
				Composite original;
				boolean fresh = item.has("new");
				if (fresh) {
					JsonObject n = item.getAsJsonObject("new");
					String path = str(n, "path");
					original = str(n, "kind").equals("union")
							? new UnionDataType(categoryOf(path), nameOf(path), dtm)
							: new StructureDataType(categoryOf(path), nameOf(path), 0, dtm);
				}
				else {
					original = (Composite) stored(dtm, item, "type");
				}
				CompositeViewerDataTypeManager<Composite> view =
					new CompositeViewerDataTypeManager<>(dtm.getName(), original, null, null);
				try {
					fallback = dtm;
					int tx = view.startTransaction("Edit");
					boolean ok = false;
					try {
						for (JsonElement e : item.getAsJsonArray("edits")) {
							applyOne(view, e.getAsJsonObject());
						}
						ok = true;
					}
					finally {
						view.endTransaction(tx, ok);
					}
					fallback = null;
					Composite viewComposite = view.getResolvedViewComposite();
					// The original's structures and unions the copy holds or points to that were
					// edited there, innermost first, each as its own editor's Apply would.
					for (Composite[] pair : changedNested(view, viewComposite)) {
						pair[1].replaceWith(pair[0]);
					}
					if (!fresh && dtm.contains(original)) {
						String editName = viewComposite.getName();
						if (!original.getName().equals(editName)) {
							original.setName(editName);
						}
						String description = viewComposite.getDescription();
						original.setDescription(description == null ? "" : description);
						original.replaceWith(viewComposite);
						// Geryon's header moves it too; Ghidra's doesn't.
						if (!original.getCategoryPath().equals(viewComposite.getCategoryPath())) {
							original.setCategoryPath(viewComposite.getCategoryPath());
						}
					}
					else {
						dtm.resolve(viewComposite, null);
					}
					// Ghidra 12.2's copy has a universal id of its own and says it's of the
					// original's kind, so what it made, applied to an archive, keeps the copy as its
					// source archive, one no one can open. Geryon keeps them the original's own, as
					// the copy was meant to work (resolveDataTypeWithSource's comment).
					SourceArchive phantom = dtm.getSourceArchive(view.getUniversalID());
					if (phantom != null && !view.getUniversalID().equals(dtm.getUniversalID())) {
						dtm.removeSourceArchive(phantom);
					}
				}
				finally {
					fallback = null;
					view.close();
				}
				return;
			}
			case "archive_architecture": {
				// The Data Types panel's Set Architecture and Clear Architecture. Its caches dropped
				// first: an ArrayDB keeps its element length as the old data organization measured it
				// until it's refreshed, and doCompositeFixup, which runs before invalidateCache, would
				// store that in the composites holding it. A session that had just opened the archive
				// measures afresh, as Geryon does.
				if (dtm instanceof DataTypeManagerDB db) {
					db.invalidateCache();
				}
				StandAloneDataTypeManager archive = (StandAloneDataTypeManager) dtm;
				if (!item.has("language")) {
					archive.clearProgramArchitecture(monitor);
					return;
				}
				Language language = DefaultLanguageService.getLanguageService()
						.getLanguage(new LanguageID(str(item, "language")));
				boolean clear = item.has("update") && str(item, "update").equals("clear");
				archive.setProgramArchitecture(language, new CompilerSpecID(str(item, "compiler")),
					clear ? StandAloneDataTypeManager.LanguageUpdateOption.CLEAR
							: StandAloneDataTypeManager.LanguageUpdateOption.TRANSLATE,
					monitor);
				return;
			}
			case "type_rename":
				stored(dtm, item, "type").setName(str(item, "name"));
				return;
			case "type_move": {
				DataType moved = stored(dtm, item, "type");
				if (item.get("handler") == null) {
					moved.setCategoryPath(new CategoryPath(str(item, "category")));
					return;
				}
				// The Data Types panel's move (DataTypeTreeCopyMoveTask.moveDataType).
				dtm.createCategory(new CategoryPath(str(item, "category"))).moveDataType(moved, handlerOf(item));
				return;
			}
			case "type_update": {
				// DataTypeSynchronizer.updateAssumingTransactionsOpen (Update, Revert).
				DataType ref = stored(dtm, item, "type");
				DataTypeManager src = source(str(item, "from"));
				DataType srcDt = ref.getUniversalID() == null ? null
						: src.getDataType(src.getLocalSourceArchive(), ref.getUniversalID());
				if (srcDt == null) {
					throw new IllegalArgumentException("Can't sync datatypes with missing source datatype.");
				}
				java.lang.reflect.Method update = ghidra.app.plugin.core.datamgr.DataTypeSynchronizer.class
						.getDeclaredMethod("updateAssumingTransactionsOpen", DataTypeManager.class, DataType.class);
				update.setAccessible(true);
				try {
					update.invoke(null, dtm, srcDt);
				}
				catch (java.lang.reflect.InvocationTargetException e) {
					throw e.getCause() instanceof Exception ex ? ex : e;
				}
				return;
			}
			case "type_sync_times": {
				DataType ref = stored(dtm, item, "type");
				DataTypeManager src = source(str(item, "from"));
				if (ref.getUniversalID() == null || src.getDataType(src.getLocalSourceArchive(), ref.getUniversalID()) == null) {
					throw new IllegalArgumentException("Can't sync datatypes with missing source datatype.");
				}
				new ghidra.app.plugin.core.datamgr.DataTypeSyncInfo(ref, src).syncTimes();
				return;
			}
			case "type_disassociate":
				dtm.disassociate(stored(dtm, item, "type"));
				return;
			case "type_associate": {
				// The archive's own SourceArchive (Associate With Archive), or with `commit` this
				// manager's record of it (commitAssumingTransactionsOpen).
				DataTypeManager src = source(str(item, "archive"));
				boolean commit = item.has("commit") && item.get("commit").getAsBoolean();
				SourceArchive as = commit ? dtm.getSourceArchive(src.getUniversalID()) : src.getLocalSourceArchive();
				if (as == null) {
					throw new IllegalArgumentException("no source archive " + src.getName());
				}
				dtm.associateDataTypeWithArchive(stored(dtm, item, "type"), as);
				return;
			}
			case "type_sync_mark": {
				DataType ref = stored(dtm, item, "type");
				ref.setLastChangeTimeInSourceArchive(ref.getLastChangeTime());
				return;
			}
			case "archive_mark_synchronized": {
				DataTypeManager src = source(str(item, "from"));
				SourceArchive sa = dtm.getSourceArchive(src.getUniversalID());
				if (sa == null) {
					throw new IllegalArgumentException("no source archive " + src.getName());
				}
				sa.setDirtyFlag(false);
				sa.setLastSyncTime(((DataTypeManagerDB) src).getLastChangeTimeForMyManager());
				return;
			}
			case "archive_sync_clean":
			case "archive_refresh_sync": {
				// DataTypeSynchronizer.reSyncOutOfSyncInTimeOnlyDataTypes and reSyncDataTypes, with its
				// own DataTypeSyncInfo (its constructor wants the tool's archive handler).
				DataTypeManager src = source(str(item, "from"));
				SourceArchive sa = dtm.getSourceArchive(src.getUniversalID());
				if (sa == null) {
					throw new IllegalArgumentException("no source archive " + src.getName());
				}
				List<ghidra.app.plugin.core.datamgr.DataTypeSyncInfo> outOfSync = new ArrayList<>();
				for (DataType dt : dtm.getDataTypes(sa)) {
					var info = new ghidra.app.plugin.core.datamgr.DataTypeSyncInfo(dt, src);
					if (info.canCommit() || info.canUpdate()) {
						outOfSync.add(info);
					}
				}
				List<ghidra.app.plugin.core.datamgr.DataTypeSyncInfo> timesOnly = new ArrayList<>();
				for (var it = outOfSync.iterator(); it.hasNext();) {
					var info = it.next();
					if (!info.hasChange()) {
						timesOnly.add(info);
						it.remove();
					}
				}
				for (var info : timesOnly) {
					info.syncTimes();
				}
				if (outOfSync.isEmpty()) {
					sa.setDirtyFlag(false);
					sa.setLastSyncTime(((DataTypeManagerDB) src).getLastChangeTimeForMyManager());
				}
				if (op.equals("archive_refresh_sync")) {
					// fixSyncForDifferingDataTypes.
					boolean fixed = false;
					for (DataType dt : dtm.getDataTypes(sa)) {
						var info = new ghidra.app.plugin.core.datamgr.DataTypeSyncInfo(dt, src);
						if (info.getSyncState() == ghidra.app.plugin.core.datamgr.DataTypeSyncState.IN_SYNC &&
							info.hasChange()) {
							dt.setLastChangeTimeInSourceArchive(0);
							fixed = true;
						}
					}
					if (fixed) {
						sa.setDirtyFlag(true);
						sa.setLastSyncTime(0);
					}
				}
				return;
			}
			case "archive_remove_source": {
				SourceArchive sa = null;
				String from = str(item, "from");
				if (from != null) {
					sa = dtm.getSourceArchive(source(from).getUniversalID());
				}
				else {
					sa = dtm.getSourceArchive(
						new ghidra.util.UniversalID(Long.parseUnsignedLong(str(item, "archive_id"), 16)));
				}
				if (sa == null) {
					throw new IllegalArgumentException("no such source archive");
				}
				dtm.removeSourceArchive(sa);
				return;
			}
			case "archive_source_name": {
				DataTypeManager src = source(str(item, "from"));
				SourceArchive sa = dtm.getSourceArchive(src.getUniversalID());
				if (sa == null) {
					throw new IllegalArgumentException("no source archive " + src.getName());
				}
				sa.setName(src.getName());
				return;
			}
			case "type_copy": {
				// DataTypeTreeCopyMoveTask.copyDataType.
				DataTypeConflictHandler handler = handlerOf(item);
				Category to = dtm.createCategory(new CategoryPath(str(item, "category")));
				String from = str(item, "from");
				if (from != null) {
					DataType dt = source(from).getDataType(str(item, "type"));
					if (dt == null) {
						throw new IllegalArgumentException("no type " + str(item, "type") + " in " + from);
					}
					if (to.isRoot()) {
						to = dtm.createCategory(dt.getCategoryPath());
					}
					to.addDataType(dt, handler);
					return;
				}
				DataType copy = stored(dtm, item, "type").copy(dtm);
				if (copy.getCategoryPath().equals(to.getCategoryPath())) {
					renameAsCopy(to, copy);
				}
				to.addDataType(copy, handler);
				return;
			}
			case "category_copy": {
				// DataTypeTreeCopyMoveTask.copyCategory, then Category.copyCategory.
				CategoryPath path = new CategoryPath(str(item, "path"));
				CategoryPath toPath = new CategoryPath(str(item, "to"));
				String from = str(item, "from");
				DataTypeManager src = from == null ? dtm : source(from);
				if (path.isRoot()) {
					throw new IllegalArgumentException("the root category isn't copied");
				}
				if (from == null && toPath.isAncestorOrSelf(path)) {
					throw new IllegalArgumentException("Cannot copy a parent node onto a child node");
				}
				Category category = src.getCategory(path);
				if (category == null) {
					throw new IllegalArgumentException("no category " + path);
				}
				copyCategory(dtm, dtm.createCategory(toPath), category, handlerOf(item), from == null);
				return;
			}
			case "type_description":
				stored(dtm, item, "type").setDescription(str(item, "description"));
				return;
			case "category_create":
				dtm.createCategory(new CategoryPath(str(item, "path")));
				return;
			case "type_replace": {
				JsonElement update = item.get("update_category");
				dtm.replaceDataType(parse(dtm, str(item, "type")), parse(dtm, str(item, "with")),
					update != null && update.getAsBoolean());
				return;
			}
			case "type_delete":
				dtm.remove(parse(dtm, str(item, "type")));
				return;
			case "type_member_insert":
				if (item.has("offset")) {
					((Structure) stored(dtm, item, "type")).insertAtOffset(item.get("offset").getAsInt(),
						parse(dtm, str(item, "member")), num(item, "length", -1), str(item, "name"),
						str(item, "comment"));
					return;
				}
				((Composite) stored(dtm, item, "type")).insert(item.get("ordinal").getAsInt(),
					parse(dtm, str(item, "member")), num(item, "length", -1), str(item, "name"),
					str(item, "comment"));
				return;
			case "type_member_delete": {
				Set<Integer> ordinals = new HashSet<>();
				for (JsonElement o : item.getAsJsonArray("ordinals")) {
					ordinals.add(o.getAsInt());
				}
				((Composite) stored(dtm, item, "type")).delete(ordinals);
				return;
			}
			case "type_member_clear":
				((Structure) stored(dtm, item, "type")).clearComponent(item.get("ordinal").getAsInt());
				return;
			case "type_bitfield_insert": {
				Composite c = (Composite) stored(dtm, item, "type");
				DataType base = parse(dtm, str(item, "base"));
				int bits = item.get("bits").getAsInt();
				if (item.has("offset")) {
					// Geryon refuses this on a packed structure, which it would leave inconsistent:
					// passed on, as the oracle passes Geryon's refusals on.
					if (c.isPackingEnabled() && c instanceof Structure) {
						throw new IllegalArgumentException("a packed structure takes a bit-field by ordinal");
					}
					((Structure) c).insertBitFieldAt(item.get("offset").getAsInt(), num(item, "byte_width", 0),
						num(item, "bit_offset", 0), base, bits, str(item, "name"), str(item, "comment"));
				}
				else if (!item.has("ordinal")) {
					c.addBitField(base, bits, str(item, "name"), str(item, "comment"));
				}
				else if (c instanceof Union u) {
					u.insertBitField(item.get("ordinal").getAsInt(), base, bits, str(item, "name"),
						str(item, "comment"));
				}
				else {
					((Structure) c).insertBitField(item.get("ordinal").getAsInt(), num(item, "byte_width", 0),
						num(item, "bit_offset", 0), base, bits, str(item, "name"), str(item, "comment"));
				}
				return;
			}
			case "type_packing": {
				Composite c = (Composite) stored(dtm, item, "type");
				JsonElement p = item.get("packing");
				String word = p.getAsJsonPrimitive().isString() ? p.getAsString() : null;
				if ("disabled".equals(word)) {
					c.setPackingEnabled(false);
				}
				else if ("default".equals(word)) {
					c.setToDefaultPacking();
				}
				else {
					c.setExplicitPackingValue(p.getAsInt());
				}
				return;
			}
			case "type_alignment": {
				Composite c = (Composite) stored(dtm, item, "type");
				JsonElement a = item.get("alignment");
				String word = a.getAsJsonPrimitive().isString() ? a.getAsString() : null;
				if ("machine".equals(word)) {
					c.setToMachineAligned();
				}
				else if ("default".equals(word)) {
					c.setToDefaultAligned();
				}
				else {
					c.setExplicitMinimumAlignment(a.getAsInt());
				}
				return;
			}
			case "type_enum_add":
				((Enum) stored(dtm, item, "type")).add(str(item, "name"), item.get("value").getAsLong(),
					str(item, "comment"));
				return;
			case "type_enum_remove":
				((Enum) stored(dtm, item, "type")).remove(str(item, "name"));
				return;
			case "type_setting": {
				DataType dt = stored(dtm, item, "type");
				Settings settings = item.has("ordinal")
						? ((Composite) dt).getComponent(item.get("ordinal").getAsInt()).getDefaultSettings()
						: dt.getDefaultSettings();
				String name = str(item, "name");
				JsonElement v = item.get("value");
				if (v == null || v.isJsonNull()) {
					settings.clearSetting(name);
				}
				else if (v.getAsJsonPrimitive().isString()) {
					settings.setString(name, v.getAsString());
				}
				else {
					settings.setLong(name, v.getAsLong());
				}
				return;
			}
			case "type_replace_definition":
				stored(dtm, item, "type").replaceWith(defined(dtm, item.getAsJsonObject("define")));
				return;
			case "type_length":
				((Structure) stored(dtm, item, "type")).setLength(item.get("length").getAsInt());
				return;
			case "category_delete": {
				CategoryPath path = new CategoryPath(str(item, "path"));
				Category parent = dtm.getCategory(path.getParent());
				Category doomed = parent.getCategory(path.getName());
				if (doomed != null) {
					removeBelow(doomed);
				}
				parent.removeCategory(path.getName(), monitor);
				return;
			}
			case "category_rename":
				dtm.getCategory(new CategoryPath(str(item, "path"))).setName(str(item, "name"));
				return;
			case "category_move":
				dtm.getCategory(new CategoryPath(str(item, "to")))
						.moveCategory(dtm.getCategory(new CategoryPath(str(item, "path"))), monitor);
				return;
			default:
				throw new UnsupportedOperationException("no type op " + op);
		}
	}

	private void emit(Writer w, Map<String, Object> r) throws Exception {
		w.write(gson.toJson(r) + "\n");
	}

	private static Map<String, Object> rec(String t) {
		Map<String, Object> r = new LinkedHashMap<>();
		r.put("t", t);
		return r;
	}

	/**
	 * A parse as the Parse C Source dialog's "Parse to File" runs it (CParserTask): the archive made
	 * with the job's architecture, CParserUtils.parseHeaderFiles over it with no open archives
	 * (headless has none), saved if it holds a type and deleted if not. Writes <name>.gdt (and its
	 * _CParser.out beside it), <name>.jsonl (the saved archive's dump, if any) and
	 * <name>.messages.json.
	 */
	private void parseJob(JsonObject job, File dir) throws Exception {
		String name = job.get("name").getAsString();
		List<String> fileList = new ArrayList<>();
		job.getAsJsonArray("files").forEach(e -> fileList.add(e.getAsString()));
		List<String> includeList = new ArrayList<>();
		job.getAsJsonArray("includes").forEach(e -> includeList.add(e.getAsString()));
		String options = job.get("options").getAsString();
		String language = job.has("language") && !job.get("language").isJsonNull() ? job.get("language").getAsString() : null;
		String compiler = job.has("compiler") && !job.get("compiler").isJsonNull() ? job.get("compiler").getAsString() : null;
		File gdt = new File(dir, name + ".gdt");
		gdt.delete();
		new File(gdt.getPath() + "_CParser.out").delete();
		JsonObject result = new JsonObject();
		FileDataTypeManager dtMgr;
		try {
			dtMgr = FileDataTypeManager.createFileArchive(gdt, language, compiler);
		}
		catch (Exception e) {
			result.addProperty("ok", false);
			result.addProperty("error", e.getClass().getName() + ": " + e.getMessage());
			try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, name + ".messages.json")),
				StandardCharsets.UTF_8)) {
				w.write(gson.toJson(result));
			}
			return;
		}
		int count = 0;
		try {
			ghidra.app.util.cparser.C.CParserUtils.CParseResults results =
				ghidra.app.util.cparser.C.CParserUtils.parseHeaderFiles(null,
					fileList.toArray(new String[0]), includeList.toArray(new String[0]),
					parseOptions(options), dtMgr, monitor);
			result.addProperty("ok", results.successful());
			result.addProperty("cpp", results.cppParseMessages());
			result.addProperty("c", results.cParseMessages());
			count = dtMgr.getDataTypeCount(true);
			if (count != 0) {
				dtMgr.save();
			}
		}
		catch (Throwable t) {
			result.addProperty("ok", false);
			result.addProperty("error", t.getClass().getName() + ": " + t.getMessage());
		}
		finally {
			dtMgr.close();
			if (count == 0) {
				gdt.delete();
			}
		}
		result.addProperty("count", count);
		try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, name + ".messages.json")),
			StandardCharsets.UTF_8)) {
			w.write(gson.toJson(result));
		}
		if (gdt.isFile()) {
			try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, name + ".jsonl")),
				StandardCharsets.UTF_8)) {
				FileDataTypeManager saved = FileDataTypeManager.openFileArchive(gdt, false);
				try {
					dump(saved, w);
				}
				finally {
					saved.close();
				}
			}
		}
	}

	/** CParserPlugin.parseOptions (private there): the same splitting, quirks included. */
	private static String[] parseOptions(String options) {
		ArrayList<String> list = new ArrayList<>();
		java.util.StringTokenizer toker = new java.util.StringTokenizer(options, "\r\n");
		while (toker.hasMoreTokens()) {
			String val = toker.nextToken();
			val = val.trim();
			StringBuffer arg = new StringBuffer();
			boolean parseQuote = false;
			int index = 0;
			while (index < val.length()) {
				char ch = val.charAt(index++);
				switch (ch) {
					case '"':
						parseQuote = !parseQuote;
						break;
					case '-':
						if (!parseQuote) {
							String sarg = arg.toString().trim();
							if (sarg.length() > 0) {
								list.add(sarg);
							}
						}
					default:
						arg.append(ch);
				}
			}
			String sarg = arg.toString().trim();
			if (sarg.length() > 0) {
				list.add(sarg);
			}
		}
		return list.toArray(new String[list.size()]);
	}

	private void dump(DataTypeManager dtm, Writer w) throws Exception {
		Map<String, Object> a = rec("archive");
		a.put("name", dtm.getName());
		ProgramArchitecture arch = dtm.getProgramArchitecture();
		a.put("language", arch == null ? null : arch.getLanguage().getLanguageID().getIdAsString());
		a.put("compiler",
			arch == null ? null : arch.getCompilerSpec().getCompilerSpecID().getIdAsString());
		emit(w, a);

		DataOrganization org = dtm.getDataOrganization();
		Map<String, Object> o = rec("org");
		o.put("big_endian", org.isBigEndian());
		o.put("pointer_size", org.getPointerSize());
		o.put("pointer_shift", org.getPointerShift());
		o.put("signed_char", org.isSignedChar());
		o.put("char", org.getCharSize());
		o.put("wchar", org.getWideCharSize());
		o.put("short", org.getShortSize());
		o.put("int", org.getIntegerSize());
		o.put("long", org.getLongSize());
		o.put("long_long", org.getLongLongSize());
		o.put("float", org.getFloatSize());
		o.put("double", org.getDoubleSize());
		o.put("long_double", org.getLongDoubleSize());
		o.put("absolute_max_align", org.getAbsoluteMaxAlignment());
		o.put("machine_align", org.getMachineAlignment());
		o.put("default_align", org.getDefaultAlignment());
		o.put("pointer_align", org.getDefaultPointerAlignment());
		Map<String, Object> sizes = new LinkedHashMap<>();
		for (int size : org.getSizes()) {
			sizes.put(Integer.toString(size), org.getSizeAlignment(size));
		}
		o.put("size_align", sizes);
		BitFieldPacking bits = org.getBitFieldPacking();
		o.put("ms_bitfields", bits.useMSConvention());
		o.put("type_align_bitfields", bits.isTypeAlignmentEnabled());
		o.put("zero_length_boundary", bits.getZeroLengthBoundary());
		emit(w, o);

		List<String> categories = new ArrayList<>();
		collect(dtm.getRootCategory(), categories);
		categories.sort(Comparator.naturalOrder());
		for (String c : categories) {
			Map<String, Object> r = rec("category");
			r.put("path", c);
			emit(w, r);
		}

		List<DataType> types = new ArrayList<>();
		dtm.getAllDataTypes().forEachRemaining(types::add);
		types.sort(Comparator.comparing(DataType::getPathName));
		for (DataType dt : types) {
			if (monitor.isCancelled()) {
				break;
			}
			emit(w, type(dt));
		}
	}

	private static void collect(Category c, List<String> out) {
		out.add(c.getCategoryPathName());
		for (Category child : c.getCategories()) {
			collect(child, out);
		}
	}

	private static String kind(DataType dt) {
		if (dt instanceof Structure) {
			return "struct";
		}
		if (dt instanceof Union) {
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

	private static String path(DataType dt) {
		return dt == null ? null : dt.getPathName();
	}

	private static Map<String, Object> type(DataType dt) {
		Map<String, Object> r = rec("type");
		r.put("path", dt.getPathName());
		r.put("kind", kind(dt));
		r.put("len", dt.getLength());
		r.put("align", dt.getAlignment());
		SourceArchive src = dt.getSourceArchive();
		r.put("source_archive", src == null ? null : src.getName());
		// Taken from another archive: whether it's in sync with it by its times.
		DataTypeManager owner = dt.getDataTypeManager();
		if (src != null && owner != null && src.getArchiveType() != ArchiveType.BUILT_IN &&
			!src.getSourceArchiveID().equals(owner.getUniversalID())) {
			r.put("synced", dt.getLastChangeTime() == dt.getLastChangeTimeInSourceArchive());
		}
		if (dt instanceof Composite c) {
			r.put("description", c.getDescription());
			r.put("packing", c.getPackingType().name());
			r.put("pack", c.hasExplicitPackingValue() ? c.getExplicitPackingValue() : null);
			r.put("min_align", c.getAlignmentType().name());
			r.put("min_align_value",
				c.hasExplicitMinimumAlignment() ? c.getExplicitMinimumAlignment() : null);
			List<Map<String, Object>> comps = new ArrayList<>();
			for (DataTypeComponent comp : c.getDefinedComponents()) {
				Map<String, Object> cm = new LinkedHashMap<>();
				cm.put("ordinal", comp.getOrdinal());
				cm.put("offset", comp.getOffset());
				cm.put("len", comp.getLength());
				cm.put("name", comp.getFieldName());
				cm.put("type", path(comp.getDataType()));
				if (comp.isBitFieldComponent() && comp.getDataType() instanceof BitFieldDataType bf) {
					cm.put("bit_offset", bf.getBitOffset());
					cm.put("bit_size", bf.getBitSize());
					cm.put("bit_declared", bf.getDeclaredBitSize());
					cm.put("bit_base", path(bf.getBaseDataType()));
				}
				cm.put("comment", comp.getComment());
				comps.add(cm);
			}
			r.put("components", comps);
		}
		else if (dt instanceof Enum e) {
			r.put("description", e.getDescription());
			List<String> names = new ArrayList<>(Arrays.asList(e.getNames()));
			names.sort(Comparator.naturalOrder());
			Map<String, Object> values = new LinkedHashMap<>();
			Map<String, Object> comments = new LinkedHashMap<>();
			for (String n : names) {
				values.put(n, e.getValue(n));
				String comment = e.getComment(n);
				if (comment != null && !comment.isEmpty()) {
					comments.put(n, comment);
				}
			}
			r.put("values", values);
			r.put("comments", comments);
		}
		else if (dt instanceof TypeDef td) {
			r.put("base", path(td.getDataType()));
			Settings settings = td.getDefaultSettings();
			List<String> names = new ArrayList<>(Arrays.asList(settings.getNames()));
			names.sort(Comparator.naturalOrder());
			Map<String, Object> s = new LinkedHashMap<>();
			for (String n : names) {
				s.put(n, settings.getValue(n));
			}
			r.put("settings", s);
		}
		else if (dt instanceof Pointer p) {
			r.put("target", path(p.getDataType()));
		}
		else if (dt instanceof Array arr) {
			r.put("element", path(arr.getDataType()));
			r.put("count", arr.getNumElements());
			r.put("element_len", arr.getElementLength());
		}
		else if (dt instanceof FunctionDefinition fd) {
			r.put("comment", fd.getComment());
			r.put("return", path(fd.getReturnType()));
			List<Map<String, Object>> params = new ArrayList<>();
			for (ParameterDefinition p : fd.getArguments()) {
				Map<String, Object> pm = new LinkedHashMap<>();
				pm.put("name", p.getName());
				pm.put("type", path(p.getDataType()));
				pm.put("comment", p.getComment());
				params.add(pm);
			}
			r.put("params", params);
			r.put("varargs", fd.hasVarArgs());
			r.put("noreturn", fd.hasNoReturn());
			r.put("convention", fd.getCallingConventionName());
			r.put("prototype", fd.getPrototypeString(true));
		}
		return r;
	}
}
