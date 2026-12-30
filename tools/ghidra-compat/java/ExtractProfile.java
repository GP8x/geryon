// Extracts a Geryon compatibility profile for the Ghidra release running this script.
// Run it through tools/ghidra-compat/extract.sh rather than directly.
//
// Everything here is introspected from the running release (fresh databases, reflection),
// never parsed from source, and written as sorted JSON so the output is reproducible.
//@category Geryon

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import db.DBHandle;
import ghidra.program.database.DBStringMapAdapter;
import db.Schema;
import db.Table;
import db.buffers.LocalBufferFile;
import ghidra.app.plugin.processors.sleigh.SleighLanguageDescription;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.Analyzer;
import ghidra.framework.Application;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.store.local.ItemDeserializer;
import ghidra.program.database.DataTypeArchiveDB;
import ghidra.program.database.ProgramDB;
import ghidra.app.util.opinion.Loader;
import ghidra.app.util.opinion.QueryOpinionService;
import ghidra.app.util.opinion.QueryResult;
import ghidra.program.model.lang.CompilerSpecDescription;
import ghidra.program.model.lang.DecompilerLanguage;
import ghidra.program.model.pcode.PcodeDataTypeManager;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.StandAloneDataTypeManager;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataOrganization;
import ghidra.program.model.data.DataOrganizationImpl;
import ghidra.framework.options.OptionType;
import ghidra.program.database.data.DataTypeManagerDB;
import ghidra.program.model.data.BuiltIn;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.BuiltInDataTypeManager;
import ghidra.program.model.data.BitFieldPacking;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.AbstractLeb128DataType;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.ArrayStringable;
import ghidra.program.model.data.DataTypeWithCharset;
import ghidra.program.model.mem.MemBuffer;
import ghidra.docking.settings.FormatSettingsDefinition;
import ghidra.docking.settings.Settings;
import ghidra.docking.settings.SettingsImpl;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.pcode.AttributeId;
import ghidra.program.model.pcode.ElementId;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.classfinder.ClassSearcher;

public class ExtractProfile extends GhidraScript {

	private static final int PROFILE_FORMAT = 1;

	private File installRoot;

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: ExtractProfile.java <output-dir>");
		}
		File out = new File(args[0]);
		if (!out.isDirectory() && !out.mkdirs()) {
			throw new IllegalStateException("cannot create " + out);
		}
		installRoot = Application.getInstallationDirectory().getFile(false).getCanonicalFile();

		write(out, "profile.json", profile());
		write(out, "schemas.json", schemas());
		write(out, "marshal_ids.json", marshalIds());
		write(out, "enums.json", enums());
		write(out, "languages.json", languages());
		write(out, "analyzers.json", analyzers());
		write(out, "loaders.json", loaders());
		write(out, "listing.json", listingFormats());
		write(out, "data_types.json", dataTypes());
		write(out, "opinions.json", opinions());
		write(out, "elf.json", elf());
	}

	// --- elf.json ----------------------------------------------------------------------------

	/**
	 * What the ELF loader names: the program header, section header and dynamic types, as
	 * ElfHeader builds its maps without an extension and with each, listed in the maps' own
	 * iteration order, which the type enums take; the extensions and relocation handlers in the
	 * order ClassSearcher gives them; and each handler's relocation type names.
	 */
	private Map<String, Object> elf() throws Exception {
		Map<String, Object> m = new TreeMap<>();
		m.put("default", elfTypeTables(null));
		List<String> order = new ArrayList<>();
		Map<String, Object> extensions = new TreeMap<>();
		for (ghidra.app.util.bin.format.elf.extend.ElfExtension e : ClassSearcher
				.getInstances(ghidra.app.util.bin.format.elf.extend.ElfExtension.class)) {
			String name = e.getClass().getSimpleName();
			order.add(name);
			Map<String, Object> tables = elfTypeTables(e);
			tables.put("data_type_suffix", e.getDataTypeSuffix());
			extensions.put(name, tables);
		}
		m.put("extension_order", order);
		m.put("extensions", extensions);
		List<String> handlerOrder = new ArrayList<>();
		Map<String, Object> handlers = new TreeMap<>();
		for (ghidra.app.util.bin.format.elf.relocation.ElfRelocationHandler h : ClassSearcher
				.getInstances(ghidra.app.util.bin.format.elf.relocation.ElfRelocationHandler.class)) {
			String name = h.getClass().getSimpleName();
			handlerOrder.add(name);
			Map<String, Integer> types = new TreeMap<>();
			if (h instanceof ghidra.app.util.bin.format.elf.relocation.AbstractElfRelocationHandler<?, ?> a) {
				Field f = ghidra.app.util.bin.format.elf.relocation.AbstractElfRelocationHandler.class
						.getDeclaredField("relocationTypesMap");
				f.setAccessible(true);
				Map<?, ?> map = (Map<?, ?>) f.get(a);
				for (Object t : map.values()) {
					ghidra.app.util.bin.format.elf.relocation.ElfRelocationType type =
						(ghidra.app.util.bin.format.elf.relocation.ElfRelocationType) t;
					types.put(type.name(), type.typeId());
				}
			}
			handlers.put(name, types);
		}
		m.put("relocation_handler_order", handlerOrder);
		m.put("relocation_handlers", handlers);
		return m;
	}

	private static Map<String, Object> elfTypeTables(
			ghidra.app.util.bin.format.elf.extend.ElfLoadAdapter adapter) {
		HashMap<Integer, ghidra.app.util.bin.format.elf.ElfProgramHeaderType> ph = new HashMap<>();
		ghidra.app.util.bin.format.elf.ElfProgramHeaderType.addDefaultTypes(ph);
		HashMap<Integer, ghidra.app.util.bin.format.elf.ElfSectionHeaderType> sh = new HashMap<>();
		ghidra.app.util.bin.format.elf.ElfSectionHeaderType.addDefaultTypes(sh);
		HashMap<Integer, ghidra.app.util.bin.format.elf.ElfDynamicType> dt = new HashMap<>();
		ghidra.app.util.bin.format.elf.ElfDynamicType.addDefaultTypes(dt);
		if (adapter != null) {
			adapter.addProgramHeaderTypes(ph);
			adapter.addSectionHeaderTypes(sh);
			adapter.addDynamicTypes(dt);
		}
		Map<String, Object> m = new TreeMap<>();
		List<Map<String, Object>> list = new ArrayList<>();
		for (ghidra.app.util.bin.format.elf.ElfProgramHeaderType t : ph.values()) {
			Map<String, Object> e = new TreeMap<>();
			e.put("value", t.value);
			e.put("name", t.name);
			e.put("description", t.description);
			list.add(e);
		}
		m.put("program_header_types", list);
		list = new ArrayList<>();
		for (ghidra.app.util.bin.format.elf.ElfSectionHeaderType t : sh.values()) {
			Map<String, Object> e = new TreeMap<>();
			e.put("value", t.value);
			e.put("name", t.name);
			e.put("description", t.description);
			list.add(e);
		}
		m.put("section_header_types", list);
		list = new ArrayList<>();
		for (ghidra.app.util.bin.format.elf.ElfDynamicType t : dt.values()) {
			Map<String, Object> e = new TreeMap<>();
			e.put("value", t.value);
			e.put("name", t.name);
			e.put("description", t.description);
			e.put("value_type", t.valueType.name());
			list.add(e);
		}
		m.put("dynamic_types", list);
		return m;
	}

	// --- profile.json ------------------------------------------------------------------------

	private Map<String, Object> profile() throws Exception {
		Properties props = new Properties();
		File file = new File(installRoot, "Ghidra/application.properties");
		try (InputStream in = new FileInputStream(file)) {
			props.load(in);
		}
		Map<String, Object> m = new TreeMap<>();
		m.put("profile_format", PROFILE_FORMAT);
		m.put("ghidra_version", props.getProperty("application.version"));
		m.put("ghidra_revision", props.getProperty("application.revision.ghidra"));
		m.put("ghidra_build_date", props.getProperty("application.build.date.short"));
		m.put("java_min", props.getProperty("application.java.min"));
		m.put("program_db_version", staticInt(ProgramDB.class, "DB_VERSION"));
		m.put("program_upgrade_required_before",
			staticInt(ProgramDB.class, "UPGRADE_REQUIRED_BEFORE_VERSION"));
		m.put("data_type_archive_db_version", staticInt(DataTypeArchiveDB.class, "DB_VERSION"));
		m.put("data_type_manager_db_version", staticInt(DataTypeManagerDB.class, "DB_VERSION"));
		return m;
	}

	// --- schemas.json ------------------------------------------------------------------------

	private Map<String, Object> schemas() throws Exception {
		Map<String, Object> m = new TreeMap<>();
		m.put("note", "Tables present in a freshly created database. Tables created on demand " +
			"(e.g. per-property-map tables) are not listed.");
		m.put("program", tables(((ProgramDB) currentProgram).getDBHandle()));
		m.put("new_program", newProgram());

		DomainFolder root = state.getProject().getProjectData().getRootFolder();
		DataTypeArchiveDB archive = new DataTypeArchiveDB(root, "geryon-profile-archive", this);
		try {
			m.put("data_type_archive", tables(archive.getDBHandle()));
		}
		finally {
			archive.release(this);
		}
		m.put("data_type_file", fileArchiveTables());
		m.put("new_archive", newArchives());
		return m;
	}

	/**
	 * What a new ProgramDB holds before anything is added to it: its tables in the
	 * order they were made, each index after its table, and the Metadata table every save
	 * writes, which MetadataManager keeps to itself.
	 */
	private Map<String, Object> newProgram() throws Exception {
		Map<String, Object> m = new TreeMap<>();
		Language language = currentProgram.getLanguage();
		ProgramDB program = new ProgramDB("geryon-new-program", language,
			language.getCompilerSpecByID(currentProgram.getCompilerSpec().getCompilerSpecID()),
			this);
		try {
			m.put("tables", tableOrder(program.getDBHandle()));
		}
		finally {
			program.release(this);
		}
		Class<?> metadata = Class.forName("ghidra.framework.data.MetadataManager");
		java.lang.reflect.Field schema = metadata.getDeclaredField("SCHEMA");
		schema.setAccessible(true);
		java.lang.reflect.Field tableName = metadata.getDeclaredField("TABLE_NAME");
		tableName.setAccessible(true);
		m.put("metadata", schemaOf((Schema) schema.get(null), new ArrayList<>()));
		m.put("metadata_table", tableName.get(null));
		return m;
	}

	/** A database's tables in the order they were made, each index after its table. */
	private static List<Map<String, Object>> tableOrder(DBHandle handle) throws Exception {
		java.lang.reflect.Field master = DBHandle.class.getDeclaredField("masterTable");
		master.setAccessible(true);
		Object masterTable = master.get(handle);
		java.lang.reflect.Method records =
			masterTable.getClass().getDeclaredMethod("getTableRecords");
		records.setAccessible(true);
		List<Map<String, Object>> order = new ArrayList<>();
		for (Object record : (Object[]) records.invoke(masterTable)) {
			java.lang.reflect.Method name = record.getClass().getDeclaredMethod("getName");
			java.lang.reflect.Method column =
				record.getClass().getDeclaredMethod("getIndexedColumn");
			name.setAccessible(true);
			column.setAccessible(true);
			int indexed = (Integer) column.invoke(record);
			String table = (String) name.invoke(record);
			Map<String, Object> t = new TreeMap<>();
			t.put("name", table);
			if (indexed >= 0) {
				t.put("indexed_column",
					handle.getTable(table).getSchema().getFieldNames()[indexed]);
			}
			order.add(t);
		}
		return order;
	}

	/**
	 * What new data type archives hold before anything is added: a standalone .gdt
	 * as FileDataTypeManager.createFileArchive makes it, and a project archive as a new
	 * DataTypeArchiveDB does; their tables in the order they were made.
	 */
	private Map<String, Object> newArchives() throws Exception {
		Map<String, Object> m = new TreeMap<>();
		File gdt = File.createTempFile("geryon-new-archive-", ".gdt");
		gdt.delete();
		FileDataTypeManager fdm = FileDataTypeManager.createFileArchive(gdt);
		try {
			java.lang.reflect.Field handle = DataTypeManagerDB.class.getDeclaredField("dbHandle");
			handle.setAccessible(true);
			m.put("file", tableOrder((DBHandle) handle.get(fdm)));
		}
		finally {
			fdm.close();
			gdt.delete();
		}
		DomainFolder root = state.getProject().getProjectData().getRootFolder();
		DataTypeArchiveDB archive = new DataTypeArchiveDB(root, "geryon-new-project-archive", this);
		try {
			m.put("project", tableOrder(archive.getDBHandle()));
		}
		finally {
			archive.release(this);
		}
		return m;
	}

	/** A fresh standalone archive (.gdt), saved and read back as users' files are. */
	private Map<String, Object> fileArchiveTables() throws Exception {
		File gdt = File.createTempFile("geryon-profile-", ".gdt");
		File gbf = File.createTempFile("geryon-profile-", ".gbf");
		gdt.delete();
		try {
			FileDataTypeManager fdm = FileDataTypeManager.createFileArchive(gdt);
			try {
				fdm.save();
			}
			finally {
				fdm.close();
			}
			ItemDeserializer item = new ItemDeserializer(gdt);
			try (OutputStream os = new FileOutputStream(gbf)) {
				item.saveItem(os, null);
			}
			finally {
				item.dispose();
			}
			DBHandle handle = new DBHandle(new LocalBufferFile(gbf, true));
			try {
				return tables(handle);
			}
			finally {
				handle.close();
			}
		}
		finally {
			gdt.delete();
			gbf.delete();
		}
	}

	private Map<String, Object> tables(DBHandle handle) {
		Map<String, Object> out = new TreeMap<>();
		for (Table table : handle.getTables()) {
			List<String> indexed = new ArrayList<>();
			for (int col : table.getIndexedColumns()) {
				indexed.add(table.getSchema().getFieldNames()[col]);
			}
			out.put(table.getName(), schemaOf(table.getSchema(), indexed));
		}
		return out;
	}

	private Map<String, Object> schemaOf(Schema schema, List<String> indexed) {
		Map<String, Object> t = new TreeMap<>();
		t.put("version", schema.getVersion());
		t.put("key_type", schema.getKeyFieldType().getClass().getSimpleName());
		t.put("key_name", schema.getKeyName());
		t.put("variable_length", schema.isVariableLength());

		String[] names = schema.getFieldNames();
		db.Field[] fields = schema.getFields();
		List<Map<String, Object>> cols = new ArrayList<>();
		for (int i = 0; i < names.length; i++) {
			Map<String, Object> c = new TreeMap<>();
			c.put("name", names[i]);
			c.put("type", fields[i].getClass().getSimpleName());
			cols.add(c);
		}
		t.put("columns", cols);

		List<String> sparse = new ArrayList<>();
		for (int i = 0; i < names.length; i++) {
			if (schema.isSparseColumn(i)) {
				sparse.add(names[i]);
			}
		}
		Collections.sort(sparse);
		t.put("sparse_columns", sparse);

		Collections.sort(indexed);
		t.put("indexed_columns", indexed);
		return t;
	}

	// --- marshal_ids.json --------------------------------------------------------------------

	private Map<String, Object> marshalIds() throws Exception {
		Map<String, Object> m = new TreeMap<>();
		Map<String, Integer> elements = new TreeMap<>();
		for (Field f : ElementId.class.getFields()) {
			if (isConstantOf(f, ElementId.class)) {
				ElementId e = (ElementId) f.get(null);
				putUnique(elements, e.name(), e.id(), "ElementId");
			}
		}
		Map<String, Integer> attributes = new TreeMap<>();
		for (Field f : AttributeId.class.getFields()) {
			if (isConstantOf(f, AttributeId.class)) {
				AttributeId a = (AttributeId) f.get(null);
				putUnique(attributes, a.name(), a.id(), "AttributeId");
			}
		}
		m.put("elements", elements);
		m.put("attributes", attributes);
		// The built-ins' ids, which the decompiler sorts types of the same shape by.
		Map<String, Integer> builtins = new TreeMap<>();
		BuiltInDataTypeManager manager = BuiltInDataTypeManager.getDataTypeManager();
		Iterator<DataType> all = manager.getAllDataTypes();
		while (all.hasNext()) {
			DataType dt = all.next();
			if (dt instanceof BuiltIn builtin) {
				builtins.put(builtin.getDecompilerDisplayName(DecompilerLanguage.C_LANGUAGE),
					(int) manager.getID(dt));
			}
		}
		m.put("builtin_type_ids", builtins);
		return m;
	}

	// --- enums.json --------------------------------------------------------------------------

	private Map<String, Object> enums() throws Exception {
		Map<String, Object> m = new TreeMap<>();

		Map<String, Object> sources = new TreeMap<>();
		for (SourceType s : SourceType.values()) {
			Map<String, Object> v = new TreeMap<>();
			v.put("storage_id", s.getStorageId());
			v.put("priority", s.getPriority());
			v.put("display", s.getDisplayString());
			sources.put(s.name(), v);
		}
		m.put("source_type", sources);

		Map<String, Integer> comments = new TreeMap<>();
		for (CommentType c : CommentType.values()) {
			comments.put(c.name(), c.ordinal());
		}
		m.put("comment_type", comments);

		Map<String, Integer> relocationStatus = new TreeMap<>();
		for (ghidra.program.model.reloc.Relocation.Status st : ghidra.program.model.reloc.Relocation.Status
				.values()) {
			relocationStatus.put(st.name(), st.getValue());
		}
		m.put("relocation_status", relocationStatus);

		Map<String, Integer> optionTypes = new TreeMap<>();
		for (OptionType t : OptionType.values()) {
			optionTypes.put(t.name(), t.ordinal());
		}
		m.put("option_type", optionTypes);

		Map<String, Integer> symbols = new TreeMap<>();
		Map<String, String> symbolDisplay = new TreeMap<>();
		for (Field f : SymbolType.class.getFields()) {
			if (isConstantOf(f, SymbolType.class)) {
				symbols.put(f.getName(), (int) ((SymbolType) f.get(null)).getID());
				symbolDisplay.put(f.getName(), f.get(null).toString());
			}
		}
		m.put("symbol_type", symbols);
		m.put("symbol_type_display", symbolDisplay);
		// Code points SymbolUtilities refuses in names, as ranges: they come from Java's Unicode tables.
		List<List<Integer>> invalid = new ArrayList<>();
		int start = -1;
		for (int cp = 0; cp <= Character.MAX_CODE_POINT + 1; cp++) {
			boolean bad = cp <= Character.MAX_CODE_POINT && SymbolUtilities.isInvalidCodePoint(cp);
			if (bad && start < 0) {
				start = cp;
			}
			else if (!bad && start >= 0) {
				invalid.add(List.of(start, cp - 1));
				start = -1;
			}
		}
		m.put("symbol_name_invalid", invalid);

		Map<String, Integer> refs = new TreeMap<>();
		for (Field f : RefType.class.getFields()) {
			if (isConstantOf(f, RefType.class)) {
				refs.put(f.getName(), (int) ((RefType) f.get(null)).getValue());
			}
		}
		m.put("ref_type", refs);
		return m;
	}

	// --- languages.json ----------------------------------------------------------------------

	private Map<String, Object> languages() throws Exception {
		Map<String, Object> out = new TreeMap<>();
		for (LanguageDescription d : DefaultLanguageService.getLanguageService()
				.getLanguageDescriptions(true)) {
			if (!(d instanceof SleighLanguageDescription sd) ||
				!isUnderInstall(sd.getDefsFile().getFile(false))) {
				continue; // only the release's own processor modules, not user extensions
			}
			Map<String, Object> l = new TreeMap<>();
			l.put("version", d.getVersion() + "." + d.getMinorVersion());
			l.put("processor", d.getProcessor().toString());
			l.put("endian", d.getEndian().toString());
			l.put("size", d.getSize());
			l.put("variant", d.getVariant());
			l.put("deprecated", d.isDeprecated());
			List<String> cspecs = new ArrayList<>();
			for (CompilerSpecDescription c : d.getCompatibleCompilerSpecDescriptions()) {
				cspecs.add(c.getCompilerSpecID().getIdAsString());
			}
			Collections.sort(cspecs);
			l.put("compiler_specs", cspecs);
			out.put(d.getLanguageID().getIdAsString(), l);
		}
		return out;
	}

	// --- data_types.json ---------------------------------------------------------------------

	/**
	 * The data organization of every language and compiler spec (deduplicated), and each
	 * built-in data type's name, length and alignment under each organization, measured
	 * rather than reasoned about: Geryon applies these tables instead of re-deriving
	 * Ghidra's per-type rules.
	 */
	private Map<String, Object> dataTypes() throws Exception {
		List<Map<String, Object>> orgs = new ArrayList<>();
		List<DataOrganization> orgObjects = new ArrayList<>();
		Map<String, Integer> byCompiler = new TreeMap<>();
		DefaultLanguageService service = (DefaultLanguageService) DefaultLanguageService.getLanguageService();
		for (LanguageDescription d : service.getLanguageDescriptions(true)) {
			if (!(d instanceof SleighLanguageDescription sd) ||
				!isUnderInstall(sd.getDefsFile().getFile(false))) {
				continue;
			}
			Language lang;
			try {
				lang = service.getLanguage(d.getLanguageID());
			}
			catch (Exception e) {
				continue; // deprecated languages without a compiled .sla
			}
			for (CompilerSpecDescription c : d.getCompatibleCompilerSpecDescriptions()) {
				DataOrganization org = lang.getCompilerSpecByID(c.getCompilerSpecID()).getDataOrganization();
				Map<String, Object> m = orgMap(org);
				int index = orgs.indexOf(m);
				if (index < 0) {
					index = orgs.size();
					orgs.add(m);
					orgObjects.add(org);
				}
				byCompiler.put(d.getLanguageID().getIdAsString() + "/" + c.getCompilerSpecID().getIdAsString(), index);
			}
		}

		// What DataOrganizationImpl.save writes for each, which a new program's data type manager
		// holds.
		for (int i = 0; i < orgs.size(); i++) {
			orgs.get(i).put("stored", storedOrganization(orgObjects.get(i)));
		}

		Map<String, Object> builtins = new TreeMap<>();
		for (Class<? extends BuiltInDataType> cls : ClassSearcher.getClasses(BuiltInDataType.class)) {
			if (!isFromInstall(cls) || java.lang.reflect.Modifier.isAbstract(cls.getModifiers())) {
				continue;
			}
			BuiltInDataType dt;
			try {
				dt = cls.getDeclaredConstructor().newInstance();
			}
			catch (Exception e) {
				continue; // needs arguments; not instantiated by BuiltInDataTypeManager either
			}
			Map<String, Object> b = new TreeMap<>();
			b.put("name", dt.getName());
			b.put("category", dt.getCategoryPath().getPath());
			b.put("label_prefix", dt.getDefaultLabelPrefix());
			// Some built-ins are typedefs or pointers (ImageBaseOffset32, pointer): the oracle
			// reports them as such, with their base or target.
			if (dt instanceof TypeDef td) {
				b.put("kind", "typedef");
				b.put("base", td.getDataType().getPathName());
			}
			else if (dt instanceof Pointer ptr) {
				b.put("kind", "pointer");
				b.put("base", ptr.getDataType() == null ? null : ptr.getDataType().getPathName());
			}
			else {
				b.put("kind", "builtin");
			}
			representation(dt, b);
			// How parameter assignment classifies it (the decompiler's meta-type) and whether
			// it occupies no storage.
			b.put("metatype", PcodeDataTypeManager.getMetatype(dt));
			// Dynamic label naming: the abbreviated prefix ("s", "u") and, for strings, the
			// label used when the value can't be read.
			b.put("abbrev_prefix", dt.getDefaultAbbreviatedLabelPrefix());
			if (dt instanceof AbstractStringDataType) {
				try {
					java.lang.reflect.Field f = AbstractStringDataType.class.getDeclaredField("defaultLabel");
					f.setAccessible(true);
					b.put("default_label", f.get(dt));
				}
				catch (ReflectiveOperationException e) {
					throw new IllegalStateException(e);
				}
			}
			b.put("zero_length", dt.isZeroLength());
			List<Integer> lengths = new ArrayList<>();
			List<Integer> aligns = new ArrayList<>();
			List<Integer> alignedLengths = new ArrayList<>();
			// The listing's mnemonic under each DataTypeMnemonicSettingsDefinition style
			// (default, assembly, C); only the C one depends on the organization.
			List<String> mnemonics = new ArrayList<>();
			List<String> cMnemonics = new ArrayList<>();
			for (DataOrganization org : orgObjects) {
				StandAloneDataTypeManager dtm = new StandAloneDataTypeManager("probe", org);
				try {
					DataType c = dt.clone(dtm);
					lengths.add(c.getLength());
					aligns.add(c.getAlignment());
					alignedLengths.add(c.getAlignedLength());
					if (mnemonics.isEmpty()) {
						mnemonics.add(mnemonic(c, 0));
						mnemonics.add(mnemonic(c, 1));
					}
					cMnemonics.add(mnemonic(c, 2));
				}
				finally {
					dtm.close();
				}
			}
			b.put("length", lengths);
			b.put("alignment", aligns);
			b.put("aligned_length", alignedLengths);
			if (new java.util.HashSet<>(cMnemonics).size() == 1) {
				cMnemonics = List.of(cMnemonics.get(0));
			}
			mnemonics.addAll(cMnemonics);
			b.put("mnemonic", mnemonics);
			builtins.put(cls.getName(), b);
		}

		Map<String, Object> out = new TreeMap<>();
		out.put("organizations", orgs);
		out.put("compiler_specs", byCompiler);
		out.put("builtins", builtins);
		return out;
	}

	private static Map<String, String> storedOrganization(DataOrganization org) throws Exception {
		DBHandle handle = new DBHandle();
		try {
			long tx = handle.startTransaction();
			DBStringMapAdapter map = new DBStringMapAdapter(handle, "probe", true);
			DataOrganizationImpl.save(org, map, "dataOrg.");
			Map<String, String> out = new TreeMap<>();
			for (String key : map.keySet()) {
				out.put(key, map.get(key));
			}
			handle.endTransaction(tx, true);
			return out;
		}
		finally {
			handle.close();
		}
	}

	private static String mnemonic(DataType dt, int style) {
		ghidra.docking.settings.SettingsImpl settings = new ghidra.docking.settings.SettingsImpl();
		settings.setLong("mnemonic", style);
		return dt.getMnemonic(settings);
	}

	/**
	 * The loader opinions as QueryOpinionService parsed them from every .opinion file:
	 * loader -> primary -> secondary -> "language|compiler spec|preferred" (null keys as
	 * "<null>"). Geryon's tests rebuild this from the files and compare.
	 */
	@SuppressWarnings("unchecked")
	private static Map<String, Object> opinions() throws Exception {
		QueryOpinionService.query("", "", ""); // initializes the database
		Field f = QueryOpinionService.class.getDeclaredField("DATABASE");
		f.setAccessible(true);
		Map<String, Map<String, Map<String, Set<QueryResult>>>> db =
			(Map<String, Map<String, Map<String, Set<QueryResult>>>>) f.get(null);
		Map<String, Object> out = new TreeMap<>();
		for (var byLoader : db.entrySet()) {
			Map<String, Object> primaries = new TreeMap<>();
			for (var byPrimary : byLoader.getValue().entrySet()) {
				Map<String, Object> secondaries = new TreeMap<>();
				for (var bySecondary : byPrimary.getValue().entrySet()) {
					List<String> results = new ArrayList<>();
					for (QueryResult r : bySecondary.getValue()) {
						results.add(r.pair.languageID.getIdAsString() + "|" +
							r.pair.compilerSpecID.getIdAsString() + "|" + r.preferred);
					}
					Collections.sort(results);
					secondaries.put(key(bySecondary.getKey()), results);
				}
				primaries.put(key(byPrimary.getKey()), secondaries);
			}
			out.put(key(byLoader.getKey()), primaries);
		}
		return out;
	}

	private static String key(String k) {
		return k == null ? "<null>" : k;
	}

	private static Map<String, Object> orgMap(DataOrganization o) {
		Map<String, Object> m = new TreeMap<>();
		m.put("big_endian", o.isBigEndian());
		m.put("pointer_size", o.getPointerSize());
		m.put("pointer_shift", o.getPointerShift());
		m.put("signed_char", o.isSignedChar());
		m.put("char_size", o.getCharSize());
		m.put("wchar_size", o.getWideCharSize());
		m.put("short_size", o.getShortSize());
		m.put("int_size", o.getIntegerSize());
		m.put("long_size", o.getLongSize());
		m.put("long_long_size", o.getLongLongSize());
		m.put("float_size", o.getFloatSize());
		m.put("double_size", o.getDoubleSize());
		m.put("long_double_size", o.getLongDoubleSize());
		m.put("absolute_max_alignment", o.getAbsoluteMaxAlignment());
		m.put("machine_alignment", o.getMachineAlignment());
		m.put("default_alignment", o.getDefaultAlignment());
		m.put("default_pointer_alignment", o.getDefaultPointerAlignment());
		Map<String, Integer> sizes = new TreeMap<>();
		for (int size : o.getSizes()) {
			sizes.put(Integer.toString(size), o.getSizeAlignment(size));
		}
		m.put("size_alignment", sizes);
		BitFieldPacking bf = o.getBitFieldPacking();
		m.put("bitfield_ms_convention", bf.useMSConvention());
		m.put("bitfield_type_alignment", bf.isTypeAlignmentEnabled());
		m.put("bitfield_zero_length_boundary", bf.getZeroLengthBoundary());
		return m;
	}

	// --- analyzers.json ----------------------------------------------------------------------

	private Map<String, Object> analyzers() throws Exception {
		Map<String, Object> out = new TreeMap<>();
		for (Analyzer a : ClassSearcher.getInstances(Analyzer.class)) {
			if (!isFromInstall(a.getClass())) {
				continue; // skip analyzers contributed by user extensions
			}
			Map<String, Object> m = new TreeMap<>();
			m.put("class", a.getClass().getName());
			m.put("type", a.getAnalysisType().name());
			m.put("priority", intOf(a.getPriority(), "priority", "getPriority"));
			m.put("one_time", a.supportsOneTimeAnalysis());
			m.put("prototype", a.isPrototype());
			out.put(a.getName(), m);
		}
		return out;
	}

	// --- loaders.json ------------------------------------------------------------------------

	/** Each loader's display name with its class (analyzeHeadless -loader takes the class name). */
	private Map<String, Object> loaders() throws Exception {
		Map<String, Object> out = new TreeMap<>();
		for (Loader l : ClassSearcher.getInstances(Loader.class)) {
			if (!isFromInstall(l.getClass())) {
				continue; // skip loaders contributed by user extensions
			}
			Map<String, Object> m = new TreeMap<>();
			m.put("class", l.getClass().getSimpleName());
			m.put("tier", l.getTier().name());
			m.put("tier_priority", l.getTierPriority());
			out.put(l.getName(), m);
		}
		return out;
	}

	// --- listing.json ------------------------------------------------------------------------

	/**
	 * The CodeBrowser's default listing formats (each model's rows of fields with their x and
	 * width) and the default values of every listing display and field option, which the field
	 * factories register as they are made.
	 */
	private Map<String, Object> listingFormats() throws Exception {
		ghidra.framework.options.ToolOptions display =
			new ghidra.framework.options.ToolOptions("Listing Display");
		ghidra.framework.options.ToolOptions fields =
			new ghidra.framework.options.ToolOptions("Listing Fields");
		ghidra.app.util.viewer.format.FormatManager formats =
			new ghidra.app.util.viewer.format.FormatManager(display, fields);
		List<Object> models = new ArrayList<>();
		for (int m = 0; m < formats.getNumModels(); m++) {
			ghidra.app.util.viewer.format.FieldFormatModel model = formats.getModel(m);
			List<Object> rows = new ArrayList<>();
			for (int r = 0; r < model.getNumRows(); r++) {
				List<Object> row = new ArrayList<>();
				for (ghidra.app.util.viewer.field.FieldFactory f : model.getFactorys(r)) {
					Map<String, Object> e = new TreeMap<>();
					e.put("field", f.getFieldName());
					e.put("x", f.getStartX());
					e.put("width", f.getWidth());
					e.put("enabled", f.isEnabled());
					row.add(e);
				}
				rows.add(row);
			}
			Map<String, Object> mm = new TreeMap<>();
			mm.put("name", model.getName());
			mm.put("rows", rows);
			models.add(mm);
		}
		Map<String, Object> out = new TreeMap<>();
		out.put("models", models);
		out.put("display_options", optionValues(display));
		out.put("field_options", optionValues(fields));
		return out;
	}

	private static Map<String, Object> optionValues(ghidra.framework.options.ToolOptions options) {
		Map<String, Object> out = new TreeMap<>();
		for (String name : options.getOptionNames()) {
			Map<String, Object> o = new TreeMap<>();
			o.put("type", options.getType(name).name());
			Object v = options.getObject(name, null);
			if (v instanceof ghidra.framework.options.CustomOption custom) {
				// Its own saved state (XML), not Object.toString's identity hash.
				ghidra.framework.options.GProperties state = new ghidra.framework.options.GProperties("option");
				custom.writeState(state);
				o.put("value", state.toString());
			}
			else {
				o.put("value", options.getValueAsString(name));
			}
			out.put(name, o);
		}
		return out;
	}

	// --- helpers -----------------------------------------------------------------------------

	private static boolean isConstantOf(Field f, Class<?> type) {
		int mod = f.getModifiers();
		return Modifier.isStatic(mod) && Modifier.isFinal(mod) && type.isAssignableFrom(f.getType());
	}

	private static void putUnique(Map<String, Integer> map, String name, int id, String what) {
		Integer old = map.put(name, id);
		if (old != null && old != id) {
			throw new IllegalStateException(what + " " + name + " has ids " + old + " and " + id);
		}
	}

	private static int staticInt(Class<?> cls, String name) throws Exception {
		Field f = cls.getDeclaredField(name);
		f.setAccessible(true);
		return f.getInt(null);
	}

	private static int intOf(Object obj, String... methods) throws Exception {
		for (String name : methods) {
			try {
				Method m = obj.getClass().getMethod(name);
				return ((Number) m.invoke(obj)).intValue();
			}
			catch (NoSuchMethodException e) {
				// try the next accessor name
			}
		}
		throw new NoSuchMethodException(obj.getClass().getName() + " has none of the accessors");
	}

	/**
	 * How a built-in renders a value (Data.getDefaultValueRepresentation): the class whose
	 * getRepresentation it inherits, and the defaults that steer that implementation.
	 */
	private static void representation(BuiltInDataType dt, Map<String, Object> b) {
		try {
			Method m = dt.getClass().getMethod("getRepresentation", MemBuffer.class, Settings.class, int.class);
			b.put("repr", m.getDeclaringClass().getSimpleName());
		}
		catch (NoSuchMethodException e) {
			b.put("repr", "");
		}
		if (dt instanceof AbstractIntegerDataType aidt) {
			b.put("signed", aidt.isSigned());
			try {
				Method f = AbstractIntegerDataType.class.getDeclaredMethod("getFormatSettingsDefinition");
				f.setAccessible(true);
				FormatSettingsDefinition fsd = (FormatSettingsDefinition) f.invoke(aidt);
				b.put("format", fsd.getFormat(SettingsImpl.NO_SETTINGS));
			}
			catch (ReflectiveOperationException e) {
				throw new IllegalStateException(e);
			}
		}
		if (dt instanceof AbstractLeb128DataType) {
			try {
				java.lang.reflect.Field f = AbstractLeb128DataType.class.getDeclaredField("signed");
				f.setAccessible(true);
				b.put("signed", f.getBoolean(dt));
			}
			catch (ReflectiveOperationException e) {
				throw new IllegalStateException(e);
			}
		}
		if (dt instanceof DataTypeWithCharset dtc) {
			b.put("charset", dtc.getCharsetName(SettingsImpl.NO_SETTINGS));
		}
		if (dt instanceof AbstractStringDataType sdt) {
			b.put("string_layout", sdt.getStringLayout().name());
		}
		if (dt instanceof ArrayStringable as) {
			b.put("array_string", as.hasStringValue(SettingsImpl.NO_SETTINGS));
		}
	}

	private boolean isFromInstall(Class<?> cls) {
		CodeSource cs = cls.getProtectionDomain().getCodeSource();
		if (cs == null) {
			return false;
		}
		try {
			URL url = cs.getLocation();
			return isUnderInstall(new File(url.toURI()));
		}
		catch (Exception e) {
			return false;
		}
	}

	private boolean isUnderInstall(File f) {
		try {
			return f.getCanonicalPath().startsWith(installRoot.getPath() + File.separator);
		}
		catch (Exception e) {
			return false;
		}
	}

	private static void write(File dir, String name, Object value) throws Exception {
		Gson gson = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
		String json = gson.toJson(value) + "\n";
		Files.writeString(new File(dir, name).toPath(), json, StandardCharsets.UTF_8);
	}
}
