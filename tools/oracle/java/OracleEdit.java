// Applies a list of edits with Ghidra's own API, for tools/oracle/edit-check.py. Each line of
// the file named by ops=<file> is the JSON of an edit, as `geryon-cli edit` reads them.
//@category Geryon

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.plugin.core.function.editor.FunctionEditorModel;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.core.decompile.actions.AbstractDecompilerAction;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.DataTypeQueryService;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.disassemble.DisassemblerMessageListener;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.database.sourcemap.SourceFileIdType;
import ghidra.program.model.sourcemap.SourceMapEntry;
import ghidra.program.model.data.BuiltInDataTypeManager;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.app.cmd.module.MergeFolderCmd;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Group;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ProgramFragment;
import ghidra.program.model.listing.ProgramModule;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.EquateSymbol;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.database.data.DataTypeUtilities;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.VariableFilter;
import ghidra.program.model.pcode.PartialUnion;
import ghidra.program.model.pcode.UnionFacetSymbol;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.Varnode;
import ghidra.app.util.NamespaceUtils;
import ghidra.program.model.listing.Library;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.RefTypeFactory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.data.DataTypeParser;
import ghidra.util.data.DataTypeParser.AllowedDataTypes;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

public class OracleEdit extends GhidraScript {

	private static boolean flag(JsonObject op, String key) {
		return op.has(key) && op.get(key).getAsBoolean();
	}

	private Address address(JsonObject op) {
		return address(op, "address");
	}

	private Namespace namespace(String path) throws Exception {
		Namespace at = currentProgram.getGlobalNamespace();
		if (path.isEmpty()) {
			return at;
		}
		for (String part : path.split("::")) {
			at = currentProgram.getSymbolTable().getNamespace(part, at);
			if (at == null) {
				throw new IllegalArgumentException("no namespace " + path);
			}
		}
		return at;
	}

	private ReferenceManager refs() {
		return currentProgram.getReferenceManager();
	}

	private String text(JsonObject op, String key) {
		return op.has(key) ? op.get(key).getAsString() : "";
	}

	private Symbol symbol(JsonObject op) {
		String name = op.get("name").getAsString();
		for (Symbol s : currentProgram.getSymbolTable().getSymbols(address(op))) {
			if (s.getName().equals(name)) {
				return s;
			}
		}
		throw new IllegalArgumentException("no symbol " + name);
	}

	/**
	 * For Create Structure: the data before the range cleared, cut short by a unit the clear
	 * takes, grows back to its type's length (DataDB.computeLength) and createData's
	 * checkValidAddressRange refuses the overlap after the clear, which Ghidra keeps. Refused here
	 * first, as Geryon does.
	 */
	/** For Create Structure: createData's checkValidAddressRange refuses a structure not all in memory, after the clear. */
	private void refuseOutsideMemory(Address a, int length) throws Exception {
		if (length > 0 && !currentProgram.getMemory().contains(a, a.add(length - 1))) {
			throw new Exception("Insufficent memory at address " + a + " (length: " + length + " bytes)");
		}
	}

	/**
	 * writeUnionFacet's facet already there for it, retyped to a type of another length: its hash
	 * storage can't be resized, which it finds out after renaming it.
	 */
	private void refuseFacetResize(Function f, DataType dt, Address at, long hash, boolean byAddress)
			throws Exception {
		int firstUse = (int) at.subtract(f.getEntryPoint());
		Variable found = null;
		for (Variable v : f.getLocalVariables(VariableFilter.UNIQUE_VARIABLE_FILTER)) {
			if (!v.getName().startsWith(UnionFacetSymbol.BASENAME) ||
				!UnionFacetSymbol.isUnionType(v.getDataType())) {
				continue;
			}
			if (byAddress && v.getFirstUseOffset() == firstUse) {
				if (found == null) {
					found = v;
				}
			}
			else if (!byAddress && v.getFirstUseOffset() == firstUse &&
				v.getFirstStorageVarnode().getOffset() == hash) {
				found = v;
			}
		}
		if (dt instanceof PartialUnion) {
			dt = ((PartialUnion) dt).getParent();
		}
		if (byAddress && dt instanceof Pointer) {
			dt = ((Pointer) dt).getDataType();
		}
		if (found != null && !found.getDataType().equals(dt) &&
			found.getVariableStorage().size() != dt.getLength()) {
			throw new Exception("Storage can't be resized: " + found.getVariableStorage());
		}
	}

	private void refuseGrowingBefore(Address a, int length) throws Exception {
		ghidra.program.model.listing.Listing listing = currentProgram.getListing();
		ghidra.program.model.listing.CodeUnit holding = listing.getCodeUnitContaining(a);
		Address clearStart = holding != null ? holding.getMinAddress() : a;
		Address clearEnd = a.add(Math.max(length, 1) - 1);
		ghidra.program.model.listing.Data before = listing.getDefinedDataBefore(clearStart);
		// One in another space comes before the range by its space, whatever its length.
		if (before == null || !before.getMinAddress().getAddressSpace().equals(a.getAddressSpace()) ||
			before.getDataType() instanceof ghidra.program.model.data.Undefined || before.getDataType().getLength() <= 0) {
			return;
		}
		int full = before.getDataType().getLength();
		ghidra.program.model.listing.CodeUnit next = listing.getDefinedCodeUnitAfter(before.getMinAddress());
		while (next != null && next.getMinAddress().compareTo(clearStart) >= 0 &&
			next.getMinAddress().compareTo(clearEnd) <= 0) {
			next = listing.getDefinedCodeUnitAfter(next.getMinAddress());
		}
		if (next != null && next.getMinAddress().getAddressSpace().equals(a.getAddressSpace()) &&
			next.getMinAddress().subtract(before.getMinAddress()) < full) {
			full = (int) next.getMinAddress().subtract(before.getMinAddress());
		}
		Address end = before.getMinAddress().add(full - 1);
		if (end.compareTo(a) >= 0) {
			throw new Exception("Conflicting data exists at address " + before.getMinAddress() + " to " + end);
		}
	}

	private Address address(JsonObject op, String key) {
		// Offsets are as the dumps write them, in bytes: the factory would take them as words.
		String text = op.get(key).getAsString();
		int colon = text.lastIndexOf(':');
		ghidra.program.model.address.AddressSpace space =
			colon < 0 ? currentProgram.getAddressFactory().getDefaultAddressSpace()
					: currentProgram.getAddressFactory().getAddressSpace(text.substring(0, colon));
		if (space == null) {
			return null;
		}
		return space.getAddress(Long.parseUnsignedLong(text.substring(colon + 1), 16));
	}

	// The data type archives type_from_archive opens, read-only, once each.
	private final java.util.Map<String, FileDataTypeManager> archives = new java.util.HashMap<>();

	private FileDataTypeManager archive(String path) throws Exception {
		FileDataTypeManager archive = archives.get(path);
		if (archive == null) {
			archive = FileDataTypeManager.openFileArchive(new java.io.File(path), false);
			archives.put(path, archive);
		}
		return archive;
	}

	// new SourceFile(path, type, identifier), from a source op's fields under `prefix`.
	private SourceFile sourceFile(JsonObject op, String prefix) {
		SourceFileIdType type = op.has(prefix + "id_type")
				? SourceFileIdType.valueOf(op.get(prefix + "id_type").getAsString().toUpperCase())
				: SourceFileIdType.NONE;
		byte[] identifier = op.has(prefix + "identifier")
				? HexFormat.of().parseHex(op.get(prefix + "identifier").getAsString())
				: null;
		return new SourceFile(op.get(prefix + "path").getAsString(), type, identifier);
	}

	// An entry as removeSourceMapEntry is given one: only what it reads of it.
	private SourceMapEntry sourceMapEntry(SourceFile file, int line, Address base, long length) {
		return new SourceMapEntry() {
			@Override
			public int getLineNumber() {
				return line;
			}

			@Override
			public SourceFile getSourceFile() {
				return file;
			}

			@Override
			public Address getBaseAddress() {
				return base;
			}

			@Override
			public ghidra.program.model.address.AddressRange getRange() {
				return null;
			}

			@Override
			public long getLength() {
				return length;
			}

			@Override
			public int compareTo(SourceMapEntry o) {
				return 0;
			}
		};
	}

	private Function function(JsonObject op) {
		Function f = currentProgram.getFunctionManager().getFunctionAt(address(op, "entry"));
		if (f == null) {
			throw new IllegalArgumentException("no function");
		}
		return f;
	}

	private DataType type(String text) throws Exception {
		DataTypeParser parser = new DataTypeParser(currentProgram.getDataTypeManager(),
			BuiltInDataTypeManager.getDataTypeManager(), (DataTypeQueryService) null,
			AllowedDataTypes.ALL);
		return parser.parse(text);
	}

	/**
	 * A type by its path in the program ("/cat/name", a pointer to it with " *"), as DataTypeParser
	 * finds types by name only; anything else as type() parses it.
	 */
	private DataType typeByPath(String text) throws Exception {
		String base = text.trim();
		int pointers = 0;
		while (base.endsWith("*")) {
			base = base.substring(0, base.length() - 1).trim();
			pointers++;
		}
		if (!base.startsWith("/")) {
			return type(text);
		}
		DataType dt = currentProgram.getDataTypeManager().getDataType(base);
		if (dt == null) {
			throw new Exception("no type " + base);
		}
		for (int i = 0; i < pointers; i++) {
			dt = currentProgram.getDataTypeManager().getPointer(dt);
		}
		return dt;
	}

	private Variable variable(JsonObject op) {
		String name = op.get("name").getAsString();
		for (Variable v : function(op).getAllVariables()) {
			if (v.getName().equals(name)) {
				return v;
			}
		}
		throw new IllegalArgumentException("no variable " + name);
	}

	private RefType refType(JsonObject op) throws Exception {
		return (RefType) RefType.class.getField(op.get("type").getAsString()).get(null);
	}

	private Reference reference(JsonObject op) {
		return currentProgram.getReferenceManager()
				.getReference(address(op, "from"), address(op, "to"), op.get("op_index").getAsInt());
	}

	// A program tree's module by name (the root for none), and any group, as Listing finds them.
	private String treeName(JsonObject op) {
		return op.get("tree").getAsString();
	}

	private ProgramModule treeModule(JsonObject op, String key) {
		Listing listing = currentProgram.getListing();
		if (!op.has(key)) {
			ProgramModule root = listing.getRootModule(treeName(op));
			if (root == null) {
				throw new IllegalArgumentException("no tree " + treeName(op));
			}
			return root;
		}
		ProgramModule m = listing.getModule(treeName(op), op.get(key).getAsString());
		if (m == null) {
			throw new IllegalArgumentException("no module " + op.get(key).getAsString());
		}
		return m;
	}

	private Group treeGroup(JsonObject op, String name) {
		Listing listing = currentProgram.getListing();
		ProgramModule m = listing.getModule(treeName(op), name);
		if (m != null) {
			return m;
		}
		ProgramFragment f = listing.getFragment(treeName(op), name);
		if (f == null) {
			throw new IllegalArgumentException("no module or fragment " + name);
		}
		return f;
	}

	private boolean holds(ProgramModule parent, Group g) {
		return g instanceof ProgramModule m ? parent.contains(m) : parent.contains((ProgramFragment) g);
	}

	private void apply(JsonObject op) throws Exception {
		// What Java finds only half way through, keeping the first half, in a way nothing here can
		// foresee: edit-check.py passes on Geryon's refusal, and the two go on from the same state.
		if (op.has("refused")) {
			throw new Exception(op.get("refused").getAsString());
		}
		SymbolTable symbols = currentProgram.getSymbolTable();
		String kind = op.get("op").getAsString();
		switch (kind) {
			case "create_label":
				symbols.createLabel(address(op), op.get("name").getAsString(),
					namespace(text(op, "namespace")), SourceType.USER_DEFINED);
				break;
			case "create_namespace":
				if (op.has("class") && op.get("class").getAsBoolean()) {
					symbols.createClass(namespace(text(op, "parent")), op.get("name").getAsString(),
						SourceType.USER_DEFINED);
				}
				else {
					symbols.createNameSpace(namespace(text(op, "parent")), op.get("name").getAsString(),
						SourceType.USER_DEFINED);
				}
				break;
			case "namespace_convert_class":
				// ConvertToClassAction.
				NamespaceUtils.convertNamespaceToClass(namespace(text(op, "path")));
				break;
			case "namespace_delete":
				// Delete in the Symbol Tree (DeleteAction).
				namespace(text(op, "path")).getSymbol().delete();
				break;
			case "symbol_pin":
				// PinSymbolAction and ClearPinSymbolAction.
				symbol(op).setPinned(!op.has("pinned") || op.get("pinned").getAsBoolean());
				break;
			case "external_library": {
				// Create Library (CreateLibraryAction), and Set External Program's setExternalPath.
				String library = op.get("name").getAsString();
				if (text(op, "path").isEmpty()) {
					symbols.createExternalLibrary(library, SourceType.USER_DEFINED);
				}
				else {
					currentProgram.getExternalManager().setExternalPath(library, text(op, "path"), true);
				}
				break;
			}
			case "ref_symbol": {
				// Set Operand Label (SymbolChooserDialog's AssociateSymbolCmd), or removeAssociation.
				Address to = address(op, "to");
				Reference ref = refs().getReference(address(op, "from"), to, op.get("op_index").getAsInt());
				if (ref == null) {
					throw new IllegalArgumentException("no reference");
				}
				if (!op.has("name")) {
					refs().removeAssociation(ref);
					break;
				}
				Namespace scope = op.has("namespace") ? namespace(text(op, "namespace")) : null;
				Symbol tied = symbols.getSymbol(op.get("name").getAsString(), to, scope);
				if (tied == null) {
					throw new IllegalArgumentException("No symbol found for " + op.get("name").getAsString());
				}
				refs().setAssociation(tied, ref);
				break;
			}
			case "block_expand": {
				// Expand Block Up and Down (ExpandBlockModel's checks, then ExpandBlockCmd).
				ghidra.program.model.mem.Memory memory = currentProgram.getMemory();
				ghidra.program.model.mem.MemoryBlock block = memory.getBlock(address(op));
				if (block == null) {
					throw new IllegalArgumentException("no memory block");
				}
				if (block.getType() != ghidra.program.model.mem.MemoryBlockType.DEFAULT || block.isOverlay()) {
					throw new IllegalArgumentException("not a default block");
				}
				Address startAddr;
				long length;
				if (op.has("start")) {
					startAddr = address(op, "start");
					if (startAddr.compareTo(block.getStart()) >= 0) {
						throw new IllegalArgumentException("Start must be less than " + block.getStart());
					}
					length = block.getStart().subtract(startAddr);
				}
				else {
					Address endAddr = address(op, "end");
					if (block.getEnd().compareTo(endAddr) >= 0) {
						throw new IllegalArgumentException("End must be greater than " + block.getEnd());
					}
					length = endAddr.subtract(block.getEnd());
					startAddr = endAddr.subtract(length - 1);
				}
				if (block.getSize() + length > Integer.MAX_VALUE) {
					throw new IllegalArgumentException("Expanded block is too large");
				}
				String blockName = block.getName();
				ghidra.program.model.mem.MemoryBlock newBlock = memory.createBlock(block, blockName + ".exp", startAddr, length);
				ghidra.program.model.mem.MemoryBlock joined = memory.join(block, newBlock);
				if (!joined.getName().equals(blockName)) {
					joined.setName(blockName);
				}
				break;
			}
			case "overlay_rename":
				// MemoryMapProvider's Rename Overlay Space.
				currentProgram.renameOverlaySpace(op.get("name").getAsString(), op.get("new_name").getAsString());
				break;
			case "equate_apply_enum": {
				// Apply Enum (ApplyEnumDialog's CreateEnumEquateCommand), with a program enum.
				DataType dt = currentProgram.getDataTypeManager().getDataType(op.get("type").getAsString());
				if (!(dt instanceof ghidra.program.model.data.Enum en)) {
					throw new IllegalArgumentException("no enum " + op.get("type").getAsString());
				}
				Address first = address(op);
				Address last = op.has("end") ? address(op, "end") : first;
				new ghidra.app.plugin.core.equate.CreateEnumEquateCommand(new ghidra.program.model.address.AddressSet(first, last), en,
					op.has("sub_operands") && op.get("sub_operands").getAsBoolean()).applyTo(currentProgram, monitor);
				break;
			}
			case "library_order":
				// Move Library Up and Down (ExternalReferencesProvider.adjustLibraryOrdinal).
				currentProgram.getExternalManager()
						.setLibraryOrdinal(op.get("name").getAsString(), op.get("ordinal").getAsInt());
				break;
			case "library_remove":
				// Delete External Program Name (RemoveExternalNameCmd).
				if (!currentProgram.getExternalManager().removeExternalLibrary(op.get("name").getAsString())) {
					throw new Exception("contains external locations");
				}
				break;
			case "external_location_edit": {
				// EditExternalLocationPanel.applyLocation, for a location there.
				ExternalManager em = currentProgram.getExternalManager();
				Symbol s = symbols.getPrimarySymbol(address(op));
				ExternalLocation loc = em.getExternalLocation(s);
				String library = text(op, "library").trim();
				String label = text(op, "label");
				Address location = text(op, "location").isEmpty() ? null : address(op, "location");
				if (library.isEmpty()) {
					throw new IllegalArgumentException("An external program 'Name' must be specified.");
				}
				if (location == null && label.isEmpty()) {
					throw new IllegalArgumentException(
						"Either (or both) an external 'Label' and/or 'Address' must be specified.");
				}
				// updateExternalLocation's transaction ends unsuccessful when setLocation throws, so
				// nothing it did stays; the script's own transaction would keep the library made and
				// the move, so what setLocation refuses is refused first.
				if (label.isEmpty() && loc.getOriginalImportedName() == null && loc.getAddress() == null) {
					throw new IllegalArgumentException("Either an external label or address is required");
				}
				if (location != null && !location.isLoadedMemoryAddress()) {
					throw new IllegalArgumentException("Invalid memory address");
				}
				// getOrCreateExternalLibrary, then updateExternalLocation.
				Symbol libSymbol = symbols.getLibrarySymbol(library);
				Library lib = libSymbol != null ? (Library) libSymbol.getObject()
						: em.addExternalLibraryName(library, SourceType.USER_DEFINED);
				if (!text(op, "path").isEmpty()) {
					em.setExternalPath(library, text(op, "path"), true);
				}
				if (s.getParentNamespace() != lib) {
					s.setNamespace(lib);
				}
				loc.setLocation(label, location, SourceType.USER_DEFINED);
				break;
			}
			case "rename":
				symbol(op).setName(op.get("new_name").getAsString(), SourceType.USER_DEFINED);
				break;
			case "move":
				symbol(op).setNamespace(namespace(text(op, "namespace")));
				break;
			case "delete":
				symbols.removeSymbolSpecial(symbol(op));
				break;
			case "set_primary":
				symbol(op).setPrimary();
				break;
			case "comment":
				JsonElement value = op.get("text");
				currentProgram.getListing()
						.setComment(address(op), CommentType.valueOf(op.get("kind").getAsString()),
							value.isJsonNull() ? null : value.getAsString());
				break;
			case "comments_set": {
				// The Comments dialog's command: annotations fixed up, kinds not given as they are.
				Address at = address(op);
				CodeUnit cu = currentProgram.getListing().getCodeUnitContaining(at);
				String[] texts = new String[5];
				CommentType[] order = { CommentType.PRE, CommentType.POST, CommentType.EOL,
					CommentType.PLATE, CommentType.REPEATABLE };
				String[] keys = { "pre", "post", "eol", "plate", "repeatable" };
				for (int i = 0; i < 5; i++) {
					JsonElement given = op.get(keys[i]);
					if (given == null) {
						texts[i] = cu == null ? null : cu.getComment(order[i]);
					}
					else {
						texts[i] = given.isJsonNull() ? null : given.getAsString();
					}
				}
				new ghidra.app.cmd.comments.SetCommentsCmd(at, texts[0], texts[1], texts[2], texts[3],
					texts[4]).applyTo(currentProgram);
				break;
			}
			case "bookmark":
				currentProgram.getBookmarkManager()
						.setBookmark(address(op), op.get("type").getAsString(),
							op.get("category").getAsString(), op.get("comment").getAsString());
				break;
			case "remove_bookmark":
				Bookmark found = currentProgram.getBookmarkManager()
						.getBookmark(address(op), op.get("type").getAsString(),
							op.get("category").getAsString());
				if (found != null) {
					currentProgram.getBookmarkManager().removeBookmark(found);
				}
				break;
			case "apply_function_types": {
				// The Data Types panel's Apply Function Data Types on a category of an archive
				// (ApplyFunctionDataTypesCmd(category, null, USER_DEFINED, always, bookmarks)).
				JsonObject from = op.getAsJsonArray("from").get(0).getAsJsonObject();
				String path = from.has("category") ? from.get("category").getAsString() : "/";
				ghidra.program.model.data.Category category = archive(from.get("archive").getAsString())
						.getCategory(new ghidra.program.model.data.CategoryPath(path));
				if (category == null) {
					throw new IllegalArgumentException("no category " + path);
				}
				boolean always = !op.has("always_replace") || op.get("always_replace").getAsBoolean();
				boolean bookmarks = !op.has("bookmarks") || op.get("bookmarks").getAsBoolean();
				new ghidra.app.cmd.function.ApplyFunctionDataTypesCmd(category, null, SourceType.USER_DEFINED, always,
					bookmarks).applyTo(currentProgram, monitor);
				break;
			}
			case "type_from_archive": {
				DataType archived = archive(op.get("archive").getAsString())
						.getDataType(op.get("type").getAsString());
				if (archived == null) {
					throw new IllegalArgumentException("no type " + op.get("type").getAsString());
				}
				String named = op.has("handler") ? op.get("handler").getAsString() : "default";
				DataTypeConflictHandler handler = switch (named) {
					case "replace" -> DataTypeConflictHandler.REPLACE_HANDLER;
					case "keep" -> DataTypeConflictHandler.KEEP_HANDLER;
					case "replace_empty" -> DataTypeConflictHandler.REPLACE_EMPTY_STRUCTS_OR_RENAME_AND_ADD_HANDLER;
					case "dwarf" -> ghidra.app.util.bin.format.dwarf.DWARFDataTypeConflictHandler.INSTANCE;
					default -> DataTypeConflictHandler.DEFAULT_HANDLER;
				};
				currentProgram.getDataTypeManager().resolve(archived, handler);
				break;
			}
			case "source_file_add":
				currentProgram.getSourceFileManager().addSourceFile(sourceFile(op, ""));
				break;
			case "source_file_remove":
				currentProgram.getSourceFileManager().removeSourceFile(sourceFile(op, ""));
				break;
			case "source_map_add":
				currentProgram.getSourceFileManager()
						.addSourceMapEntry(sourceFile(op, ""), op.get("line").getAsInt(), address(op),
							op.get("length").getAsLong());
				break;
			case "source_map_remove":
				currentProgram.getSourceFileManager()
						.removeSourceMapEntry(sourceMapEntry(sourceFile(op, ""),
							op.get("line").getAsInt(), address(op), op.get("length").getAsLong()));
				break;
			case "source_map_transfer":
				currentProgram.getSourceFileManager()
						.transferSourceMapEntries(sourceFile(op, ""), sourceFile(op, "to_"));
				break;
			case "ref_memory":
				refs().addMemoryReference(address(op, "from"), address(op, "to"), refType(op),
					SourceType.USER_DEFINED, op.get("op_index").getAsInt());
				break;
			case "ref_stack":
				refs().addStackReference(address(op, "from"), op.get("op_index").getAsInt(),
					op.get("offset").getAsInt(), refType(op), SourceType.USER_DEFINED);
				break;
			case "ref_register":
				Register register = currentProgram.getRegister(op.get("register").getAsString());
				refs().addRegisterReference(address(op, "from"), op.get("op_index").getAsInt(),
					register, refType(op), SourceType.USER_DEFINED);
				break;
			case "ref_remove":
				Reference gone = reference(op);
				if (gone != null) {
					refs().delete(gone);
				}
				break;
			case "ref_primary":
				Reference primary = reference(op);
				if (primary != null) {
					refs().setPrimary(primary, op.get("primary").getAsBoolean());
				}
				break;
			case "ref_clear_from":
				refs().removeAllReferencesFrom(address(op, "from"));
				break;
			case "function_create":
				currentProgram.getFunctionManager()
						.createFunction(text(op, "name"), address(op, "entry"),
							new AddressSet(address(op, "entry"), address(op, "last")),
							SourceType.USER_DEFINED);
				break;
			case "function_remove":
				currentProgram.getFunctionManager().removeFunction(address(op, "entry"));
				break;
			case "function_return":
				function(op).setReturnType(type(op.get("type").getAsString()),
					SourceType.USER_DEFINED);
				break;
			case "signature":
				signature(function(op), op.get("text").getAsString());
				break;
			case "disassemble":
				if (op.has("sweep") && op.get("sweep").getAsBoolean() && op.has("end")) {
					// Disassemble Static: Disassembler.disassemble(startSet, restrictedSet, followFlow).
					ghidra.program.model.address.AddressSet set =
						new ghidra.program.model.address.AddressSet(address(op), address(op, "end"));
					Disassembler.getDisassembler(currentProgram, monitor, DisassemblerMessageListener.IGNORE)
							.disassemble(set, set, !op.has("follow") || op.get("follow").getAsBoolean());
					break;
				}
				// Java reports this and carries on with nothing done; Geryon refuses.
				if (address(op).getOffset() % currentProgram.getLanguage().getInstructionAlignment() != 0) {
					throw new Exception("violates alignment");
				}
				Disassembler.getDisassembler(currentProgram, monitor, DisassemblerMessageListener.IGNORE)
						.disassemble(address(op), null, !op.has("follow") || op.get("follow").getAsBoolean());
				break;
			case "clear_flow": {
				// Clear Flow and Repair (ClearFlowDialog's ClearFlowAndRepairCmd). Its repair starts
				// auto-analysis of what it made; Geryon's analysis after an edit is analysis.after_edits',
				// so the command is compared alone: the analysis manager off meanwhile, as
				// Ghidra's tests turn it off (its isEnabled field).
				Address first = address(op);
				Address last = op.has("end") ? address(op, "end") : first;
				ghidra.app.plugin.core.analysis.AutoAnalysisManager analysis =
					ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(currentProgram);
				java.lang.reflect.Field enabled = analysis.getClass().getDeclaredField("isEnabled");
				enabled.setAccessible(true);
				boolean was = enabled.getBoolean(analysis);
				enabled.setBoolean(analysis, false);
				try {
					new ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd(new ghidra.program.model.address.AddressSet(first, last),
						!op.has("data") || op.get("data").getAsBoolean(), op.has("labels") && op.get("labels").getAsBoolean(),
						!op.has("repair") || op.get("repair").getAsBoolean()).applyTo(currentProgram, monitor);
				}
				finally {
					enabled.setBoolean(analysis, was);
				}
				break;
			}
			case "function_create_multiple":
				// Create Multiple Functions (CreateMultipleFunctionsAction).
				new ghidra.app.cmd.function.CreateMultipleFunctionsCmd(
					new ghidra.program.model.address.AddressSet(address(op), address(op, "end")), SourceType.USER_DEFINED)
						.applyTo(currentProgram, monitor);
				break;
			case "clear":
				currentProgram.getListing().clearCodeUnits(address(op), address(op, "end"), false);
				break;
			case "clear_options": {
				ghidra.app.plugin.core.clear.ClearOptions options =
					new ghidra.app.plugin.core.clear.ClearOptions(false);
				JsonObject wanted = op.get("options").getAsJsonObject();
				for (ghidra.app.plugin.core.clear.ClearOptions.ClearType type : ghidra.app.plugin.core.clear.ClearOptions.ClearType.values()) {
					String key = type.name().toLowerCase();
					options.setShouldClear(type, wanted.has(key) && wanted.get(key).getAsBoolean());
				}
				if (!new ghidra.app.plugin.core.clear.ClearCmd(
					new ghidra.program.model.address.AddressSet(address(op), address(op, "end")), options)
							.applyTo(currentProgram, monitor)) {
					throw new Exception("not cleared");
				}
				break;
			}
			case "color_set": {
				ghidra.program.database.IntRangeMap map = currentProgram.getIntRangeMap("LISTING_COLOR");
				if (map == null) {
					map = currentProgram.createIntRangeMap("LISTING_COLOR");
				}
				if (op.has("rgba")) {
					map.setValue(address(op), address(op, "end"), op.get("rgba").getAsInt());
				}
				else {
					map.clearValue(address(op), address(op, "end"));
				}
				break;
			}
			case "prop_set": {
				ghidra.program.model.util.PropertyMapManager maps = currentProgram.getUsrPropertyManager();
				String map = op.get("map").getAsString();
				switch (op.get("kind").getAsString()) {
					case "int": {
						ghidra.program.model.util.IntPropertyMap m = maps.getIntPropertyMap(map);
						(m != null ? m : maps.createIntPropertyMap(map)).add(address(op), op.get("value").getAsInt());
						break;
					}
					case "long": {
						ghidra.program.model.util.LongPropertyMap m = maps.getLongPropertyMap(map);
						(m != null ? m : maps.createLongPropertyMap(map)).add(address(op), op.get("value").getAsLong());
						break;
					}
					case "string": {
						ghidra.program.model.util.StringPropertyMap m = maps.getStringPropertyMap(map);
						(m != null ? m : maps.createStringPropertyMap(map)).add(address(op), op.get("value").getAsString());
						break;
					}
					default: {
						ghidra.program.model.util.VoidPropertyMap m = maps.getVoidPropertyMap(map);
						(m != null ? m : maps.createVoidPropertyMap(map)).add(address(op));
						break;
					}
				}
				break;
			}
			case "prop_map_remove":
				currentProgram.getUsrPropertyManager().removePropertyMap(op.get("map").getAsString());
				break;
			case "prop_remove_range": {
				ghidra.program.model.util.PropertyMap<?> map =
					currentProgram.getUsrPropertyManager().getPropertyMap(op.get("map").getAsString());
				if (map != null) {
					map.removeRange(address(op), address(op, "end"));
				}
				break;
			}
			case "tag_create":
				currentProgram.getFunctionManager().getFunctionTagManager()
						.createFunctionTag(op.get("tag").getAsString(), op.has("comment") ? op.get("comment").getAsString() : "");
				break;
			case "tag_comment": {
				ghidra.program.model.listing.FunctionTag tag = currentProgram.getFunctionManager()
						.getFunctionTagManager().getFunctionTag(op.get("tag").getAsString());
				if (tag == null) {
					throw new IllegalArgumentException("no function tag " + op.get("tag").getAsString());
				}
				tag.setComment(op.get("comment").getAsString());
				break;
			}
			case "tag_rename": {
				// Ghidra's setName makes a second tag of a taken name: Geryon refuses it, or with merge
				// moves the tag's functions to the other, as here.
				ghidra.program.model.listing.FunctionTagManager tags =
					currentProgram.getFunctionManager().getFunctionTagManager();
				ghidra.program.model.listing.FunctionTag tag = tags.getFunctionTag(op.get("tag").getAsString());
				String to = op.get("new_name").getAsString();
				if (tag == null) {
					throw new IllegalArgumentException("no function tag " + op.get("tag").getAsString());
				}
				if (tag.getName().equals(to)) {
					break;
				}
				ghidra.program.model.listing.FunctionTag other = tags.getFunctionTag(to);
				if (other == null) {
					tag.setName(to);
					break;
				}
				if (!(op.has("merge") && op.get("merge").getAsBoolean())) {
					throw new IllegalArgumentException("a function tag " + to + " already exists");
				}
				for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
					if (f.getTags().contains(tag)) {
						f.addTag(to);
					}
				}
				tag.delete();
				break;
			}
			case "tag_delete": {
				ghidra.program.model.listing.FunctionTag tag = currentProgram.getFunctionManager()
						.getFunctionTagManager().getFunctionTag(op.get("tag").getAsString());
				if (tag != null) {
					tag.delete();
				}
				break;
			}
			case "prop_remove": {
				ghidra.program.model.util.PropertyMap<?> map =
					currentProgram.getUsrPropertyManager().getPropertyMap(op.get("map").getAsString());
				if (map != null) {
					map.remove(address(op));
				}
				break;
			}
			case "call_override": {
				ghidra.app.util.parser.FunctionSignatureParser parser = new ghidra.app.util.parser.FunctionSignatureParser(
					currentProgram.getDataTypeManager(), null);
				HighFunctionDBUtil.writeOverride(function(op), address(op, "callsite"),
					parser.parse(null, op.get("text").getAsString()));
				break;
			}
			case "call_override_remove": {
				Namespace space = HighFunction.findOverrideSpace(function(op));
				if (space != null) {
					for (Symbol s : currentProgram.getSymbolTable().getSymbols(address(op, "callsite"))) {
						if (s.getName().startsWith("prt") && s.getSymbolType() == ghidra.program.model.symbol.SymbolType.LABEL &&
							s.getParentNamespace().equals(space)) {
							s.delete();
						}
					}
				}
				break;
			}
			case "function_thunk":
				if (op.has("to") && getFunctionAt(address(op, "to")) == null) {
					throw new Exception("no function");
				}
				function(op).setThunkedFunction(op.has("to") ? getFunctionAt(address(op, "to")) : null);
				break;
			case "data_setting": {
				// Data.setLong, setString or clearSetting, of the data there or its component by path.
				ghidra.program.model.listing.Data data = getDataAt(address(op));
				if (data == null) {
					throw new Exception("no data there");
				}
				if (op.has("path")) {
					for (JsonElement i : op.getAsJsonArray("path")) {
						data = data.getComponent(i.getAsInt());
						if (data == null) {
							throw new Exception("no data there");
						}
					}
				}
				String name = op.get("name").getAsString();
				if (!op.has("value")) {
					data.clearSetting(name);
				}
				else if (op.get("value").getAsJsonPrimitive().isString()) {
					data.setString(name, op.get("value").getAsString());
				}
				else {
					data.setLong(name, op.get("value").getAsLong());
				}
				break;
			}
			case "markup_paste": {
				// Copy Special's Labels and Comments of a range (CodeBrowserClipboardProvider's
				// getCodeUnitInfo, which is private), pasted by CodeUnitInfoPasteCmd. What it
				// can't paste is its status message, not a failure.
				if (!op.has("from")) {
					throw new Exception("the oracle pastes from a range of the program");
				}
				boolean labels = !op.has("labels") || op.get("labels").getAsBoolean();
				boolean comments = !op.has("comments") || op.get("comments").getAsBoolean();
				Address from = address(op, "from");
				ghidra.program.model.address.AddressSet set =
					new ghidra.program.model.address.AddressSet(from, address(op, "end"));
				java.util.List<ghidra.app.util.CodeUnitInfo> infos = new java.util.ArrayList<>();
				java.util.Map<Address, ghidra.app.util.CodeUnitInfo> byAddress = new java.util.HashMap<>();
				java.util.function.Function<Address, ghidra.app.util.CodeUnitInfo> infoAt =
					a -> byAddress.computeIfAbsent(a, k -> {
						ghidra.app.util.CodeUnitInfo i = new ghidra.app.util.CodeUnitInfo((int) k.subtract(from));
						infos.add(i);
						return i;
					});
				if (labels) {
					for (ghidra.program.model.listing.Function f : currentProgram.getListing().getFunctions(set, true)) {
						infoAt.apply(f.getEntryPoint()).setFunction(f);
					}
					ghidra.program.model.symbol.SymbolIterator it =
						currentProgram.getSymbolTable().getPrimarySymbolIterator(set, true);
					while (it.hasNext()) {
						Address a = it.next().getAddress();
						infoAt.apply(a).setSymbols(currentProgram.getSymbolTable().getSymbols(a));
					}
				}
				if (comments) {
					ghidra.program.model.listing.CodeUnitIterator it = currentProgram.getListing()
							.getCodeUnitIterator(ghidra.program.model.listing.CodeUnit.COMMENT_PROPERTY, set, true);
					while (it.hasNext()) {
						ghidra.program.model.listing.CodeUnit cu = it.next();
						ghidra.app.util.CodeUnitInfo info = infoAt.apply(cu.getMinAddress());
						for (ghidra.program.model.listing.CommentType t : ghidra.program.model.listing.CommentType.values()) {
							String[] c = cu.getCommentAsArray(t);
							if (c != null && c.length > 0) {
								info.setComment(t, c);
							}
						}
					}
				}
				new ghidra.app.cmd.comments.CodeUnitInfoPasteCmd(address(op), infos, labels, comments)
						.applyTo(currentProgram);
				break;
			}
			case "make_string": {
				// The Strings panel's Make String and Make Char Array: MakeStringsTask on
				// a FoundString, which leaves out what's in the way without failing.
				ghidra.program.model.data.DataType foundType;
				switch (op.get("type").getAsString()) {
					case "string": foundType = ghidra.program.model.data.StringDataType.dataType; break;
					case "unicode": foundType = ghidra.program.model.data.UnicodeDataType.dataType; break;
					case "unicode32": foundType = ghidra.program.model.data.Unicode32DataType.dataType; break;
					case "string-utf8": foundType = ghidra.program.model.data.StringUTF8DataType.dataType; break;
					case "PascalString": foundType = ghidra.program.model.data.PascalStringDataType.dataType; break;
					case "PascalString255": foundType = ghidra.program.model.data.PascalString255DataType.dataType; break;
					case "PascalUnicode": foundType = ghidra.program.model.data.PascalUnicodeDataType.dataType; break;
					default: throw new Exception("not a string type: " + op.get("type").getAsString());
				}
				ghidra.program.util.string.FoundString string = new ghidra.program.util.string.FoundString(
					address(op), op.get("length").getAsInt(), foundType);
				ghidra.app.plugin.core.string.MakeStringsTask task = new ghidra.app.plugin.core.string.MakeStringsTask(
					currentProgram, string, op.has("offset") ? op.get("offset").getAsInt() : 0,
					op.has("alignment") ? op.get("alignment").getAsInt() : 1, flag(op, "auto_label"),
					flag(op, "alignment_nulls"), flag(op, "truncate"), flag(op, "char_array"));
				task.doRun(monitor);
				break;
			}
			case "string_translate":
			case "string_translation_shown": {
				// Translate Strings: TranslationSettingsDefinition, as the Manual translator,
				// Clear Translation and Toggle Show Translated Value use it.
				ghidra.program.model.listing.Data data = getDataAt(address(op));
				if (data == null) {
					throw new Exception("no data there");
				}
				if (op.has("path")) {
					for (JsonElement i : op.getAsJsonArray("path")) {
						data = data.getComponent(i.getAsInt());
						if (data == null) {
							throw new Exception("no data there");
						}
					}
				}
				if (!ghidra.program.model.data.StringDataInstance.isString(data)) {
					throw new Exception("not a string");
				}
				ghidra.program.model.data.TranslationSettingsDefinition t =
					ghidra.program.model.data.TranslationSettingsDefinition.TRANSLATION;
				if (kind.equals("string_translation_shown")) {
					t.setShowTranslated(data, !op.has("shown") || op.get("shown").getAsBoolean());
				}
				else if (op.has("translation")) {
					t.setTranslatedValue(data, op.get("translation").getAsString());
					t.setShowTranslated(data, true);
				}
				else {
					t.setTranslatedValue(data, null);
					t.clear(data);
				}
				break;
			}
			case "type_setting": {
				// getDefaultSettings of a stored type, or of its member by ordinal.
				ghidra.program.model.data.DataType dt =
					currentProgram.getDataTypeManager().getDataType(op.get("type").getAsString());
				if (dt == null) {
					throw new Exception("no stored data type " + op.get("type").getAsString());
				}
				ghidra.docking.settings.Settings settings = dt.getDefaultSettings();
				if (op.has("ordinal")) {
					settings = ((ghidra.program.model.data.Composite) dt).getComponent(op.get("ordinal").getAsInt()).getDefaultSettings();
				}
				String name = op.get("name").getAsString();
				if (!op.has("value")) {
					settings.clearSetting(name);
				}
				else if (op.get("value").getAsJsonPrimitive().isString()) {
					settings.setString(name, op.get("value").getAsString());
				}
				else {
					settings.setLong(name, op.get("value").getAsLong());
				}
				break;
			}
			case "data_format": {
				ghidra.program.model.listing.Data data = getDataAt(address(op));
				if (data == null) {
					throw new Exception("no data there");
				}
				if (op.has("format")) {
					data.setLong("format", op.get("format").getAsLong());
				}
				else {
					data.clearSetting("format");
				}
				break;
			}
			case "create_data":
				currentProgram.getListing().createData(address(op), type(op.get("type").getAsString()));
				break;
			case "structure_create": {
				// CreateStructureCmd, as DataPlugin's Create Structure action runs it.
				ghidra.app.cmd.data.CreateStructureCmd cmd;
				if (op.has("existing")) {
					// By its path (the oracle's type parser takes no category paths).
					DataType existing = currentProgram.getDataTypeManager().getDataType(op.get("existing").getAsString());
					if (!(existing instanceof ghidra.program.model.data.Structure structure)) {
						throw new Exception("no structure " + op.get("existing").getAsString());
					}
					refuseOutsideMemory(address(op), structure.getLength());
					refuseGrowingBefore(address(op), structure.getLength());
					cmd = new ghidra.app.cmd.data.CreateStructureCmd(structure, address(op));
				}
				else {
					// A structure longer than the length cleared fails in createData after the
					// clear, which Ghidra keeps; refused here before anything changes, as Geryon does.
					Address a = address(op);
					int length = op.get("length").getAsInt();
					String name = op.has("name") ? op.get("name").getAsString() : "struct";
					ghidra.program.model.data.Structure trial =
						ghidra.program.model.data.StructureFactory.createStructureDataType(currentProgram, a, length, name, true);
					if (trial.getLength() > length) {
						ghidra.program.model.address.AddressSet beyond =
							new ghidra.program.model.address.AddressSet(a.add(length), a.add(trial.getLength() - 1));
						ghidra.program.model.listing.CodeUnitIterator units = currentProgram.getListing().getCodeUnits(beyond, true);
						while (units.hasNext()) {
							ghidra.program.model.listing.CodeUnit u = units.next();
							if ((u instanceof ghidra.program.model.listing.Data d && !d.isDefined()) || u.getMinAddress().compareTo(a.add(length)) < 0) {
								continue;  // undefined, or cleared with the range it starts in
							}
							throw new Exception("Conflicting data exists at address " + u.getMinAddress() + " to " + u.getMaxAddress());
						}
					}
					refuseOutsideMemory(a, trial.getLength());
					refuseGrowingBefore(a, length);
					cmd = new ghidra.app.cmd.data.CreateStructureCmd(name, a, length);
				}
				if (!cmd.applyTo(currentProgram)) {
					throw new Exception(cmd.getStatusMsg());
				}
				break;
			}
			case "create_data_in_structure": {
				// DataPlugin.doCreateData on a member of structure or union data: the type
				// cloned to the program, then CreateDataInStructureCmd, or its background command
				// over a range. What Geryon refuses leaves the program as it was, where
				// Ghidra's command keeps what it did before failing (a range cleared, the type
				// resolved); so the command runs first on a copy of the structure, and an op that
				// fails there is refused before anything changes.
				com.google.gson.JsonArray p = op.getAsJsonArray("path");
				int[] path = new int[p.size()];
				for (int i = 0; i < path.length; i++) {
					path[i] = p.get(i).getAsInt();
				}
				DataType dt = type(op.get("type").getAsString()).clone(currentProgram.getDataTypeManager());
				boolean stack = op.has("stack_pointers") && op.get("stack_pointers").getAsBoolean();
				ghidra.program.model.listing.Data holder = currentProgram.getListing().getDefinedDataContaining(address(op));
				ghidra.program.model.listing.Data start = holder != null ? holder.getComponent(path) : null;
				if (start != null && start.getParent() != null && start.getParent().getBaseDataType() instanceof ghidra.program.model.data.Structure struct &&
					!(dt instanceof ghidra.program.model.data.FactoryDataType)) {
					DataType placed = ghidra.program.model.data.DataUtilities.reconcileAppliedDataType(start.getDataType(), dt, stack);
					boolean dynamic = placed instanceof ghidra.program.model.data.Dynamic;
					boolean sizable = placed instanceof ghidra.program.model.data.Dynamic d && d.canSpecifyLength();
					ghidra.program.model.data.Structure trial = (ghidra.program.model.data.Structure) struct.copy(currentProgram.getDataTypeManager());
					int index = start.getComponentIndex();
					if (!op.has("length")) {
						if (!dynamic && placed != DataType.DEFAULT) {
							ghidra.program.model.data.DataTypeInstance dti = ghidra.program.model.data.DataTypeInstance.getDataTypeInstance(placed, -1, false);
							if (dti != null) {
								trial.replace(index, dti.getDataType(), dti.getLength());
							}
						}
					}
					else if (!dynamic || sizable) {
						int length = op.get("length").getAsInt();
						ghidra.program.model.listing.Data last = start.getParent().getComponentContaining(
							(int) (start.getMinAddress().subtract(start.getParent().getMinAddress()) + length - 1));
						if (last != null) {
							for (int i = last.getComponentIndex(); i >= index; i--) {
								trial.clearComponent(i);
							}
							if (placed != DataType.DEFAULT) {
								int made = 0;
								while (length > 0) {
									ghidra.program.model.data.DataTypeInstance dti = ghidra.program.model.data.DataTypeInstance.getDataTypeInstance(placed, length, false);
									if (dti == null || dti.getLength() > length) {
										break;
									}
									length -= trial.replace(index + made, dti.getDataType(), dti.getLength()).getLength();
									made++;
								}
								if (made == 0) {
									throw new Exception("Not enough space");
								}
							}
						}
					}
				}
				if (op.has("length")) {
					ghidra.app.cmd.data.CreateDataInStructureBackgroundCmd cmd =
						new ghidra.app.cmd.data.CreateDataInStructureBackgroundCmd(address(op), path, op.get("length").getAsInt(), dt, stack);
					if (!cmd.applyTo(currentProgram, monitor)) {
						throw new Exception(String.valueOf(cmd.getStatusMsg()));
					}
				}
				else {
					ghidra.app.cmd.data.CreateDataInStructureCmd cmd = new ghidra.app.cmd.data.CreateDataInStructureCmd(address(op), path, dt, stack);
					if (!cmd.applyTo(currentProgram)) {
						throw new Exception(String.valueOf(cmd.getStatusMsg()));
					}
				}
				break;
			}
			case "flow_override": {
				ghidra.program.model.listing.Instruction instruction = getInstructionAt(address(op));
				if (instruction == null) {
					throw new Exception("no instruction");
				}
				instruction.setFlowOverride(ghidra.program.model.listing.FlowOverride.values()[op.get("override").getAsInt()]);
				break;
			}
			case "length_override": {
				ghidra.program.model.listing.Instruction instruction = getInstructionAt(address(op));
				if (instruction == null) {
					throw new Exception("no instruction");
				}
				instruction.setLengthOverride(op.get("length").getAsInt());
				break;
			}
			case "fall_through": {
				ghidra.program.model.listing.Instruction instruction = getInstructionAt(address(op));
				if (instruction == null) {
					throw new Exception("no instruction");
				}
				instruction.setFallThrough(op.has("to") ? address(op, "to") : null);
				break;
			}
			case "write_bytes": {
				String hex = op.get("hex").getAsString();
				byte[] bytes = new byte[hex.length() / 2];
				for (int i = 0; i < bytes.length; i++) {
					bytes[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
				}
				// setBytes keeps what it wrote before it runs out of memory; Geryon's edit is one step.
				if (!currentProgram.getMemory().getAllInitializedAddressSet().contains(address(op),
					address(op).add(bytes.length - 1))) {
					throw new Exception("not all initialized memory");
				}
				currentProgram.getMemory().setBytes(address(op), bytes);
				break;
			}
			case "patch": {
				// Patch Instruction's apply: AbstractSleighAssembler.patchProgram, what the bytes
				// overlap cleared, the bytes written and disassembled within them. (Only the assembler's
				// code: the oracle's patches carry no record.)
				if (!"assembler".equals(op.has("code") ? op.get("code").getAsString() : "")) {
					throw new Exception("only the assembler's patches are checked");
				}
				String hex = op.get("hex").getAsString();
				byte[] bytes = new byte[hex.length() / 2];
				for (int i = 0; i < bytes.length; i++) {
					bytes[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
				}
				Address at = address(op);
				Address end = at.add(bytes.length - 1);
				if (!currentProgram.getMemory().getAllInitializedAddressSet().contains(at, end)) {
					throw new Exception("not all initialized memory");
				}
				currentProgram.getListing().clearCodeUnits(at, end, false);
				currentProgram.getMemory().setBytes(at, bytes);
				Disassembler.getDisassembler(currentProgram, monitor, DisassemblerMessageListener.IGNORE)
						.disassemble(at, new AddressSet(at, end));
				break;
			}
			case "address_table_make": {
				// AutoTableDisassemblerPlugin.makeTables: each top as its model finds it
				// (AddressTable.getEntry, no existing check, the index looked for), then makeTable.
				int minimum = op.has("minimum_length") ? op.get("minimum_length").getAsInt() : 3;
				int alignment = op.has("alignment") ? op.get("alignment").getAsInt() : 1;
				int skip = op.has("skip") ? op.get("skip").getAsInt() : 0;
				boolean shifted = !op.has("shifted") || op.get("shifted").getAsBoolean();
				int offset = op.has("offset") ? op.get("offset").getAsInt() : 0;
				boolean autoLabel = !op.has("auto_label") || op.get("auto_label").getAsBoolean();
				for (com.google.gson.JsonElement top : op.getAsJsonArray("tops")) {
					Address at = currentProgram.getAddressFactory()
							.getAddress(top.getAsJsonObject().get("address").getAsString());
					ghidra.app.plugin.core.disassembler.AddressTable table =
						ghidra.app.plugin.core.disassembler.AddressTable.getEntry(currentProgram, at,
							monitor, false, minimum, alignment, skip, 0, shifted, true, false);
					if (table != null) {
						table.makeTable(currentProgram, offset, table.getNumberAddressEntries(), autoLabel);
					}
				}
				break;
			}
			case "address_table_disassemble": {
				// AutoTableDisassemblerPlugin.disassembleTable: the commands made first, for each
				// table's undefined, aligned targets, then run in order.
				int minimum = op.has("minimum_length") ? op.get("minimum_length").getAsInt() : 3;
				int alignment = op.has("alignment") ? op.get("alignment").getAsInt() : 1;
				int skip = op.has("skip") ? op.get("skip").getAsInt() : 0;
				boolean shifted = !op.has("shifted") || op.get("shifted").getAsBoolean();
				int offset = op.has("offset") ? op.get("offset").getAsInt() : 0;
				int align = currentProgram.getLanguage().getInstructionAlignment();
				java.util.List<ghidra.app.cmd.disassemble.DisassembleCommand> commands = new java.util.ArrayList<>();
				for (com.google.gson.JsonElement top : op.getAsJsonArray("tops")) {
					Address at = currentProgram.getAddressFactory()
							.getAddress(top.getAsJsonObject().get("address").getAsString());
					ghidra.app.plugin.core.disassembler.AddressTable table =
						ghidra.app.plugin.core.disassembler.AddressTable.getEntry(currentProgram, at,
							monitor, false, minimum, alignment, skip, 0, shifted, true, false);
					if (table == null) {
						continue;
					}
					Address[] elements = table.getTableElements();
					for (int i = offset; i < elements.length; i++) {
						Address target = ghidra.app.util.PseudoDisassembler
								.getNormalizedDisassemblyAddress(currentProgram, elements[i]);
						if (target.getOffset() % align != 0 ||
							currentProgram.getListing().getUndefinedDataAt(target) == null) {
							continue;
						}
						ghidra.app.cmd.disassemble.DisassembleCommand cmd =
							new ghidra.app.cmd.disassemble.DisassembleCommand(elements[i], null, true);
						cmd.setInitialContext(ghidra.app.util.PseudoDisassembler
								.getTargetContextRegisterValueForDisassembly(currentProgram, elements[i]));
						commands.add(cmd);
					}
				}
				for (ghidra.app.cmd.disassemble.DisassembleCommand cmd : commands) {
					cmd.applyTo(currentProgram, monitor);
				}
				break;
			}
			case "value_set": {
				// Edit Value's apply: PatchDataAction.accept and applyPatch, on the data at the
				// address (by its path, else Data.getPrimitiveAt there).
				Address at = address(op);
				ghidra.program.model.listing.Data data;
				if (op.has("path")) {
					com.google.gson.JsonArray p = op.getAsJsonArray("path");
					int[] path = new int[p.size()];
					for (int i = 0; i < path.length; i++) {
						path[i] = p.get(i).getAsInt();
					}
					ghidra.program.model.listing.Data top = currentProgram.getListing().getDataAt(at);
					data = top != null ? top.getComponent(path) : null;
				}
				else {
					ghidra.program.model.listing.Data top = currentProgram.getListing().getDataContaining(at);
					data = top != null ? top.getPrimitiveAt((int) at.subtract(top.getAddress())) : null;
				}
				if (data == null) {
					throw new Exception("no data there");
				}
				DataType dt = data.getBaseDataType();
				if (!dt.isEncodable()) {
					throw new Exception("not encodable");
				}
				byte[] encoded = dt.encodeRepresentation(op.get("text").getAsString(), data, data, data.getLength());
				Address start = data.getAddress();
				int oldLength = data.getLength();
				if (encoded.length != oldLength && data.getParent() != null) {
					throw new Exception("a member keeps its length");  // Geryon refuses it
				}
				if (!currentProgram.getMemory().getAllInitializedAddressSet().contains(start, start.add(encoded.length - 1))) {
					throw new Exception("not all initialized memory");
				}
				if (encoded.length != oldLength) {
					currentProgram.getListing().clearCodeUnits(start, start.add(encoded.length - 1), false);
				}
				currentProgram.getMemory().setBytes(start, encoded);
				if (encoded.length != oldLength) {
					currentProgram.getListing().createData(start, dt, encoded.length);
				}
				break;
			}
			case "block_create":
				if (op.has("fill")) {
					currentProgram.getMemory()
							.createInitializedBlock(op.get("name").getAsString(), address(op),
								op.get("length").getAsLong(), (byte) op.get("fill").getAsInt(), monitor,
								op.has("overlay"));
				}
				else {
					currentProgram.getMemory()
							.createUninitializedBlock(op.get("name").getAsString(), address(op),
								op.get("length").getAsLong(), op.has("overlay"));
				}
				break;
			case "block_create_mapped":
				if (op.get("bits").getAsBoolean()) {
					currentProgram.getMemory()
							.createBitMappedBlock(op.get("name").getAsString(), address(op),
								address(op, "mapped"), op.get("length").getAsLong(), false);
				}
				else {
					currentProgram.getMemory()
							.createByteMappedBlock(op.get("name").getAsString(), address(op),
								address(op, "mapped"), op.get("length").getAsLong(), false);
				}
				break;
			case "block_move":
				currentProgram.getMemory()
						.moveBlock(currentProgram.getMemory().getBlock(op.get("name").getAsString()),
							address(op, "to"), monitor);
				break;
			case "image_base":
				currentProgram.setImageBase(address(op), true);
				break;
			case "option_set":
				// A string option, stored as Options.setString stores one.
				if (!"string".equals(text(op, "type"))) {
					throw new IllegalArgumentException("option_set: only string options here");
				}
				currentProgram.getOptions(text(op, "list")).setString(text(op, "name"), text(op, "value"));
				break;
			case "compiler_spec":
				// LanguageProviderPlugin's Set Language with the program's own language.
				((ghidra.program.database.ProgramDB) currentProgram).setLanguage(currentProgram.getLanguage(),
					new ghidra.program.model.lang.CompilerSpecID(text(op, "compiler")), false, monitor);
				break;
			case "language": {
				// LanguageProviderPlugin's Set Language with another language: the
				// default translator, the compiler spec given or the translator's pick.
				ghidra.program.model.lang.Language language = ghidra.program.util.DefaultLanguageService.getLanguageService()
						.getLanguage(new ghidra.program.model.lang.LanguageID(text(op, "language")));
				ghidra.program.model.lang.CompilerSpecID compiler =
					op.has("compiler") ? new ghidra.program.model.lang.CompilerSpecID(text(op, "compiler")) : null;
				((ghidra.program.database.ProgramDB) currentProgram).setLanguage(language, compiler, false, monitor);
				break;
			}
			case "relocation_fixup": {
				ghidra.app.plugin.core.reloc.RelocationFixupHandler handler = null;
				for (ghidra.app.plugin.core.reloc.RelocationFixupHandler h : ghidra.util.classfinder.ClassSearcher
						.getInstances(ghidra.app.plugin.core.reloc.RelocationFixupHandler.class)) {
					if (h.handlesProgram(currentProgram)) {
						handler = h;
					}
				}
				new ghidra.app.plugin.core.reloc.RelocationFixupCommand(handler, address(op, "old"),
					address(op, "new")).applyTo(currentProgram, monitor);
				break;
			}
			case "block_set": {
				ghidra.program.model.mem.MemoryBlock block =
					currentProgram.getMemory().getBlock(op.get("name").getAsString());
				if (op.has("new_name")) {
					block.setName(op.get("new_name").getAsString());
				}
				if (op.has("comment")) {
					block.setComment(op.get("comment").getAsString());
				}
				if (op.has("flags")) {
					int flags = op.get("flags").getAsInt();
					block.setPermissions((flags & 4) != 0, (flags & 2) != 0, (flags & 1) != 0);
					block.setVolatile((flags & 8) != 0);
					block.setArtificial((flags & 16) != 0);
				}
				break;
			}
			case "block_split":
				currentProgram.getMemory()
						.split(currentProgram.getMemory().getBlock(op.get("name").getAsString()), address(op));
				break;
			case "block_join":
				currentProgram.getMemory()
						.join(currentProgram.getMemory().getBlock(op.get("name").getAsString()),
							currentProgram.getMemory().getBlock(op.get("other").getAsString()));
				break;
			case "block_remove":
				currentProgram.getMemory()
						.removeBlock(currentProgram.getMemory().getBlock(op.get("name").getAsString()), monitor);
				break;
			case "function_create_at":
				if (op.has("recreate") && op.get("recreate").getAsBoolean()) {
					// Re-create Function (CreateFunctionAction with allowExisting).
					if (!new ghidra.app.cmd.function.CreateFunctionCmd(null, address(op, "entry"), null, SourceType.USER_DEFINED, true, true)
							.applyTo(currentProgram, monitor)) {
						throw new Exception("not made");
					}
					break;
				}
				if (getFunctionAt(address(op, "entry")) != null) {
					throw new Exception("There's a function here already");
				}
				if (!new ghidra.app.cmd.function.CreateFunctionCmd(address(op, "entry"))
						.applyTo(currentProgram, monitor)) {
					throw new Exception("not made");
				}
				break;
			case "equate_set": {
				Address at = address(op);
				String name = op.get("name").getAsString();
				long wanted = op.get("value").getAsLong();
				ghidra.program.model.symbol.EquateTable table = currentProgram.getEquateTable();
				ghidra.program.model.symbol.Equate equate = table.getEquate(name);
				if (equate != null && equate.getValue() != wanted) {
					throw new Exception("Equate named " + name + " already exists");
				}
				if (equate == null) {
					equate = table.createEquate(name, wanted);
				}
				if (op.has("hash")) {
					equate.addReference(op.get("hash").getAsLong(), at);
				}
				else {
					equate.addReference(at, op.get("op_index").getAsInt());
				}
				break;
			}
			case "equate_clear": {
				Address at = address(op);
				int index = op.get("op_index").getAsInt();
				ghidra.program.model.symbol.EquateTable table = currentProgram.getEquateTable();
				for (ghidra.program.model.symbol.Equate equate : table.getEquates(at, index)) {
					equate.removeReference(at, index);
					if (equate.getReferenceCount() == 0) {
						table.removeEquate(equate.getName());
					}
					break;
				}
				break;
			}
			case "equate_remove":
				currentProgram.getEquateTable().removeEquate(op.get("name").getAsString());
				break;
			case "equate_rename": {
				ghidra.program.model.symbol.Equate equate =
					currentProgram.getEquateTable().getEquate(op.get("name").getAsString());
				if (equate == null) {
					throw new Exception("no equate");
				}
				equate.renameEquate(op.get("new_name").getAsString());
				break;
			}
			case "high_rename":
			case "high_isolate":
			case "high_retype":
			case "high_commit_params":
			case "high_commit_locals":
				high(function(op), op);
				break;
			case "function_flag":
				boolean on = op.get("on").getAsBoolean();
				switch (op.get("flag").getAsString()) {
					case "varargs":
						function(op).setVarArgs(on);
						refreshFunctions();
						break;
					case "inline":
						function(op).setInline(on);
						break;
					case "noreturn":
						function(op).setNoReturn(on);
						break;
					default:
						function(op).setCustomVariableStorage(on);
				}
				break;
			case "function_convention":
				function(op).setCallingConvention(op.get("name").getAsString());
				break;
			case "function_purge":
				function(op).setStackPurgeSize(op.get("purge").getAsInt());
				break;
			case "function_tag":
				if (op.get("on").getAsBoolean()) {
					function(op).addTag(op.get("tag").getAsString());
				}
				else {
					function(op).removeTag(op.get("tag").getAsString());
				}
				break;
			case "param_add":
				function(op).addParameter(
					new ParameterImpl(text(op, "name"), type(op.get("type").getAsString()),
						currentProgram),
					SourceType.USER_DEFINED);
				break;
			case "param_remove":
				function(op).removeParameter(op.get("ordinal").getAsInt());
				break;
			case "param_move":
				function(op).moveParameter(op.get("from").getAsInt(), op.get("to").getAsInt());
				break;
			case "local_add":
				function(op).addLocalVariable(
					new LocalVariableImpl(text(op, "name"), type(op.get("type").getAsString()),
						op.get("stack").getAsInt(), currentProgram),
					SourceType.USER_DEFINED);
				break;
			case "type_merge": {
				// MergeDataTypeAction.merge, a structure by StructureMerger's rules.
				DataType mergeTo = typeByPath(op.get("type").getAsString());
				DataType mergeFrom = typeByPath(op.get("from").getAsString());
				if (mergeTo == mergeFrom) {
					throw new Exception("You can't merge a datatype with itself!");
				}
				DataType merged = DataTypeUtilities.getMerger(mergeTo, mergeFrom).merge();
				mergeTo.replaceWith(merged);
				currentProgram.getDataTypeManager().replaceDataType(mergeFrom, mergeTo, false);
				if (!mergeTo.getName().equals(merged.getName())) {
					mergeTo.setName(merged.getName());
				}
				break;
			}
			case "union_facet": {
				// ForceUnionAction's write. Its transaction commits what's done before a failure
				// (a facet renamed, then its retype refused): refused up front instead.
				Function facetFunction = function(op);
				DataType facetType = typeByPath(op.get("type").getAsString());
				Address facetAt = address(op, "address");
				long facetHash = op.get("hash").getAsLong();
				boolean byAddress = !op.has("address_based") || op.get("address_based").getAsBoolean();
				refuseFacetResize(facetFunction, facetType, facetAt, facetHash, byAddress);
				HighFunctionDBUtil.writeUnionFacet(facetFunction, facetType, op.get("field").getAsInt(),
					facetAt, facetHash, byAddress, SourceType.USER_DEFINED);
				break;
			}
			case "stack_variable":
				function(op).getStackFrame()
						.createVariable(text(op, "name"), op.get("offset").getAsInt(),
							type(op.get("type").getAsString()), SourceType.USER_DEFINED);
				break;
			case "stack_clear":
				function(op).getStackFrame().clearVariable(op.get("offset").getAsInt());
				break;
			case "variable_rename":
				variable(op).setName(op.get("new_name").getAsString(), SourceType.USER_DEFINED);
				break;
			case "variable_retype":
				variable(op).setDataType(type(op.get("type").getAsString()), true,
					op.has("force") && op.get("force").getAsBoolean(), SourceType.USER_DEFINED);
				break;
			case "variable_comment":
				variable(op).setComment(op.get("comment").getAsString());
				break;
			case "variable_remove":
				function(op).removeVariable(variable(op));
				break;
			case "function_update":
				List<Variable> params = new ArrayList<>();
				for (JsonElement p : op.get("params").getAsJsonArray()) {
					JsonObject param = p.getAsJsonObject();
					params.add(new ParameterImpl(text(param, "name"),
						type(param.get("type").getAsString()), currentProgram,
						SourceType.USER_DEFINED));
				}
				Function f = function(op);
				Variable result = op.has("return")
						? new ReturnParameterImpl(type(op.get("return").getAsString()),
							currentProgram)
						: f.getReturn();
				f.updateFunction(op.has("convention") ? op.get("convention").getAsString() : null,
					result, params, FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, false,
					SourceType.USER_DEFINED);
				break;
			case "tree_create": {
				Listing listing = currentProgram.getListing();
				if (!(op.has("if_none") && op.get("if_none").getAsBoolean() && listing.getTreeNames().length > 0)) {
					listing.createRootModule(op.get("name").getAsString());
				}
				break;
			}
			case "tree_remove":
				currentProgram.getListing().removeTree(op.get("name").getAsString());
				break;
			case "tree_rename":
				currentProgram.getListing().renameTree(op.get("name").getAsString(), op.get("new_name").getAsString());
				break;
			case "module_create":
				treeModule(op, "parent").createModule(op.get("name").getAsString());
				break;
			case "fragment_create":
				treeModule(op, "module").createFragment(op.get("name").getAsString());
				break;
			case "group_link": {
				ProgramModule parent = treeModule(op, "parent");
				Group g = treeGroup(op, op.get("name").getAsString());
				if (g instanceof ProgramModule m) {
					parent.add(m);
				}
				else {
					parent.add((ProgramFragment) g);
				}
				break;
			}
			case "group_rename":
				treeGroup(op, op.get("name").getAsString()).setName(op.get("new_name").getAsString());
				break;
			case "group_reparent":
				treeModule(op, "to").reparent(op.get("name").getAsString(), treeModule(op, "from"));
				break;
			case "group_remove":
				if (!treeModule(op, "parent").removeChild(op.get("name").getAsString())) {
					throw new IllegalArgumentException(op.get("name").getAsString() + " isn't a child there");
				}
				break;
			case "group_comment":
				treeGroup(op, op.get("name").getAsString()).setComment(op.has("comment") ? op.get("comment").getAsString() : null);
				break;
			case "group_move":
				treeModule(op, "parent").moveChild(op.get("name").getAsString(), op.get("index").getAsInt());
				break;
			case "group_merge": {
				// Geryon merges a folder only into a parent of it, which is what the tree offers.
				ProgramModule parent = treeModule(op, "parent");
				Group g = treeGroup(op, op.get("name").getAsString());
				if (!(g instanceof ProgramModule) || !holds(parent, g)) {
					throw new IllegalArgumentException(op.get("name").getAsString() + " isn't a folder of " + parent.getName());
				}
				MergeFolderCmd cmd = new MergeFolderCmd(treeName(op), g.getName(), parent.getName());
				if (!cmd.applyTo(currentProgram)) {
					throw new IllegalArgumentException(cmd.getStatusMsg());
				}
				break;
			}
			case "fragment_move_into": {
				Group g = treeGroup(op, op.get("name").getAsString());
				if (!(g instanceof ProgramFragment frag)) {
					throw new IllegalArgumentException("no fragment " + op.get("name").getAsString());
				}
				frag.move(address(op), address(op, "end"));
				break;
			}
			default:
				throw new IllegalArgumentException("unknown edit " + kind);
		}
	}

	@Override
	protected void run() throws Exception {
		String path = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("ops=")) {
				path = arg.substring(4);
			}
		}
		for (String line : Files.readAllLines(Path.of(path), StandardCharsets.UTF_8)) {
			JsonObject op = JsonParser.parseString(line).getAsJsonObject();
			int functions = currentProgram.getFunctionManager().getFunctionCount();
			try {
				apply(op);
			}
			catch (Exception e) {
				// The same edits must fail on both sides.
				println("failed " + op.get("n").getAsInt() + " " + e.getMessage());
			}
			if (currentProgram.getFunctionManager().getFunctionCount() != functions) {
				refreshFunctions();
			}
			if (System.getenv("GERYON_TRACE_KEYS") != null) { // where the symbol ids part company
				println("KEY " + op.get("n").getAsInt() + " " +
					((ghidra.program.database.ProgramDB) currentProgram).getDBHandle()
							.getTable("Symbols")
							.getKey());
			}
			String watch = System.getenv("GERYON_WATCH_TYPE"); // which edit brings a type in
			if (watch != null && currentProgram.getDataTypeManager().getDataType(watch) != null) {
				println("WATCH " + line);
				watch = null;
				break;
			}
			Thread.sleep(2); // comment history groups what happened in the same millisecond
		}
	}

	// What's in memory until something else updates it, and what a reopened program works out again:
	// the storage varargs gave parameters, and the function object a thunk held when it was removed.
	private void refreshFunctions() {
		((ghidra.program.database.function.FunctionManagerDB) currentProgram.getFunctionManager())
				.invalidateCache(false);
	}

	// What the Edit Function dialog does with its signature field, through the same model.
	private void signature(Function function, String text) throws Exception {
		FunctionEditorModel model = new FunctionEditorModel(null, function);
		java.lang.reflect.Method set = FunctionEditorModel.class.getDeclaredMethod("setSignatureFieldText", String.class);
		java.lang.reflect.Method parse = FunctionEditorModel.class.getDeclaredMethod("parseSignatureFieldText");
		java.lang.reflect.Method apply = FunctionEditorModel.class.getDeclaredMethod("apply");
		set.setAccessible(true);
		parse.setAccessible(true);
		apply.setAccessible(true);
		set.invoke(model, text);
		try {
			parse.invoke(model);
		}
		catch (java.lang.reflect.InvocationTargetException e) {
			throw new Exception(e.getCause().getMessage());
		}
		java.lang.reflect.Method valid = FunctionEditorModel.class.getDeclaredMethod("isValid");
		java.lang.reflect.Method status = FunctionEditorModel.class.getDeclaredMethod("getStatusText");
		valid.setAccessible(true);
		status.setAccessible(true);
		if (!(Boolean) valid.invoke(model)) {
			throw new Exception((String) status.invoke(model));
		}
		// The dialog shows updateFunction's refusals but keeps what it did before them; Geryon's
		// edit is one step, so it's refused here, before there's anything to keep.
		for (ghidra.app.plugin.core.function.editor.ParamInfo param : model.getParameters()) {
			for (Symbol s : currentProgram.getSymbolTable().getSymbols(function)) {
				if (s.getSymbolType() != ghidra.program.model.symbol.SymbolType.PARAMETER &&
					s.getName().equals(param.getName())) {
					throw new Exception("Parameter name conflicts with a symbol within function");
				}
			}
		}
		if (!(Boolean) apply.invoke(model)) {
			throw new Exception("the dialog refused it");
		}
	}

	// What the decompiler's Rename Variable, Retype Variable, Commit Params/Return and Commit
	// Locals do, without their windows.
	private void high(Function function, JsonObject op) throws Exception {
		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.setOptions(new DecompileOptions());
			decompiler.toggleCCode(true);
			decompiler.toggleSyntaxTree(true);
			decompiler.setSimplificationStyle("decompile");
			decompiler.openProgram(currentProgram);
			DecompileResults results = decompiler.decompileFunction(function, 20, monitor);
			HighFunction high = results.getHighFunction();
			if (high == null) {
				throw new Exception("the decompile failed");
			}
			String kind = op.get("op").getAsString();
			if (kind.equals("high_commit_params")) {
				SourceType source = function.getSignatureSource() == SourceType.USER_DEFINED
						? SourceType.USER_DEFINED
						: SourceType.ANALYSIS;
				commitParams(high, true,
					HighFunctionDBUtil.ReturnCommitOption.COMMIT, source);
				return;
			}
			if (kind.equals("high_commit_locals")) {
				// resolveStorage throws for what nothing in the tree sets apart, part way through;
				// Geryon's edit is one step.
				for (java.util.Iterator<HighSymbol> it = high.getLocalSymbolMap().getSymbols(); it.hasNext();) {
					HighSymbol s = it.next();
					if (s.isParameter() || s instanceof EquateSymbol) {
						continue;
					}
					ghidra.program.model.pcode.HighVariable variable = s.getHighVariable();
					boolean unresolved =
						s.getFirstWholeMap() instanceof ghidra.program.model.pcode.DynamicEntry entry
								? entry.getHash() == 0
								: variable != null && variable.requiresDynamicStorage();
					if (unresolved && (variable == null ||
						ghidra.program.model.pcode.DynamicEntry.build(variable.getRepresentative())
								.getHash() == 0)) {
						throw new Exception("no variable");
					}
				}
				HighFunctionDBUtil.commitLocalNamesToDatabase(high, SourceType.USER_DEFINED);
				return;
			}
			List<HighSymbol> symbols = new ArrayList<>();
			high.getLocalSymbolMap().getSymbols().forEachRemaining(s -> {
				if (!(s instanceof EquateSymbol)) {
					symbols.add(s);
				}
			});
			if (symbols.isEmpty()) {
				throw new Exception("no symbols");
			}
			symbols.sort((a, b) -> compareBytes(a.getName(), b.getName()));
			if (System.getenv("GERYON_TRACE_HIGH") != null) { // what each side had to pick from
				println("TRACE " + op.get("n") + " " + results.getDecompiledFunction().getC());
				for (HighSymbol s : symbols) {
					println("TRACE " + s.getName() + " " + s.getDataType().getName() + " " + s.getStorage());
				}
			}
			HighSymbol symbol = symbols.get(op.get("pick").getAsInt() % symbols.size());
			Varnode spot = null;
			if (symbol.getHighVariable() != null) {
				Varnode[] instances = symbol.getHighVariable().getInstances();
				spot = instances[instances.length - 1];
			}
			java.lang.reflect.Method check = AbstractDecompilerAction.class.getDeclaredMethod(
				"checkFullCommit", HighSymbol.class, HighFunction.class);
			check.setAccessible(true);
			boolean commit = (Boolean) check.invoke(null, symbol, high);
			if (kind.equals("high_isolate")) {
				String name = op.get("new_name").getAsString();
				if (spot == null) {
					throw new Exception("no use");
				}
				if (!name.equals(symbol.getName())) {
					refuseName(function, name);
				}
				symbol = high.splitOutMergeGroup(spot.getHigh(), spot).getSymbol();
				refuseAutomatic(symbol);
				DataType wanted = symbol.getDataType();
				if (ghidra.program.model.data.Undefined.isUndefined(wanted)) {
					wanted = ghidra.program.model.data.AbstractIntegerDataType.getUnsignedDataType(
						wanted.getLength(), currentProgram.getDataTypeManager());
				}
				HighFunctionDBUtil.updateDBVariable(symbol, name, wanted, SourceType.USER_DEFINED);
				return;
			}
			if (kind.equals("high_rename")) {
				String name = op.get("new_name").getAsString();
				refuseName(function, name);
				if (commit) {
					spot = null;
				}
				if (spot != null && !symbol.isNameLocked()) {
					symbol = high.splitOutMergeGroup(spot.getHigh(), spot).getSymbol();
				}
				refuseAutomatic(symbol);
				if (commit) {
					commitParams(high, false,
						HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, function.getSignatureSource());
				}
				HighFunctionDBUtil.updateDBVariable(symbol, name, null, SourceType.USER_DEFINED);
				return;
			}
			DataType dt = type(op.get("type").getAsString());
			if (commit) {
				spot = null;
			}
			if (spot != null) {
				symbol = high.splitOutMergeGroup(spot.getHigh(), spot).getSymbol();
			}
			refuseAutomatic(symbol);
			if (!symbol.isParameter() && !symbol.getStorage().isHashStorage()) {
				// updateDBVariable clears what's in the way before it finds out it can't resize.
				DataType sized = dt.clone(currentProgram.getDataTypeManager());
				if (sized.getLength() != symbol.getSize()) {
					ghidra.program.model.listing.VariableUtilities.resizeStorage(symbol.getStorage(),
						sized, true, function);
				}
			}
			if (commit) {
				commitParams(high,
					function.getSignatureSource() != SourceType.DEFAULT,
					HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT, SourceType.USER_DEFINED);
			}
			HighFunctionDBUtil.updateDBVariable(symbol, null, dt, SourceType.USER_DEFINED);
		}
		finally {
			decompiler.dispose();
		}
	}

	// isSymbolInFunction, and on a thunk what updateDBVariable finds in what it thunks only once the
	// parameters have gone in.
	private void refuseName(Function function, String name) throws Exception {
		SymbolTable table = currentProgram.getSymbolTable();
		boolean taken = !table.getSymbols(name, function).isEmpty();
		if (function.isThunk()) {
			for (Symbol s : table.getSymbols(name, function.getThunkedFunction(true))) {
				taken |= s.getSymbolType() == SymbolType.PARAMETER || s.getSymbolType() == SymbolType.LOCAL_VAR;
			}
		}
		if (taken) {
			throw new Exception("Duplicate name");
		}
	}

	// updateDBVariable commits the parameters and only then finds it can't write this one.
	private void refuseAutomatic(HighSymbol symbol) throws Exception {
		if (symbol.isParameter() && symbol.getStorage().isAutoStorage()) {
			throw new Exception("Auto-parameter may not be modified");
		}
	}

	// Overlapping parameters can only be stored as themselves, and that update refuses them after
	// the first has gone in: an edit that keeps half of itself, which Geryon refuses whole.
	private void commitParams(HighFunction high, boolean useTypes,
			HighFunctionDBUtil.ReturnCommitOption returnCommit, SourceType source) throws Exception {
		LocalSymbolMap map = high.getLocalSymbolMap();
		for (int i = 0; i < map.getNumParams(); ++i) {
			for (int j = i + 1; j < map.getNumParams(); ++j) {
				if (map.getParamSymbol(i).getStorage().intersects(map.getParamSymbol(j).getStorage())) {
					throw new Exception("Variable storage conflict");
				}
			}
		}
		HighFunctionDBUtil.commitParamsToDatabase(high, useTypes, returnCommit, source);
	}

	private static int compareBytes(String a, String b) {
		return java.util.Arrays.compareUnsigned(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
	}
}
