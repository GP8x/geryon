#include "geryon/changeset/schema.hh"

#include <algorithm>
#include <map>

namespace geryon::changeset {

namespace {

FieldSpec field(std::string_view name, FieldKind kind, bool required = true) { return FieldSpec{name, kind, required, {}, {}}; }
FieldSpec optional(std::string_view name, FieldKind kind) { return field(name, kind, false); }
FieldSpec choice(std::string_view name, std::vector<std::string_view> choices) { return FieldSpec{name, FieldKind::Choice, true, std::move(choices), {}}; }
FieldSpec optional_choice(std::string_view name, std::vector<std::string_view> choices) { return FieldSpec{name, FieldKind::Choice, false, std::move(choices), {}}; }
FieldSpec address(std::string_view name = "address") { return field(name, FieldKind::Address); }
FieldSpec text(std::string_view name) { return field(name, FieldKind::Text); }
FieldSpec integer(std::string_view name) { return field(name, FieldKind::Int); }
FieldSpec flag(std::string_view name) { return field(name, FieldKind::Bool); }

/// A variable as param_add, local_add and function_update describe one.
std::vector<FieldSpec> variable_members() {
  // source: the variable's own, as a ParameterImpl made without one is USER_DEFINED; the item's otherwise.
  return {optional("name", FieldKind::Text), optional("type", FieldKind::Text), optional("stack", FieldKind::Int), optional("register", FieldKind::Text),
          optional("comment", FieldKind::Text), FieldSpec{"source", FieldKind::Choice, false, {"default", "analysis", "imported", "user"}, {}}};
}

std::vector<OpSpec> make_ops() {
  using K = FieldKind;
  const FieldSpec entry = address("entry");
  const FieldSpec ref_type = text("type");
  std::vector<FieldSpec> clear_options;
  for (std::string_view name : {"instructions", "data", "symbols", "comments", "properties", "functions", "registers", "equates", "user_references",
                                "analysis_references", "import_references", "default_references", "bookmarks"}) {
    clear_options.push_back(optional(name, K::Bool));
  }
  std::vector<FieldSpec> variable = variable_members();
  std::vector<FieldSpec> with_entry_variable = {entry};
  // A type to define: type_define's fields, and create_data's `define`.
  const std::vector<FieldSpec> type_definition = {
      choice("kind", {"struct", "union", "enum", "typedef", "function"}), text("path"), optional("description", K::Text), optional("length", K::Int),
      FieldSpec{"members", K::ObjectList, false, {}, {text("type"), optional("name", K::Text), optional("comment", K::Text), optional("length", K::Int), optional("offset", K::Int),
                                                      optional("bits", K::Int)}},
      FieldSpec{"values", K::ObjectList, false, {}, {text("name"), integer("value"), optional("comment", K::Text)}}, optional("type", K::Text),
      optional("auto_named", K::Bool), optional("pointer_type", K::Int), optional("offset_mask", K::Int), optional("component_offset", K::Int),
      optional("packing", K::Int)};
  with_entry_variable.insert(with_entry_variable.end(), variable.begin(), variable.end());
  const FieldSpec symbol_source = optional_choice("source", {"analysis", "ai", "imported", "user"});
  const std::vector<std::string_view> source_id_types = {"none", "unknown", "timestamp_64", "md5", "sha1", "sha256", "sha512"};
  const std::vector<FieldSpec> source_file = {text("path"), optional_choice("id_type", source_id_types), optional("identifier", K::Bytes)};
  const auto with_source_file = [&](std::vector<FieldSpec> more) {
    std::vector<FieldSpec> out = source_file;
    out.insert(out.end(), more.begin(), more.end());
    return out;
  };
  return {
      {"undo", "Undoes the last step.", {}, true},
      {"redo", "Redoes the step last undone.", {}, true},
      // Symbols and namespaces.
      {"create_label", "Adds a label, in a namespace given by its path or its id, its source the item's unless given. Gives its id.",
       {address(), text("name"), optional("namespace", K::Text), optional("namespace_id", K::Int), optional("pinned", K::Bool), symbol_source}},
      {"create_namespace",
       "Adds a namespace under a parent given by its path or its id, its source the item's unless given; with class, a class "
       "(SymbolTable.createClass). Gives its id.",
       {text("name"), optional("parent", K::Text), optional("parent_id", K::Int), symbol_source, optional("class", K::Bool)}},
      {"namespace_convert_class",
       "Converts a namespace, given by its path, to a class (SymbolManager.convertNamespaceToClass): what it holds moved into a new class of its "
       "name, which ends with the source ANALYSIS. A class stays as it is; a library is refused.",
       {text("path")}},
      {"symbol_pin", "Pins the symbol called `name` at the address, or unpins it with pinned false (SymbolDB.setPinned).",
       {address(), text("name"), optional("pinned", K::Bool)}},
      {"rename", "Renames the symbol called `name` at the address.", {address(), text("name"), text("new_name")}},
      {"symbol_rename_move", "Renames a symbol and moves it into a namespace by its id (Symbol.setNameAndNamespace).",
       {address(), text("name"), optional("namespace_id", K::Int), optional("id", K::Int), text("new_name"), integer("to_namespace_id"), symbol_source}},
      {"move", "Moves the symbol into another namespace, given by its path or its id.", {address(), text("name"), optional("namespace", K::Text), optional("to_namespace_id", K::Int)}},
      {"delete", "Removes the symbol.", {address(), text("name")}},
      {"set_primary", "Makes the symbol the primary one at its address (the one in the namespace of that id, if given).", {address(), text("name"), optional("namespace_id", K::Int)}},
      {"symbol_source", "Changes the symbol's source (SymbolDB.setSource); the one in the namespace of that id, if given, or the one of `id` (a variable's).",
       {address(), text("name"), optional("namespace_id", K::Int), optional("id", K::Int), choice("source", {"default", "analysis", "ai", "imported", "user"})}},
      {"set_primary_label", "Makes a label primary as Set Primary Label does: over a function, the function takes its name.", {address(), text("name")}},
      {"namespace_rename", "Renames a namespace, class or library, given by its path.", {text("path"), text("new_name")}},
      {"namespace_move", "Moves a namespace or class, given by its path, into another, the global one if none is given.", {text("path"), optional("to", K::Text)}},
      {"namespace_delete", "Removes a namespace, class or library, given by its path, with what's in it.", {text("path")}},
      // Comments and bookmarks.
      {"comment", "Sets a comment, or clears it with null.", {address(), choice("kind", {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"}), field("text", K::NullableText)}},
      {"comments_set",
       "Sets a code unit's comments (at its own address) as the comment box does, Ghidra's SetCommentsCmd: each kind given that isn't what's there, a "
       "{@symbol name} naming one symbol and a {@variable name} written as their addresses (CommentUtils.fixupAnnotations), NULs dropped; null clears one. "
       "Kinds not given are left.",
       {address(), optional("eol", K::NullableText), optional("pre", K::NullableText), optional("post", K::NullableText), optional("plate", K::NullableText),
        optional("repeatable", K::NullableText)}},
      {"bookmark", "Sets a bookmark.", {address(), text("type"), text("category"), text("comment")}},
      {"remove_bookmark", "Removes a bookmark.", {address(), text("type"), text("category")}},
      // Source files and the source map. A file is its path with an id of a type, none if neither's given.
      {"source_file_add", "Adds a source file (SourceFileManager.addSourceFile). Gives whether it wasn't there.", source_file},
      {"source_file_remove", "Removes a source file and its entries (removeSourceFile). Gives whether it was there.", source_file},
      {"source_map_add", "Says `length` bytes from `address` came from `line` of a source file the program has (addSourceMapEntry).",
       with_source_file({integer("line"), address(), integer("length")})},
      {"source_map_remove", "Removes the first entry of the file, line and length from `address` on (removeSourceMapEntry). Gives whether there was one.",
       with_source_file({integer("line"), address(), integer("length")})},
      {"source_map_transfer", "Makes one source file's entries another's, the `to_` fields naming it (transferSourceMapEntries).",
       with_source_file({text("to_path"), optional_choice("to_id_type", source_id_types), optional("to_identifier", K::Bytes)})},
      // References.
      {"ref_memory", "Adds a memory reference from an operand; its source is the item's unless given (\"default\" for one the reference it replaces had).",
       {address("from"), address("to"), integer("op_index"), ref_type, optional_choice("source", {"default", "analysis", "imported", "user"})}},
      {"ref_remove", "Removes a reference.", {address("from"), address("to"), integer("op_index")}},
      {"ref_external", "Adds an external reference from an operand to a library's label, at its address there if given (ReferenceManager.addExternalReference). Gives the location's EXTERNAL address.",
       {address("from"), text("library"), text("label"), optional("address", K::Text), integer("op_index"), ref_type}},
      {"external_location", "Finds or adds a library's location with that label, at its address there if given (ExternalManager.addExtLocation). Gives its EXTERNAL address.",
       {text("library"), text("label"), optional("address", K::Text)}},
      {"external_location_edit",
       "Edits the external location at an EXTERNAL address as Edit External Location does: moved into `library` (made if there's none, its "
       "program set to `path` if given), then its label and its address in that library (ExternalLocation.setLocation). No label gives it "
       "its original name back; a label a::b::name puts it in namespaces a::b under the library, made where they're not.",
       {address(), text("library"), optional("path", K::Text), optional("label", K::Text), optional("location", K::Text)}},
      {"external_location_function", "Makes the external location at an EXTERNAL address a function (ExternalLocation.createFunction).", {address()}},
      {"ref_symbol",
       "Set Operand Label: the reference shows the label `name` at its target, in `namespace` (the global one if none) "
       "(ReferenceManager.setAssociation); with no name, its target's primary label again (removeAssociation). A label only: a "
       "function's or an external's name is left as it is.",
       {address("from"), address("to"), integer("op_index"), optional("name", K::Text), optional("namespace", K::Text)}},
      {"ref_primary", "Makes a reference primary, or not.", {address("from"), address("to"), integer("op_index"), flag("primary")}},
      {"ref_stack", "Adds a stack reference from an operand.", {address("from"), integer("op_index"), integer("offset"), ref_type}},
      {"ref_offset", "Adds an offset reference from an operand: `to` is `offset` from its base (ReferenceManager.addOffsetMemReference).",
       {address("from"), address("to"), integer("op_index"), ref_type, integer("offset"), optional_choice("source", {"default", "analysis", "imported", "user"})}},
      {"ref_register", "Adds a register reference from an operand.", {address("from"), integer("op_index"), text("register"), ref_type}},
      {"ref_clear_from", "Removes every reference from an address.", {address("from")}},
      // Functions.
      {"function_create", "Makes a function with the body given, in the namespace of that id if given; with `thunk_of`, a thunk of the function there (createThunkFunction).",
       {entry, address("last"), optional("name", K::Text), optional("namespace_id", K::Int), optional("thunk_of", K::Address)}},
      {"function_create_at",
       "Makes a function as Create Function does, body and thunk worked out; with recreate, Re-create Function: the function holding it "
       "made again, its body worked out afresh (CreateFunctionCmd's recreateFunction).",
       {entry, optional("recreate", K::Bool)}},
      {"function_create_multiple",
       "Create Multiple Functions (CreateMultipleFunctionsCmd): from `address` to `end`, a function tried at each address none holds, what "
       "each takes in passed over. Gives how many it made.",
       {address(), address("end")}},
      {"function_create_body", "Makes a function with the body given as CreateFunctionCmd does (a thunk where that's what's there). Gives its symbol id, or null where a function was there already (one of an address fixed up as fixupFunctionBody fixes it).",
       {entry, FieldSpec{"body", K::ObjectList, false, {}, {address(), address("end")}}}},
      {"function_frame", "Sets a function's stack frame: its local size, its return address offset (StackFrame).", {entry, optional("local_size", K::Int), optional("return_offset", K::Int)}},
      {"function_remove", "Removes a function.", {entry}},
      {"function_return", "Sets a function's return type.", {entry, text("type")}},
      {"function_thunk", "Makes a function a thunk of another, or not.", {entry, optional("to", K::Address)}},
      {"function_flag", "Turns a function's flag on or off.", {entry, choice("flag", {"varargs", "inline", "noreturn", "custom"}), flag("on")}},
      {"function_convention", "Sets a function's calling convention.", {entry, text("name")}},
      {"function_purge", "Sets a function's stack purge.", {entry, integer("purge")}},
      {"function_call_fixup", "Sets a function's call fixup, or clears it.", {entry, optional("name", K::Text)}},
      {"function_tag", "Adds a tag to a function, or takes it off.", {entry, text("tag"), flag("on")}},
      {"tag_create", "Makes a function tag, if there's none of that name (FunctionTagManager.createFunctionTag).", {text("tag"), optional("comment", K::Text)}},
      {"tag_comment", "Sets a function tag's comment (FunctionTag.setComment).", {text("tag"), text("comment")}},
      {"tag_rename", "Renames a function tag; onto a name another tag has it's refused, or with `merge` its functions go to that tag and it goes.",
       {text("tag"), text("new_name"), optional("merge", K::Bool)}},
      {"tag_delete", "Deletes a function tag, taking it off every function (FunctionTag.delete).", {text("tag")}},
      {"function_update", "Replaces a function's parameters and return (Function.updateFunction): their storage worked out unless `mode` is custom; with `force`, what's in the way goes.",
       {entry, FieldSpec{"params", K::ObjectList, true, {}, variable}, optional("return", K::Text), optional("convention", K::Text),
        optional_choice("mode", {"dynamic_formal", "dynamic_all", "custom"}), optional("force", K::Bool)}},
      {"function_apply",
       "Applies another function's name or signature to this one, as Function Comparison's Apply does (FunctionUtility): `what` is name "
       "(applyNameAndNamespace: its name and source, in the namespace of its path, made here where there's none), signature (applySignature with "
       "empty composites: a composite this program has no equivalent of comes empty) or signature_types (applySignature, the types whole), both "
       "taking its convention and custom storage between programs of the same language and compiler spec, its return, parameters, inline, "
       "no-return, varargs and call fixup, then its name. `other` is the other function's entry, in `from` (an open program the host names) or "
       "else this program.",
       {entry, choice("what", {"name", "signature", "signature_types"}), text("other"), optional("from", K::Text)}},
      {"diff_apply",
       "Program Diff's Apply: writes what the open program `from` has where this one differs from it, as ProgramMergeManager.merge does, "
       "the differences found now (aligned by `align`: same, image_base or blocks) within `within` (this program's addresses; all the memory "
       "both have without). Each kind's setting is ignore, replace or merge as the Diff window's Apply Settings are (labels: ignore, replace, "
       "merge, or merge_primary to set the primary label as `from` has it); the defaults are Ghidra's: replace for the context, bytes, code "
       "units, references, bookmarks, properties and functions, merge for comments and function tags, merge_primary for labels, ignore for "
       "the source map. Gives Ghidra's messages where there are any.",
       {text("from"), optional_choice("align", {"same", "image_base", "blocks"}), FieldSpec{"within", K::ObjectList, false, {}, {address(), address("end")}},
        optional_choice("program_context", {"ignore", "replace"}), optional_choice("bytes", {"ignore", "replace"}),
        optional_choice("code_units", {"ignore", "replace"}), optional_choice("references", {"ignore", "replace"}),
        optional_choice("plate_comments", {"ignore", "replace", "merge"}), optional_choice("pre_comments", {"ignore", "replace", "merge"}),
        optional_choice("eol_comments", {"ignore", "replace", "merge"}), optional_choice("repeatable_comments", {"ignore", "replace", "merge"}),
        optional_choice("post_comments", {"ignore", "replace", "merge"}), optional_choice("labels", {"ignore", "replace", "merge", "merge_primary"}),
        optional_choice("bookmarks", {"ignore", "replace"}), optional_choice("properties", {"ignore", "replace"}),
        optional_choice("functions", {"ignore", "replace"}), optional_choice("function_tags", {"ignore", "replace", "merge"}),
        optional_choice("source_map", {"ignore", "replace"})}},
      {"analysis_command", "Runs one of the commands loaders run after them over functions: FunctionPurgeAnalysisCmd, or NewFunctionStackAnalysisCmd (forced).",
       {choice("command", {"function_purge", "function_stack"}), FieldSpec{"entries", K::ObjectList, true, {}, {address()}}}},
      {"apply_function_types",
       "Applies function definitions to the functions and labels of their names, as the Data Types panel's Apply Function Data Types does "
       "(ApplyFunctionDataTypesCmd): the definitions in each of `from`'s categories and those below them (`archive`: an open archive or program the "
       "host names, else a .gdt file; `category`: default the root), by name (one defined differently in two places is none, and gets a bookmark "
       "with `bookmarks`), go to the functions of that name, \"thunk\" and it, or either after an underscore; a label where code could start "
       "becomes a function first. Every symbol without `ranges`, else the functions and labels in them. A function whose signature is as trusted "
       "as the item's source keeps it unless `always_replace` (default true).",
       {FieldSpec{"from", K::ObjectList, true, {}, {text("archive"), optional("category", K::Text)}},
        FieldSpec{"ranges", K::ObjectList, false, {}, {address(), optional("end", K::Address)}}, optional("always_replace", K::Bool), optional("bookmarks", K::Bool)}},
      {"signature", "Sets a function's signature from C.", {entry, text("text")}},
      {"function_prototype",
       "Applies a TYPEINFO_CMT's C prototype as FunctionsXmlMgr does: parsed as CParserUtils.parseSignature parses one declaration, then applied by "
       "ApplyFunctionSignatureCmd (a default name taken). Gives what came of it: `outcome` \"applied\", \"unparsed\" (`unsupported` where it's outside CParser's "
       "prototype subset) or \"failed\", which keeps what the apply had done, and a `message`.",
       {entry, text("text")}},
      {"call_override", "Overrides the signature called at a call site.", {entry, address("callsite"), text("text")}},
      {"call_override_remove", "Removes a call site's override.", {entry, address("callsite")}},
      // Variables.
      {"param_add", "Adds a parameter.", with_entry_variable},
      {"param_remove", "Removes a parameter by its ordinal.", {entry, integer("ordinal")}},
      {"param_move", "Moves a parameter to another ordinal.", {entry, integer("from"), integer("to")}},
      {"local_add", "Adds a local variable.", with_entry_variable},
      {"union_facet",
       "Force Union Field (HighFunctionDBUtil.writeUnionFacet): the union `type` (or a pointer to one) read as its `field` (from 0; -1 for none) at "
       "`address`, by everything there unless `address_based` is false, when only what `hash` (DynamicHash's) finds. Stored as Ghidra stores it: "
       "a local named unionfacet… in the hash's storage.",
       {entry, text("type"), integer("field"), address("address"), integer("hash"), optional("address_based", K::Bool)}},
      {"stack_variable", "Makes a stack variable at an offset.", {entry, optional("name", K::Text), integer("offset"), text("type")}},
      {"stack_clear", "Removes the stack variable at an offset.", {entry, integer("offset")}},
      {"variable_rename", "Renames a variable.", {entry, text("name"), text("new_name")}},
      {"variable_retype", "Changes a variable's type.", {entry, text("name"), text("type"), optional("force", K::Bool)}},
      {"variable_comment", "Sets a variable's comment.", {entry, text("name"), text("comment")}},
      {"variable_remove", "Removes a variable.", {entry, text("name")}},
      // What the decompiler shows: `pick` chooses among its variables by name.
      // The decompiler's ops work from a decompile of the function as it is: the one made as they
      // apply, or `decompiled`, the decompiler's own output for it, where whoever wrote the item
      // made it of the same program and nothing has changed since. A variable is the one called
      // `name`, or the `pick`th of them by name.
      {"high_commit_params", "Commits the decompiler's parameters.", {entry, optional("decompiled", K::Bytes)}},
      {"high_commit_locals", "Commits the decompiler's locals.", {entry, optional("decompiled", K::Bytes)}},
      {"high_rename",
       "Renames a decompiler variable, the one called `name` or the `pick`th by name. With `storage` (and `first_use`), the one mapped there where "
       "the decompile has one: the names the decompiler makes up are numbered (uVar1, uVar2), and naming one of a function's variables numbers the "
       "rest again.",
       {entry, optional("pick", K::Int), optional("name", K::Text), optional("storage", K::Text), optional("first_use", K::Address), text("new_name"),
        optional("decompiled", K::Bytes)}},
      {"high_isolate",
       "Splits out a decompiler variable, the one called `name` or the `pick`th by name (with `storage` and `first_use`, as high_rename finds it), "
       "under a new name.",
       {entry, optional("pick", K::Int), optional("name", K::Text), optional("storage", K::Text), optional("first_use", K::Address), text("new_name"),
        optional("decompiled", K::Bytes)}},
      {"high_retype",
       "Changes the type of a decompiler variable, the one called `name` or the `pick`th by name (with `storage` and `first_use`, as high_rename "
       "finds it).",
       {entry, optional("pick", K::Int), optional("name", K::Text), optional("storage", K::Text), optional("first_use", K::Address), text("type"),
        optional("decompiled", K::Bytes)}},
      {"high_apply",
       "Applies another decompile's variable to this one's, as Function Comparison's Variable Name and Variable Type applies do (HighFunctionDBUtil"
       ".updateDBVariable, without splitting or committing the rest): the decompiler variable called `name` or the `pick`th by name, or the global at "
       "`global` (one the decompile has), takes `new_name` and `type`, each where given. With `storage` (and `first_use`), the variable is the one "
       "mapped there, as the database knows a local, where the decompile has one; its name may have moved on since the item was made. With `from` (an open program the host names) `type` is that program's, as its "
       "path names it (a pointer \"… *\", an array \"…[n]\"), resolved here with the default handler, and with `skeleton` first made a skeleton, "
       "each composite this program has no equivalent of empty (DataTypeCleaner). A global takes its type as setGlobalDataType gives it (the data "
       "there, made where there's room) and its name as RenameLabelCmd does.",
       {entry, optional("pick", K::Int), optional("name", K::Text), optional("storage", K::Text), optional("first_use", K::Address), optional("global", K::Address),
        optional("new_name", K::Text), optional("type", K::Text), optional("from", K::Text), optional("skeleton", K::Bool), optional("decompiled", K::Bytes)}},
      // Code and data.
      {"disassemble",
       "Disassembles from an address, following flows (not with follow false: falling through only); with `end`, only within [address, end], "
       "with `within`, only within those ranges; with sweep, from each address of those ranges no code unit holds yet (Disassemble Static's "
       "DisassembleCommand(set, set, false) with follow false). Gives the ranges it made.",
       {address(), optional("end", K::Address), FieldSpec{"within", K::ObjectList, false, {}, {address(), address("end")}}, optional("follow", K::Bool),
        optional("sweep", K::Bool)}},
      {"clear", "Clears code units.", {address(), address("end")}},
      {"clear_flow",
       "Clear Flow and Repair (ClearFlowAndRepairCmd): the code flowing from `address` (to `end`) cleared, its data too if asked, its labels "
       "if asked, and the flows into what's left repaired if asked.",
       {address(), optional("end", K::Address), optional("data", K::Bool), optional("labels", K::Bool), optional("repair", K::Bool)}},
      {"clear_options", "Clears what the options choose.", {address(), address("end"), FieldSpec{"options", K::Object, true, {}, clear_options}}},
      {"create_data",
       "Applies a data type. With `clear`, as DataUtilities.createData: the same type there stays, and that ClearDataMode's conflicts go. With `define` (a "
       "type_define's fields) in place of `type`, the type is resolved in the same step, so only if the data is made, after the definitions `with` "
       "lists (the types its members name); gives its path. With `from` (an "
       "open archive or program the host names, else a .gdt file), `type` is a path there, cloned and resolved into the program in the same step.",
       {address(), optional("type", K::Text), FieldSpec{"clear", K::Choice, false, {"space", "single", "undefined", "default", "all"}, {}}, optional("length", K::Int),
        FieldSpec{"define", K::Object, false, {}, type_definition}, FieldSpec{"with", K::ObjectList, false, {}, type_definition}, optional("from", K::Text)}},
      {"create_data_over",
       "Fills ranges with data of a type, as a type dropped on the listing's selection does (CreateDataBackgroundCmd): refused where they hold an "
       "instruction; each range cleared, then the type made at its start and after each one until the range is full or it no longer fits. With "
       "`from` (an open archive or program the host names, else a .gdt file), `type` is that one's, cloned and resolved into the program first. Gives "
       "how many it made.",
       {FieldSpec{"ranges", K::ObjectList, true, {}, {address(), optional("end", K::Address)}}, text("type"), optional("from", K::Text)}},
      {"type_define", "Resolves a data type, as DataTypeManager.resolve: an equivalent type at its path stays, else it's made, as a .conflict if its name is taken. Gives its path.",
       type_definition},
      {"type_resolve", "Resolves a type as written (a built-in, or a pointer or array of another), as DataTypeManager.resolve. Gives its path.", {text("type")}},
      {"type_parse",
       "Parses C headers into the program or archive as Parse C Source does, in one step: a parser profile's (.prf) files, options and "
       "include paths, then those given, one a line; maps are FROM=TO lines over the profile's paths. The mode is Ghidra's for one of "
       "Ghidra's shipped profiles, a profile of the user's own, else the standards mode. In Ghidra's mode what the C parser made before it "
       "stopped stays, as Ghidra keeps it; the standards mode skips each declaration with an error. Its settings: "
       "predefined (a macro set's id, or none), sizes (compiler or archive), error_limit, apply_with_errors, compiler_layouts, categories, "
       "functions_category, defines, name_function_objects, rename_typedef_enums, write_output, includes_case (msvc, always or never). "
       "Gives {ok, preprocessed, mode, made: {kind: "
       "count}, count, cpp, c, thrown}, and in the standards mode {errors, warnings, skipped, applied, predefined, laid_out, differ, problems}.",
       {optional("profile", K::Text), optional("files", K::Text), optional("includes", K::Text), optional("options", K::Text), optional("maps", K::Text),
        optional("cwd", K::Text), optional_choice("mode", {"ghidra", "standard"}), optional("predefined", K::Text),
        optional_choice("sizes", {"compiler", "archive"}), optional("error_limit", K::Int), optional("apply_with_errors", K::Bool),
        optional("compiler_layouts", K::Bool), optional("categories", K::Bool), optional("functions_category", K::Bool), optional("defines", K::Bool),
        optional("name_function_objects", K::Bool), optional("rename_typedef_enums", K::Bool), optional("write_output", K::Bool),
        optional_choice("includes_case", {"msvc", "always", "never"})}},
      {"type_from_archive",
       "Resolves a type of a data type archive (a .gdt, by its file's path) into the program, as DataTypeManager.resolve does with the conflict handler named "
       "(default: rename and add), its source archive, universal id and times kept. Gives its path here.",
       {text("archive"), text("type"), optional_choice("handler", {"default", "replace", "keep", "replace_empty", "dwarf"})}},
      {"type_member_replace",
       "Puts a member in a structure that isn't packed at an offset, over what's there (StructureDB.replaceAtOffset), or in place of the member of an "
       "ordinal in any structure (Structure.replace: an undefined byte takes the undefined bytes after it it needs, a bit-field takes every bit-field "
       "over its bytes with it).",
       {text("type"), optional("offset", K::Int), optional("ordinal", K::Int), text("member"), optional("length", K::Int), optional("name", K::Text),
        optional("comment", K::Text)}},
      {"type_member_add", "Adds a member to the end of a structure that isn't packed, or to a union (Structure.add, Union.add).",
       {text("type"), text("member"), optional("length", K::Int), optional("name", K::Text), optional("comment", K::Text)}},
      {"type_member_insert",
       "Inserts a member into a structure or union before the member of that ordinal, or at the end for the count (Composite.insert); or into a "
       "structure at an offset, what's there and after it moving along (Structure.insertAtOffset).",
       {text("type"), optional("ordinal", K::Int), optional("offset", K::Int), text("member"), optional("length", K::Int), optional("name", K::Text),
        optional("comment", K::Text)}},
      {"type_edit",
       "A type editor's Apply: a copy of a stored structure or union (`type`), or of a new one (`new`: its kind and path), made as the "
       "editors make theirs (CompositeViewerDataTypeManager), takes the `edits` (type ops on the copy, its own path naming it), then is applied "
       "back as CompEditorModel.apply does: renamed where the copy's name differs, its description set, replaceWith of the copy, and moved where "
       "its category differs; a new one resolved. A type the edits name that the copy hasn't is the target's, cloned in. The target's structures and "
       "unions the copy holds or points to that the edits changed are applied first, innermost first, each by replaceWith. Gives its path.",
       {optional("type", K::Text), FieldSpec{"new", K::Object, false, {}, {choice("kind", {"struct", "union"}), text("path")}},
        FieldSpec{"edits", K::ItemList, true, {}, {}}}},
      {"type_member_edit",
       "Sets the name or comment of a structure's or union's member of that ordinal (DataTypeComponent.setFieldName and setComment): a key left out "
       "stays, null or blank clears it. An undefined byte's are left as they are.",
       {text("type"), integer("ordinal"), optional("name", K::NullableText), optional("comment", K::NullableText)}},
      {"type_member_fit",
       "Tells a structure that a member type's size changed (StructureDB.dataTypeSizeChanged): its members of that type that are shorter than it "
       "take the undefined bytes after them, the last growing the structure; a packed one is packed again. What the type editors do after an insert "
       "or a clear.",
       {text("type"), text("member")}},
      {"type_member_delete", "Deletes the members of those ordinals (a structure's undefined bytes count) from a structure or union (Composite.delete).",
       {text("type"), FieldSpec{"ordinals", K::IntList, true, {}, {}}}},
      {"type_member_clear", "Makes a structure's member of that ordinal undefined bytes (Structure.clearComponent).", {text("type"), integer("ordinal")}},
      {"type_bitfield_insert",
       "Inserts a bit-field of an integer or enum base: at an offset of a structure (Structure.insertBitFieldAt), before the member of an ordinal "
       "(insertBitField; a union's takes no width or bit offset), or at the end without either (Composite.addBitField).",
       {text("type"), text("base"), integer("bits"), optional("ordinal", K::Int), optional("offset", K::Int), optional("byte_width", K::Int),
        optional("bit_offset", K::Int), optional("name", K::Text), optional("comment", K::Text)}},
      {"type_packing", "Sets a structure's or union's packing: \"disabled\", \"default\" or a value (setPackingEnabled, setToDefaultPacking, setExplicitPackingValue).",
       {text("type"), FieldSpec{"packing", K::Scalar, true, {}, {}}}},
      {"type_alignment",
       "Sets a structure's or union's minimum alignment: \"default\", \"machine\" or a value (setToDefaultAligned, setToMachineAligned, "
       "setExplicitMinimumAlignment).",
       {text("type"), FieldSpec{"alignment", K::Scalar, true, {}, {}}}},
      {"type_length", "Sets the length of a structure that isn't packed: shorter takes away the members from there on, longer adds undefined bytes (Structure.setLength).",
       {text("type"), integer("length")}},
      {"type_replace_definition",
       "Replaces a stored type's definition with one of its own kind, as type_define would make it (DataType.replaceWith): its name and category "
       "stay. What the type editors' Apply does.",
       {text("type"), FieldSpec{"define", K::Object, true, {}, type_definition}}},
      {"type_enum_add", "Adds a value to an enum, a name it hasn't and a value in its range (Enum.add).",
       {text("type"), text("name"), integer("value"), optional("comment", K::Text)}},
      {"type_enum_remove", "Removes an enum's value of that name, if it has one (Enum.remove).", {text("type"), text("name")}},
      {"type_setting",
       "Sets one of a type's default settings to a number or a string, or clears it without a value; with an ordinal, its member's. Outside a "
       "program only a typedef's typedef settings change, as Java takes them (getDefaultSettings().setLong, setString, clearSetting).",
       {text("type"), text("name"), optional("value", K::Scalar), optional("ordinal", K::Int)}},
      {"type_function_return", "Sets a function definition's return type (FunctionDefinition.setReturnType).", {text("type"), text("return")}},
      {"type_rename", "Renames a stored type (DataType.setName); a pointer's, an array's or a built-in's name stays its own.", {text("type"), text("name")}},
      {"type_move",
       "Moves a stored type to a category, made if need be (DataType.setCategoryPath); its pointers and arrays there follow it. With a handler, a "
       "type of its name there is settled as Category.moveDataType settles it (default: the moved one renamed .conflict; replace: it replaces that one; "
       "keep: that one replaces it).",
       {text("type"), text("category"), optional_choice("handler", {"default", "replace", "keep", "replace_empty", "dwarf"})}},
      {"type_copy",
       "Copies a type into a category, as the Data Types panel's paste does (DataTypeTreeCopyMoveTask.copyDataType): from this manager, DataType.copy "
       "(an identity of its own; Copy_N_of_ in its own category); from another (`from`: an open archive or program the host names, else a .gdt file), "
       "the type itself, keeping its source archive and universal id, to the root in its own category; then Category.addDataType with the handler. Gives "
       "what it resolved to.",
       {text("type"), text("category"), optional("from", K::Text), optional_choice("handler", {"default", "replace", "keep", "replace_empty", "dwarf"})}},
      {"type_update",
       "Updates a type taken from an archive (`from`: an open archive the host names, else a .gdt file) to the archive's, as Update and Revert do "
       "(DataTypeSynchronizer.updateAssumingTransactionsOpen): the archive's type resolved with the replace handler, named and described as there, its "
       "change times the archive's. Gives its path.",
       {text("type"), text("from")}},
      {"type_commit",
       "The archive's side of Commit (commitAssumingTransactionsOpen): the type of the client manager `from` (a program or archive the host names) "
       "resolved into this archive with the replace handler, named and described as there, its change time the client's. The client's side is "
       "type_associate and type_sync_mark, applied to it first. Gives its path here.",
       {text("type"), text("from")}},
      {"type_associate",
       "Associates a type and what it holds, those of this manager's own, with an archive (DataTypeManager.associateDataTypeWithArchive): the archive "
       "(`archive`, as `from` names one) their source, their change times now. A type already taken from an archive is left as it is, as "
       "Associate With Archive leaves it; with `commit`, as a commit associates it, one taken from this archive has what it holds associated too.",
       {text("type"), text("archive"), optional("commit", K::Bool)}},
      {"type_sync_mark", "A commit's client side, after type_associate: the type's last change in its source archive set to its last change.", {text("type")}},
      {"type_sync_times", "Sets a type's change times to its source archive's type's (DataTypeSyncInfo.syncTimes), `from` that archive.",
       {text("type"), text("from")}},
      {"type_disassociate", "Disassociates a type from its source archive (DataTypeManager.disassociate): no source, and an identity of its own.", {text("type")}},
      {"archive_mark_synchronized",
       "Marks a source archive synchronized (DataTypeSynchronizer.markSynchronized): its record here not dirty, its last sync time the archive's "
       "own last change; `from` the archive.",
       {text("from")}},
      {"archive_sync_clean",
       "Syncs the times of the types taken from an archive that differ from its own only in their times, and marks the archive synchronized if "
       "none differs otherwise (DataTypeSynchronizer.reSyncOutOfSyncInTimeOnlyDataTypes); `from` the archive.",
       {text("from")}},
      {"archive_refresh_sync",
       "Refresh Sync Indicators (DataTypeSynchronizer.reSyncDataTypes): archive_sync_clean, then each type in sync by its times that differs from "
       "the archive's made a conflict, and if any, the archive's record dirty with no last sync; `from` the archive.",
       {text("from")}},
      {"archive_remove_source",
       "Removes a source archive (DataTypeManager.removeSourceArchive): each type still taken from it disassociated, then its record; `from` the "
       "open archive or `archive_id` its universal id in hex.",
       {optional("from", K::Text), optional("archive_id", K::Text)}},
      {"archive_source_name",
       "Names a source archive's record as the open archive is named (Update Source Archive Names); `from` the archive.", {text("from")}},
      {"category_copy",
       "Copies a category, those below it and their types into another (Category.copyCategory): copies from this manager, the types themselves from "
       "another (`from`, as type_copy's), each added with the handler; categories and types by name. Not into itself or below it.",
       {text("path"), text("to"), optional("from", K::Text), optional_choice("handler", {"default", "replace", "keep", "replace_empty", "dwarf"})}},
      {"archive_architecture",
       "Sets an archive's program architecture, as the Data Types panel's Set Architecture does (StandAloneDataTypeManager.setProgramArchitecture, "
       "TRANSLATE, or with `update` clear, CLEAR): its language and compiler spec (`version`, the language's, where the host can't look it up), the data organization that "
       "goes with them, and, where that changed, every composite laid out again under it, each after those it holds (doCompositeFixup). Without "
       "`language` and `compiler`, clears it (clearProgramArchitecture): the default organization. An archive's only.",
       {optional("language", K::Text), optional("compiler", K::Text), optional("version", K::Text), optional_choice("update", {"translate", "clear"})}},
      {"function_capture",
       "Captures functions' signatures as function definitions, as the Data Types panel's Capture Function Data Types does "
       "(CaptureFunctionDataTypesCmd): each function whose entry is in `ranges` (every function in memory, without) becomes a "
       "FunctionDefinitionDataType of its formal signature (getSignature(true): no auto-parameters) with its plate comment, in `category` "
       "(default /_CAPTURED_FROM_<program>), resolved with the handler (default: rename and add). `from` is the open program the host names "
       "whose functions they are (`ranges` its addresses); without it, the program applied to.",
       {optional("from", K::Text), FieldSpec{"ranges", K::ObjectList, false, {}, {address(), optional("end", K::Address)}}, optional("category", K::Text),
        optional_choice("handler", {"default", "replace", "keep", "replace_empty", "dwarf"})}},
      {"type_description", "Sets a structure's, union's or enum's description (DataType.setDescription); without one, it has none.",
       {text("type"), optional("description", K::Text)}},
      {"type_delete",
       "Removes a stored type, as DataTypeManager.remove: its pointers, arrays and typedefs go too, components of it elsewhere become BAD, and function "
       "definitions' parameters and returns of it undefined.",
       {text("type")}},
      {"type_merge",
       "Merge Data Types (MergeDataTypeAction): `from`, a program's enum, union or structure, merged into `type` of the same kind by "
       "Ghidra's rules, then replaced by it everywhere; refused where they conflict. Gives the warnings.",
       {text("type"), text("from")}},
      {"type_replace",
       "Replaces a stored type with another everywhere it's used, as DataTypeManager.replaceDataType: one that isn't the manager's yet is put in the replaced "
       "one's category first; with update_category, the replacement moves there. Gives the replacement's path.",
       {text("type"), text("with"), optional("update_category", K::Bool)}},
      {"category_create", "Makes a category and those above it, as DataTypeManager.createCategory. Gives its path.", {text("path")}},
      {"category_delete", "Removes a category, those below it and every type in them, as Category.removeCategory.", {text("path")}},
      {"category_rename", "Renames a category (Category.setName).", {text("path"), text("name")}},
      {"category_move", "Moves a category into another (Category.moveCategory).", {text("path"), text("to")}},
      {"type_function_argument", "Sets a function definition's argument at an ordinal, those before it made if they're not there (FunctionDefinition.replaceArgument).",
       {text("type"), integer("ordinal"), text("member"), optional("name", K::Text), optional("comment", K::Text)}},
      {"type_function_signature",
       "Sets a function definition as the Edit Function Signature dialog applies it (DTMEditFunctionSignatureDialog): its name (one it can't take leaves "
       "the definition as it was, as Java catches it and goes on), then all its arguments (their comments gone, an unnamed one's name \"\"), its "
       "calling convention, return type, varargs and no-return. Without a type, makes one in the category (the root by default), replacing a type of "
       "its name there (addDataType with REPLACE_HANDLER). A calling convention the manager doesn't know is refused first. Gives its path.",
       {optional("type", K::Text), optional("category", K::Text), text("name"), text("return"),
        FieldSpec{"params", K::ObjectList, false, {}, {text("type"), optional("name", K::Text)}}, optional("varargs", K::Bool), optional("noreturn", K::Bool),
        optional("convention", K::Text)}},
      {"data_format", "Sets a data item's format, or clears it.", {address(), optional("format", K::Int)}},
      {"data_setting",
       "Sets one of a data item's settings (as \"mutability\"), a number or a string (a charset's name), or clears it without a value; with a path, "
       "of its component by index at each level. Kept where getDataSettingsAddress keeps it (an array element's at the outermost array); a key the "
       "type doesn't offer is ignored, as Data.setLong ignores it.",
       {address(), text("name"), optional("value", K::Scalar), FieldSpec{"path", K::IntList, false, {}, {}}}},
      {"markup_paste",
       "Pastes labels and comments at an address (CodeUnitInfoPasteCmd): what Copy Special's Labels and Comments copied, from `infos` (its "
       "JSON) or from the range `from`..`end` of this program, each at its offset. With labels, a function there takes the name and its "
       "variables theirs, and the labels are made; with comments, each kind's old lines are kept and the new ones it lacks added. Gives "
       "{pasted, message}; offcut code units and duplicate names are in the message, not failures.",
       {address(), optional("infos", K::Text), optional("from", K::Address), optional("end", K::Address), optional("labels", K::Bool),
        optional("comments", K::Bool)}},
      {"make_string",
       "Makes a found string (MakeStringsTask): the string of `type` and `length` at the address (a search's candidate), from `offset` "
       "characters on, made as the type its layout and charset guess, conflicting data cleared (CLEAR_ALL_CONFLICT_DATA). With alignment_nulls, "
       "the NULs up to `alignment` after it are taken in (a Pascal string's as Alignment data); with truncate, it's cut short at the first data "
       "or instruction in the way, else it isn't made; with char_array, it's an array of the string type's characters (bytes for a Pascal "
       "string); with auto_label, labeled as the type's default label prefix, ANALYSIS. Gives whether it was made.",
       {address(), integer("length"), text("type"), optional("offset", K::Int), optional("alignment", K::Int), optional("auto_label", K::Bool),
        optional("alignment_nulls", K::Bool), optional("truncate", K::Bool), optional("char_array", K::Bool)}},
      {"string_translate",
       "Translates a string (Translate Strings): the translation kept in the StringTranslations map and shown by the string's \"translated\" "
       "setting; without one, the translation and the setting cleared. With a path, of its component by index at each level.",
       {address(), optional("translation", K::Text), FieldSpec{"path", K::IntList, false, {}, {}}}},
      {"string_translation_shown",
       "Shows a string's translation, or its original (the \"translated\" setting); with a path, of its component by index at each level.",
       {address(), optional("shown", K::Bool), FieldSpec{"path", K::IntList, false, {}, {}}}},
      {"create_data_in_structure",
       "Applies a type to a member of structure or union data, the member by index at each level from the data at the address, which changes the "
       "structure or union (CreateDataInStructureCmd): the member replaced at its ordinal (its name and comment gone), undefined clearing "
       "it, a union's member put in its place with its name and comment kept. With a length, CreateDataInStructureBackgroundCmd: the members over "
       "that many bytes cleared and the type repeated over them. stack_pointers is reconcileAppliedDataType's.",
       {address(), FieldSpec{"path", K::IntList, true, {}, {}}, text("type"), optional("length", K::Int), optional("stack_pointers", K::Bool)}},
      {"structure_create",
       "Makes a structure of the code units at an address and applies it there (CreateStructureCmd, the Create Structure action): over `length` "
       "bytes, each data item's type a member, its label the member's name and its EOL comment the member's comment, an undefined byte an "
       "undefined member (StructureFactory), named `name` (\"struct\" by default) made unique in the root category; or the structure "
       "`existing`, over its length. The range is cleared, and the references from it are put back once the structure is made. Fails where "
       "an instruction is in the range. Gives {type} (the structure's path).",
       {address(), optional("length", K::Int), optional("name", K::Text), optional("existing", K::Text)}},
      {"struct_component_replace",
       "Replaces the component of the structure data holding the address, where it is, with a type as long (Structure.replaceAtOffset's quick update).",
       {address(), text("type"), optional("name", K::Text), optional("comment", K::Text)}},
      {"data_endian", "Sets the Endian setting of a data item's components, and of their components' components (StructConverter.setEndian): little, or big.",
       {address(), optional("big", K::Bool)}},
      {"register_value", "Sets a register's value over a range, or clears it (ProgramContext.setValue); `bits` gives it as stored, the base register's mask for it, then the value.",
       {address(), address("end"), text("register"), optional("value", K::Int), optional("bits", K::Bytes)}},
      {"flow_override", "Overrides an instruction's flow.", {address(), integer("override")}},
      {"fall_through", "Overrides an instruction's fall-through: to an address, or with none to not falling through at all.", {address(), optional("to", K::Address)}},
      {"fall_through_clear", "Takes an instruction's fall-through override away: it falls through as its own bytes say (Instruction.clearFallThroughOverride).", {address()}},
      {"length_override", "Overrides an instruction's length.", {address(), integer("length")}},
      {"write_bytes", "Writes bytes, code following.", {address(), field("hex", K::Bytes)}},
      {"patch",
       "Patches bytes, one step's worth: the code under them taken off and disassembled again on to an instruction boundary "
       "(redisassemble, the default), as Ghidra's assembler does within the bytes alone (assembler), or refused over code (refuse); "
       "recorded with a note in the Geryon Provenance map unless record is false. source is who made it, else the ChangeSet's.",
       {address(), field("hex", K::Bytes), optional("note", K::Text), optional_choice("source", {"user", "script", "ai", "analysis"}),
        optional_choice("code", {"redisassemble", "assembler", "refuse"}), optional("record", K::Bool)}},
      {"relocation_fixup", "Moves the relocations' fixups from one image base to another.", {address("old"), address("new")}},
      {"address_table_make",
       "Make Table over address tables (Search > For Address Tables, Make Table): each top found as the search finds it with these settings "
       "(entries at least minimum_length, at multiples of alignment, skip bytes between entries, shifted pointers), its pointers made from "
       "entry `offset` on, the index after it, and AddrTable labels with auto_label. A table that isn't found, or that code or other data is "
       "in the way of, is left as it is.",
       {FieldSpec{"tops", K::ObjectList, true, {}, {address()}}, optional("minimum_length", K::Int), optional("alignment", K::Int), optional("skip", K::Int),
        optional("shifted", K::Bool), optional("offset", K::Int), optional("auto_label", K::Bool)}},
      {"address_table_disassemble",
       "Disassemble Address Tables (Search > For Address Tables, Disassemble): the undefined, aligned targets of the tables at the tops, found as "
       "address_table_make finds them, from entry `offset` on, each disassembled from its target (an odd one in a low-bit code mode in that mode).",
       {FieldSpec{"tops", K::ObjectList, true, {}, {address()}}, optional("minimum_length", K::Int), optional("alignment", K::Int), optional("skip", K::Int),
        optional("shifted", K::Bool), optional("offset", K::Int)}},
      {"value_set",
       "Writes a value over data as Ghidra's Patch Data does: the text read as the data's type reads its own representation "
       "(encodeRepresentation) and its bytes written as a patch, recorded with a note unless record is false. A string or char-format "
       "integer that changes length clears what it overlaps and is made again over its new bytes; inside a structure, union or array it "
       "can't change length. path is a component's from the data at the address; without one, the innermost component holding the "
       "address (Data.getPrimitiveAt).",
       {address(), FieldSpec{"path", K::IntList, false, {}, {}}, text("text"), optional("note", K::Text), optional_choice("source", {"user", "script", "ai", "analysis"}),
        optional("record", K::Bool)}},
      // Markup.
      {"color_set", "Colors a range, or clears it.", {address(), address("end"), optional("rgba", K::Int)}},
      {"prop_set", "Sets a property in a map.", {address(), text("map"), choice("kind", {"int", "long", "string", "void"}), optional("value", K::Scalar)}},
      {"prop_remove", "Removes a property from a map.", {address(), text("map")}},
      {"prop_map_remove", "Removes a whole property map, its values and its registration (PropertyMapManager.removePropertyMap).", {text("map")}},
      {"prop_remove_range", "Removes a property map's values from `address` to `end` (PropertyMap.removeRange).", {text("map"), address(), address("end")}},
      {"provenance_set", "Keeps a provenance record of an item at an address, in the program's Geryon Provenance map, or forgets it.",
       {address(), text("about"), field("record", K::NullableText)}},
      {"equate_set", "Sets an equate on an operand.", {address(), integer("op_index"), integer("value"), text("name"), optional("hash", K::Int)}},
      {"equate_clear", "Removes the equate on an operand.", {address(), integer("op_index")}},
      {"equate_remove", "Removes an equate everywhere.", {text("name")}},
      {"equate_rename", "Renames an equate.", {text("name"), text("new_name")}},
      {"equate_apply_enum",
       "Apply Enum (CreateEnumEquateCommand): over the instructions from `address` to `end`, each operand scalar that's a value of the enum "
       "`type` (a path in the program's types) gets the enum's equate for it; with sub_operands, every scalar in an operand. Gives how many.",
       {address(), optional("end", K::Address), text("type"), optional("sub_operands", K::Bool)}},
      // Memory.
      {"block_create", "Makes a memory block, filled or not.", {text("name"), address(), integer("length"), optional("fill", K::Int), optional("overlay", K::Bool)}},
      {"block_create_mapped", "Makes a block mapped onto another range.", {text("name"), address(), integer("length"), address("mapped"), optional("bits", K::Bool), optional("overlay", K::Bool)}},
      {"block_set", "Changes a block's name, comment, source or permissions.",
       {text("name"), optional("new_name", K::Text), optional("comment", K::Text), optional("source", K::Text), optional("flags", K::Int)}},
      {"block_set_at", "Changes the name, comment, source or permissions of the block starting there.",
       {address(), optional("name", K::Text), optional("comment", K::Text), optional("source", K::Text), optional("flags", K::Int)}},
      {"block_split", "Splits a block at an address.", {text("name"), address()}},
      {"block_join", "Joins a block with the next.", {text("name"), text("other")}},
      {"block_join_at", "Joins the blocks that start at the two addresses, for blocks that share a name.", {address(), address("other")}},
      {"fragment_join", "Moves, in every program tree, the fragment holding `other` into the one holding `address`, dropping it once empty.",
       {address(), address("other")}},
      {"fragment_move", "Moves a range, in the default tree, into the root's fragment `name`, made if it's not there (DataDirectory.createFragment).",
       {text("name"), address(), address("end")}},
      {"fragment_move_into", "Moves a range into the fragment `name`, wherever it is in the tree named (the default one if none) (ProgramFragment.move).",
       {text("name"), address(), address("end"), optional("tree", K::Text)}},
      {"fragment_create", "Makes a fragment in a module of the tree named (the default one if none), the root if no module is named (ProgramModule.createFragment).",
       {text("name"), optional("module", K::Text), optional("tree", K::Text)}},
      {"module_create", "Makes a module in a module of the tree named (the default one if none), the root if no parent is named (ProgramModule.createModule).",
       {text("name"), optional("parent", K::Text), optional("tree", K::Text)}},
      {"group_link", "Links a module or fragment under another module of its tree too, the root if none is named (ProgramModule.add).",
       {text("name"), optional("parent", K::Text), optional("tree", K::Text)}},
      {"group_rename", "Renames a module or fragment of the tree named (the default one if none) (Group.setName); the root's new name renames the program and every tree's root (ProgramDB.setName).",
       {text("name"), text("new_name"), optional("tree", K::Text)}},
      {"group_reparent", "Moves a module or fragment of the tree named (the default one if none) from one module to another, the root if none is named (ProgramModule.reparent).",
       {text("name"), optional("from", K::Text), optional("to", K::Text), optional("tree", K::Text)}},
      {"group_remove", "Removes a module or fragment from a module, the root if none is named; it goes with its last parent, which it must be empty for: a fragment of addresses, a module of children (ProgramModule.removeChild).",
       {text("name"), optional("parent", K::Text), optional("tree", K::Text)}},
      {"group_comment", "Sets or clears a module's or fragment's comment in the tree named (the default one if none) (Group.setComment).",
       {text("name"), optional("comment", K::Text), optional("tree", K::Text)}},
      {"group_move", "Moves a child of a module, the root if none is named, to `index` in its order (ProgramModule.moveChild).",
       {text("name"), integer("index"), optional("parent", K::Text), optional("tree", K::Text)}},
      {"group_merge", "Merges a module into its parent `parent`, the root if none is named: its children move there (dropped where the parent holds them already), then it leaves every parent (MergeFolderCmd).",
       {text("name"), optional("parent", K::Text), optional("tree", K::Text)}},
      {"tree_rename", "Renames a tree (TreeManager.renameTree).", {text("name"), text("new_name")}},
      {"tree_remove", "Removes a whole tree, its modules and fragments, if there's one so named (Listing.removeTree).", {text("name")}},
      {"tree_create", "Makes a tree with its root module and a fragment for each block (Listing.createRootModule); with `if_none`, only if the program has no trees.",
       {text("name"), optional("if_none", K::Bool)}},
      {"block_move", "Moves a block.", {text("name"), address("to")}},
      {"block_remove", "Removes a block.", {text("name")}},
      {"image_base", "Sets the image base.", {address()}},
      {"compiler_spec",
       "Sets the program's compiler spec, its language staying (ProgramDB.setLanguage): the Decompiler's Prototype Evaluation and Output Language "
       "back to their defaults and every Specification Extension gone (resetProgramOptions), the data organization that goes with it and, where that "
       "changed, every composite laid out again, then the processor's blocks and labels put right (applyPSpecFixups). The program is opened again after it. "
       "A program whose language version isn't the installed one is refused: Ghidra's upgrade comes first. Another language is Ghidra's to translate (the "
       "fallback), not an op.",
       {text("compiler")}},
      // What loaders write.
      {"file_bytes", "Adds a file's bytes (FileBytes), `size` of them from `offset` in an attachment.",
       {text("name"), text("attachment"), integer("offset"), integer("size")}},
      {"block_from_file", "Makes a memory block over the file bytes of this set's `file_bytes` item of that index, as MemoryBlockUtils does.",
       {text("name"), address(), integer("file_bytes"), integer("offset"), integer("length"), optional("overlay", K::Bool),
        optional("flags", K::Int), optional("comment", K::Text), optional("source", K::Text), optional("segment", K::Int)}},
      {"block_from_bytes", "Makes an initialized memory block of `length` bytes from `offset` in an attachment, as MemoryBlockUtils does.",
       {text("name"), address(), text("attachment"), integer("offset"), integer("length"), optional("overlay", K::Bool),
        optional("flags", K::Int), optional("comment", K::Text), optional("source", K::Text), optional("segment", K::Int)}},
      {"block_from_runs", "Makes an initialized memory block of `length` bytes of `fill`, each run's `length` bytes from `from` in its attachment written at `offset` in it, later runs over earlier ones (Memory.createInitializedBlock from a stream).",
       {text("name"), address(), integer("length"), optional("fill", K::Int),
        FieldSpec{"runs", K::ObjectList, false, {}, {integer("offset"), text("attachment"), integer("from"), integer("length")}}, optional("overlay", K::Bool),
        optional("flags", K::Int), optional("comment", K::Text), optional("source", K::Text), optional("segment", K::Int)}},
      {"language_blocks", "Makes the processor's own memory blocks (its <default_memory_blocks>).", {}},
      {"register_values_from_type",
       "A dump's thread context as register values (DumpFile.setProgramContext): each member of a structure `type` of an `archive` (a .gdt file) "
       "read as a pointer-sized value of an attachment at `offset` plus its own, by its name upper-cased; at the address the program counter's "
       "member holds, each register a member names takes its value.",
       {text("archive"), text("type"), text("attachment"), integer("offset"), integer("pointer_bits")}},
      {"entry_point", "Makes an address an external entry point.", {address()}},
      {"image_base_effective", "Sets the image base that image-base-relative data counts from while it's laid down, or (no address) the program's again "
       "(ProgramDB.setEffectiveImageBase: a dump's module marked up where it's mapped).",
       {optional("address", K::Address)}},
      {"block_uninitialized", "Makes an uninitialized memory block, as MemoryBlockUtils does.",
       {text("name"), address(), integer("length"), optional("overlay", K::Bool), optional("flags", K::Int), optional("comment", K::Text),
        optional("source", K::Text), optional("segment", K::Int)}},
      {"block_initialize", "Gives the uninitialized block starting there bytes of `fill` (Memory.convertToInitialized).",
       {address(), optional("fill", K::Int)}},
      {"block_flags", "Sets the flags of the block starting there.", {address(), integer("flags")}},
      {"block_split_at", "Splits the block holding an address there.", {address()}},
      {"relocation", "Records a relocation (RelocationTable.add): its original bytes stored as given, else `length` of them as memory has them.",
       {address(), choice("status", {"unknown", "skipped", "unsupported", "failure", "partial", "applied", "applied_other"}), integer("type"),
        optional("values", K::IntList), integer("length"), optional("symbol", K::Text), optional("bytes", K::Bytes)}},
      {"address_set_map", "Adds a range to an address-set property map (CodeMap …).", {text("map"), address(), optional("end", K::Address)}},
      {"external_library", "Names a library the program needs (ExternalManager.setExternalPath).", {text("name"), optional("path", K::Text)}},
      {"block_expand",
       "Expand Block Up or Down (ExpandBlockCmd): the block at `address` grown to start at `start`, or to end at `end`, by a block like it "
       "(initialized with zeros or not, its permissions) joined to it, the name kept. A default block only, not an overlay's.",
       {address(), optional("start", K::Address), optional("end", K::Address)}},
      {"overlay_rename", "Renames an overlay space (Program.renameOverlaySpace), its addresses with it.", {text("name"), text("new_name")}},
      {"library_remove",
       "Removes a library with nothing in it (ExternalManager.removeExternalLibrary: Delete External Program Name); one that holds "
       "external locations is refused.",
       {text("name")}},
      {"library_order",
       "Moves a library to a place in the search order (ExternalManager.setLibraryOrdinal: Move Library Up and Down), the others "
       "renumbered; <EXTERNAL> keeps place 0, and a name that's no library changes nothing.",
       {text("name"), integer("ordinal")}},
      {"external_function", "Adds an external function to `library` (ExternalManager.addExtFunction, one of that name reused), else to the UNKNOWN library; gives its address.",
       {text("name"), optional("library", K::Text)}},
      {"equate_define", "Makes an equate with no references (EquateTable.createEquate).", {text("name"), integer("value")}},
      {"option_set", "Sets a program option, as the text its type stores.",
       {text("list"), text("name"), choice("type", {"int", "long", "string", "double", "boolean", "date", "enum", "float", "byte_array", "file", "color", "font", "custom"}),
        text("value")}},
  };
}

}  // namespace

const std::vector<OpSpec>& ops() {
  static const std::vector<OpSpec> all = make_ops();
  return all;
}

const OpSpec* find_op(std::string_view name) {
  static const std::map<std::string_view, const OpSpec*> by_name = [] {
    std::map<std::string_view, const OpSpec*> out;
    for (const OpSpec& op : ops()) out.emplace(op.name, &op);
    return out;
  }();
  const auto found = by_name.find(name);
  return found == by_name.end() ? nullptr : found->second;
}

}  // namespace geryon::changeset
