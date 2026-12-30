#include "geryon/ui_core/listing_options.hh"

#include <algorithm>

#include "geryon/settings/spec.hh"

namespace geryon::ui {

namespace {

using K = ListingOption::Kind;

/// EolEnablement's three.
const std::vector<std::pair<std::string_view, std::string_view>> kEol = {{"always", "ALWAYS"}, {"default", "DEFAULT"}, {"never", "NEVER"}};

}  // namespace

const std::vector<ListingOption>& listing_options() {
  // Basic ones are those people change; the rest are advanced. Defaults are the
  // CodeBrowser's (compat/ghidra-12.2/listing.json).
  static const std::vector<ListingOption> all = {
      // Address
      {"listing.address.upper_case", "Address Field.Address Display Options/DisplayUpperCase", K::Bool, "false", {}, false, "The Address field writes hex digits in upper case."},
      {"listing.address.min_digits", "Address Field.Address Display Options/MinHexDigits", K::Int, "8", {}, false, "The fewest hex digits the Address field writes, padded as listing.address.pad_with_zeros says.", 1, 32},
      {"listing.address.pad_with_zeros", "Address Field.Address Display Options/PadWithZeros", K::Bool, "false", {}, false, "The Address field pads an address to its space's full width with zeros."},
      {"listing.address.right_justify", "Address Field.Address Display Options/RightJustify", K::Bool, "true", {}, true, "The Address field's addresses line up on the right."},
      {"listing.address.show_block_name", "Address Field.Address Display Options/ShowBlockName", K::Bool, "false", {}, false, "The Address field puts the memory block's name before the address: .text:00401000."},
      // Arrays
      {"listing.arrays.elements_per_line", "Array Options.Array Display Options/elementsPerLine", K::Int, "4", {}, false, "How many of an array's elements share a line when they're grouped.", 1, 256},
      {"listing.arrays.group_elements", "Array Options.Array Display Options/showMultiArrayElementsPerLine", K::Bool, "true", {}, false, "An array of scalars shows several elements to a line."},
      {"listing.arrays.index_format", "Array Options.Array Index Format", K::Choice, "decimal", {{"decimal", "decimal"}, {"hex", "hex"}, {"octal", "octal"}, {"binary", "binary"}}, true, "How an array element's index is written: [10], [0xa], [012] or [1010b]."},
      // Bytes
      {"listing.bytes.group_size", "Bytes Field.Byte Group Size", K::Int, "1", {}, false, "How many bytes the Bytes field writes together before a delimiter.", 1, 16},
      {"listing.bytes.delimiter", "Bytes Field.Delimiter", K::Text, " ", {}, true, "What the Bytes field writes between groups of bytes."},
      {"listing.bytes.structure_alignment", "Bytes Field.Display Structure Alignment Bytes", K::Bool, "true", {}, true, "The Bytes field shows a structure's alignment padding bytes."},
      {"listing.bytes.upper_case", "Bytes Field.Display in Upper Case", K::Bool, "false", {}, false, "The Bytes field writes hex in upper case."},
      {"listing.bytes.max_lines", "Bytes Field.Maximum Lines To Display", K::Int, "3", {}, false, "The most lines the Bytes field takes.", 1, 100},
      {"listing.bytes.reverse_instruction_bytes", "Bytes Field.Reverse Instruction Byte Ordering", K::Bool, "false", {}, true, "The Bytes field writes an instruction's bytes in reverse order."},
      // EOL comments
      {"listing.eol.auto_data", "EOL Comments Field.Auto Comments/extraCommentAutoData", K::Choice, "default", kEol, false, "An automatic EOL comment of the data a reference points at: always, by default (when there's no comment) or never."},
      {"listing.eol.auto_function", "EOL Comments Field.Auto Comments/extraCommentAutoFunction", K::Choice, "default", kEol, false, "An automatic EOL comment of the function a call goes to (its signature): always, by default or never."},
      {"listing.eol.auto_referenced_repeatable", "EOL Comments Field.Auto Comments/extraCommentRefRepeatable", K::Choice, "default", kEol, false, "The repeatable comment of what a reference points at: always, by default or never."},
      {"listing.eol.auto_repeatable", "EOL Comments Field.Auto Comments/extraCommentRepeatable", K::Choice, "default", kEol, false, "The code unit's own repeatable comment in the EOL field: always, by default or never."},
      {"listing.eol.abbreviated", "EOL Comments Field.Auto Comments/extraCommentUseAbbreviated", K::Bool, "true", {}, false, "Automatic EOL comments are shortened."},
      {"listing.eol.wrap", "EOL Comments Field.Enable Word Wrapping", K::Bool, "false", {}, false, "Long EOL comments wrap at the field's width."},
      {"listing.eol.max_lines", "EOL Comments Field.Maximum Lines", K::Int, "6", {}, true, "The most lines an EOL comment takes.", 1, 100},
      {"listing.eol.prepend_address", "EOL Comments Field.Prepend Address to References", K::Bool, "false", {}, true, "A repeatable comment shown from where a reference goes starts with that address."},
      {"listing.eol.prepend_semicolon", "EOL Comments Field.Prepend Semicolon", K::Bool, "false", {}, false, "EOL comments start with a semicolon."},
      // Format code
      {"listing.format.flag_function_entry", "Format Code.Flag Function Entry", K::Bool, "false", {}, true, "A line marks where a function starts."},
      {"listing.format.flag_function_exits", "Format Code.Flag Function Exits", K::Bool, "false", {}, true, "A line follows each of a function's returns."},
      {"listing.format.flag_jumps_and_returns", "Format Code.Flag Jumps and Returns", K::Bool, "false", {}, true, "A line follows each unconditional jump and return."},
      {"listing.format.flag_subroutine_entry", "Format Code.Flag Subroutine Entry", K::Bool, "false", {}, true, "A line marks where a subroutine (a called address) starts."},
      {"listing.format.lines_after_blocks", "Format Code.Lines After Basic Blocks", K::Int, "0", {}, true, "Blank lines after each basic block.", 0, 10},
      {"listing.format.lines_before_functions", "Format Code.Lines Before Functions", K::Int, "0", {}, false, "Blank lines before each function.", 0, 10},
      {"listing.format.lines_before_labels", "Format Code.Lines Before Labels", K::Int, "1", {}, false, "Blank lines before each label.", 0, 10},
      {"listing.format.lines_before_plates", "Format Code.Lines Before Plates", K::Int, "0", {}, true, "Blank lines before each plate comment.", 0, 10},
      {"listing.format.external_entry_plates", "Format Code.Show External Entry Plates", K::Bool, "false", {}, true, "An external entry point gets a plate comment."},
      {"listing.format.function_plates", "Format Code.Show Function Plates", K::Bool, "true", {}, false, "A function gets its plate comment (its name in a box) where it has none of its own."},
      {"listing.format.subroutine_plates", "Format Code.Show Subroutine Plates", K::Bool, "true", {}, false, "A subroutine (a called address that isn't a function) gets a plate comment."},
      {"listing.format.transition_plates", "Format Code.Show Transition Plates", K::Bool, "false", {}, true, "A plate marks where code turns to data and back."},
      // Function pointers and signatures
      {"listing.function_pointers.external_header", "Function Pointers.Display External Function Pointer Header", K::Bool, "true", {}, true, "A pointer to an external function shows the function's signature above it."},
      {"listing.function_pointers.header", "Function Pointers.Display Non-External Function Pointer Header", K::Bool, "false", {}, true, "A pointer to a function of the program shows the function's signature above it."},
      {"listing.signature.namespace", "Function Signature Field.Display Namespace", K::Bool, "false", {}, true, "The function signature names the function with its namespace."},
      // Labels
      {"listing.labels.function_label", "Labels Field.Display Function Label", K::Bool, "true", {}, false, "A function's entry shows its name as a label too."},
      {"listing.labels.local_namespace", "Labels Field.Display Namespace/showLocalNamespace", K::Bool, "false", {}, true, "A label shows the namespace of the function it's in."},
      {"listing.labels.namespace", "Labels Field.Display Namespace/showNonLocalNamespace", K::Bool, "true", {}, false, "A label shows its namespace (other than the function it's in)."},
      {"listing.labels.library_namespace", "Labels Field.Display Namespace/showLibraryInNamespace", K::Bool, "true", {}, true, "A label's namespace includes its library."},
      {"listing.labels.local_prefix_override", "Labels Field.Display Namespace/useLocalPrefixOverride", K::Bool, "false", {}, true, "A local label's namespace is written as listing.labels.local_prefix instead."},
      {"listing.labels.local_prefix", "Labels Field.Display Namespace/localPrefix", K::Text, "local::", {}, true, "What stands for a local namespace, with listing.labels.local_prefix_override."},
      {"listing.labels.max", "Labels Field.Maximum Number of Labels to Display", K::Int, "10", {}, false, "The most labels an address shows.", 1, 100},
      // Mnemonic
      {"listing.mnemonic.data_mutability", "Mnemonic Field.Show Data Mutability", K::Bool, "false", {}, true, "Data's mnemonic says whether it's constant or volatile."},
      {"listing.mnemonic.underline_references", "Mnemonic Field.Underline Fields With References", K::Bool, "true", {}, true, "A mnemonic is underlined where its code unit has references of its own."},
      // Operands
      {"listing.operands.space_after_separator", "Operands Field.Add Space After Separator", K::Bool, "false", {}, true, "Operands have a space after each comma."},
      {"listing.operands.always_primary_reference", "Operands Field.Always Show Primary Reference", K::Bool, "true", {}, true, "An operand shows its primary reference's target, even where its own value differs."},
      {"listing.operands.abbreviated_labels", "Operands Field.Display Abbreviated Default Label Names", K::Bool, "false", {}, true, "Default labels in operands are shortened (s_hello…)."},
      {"listing.operands.local_namespace", "Operands Field.Display Namespace/showLocalNamespace", K::Bool, "false", {}, false, "Operands show the namespace of a local symbol."},
      {"listing.operands.namespace", "Operands Field.Display Namespace/showNonLocalNamespace", K::Bool, "true", {}, false, "Operands show a symbol's namespace."},
      {"listing.operands.library_namespace", "Operands Field.Display Namespace/showLibraryInNamespace", K::Bool, "true", {}, true, "An operand's namespace includes its library."},
      {"listing.operands.local_prefix_override", "Operands Field.Display Namespace/useLocalPrefixOverride", K::Bool, "false", {}, true, "A local symbol's namespace in operands is written as listing.operands.local_prefix instead."},
      {"listing.operands.local_prefix", "Operands Field.Display Namespace/localPrefix", K::Text, "local::", {}, true, "What stands for a local namespace in operands."},
      {"listing.operands.wrap", "Operands Field.Enable Word Wrapping", K::Bool, "false", {}, true, "Long operands wrap at the field's width."},
      {"listing.operands.follow_pointers", "Operands Field.Follow Read or Indirect Pointer References", K::Bool, "true", {}, false, "An operand reading a pointer shows what the pointer points at too."},
      {"listing.operands.scalar_adjustment", "Operands Field.Include Scalar Reference Adjustment", K::Bool, "false", {}, true, "An operand whose reference is offset from its scalar shows the difference."},
      {"listing.operands.markup_inferred_variables", "Operands Field.Markup Inferred Variable References", K::Bool, "true", {}, false, "Operands name the variables the decompiler's analysis inferred."},
      {"listing.operands.markup_register_variables", "Operands Field.Markup Register Variable References", K::Bool, "true", {}, false, "Operands name register variables in place of the registers."},
      {"listing.operands.markup_stack_variables", "Operands Field.Markup Stack Variable References", K::Bool, "true", {}, false, "Operands name stack variables in place of their offsets."},
      {"listing.operands.label_string_length", "Operands Field.Maximum Length of String in Default Labels", K::Int, "32", {}, true, "How much of a string an abbreviated default label keeps.", 1, 1000},
      {"listing.operands.max_lines", "Operands Field.Maximum Lines To Display", K::Int, "2", {}, true, "The most lines the Operands field takes.", 1, 100},
      {"listing.operands.block_names", "Operands Field.Show Block Names", K::Bool, "false", {}, false, "Addresses in operands start with their block's name."},
      {"listing.operands.offcut", "Operands Field.Show Offcut Information", K::Bool, "true", {}, true, "A reference into the middle of a code unit is written as its label plus the offset."},
      {"listing.operands.underline_references", "Operands Field.Underline References", K::Choice, "hidden", {{"hidden", "Hidden"}, {"all", "All"}, {"none", "None"}}, false,
       "Which references the Operands field underlines: hidden (those the text doesn't show), all, or none."},
      {"listing.operands.wrap_on_semicolons", "Operands Field.Wrap on Semicolons", K::Bool, "false", {}, true, "Operands start a new line at each semicolon."},
      // Comments
      {"listing.plate.wrap", "Plate Comments Field.Enable Word Wrapping", K::Bool, "false", {}, false, "Long plate comments wrap at the field's width."},
      {"listing.post.automatic", "Post-comments Field.Always Show the Automatic Comment", K::Bool, "true", {}, true, "The automatic post-comment shows even where there's a post-comment."},
      {"listing.post.wrap", "Post-comments Field.Enable Word Wrapping", K::Bool, "false", {}, false, "Long post-comments wrap at the field's width."},
      {"listing.pre.automatic", "Pre-comments Field.Always Show the Automatic Comment", K::Bool, "true", {}, true, "The automatic pre-comment shows even where there's a pre-comment."},
      {"listing.pre.wrap", "Pre-comments Field.Enable Word Wrapping", K::Bool, "false", {}, false, "Long pre-comments wrap at the field's width."},
      // Registers
      {"listing.registers.default_values", "Register Field.Display Default Register Values", K::Bool, "false", {}, true, "The Register field shows registers at their default values too."},
      {"listing.registers.hidden", "Register Field.Display Hidden Registers", K::Bool, "false", {}, true, "The Register field shows the language's hidden registers too."},
      // Source map
      {"listing.source_map.max", "Source Map.Maximum Number of Source Map Entries to Display", K::Int, "4", {}, true, "The most Source Map entries an address shows.", 1, 100},
      {"listing.source_map.file_name_only", "Source Map.Show Filename Only", K::Bool, "true", {}, false, "Source Map entries name the file without its folders."},
      {"listing.source_map.identifier", "Source Map.Show Identifier", K::Bool, "false", {}, true, "Source Map entries show the file's identifier (its hash)."},
      {"listing.source_map.every_address", "Source Map.Show Source Info at Every Address", K::Bool, "false", {}, false, "Source Map entries show at every address of their range, not just its start; an address with none shows unknown:??, as Ghidra does."},
      // Templates
      {"listing.templates.max_depth", "Templates.Max Template Depth", K::Int, "0", {}, false, "How deep simplifying templated names goes; 0 for all the way.", 0, 100},
      {"listing.templates.max_length", "Templates.Max Template Length", K::Int, "20", {}, true, "A template argument list longer than this is simplified.", 1, 1000},
      {"listing.templates.min_length", "Templates.Min Template Length", K::Int, "10", {}, true, "A simplified template argument list keeps this much.", 1, 1000},
      {"listing.templates.simplify", "Templates.Simplify Templated Names", K::Bool, "true", {}, false, "Long C++ template names are shortened: std::vector<…>."},
      // XREFs
      {"listing.xrefs.delimiter", "XREFs Field.Delimiter", K::Text, ", ", {}, true, "What the XREFs field writes between references."},
      {"listing.xrefs.local_block", "XREFs Field.Display Local Block", K::Bool, "false", {}, true, "A reference from the same block is marked as local."},
      {"listing.xrefs.local_namespace", "XREFs Field.Display Namespace/showLocalNamespace", K::Bool, "false", {}, true, "References show the namespace of a local symbol."},
      {"listing.xrefs.namespace", "XREFs Field.Display Namespace/showNonLocalNamespace", K::Bool, "true", {}, true, "References show a symbol's namespace."},
      {"listing.xrefs.library_namespace", "XREFs Field.Display Namespace/showLibraryInNamespace", K::Bool, "true", {}, true, "A reference's namespace includes its library."},
      {"listing.xrefs.local_prefix_override", "XREFs Field.Display Namespace/useLocalPrefixOverride", K::Bool, "false", {}, true, "A local symbol's namespace in references is written as listing.xrefs.local_prefix instead."},
      {"listing.xrefs.local_prefix", "XREFs Field.Display Namespace/localPrefix", K::Text, "local::", {}, true, "What stands for a local namespace in references."},
      {"listing.xrefs.reference_type", "XREFs Field.Display Reference Type", K::Bool, "true", {}, false, "Each reference says its kind: (R), (W), (c), (j)…"},
      {"listing.xrefs.group_by_function", "XREFs Field.Group by Function", K::Bool, "false", {}, false, "References are grouped under the function they come from."},
      {"listing.xrefs.max", "XREFs Field.Maximum Number of XREFs to Display", K::Int, "20", {}, false, "The most references the XREFs field lists before saying how many more.", 1, 10000},
      {"listing.xrefs.sort", "XREFs Field.Sort References by", K::Choice, "address", {{"address", "Address"}, {"type", "Type"}}, false, "How the XREFs field orders references: by address, or by kind."},
  };
  return all;
}

Result<void> register_listing_options(settings::Registry& registry) {
  using settings::Spec;
  using settings::Type;
  for (const ListingOption& o : listing_options()) {
    Spec s;
    s.key = std::string(o.key);
    s.category = "Listing Fields";
    s.doc = std::string(o.doc);
    s.ghidra_option = std::string(o.ghidra);
    s.scopes = settings::kUpToProgram;
    s.level = o.advanced ? settings::Level::Advanced : settings::Level::Basic;
    switch (o.kind) {
      case ListingOption::Kind::Bool:
        s.type = Type::Bool;
        s.default_value = o.fallback == "true";
        break;
      case ListingOption::Kind::Int:
        s.type = Type::Int;
        s.default_value = static_cast<std::int64_t>(std::stoll(std::string(o.fallback)));
        if (o.min != 0 || o.max != 0) {
          s.min = o.min;
          s.max = o.max;
        }
        break;
      case ListingOption::Kind::Text:
        s.type = Type::String;
        s.default_value = std::string(o.fallback);
        break;
      case ListingOption::Kind::Choice:
        s.type = Type::Enum;
        s.default_value = std::string(o.fallback);
        for (const auto& [mine, theirs] : o.choices) s.enum_values.emplace_back(mine);
        break;
    }
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

std::string_view listing_field_settings(std::string_view field) {
  // Each field factory's options group, as Ghidra's Edit Field Options opens it.
  static const std::vector<std::pair<std::string_view, std::string_view>> kFields = {
      {"Address", "listing.address."},
      {"Bytes", "listing.bytes."},
      {"EOL Comment", "listing.eol."},
      {"Field Name", "listing.arrays."},
      {"Array Values", "listing.arrays."},
      {"Function Signature", "listing.signature."},
      {"Label", "listing.labels."},
      {"Mnemonic", "listing.mnemonic."},
      {"Operands", "listing.operands."},
      {"Plate Comment", "listing.plate."},
      {"Post-Comment", "listing.post."},
      {"Pre-Comment", "listing.pre."},
      {"Register", "listing.registers."},
      {"Register Transition", "listing.registers."},
      {"Source Map", "listing.source_map."},
      {"XRef", "listing.xrefs."},
      {"XRef Header", "listing.xrefs."},
      {"Variable XRef", "listing.xrefs."},
      {"Variable XRef Header", "listing.xrefs."},
      {"Separator", "listing.format."},
      {"PCode", "listing.pcode."},
  };
  const auto it = std::ranges::find(kFields, field, &std::pair<std::string_view, std::string_view>::first);
  return it != kFields.end() ? it->second : std::string_view("listing.");
}

std::string listing_option_value(const ListingOption& option, const settings::Store& store, const settings::Context& context) {
  switch (option.kind) {
    case ListingOption::Kind::Bool: return store.get(settings::Key<bool>{option.key}, context) ? "true" : "false";
    case ListingOption::Kind::Int: return std::to_string(store.get(settings::Key<std::int64_t>{option.key}, context));
    case ListingOption::Kind::Text: return store.get(settings::Key<std::string>{option.key}, context);
    case ListingOption::Kind::Choice: {
      const std::string mine = store.get(settings::Key<std::string>{option.key}, context);
      const auto it = std::ranges::find_if(option.choices, [&](const auto& c) { return c.first == mine; });
      return std::string(it != option.choices.end() ? it->second : option.choices.front().second);
    }
  }
  return {};
}

}  // namespace geryon::ui
