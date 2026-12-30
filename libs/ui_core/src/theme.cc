#include "geryon/ui_core/theme.hh"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <set>
#include <utility>

#include "geryon/base/toml.hh"

namespace geryon::ui {

namespace {

constexpr std::array kTokens = {
    // Qt palette roles (Fusion), so every standard widget follows the theme.
    TokenSpec{"ui.window", "Window and dialog background"},
    TokenSpec{"ui.window_text", "Text on window backgrounds"},
    TokenSpec{"ui.base", "Background of lists, trees, tables and text fields"},
    TokenSpec{"ui.alternate_base", "Alternate row background"},
    TokenSpec{"ui.text", "Text on base backgrounds"},
    TokenSpec{"ui.button", "Button background"},
    TokenSpec{"ui.button_text", "Button text"},
    TokenSpec{"ui.bright_text", "Text that must stand out on any background"},
    TokenSpec{"ui.highlight", "Selection background"},
    TokenSpec{"ui.highlighted_text", "Text on the selection"},
    TokenSpec{"ui.link", "Hyperlinks"},
    TokenSpec{"ui.link_visited", "Visited hyperlinks"},
    TokenSpec{"ui.tooltip_base", "Tooltip background"},
    TokenSpec{"ui.tooltip_text", "Tooltip text"},
    TokenSpec{"ui.placeholder_text", "Placeholder text in empty fields"},
    TokenSpec{"ui.secondary_text", "Text that matters less: counts, names nobody gave", "@ui.icon"},
    TokenSpec{"ui.disabled_text", "Text of disabled controls"},
    TokenSpec{"ui.light", "Bevel highlight (lighter than button)"},
    TokenSpec{"ui.midlight", "Bevel, between button and light"},
    TokenSpec{"ui.mid", "Bevel, between button and dark"},
    TokenSpec{"ui.dark", "Bevel shadow (darker than button)"},
    TokenSpec{"ui.shadow", "Darkest shadow"},
    TokenSpec{"ui.accent", "Accent color: focus, active indicators, default buttons"},
    // Geryon's own chrome.
    TokenSpec{"ui.border", "Panel and control borders"},
    TokenSpec{"ui.focus_border", "Border of the focused control"},
    TokenSpec{"ui.control_border", "Border of fields, buttons, menus and popups", "@ui.border"},
    TokenSpec{"ui.raised_border", "Lines on raised surfaces: between a menu's groups, a card's or a form's rows", "@ui.control_border"},
    TokenSpec{"ui.panel", "Dock panel background"},
    TokenSpec{"ui.header", "Header bar background"},
    TokenSpec{"ui.rail", "Icon rail background"},
    TokenSpec{"ui.rail_icon", "Icon rail icons"},
    TokenSpec{"ui.rail_icon_active", "The icon of the open rail panel"},
    TokenSpec{"ui.status_bar", "Status bar background"},
    TokenSpec{"ui.status_text", "Status bar text"},
    TokenSpec{"ui.tab_active", "The current tab"},
    TokenSpec{"ui.tab_inactive", "Other tabs"},
    TokenSpec{"ui.icon", "Toolbar and menu icons"},
    TokenSpec{"ui.icon_disabled", "Icons of disabled actions"},
    TokenSpec{"ui.error", "Errors"},
    TokenSpec{"ui.warning", "Warnings"},
    TokenSpec{"ui.success", "Success"},
    TokenSpec{"ui.info", "Information"},
    TokenSpec{"ui.raised", "Raised surfaces: cards, menus, popovers", "@ui.button"},
    TokenSpec{"ui.floating", "Surfaces that float over the window: popups and dialog cards", "@ui.raised"},
    TokenSpec{"ui.scrim", "The dim over the window behind a dialog", "#00000080"},  // lint:allow(raw-color): for themes written before it
    TokenSpec{"ui.drop_shadow", "The shadow under what floats: menus, popups", "@ui.scrim"},
    TokenSpec{"ui.accent_tint", "The accent, faint, over a surface: the line a jump lands on", "@ui.highlight"},
    TokenSpec{"ui.motif_1", "The logo's code blocks (work under way, empty states, skeletons): the first color", "@code.keyword"},
    TokenSpec{"ui.motif_2", "The logo's code blocks: the second color", "@code.function"},
    TokenSpec{"ui.motif_3", "The logo's code blocks: the third color", "@ui.ai"},
    TokenSpec{"ui.motif_plain", "The logo's code blocks: the ones in no color", "@ui.mid"},
    TokenSpec{"ui.accent_text", "Text and icons on an accent fill, such as the default button", "@ui.highlighted_text"},
    TokenSpec{"ui.ai", "The Assistant's color: what the model made, proposes or says", "@provenance.guess"},
    // Code views (listing, decompiler, p-code).
    TokenSpec{"code.background", "Code view background"},
    TokenSpec{"code.text", "Plain code text"},
    TokenSpec{"code.current_line", "Background of the cursor's line"},
    TokenSpec{"code.selection", "Selection background in code views"},
    TokenSpec{"code.cursor", "Text cursor"},
    TokenSpec{"code.address", "Addresses"},
    TokenSpec{"code.bytes", "Instruction and data bytes"},
    TokenSpec{"code.mnemonic", "Instruction mnemonics"},
    TokenSpec{"code.register", "Registers"},
    TokenSpec{"code.constant", "Numeric constants"},
    TokenSpec{"code.label", "Labels"},
    TokenSpec{"code.function", "Function names"},
    TokenSpec{"code.comment", "Comments"},
    TokenSpec{"code.string", "String literals"},
    TokenSpec{"code.type", "Data type names"},
    TokenSpec{"code.keyword", "Decompiler keywords"},
    TokenSpec{"code.variable", "Local variables"},
    TokenSpec{"code.parameter", "Parameters"},
    TokenSpec{"code.global", "Global variables"},
    TokenSpec{"code.error", "Bad instructions and decompiler errors"},
    // AI provenance.
    TokenSpec{"listing.address", "Listing: Addresses"},
    TokenSpec{"listing.bytes", "Listing: Instruction and data bytes"},
    TokenSpec{"listing.bytes_alignment", "Listing: Structure alignment padding bytes"},
    TokenSpec{"listing.mnemonic", "Listing: Mnemonics"},
    TokenSpec{"listing.mnemonic_override", "Listing: Mnemonics of instructions with a flow, fallthrough or length override"},
    TokenSpec{"listing.separator", "Listing: Operand separators and punctuation"},
    TokenSpec{"listing.register", "Listing: Registers in operands"},
    TokenSpec{"listing.scalar", "Listing: Scalars and data values"},
    TokenSpec{"listing.string", "Listing: Strings' values and bytes' characters", "@code.string"},
    TokenSpec{"listing.label", "Listing: Labels in operands and default labels"},
    TokenSpec{"listing.label_primary", "Listing: Primary labels"},
    TokenSpec{"listing.label_non_primary", "Listing: Other labels at an address"},
    TokenSpec{"listing.label_local", "Listing: Labels inside code units (offcut)"},
    TokenSpec{"listing.label_external", "Listing: External symbols"},
    TokenSpec{"listing.function_name", "Listing: Function names"},
    TokenSpec{"listing.return_type", "Listing: Return types"},
    TokenSpec{"listing.function_modifier", "Listing: Function modifiers and calling conventions", "@code.keyword"},
    TokenSpec{"listing.variable", "Listing: Function variables"},
    TokenSpec{"listing.parameter", "Listing: Parameters"},
    TokenSpec{"listing.parameter_auto", "Listing: Auto-parameters (this, return storage)"},
    TokenSpec{"listing.field_name", "Listing: Structure field names"},
    TokenSpec{"listing.bad_reference", "Listing: Bad references and data errors"},
    TokenSpec{"listing.comment_eol", "Listing: End-of-line comments"},
    TokenSpec{"listing.comment_pre", "Listing: Pre-comments"},
    TokenSpec{"listing.comment_post", "Listing: Post-comments"},
    TokenSpec{"listing.comment_plate", "Listing: Plate comments"},
    TokenSpec{"listing.comment_repeatable", "Listing: Repeatable comments"},
    TokenSpec{"listing.comment_ref_repeatable", "Listing: Repeatable comments of referenced code"},
    TokenSpec{"listing.comment_auto", "Listing: Automatic comments"},
    TokenSpec{"listing.comment_offcut", "Listing: Comments inside code units (offcut)"},
    TokenSpec{"listing.xref", "Listing: Cross-references"},
    TokenSpec{"listing.xref_offcut", "Listing: Cross-references into the code unit"},
    TokenSpec{"listing.xref_read", "Listing: Read references"},
    TokenSpec{"listing.xref_write", "Listing: Write references"},
    TokenSpec{"listing.xref_other", "Listing: Other data references"},
    TokenSpec{"listing.xref_header", "Listing: XREF[n] headers"},
    TokenSpec{"listing.block_start", "Listing: Memory block start banners"},
    TokenSpec{"listing.register_value", "Listing: Register assumptions and transitions"},
    TokenSpec{"listing.source_map", "Listing: Source map entries"},
    TokenSpec{"listing.parallel", "Listing: Parallel instruction markers"},
    TokenSpec{"listing.offset", "Listing: The offset fields"},
    TokenSpec{"listing.function_purge", "Listing: A function's stack purge"},
    TokenSpec{"listing.signature_source", "Listing: Where a function's signature came from"},
    TokenSpec{"listing.variable_assigned", "Listing: Variable assignments"},
    TokenSpec{"listing.array_values", "Listing: Array element values"},
    TokenSpec{"listing.mask_label", "Listing: Instruction mask labels"},
    TokenSpec{"listing.mask_bits", "Listing: Instruction mask bits"},
    TokenSpec{"listing.mask_value", "Listing: Instruction bits under a mask"},
    TokenSpec{"listing.call_fixup", "Listing: Call-fixup names"},
    TokenSpec{"listing.tag", "Listing: Function tags"},
    TokenSpec{"listing.flow_arrow", "Listing: Flow arrows"},
    TokenSpec{"listing.flow_arrow_active", "Listing: Flow arrows at the cursor"},
    TokenSpec{"listing.flow_arrow_selected", "Listing: Selected flow arrows"},
    TokenSpec{"listing.underline", "Listing: Underlines of fields with references"},
    TokenSpec{"listing.highlight_scoped_read", "Listing: a highlighted register where its value is in use", "@listing.highlight"},
    TokenSpec{"listing.highlight_scoped_write", "Listing: a highlighted register where its value is set", "@listing.highlight_pin_2"},
    TokenSpec{"listing.unsaved", "Listing: Marker for changes not saved"},
    TokenSpec{"provenance.guess", "Marks names that are guesses"},
    TokenSpec{"listing.overview_function", "Listing: Overview bar: functions"},
    TokenSpec{"listing.overview_instruction", "Listing: Overview bar: instructions outside functions"},
    TokenSpec{"listing.overview_data", "Listing: Overview bar: defined data"},
    TokenSpec{"listing.overview_undefined", "Listing: Overview bar: undefined bytes"},
    TokenSpec{"listing.overview_uninitialized", "Listing: Overview bar: uninitialized memory"},
    TokenSpec{"listing.overview_external", "Listing: Overview bar: the external block"},
    TokenSpec{"listing.find_match", "Listing: Text the find bar matches"},
    TokenSpec{"listing.find_current", "Listing: The match the find bar went to"},
    TokenSpec{"listing.highlight", "Listing: The cursor's token, wherever it shows"},
    TokenSpec{"listing.highlight_pin_1", "Listing: Pinned highlights, first color"},
    TokenSpec{"listing.highlight_pin_2", "Listing: Pinned highlights, second color"},
    TokenSpec{"listing.highlight_pin_3", "Listing: Pinned highlights, third color"},
    TokenSpec{"listing.highlight_pin_4", "Listing: Pinned highlights, fourth color"},
    TokenSpec{"decompiler.keyword", "Decompiler: Keywords"},
    TokenSpec{"decompiler.type", "Decompiler: Data types"},
    TokenSpec{"decompiler.function", "Decompiler: Function names"},
    TokenSpec{"decompiler.comment", "Decompiler: Comments"},
    TokenSpec{"decompiler.variable", "Decompiler: Local variables"},
    TokenSpec{"decompiler.constant", "Decompiler: Constants"},
    TokenSpec{"decompiler.string", "Decompiler: Strings", "@code.string"},
    TokenSpec{"decompiler.parameter", "Decompiler: Parameters"},
    TokenSpec{"decompiler.global", "Decompiler: Globals"},
    TokenSpec{"decompiler.text", "Decompiler: Everything else"},
    TokenSpec{"decompiler.error", "Decompiler: Errors"},
    TokenSpec{"decompiler.special", "Decompiler: Special comments and warnings"},
    TokenSpec{"decompiler.linked", "Decompiler: Lines at the listing's cursor"},
    TokenSpec{"decompiler.slice", "Decompiler: A slice's tokens"},
    TokenSpec{"symbols.function", "Panels: Functions"},
    TokenSpec{"symbols.thunk", "Panels: Thunks"},
    TokenSpec{"symbols.external", "Panels: External symbols"},
    TokenSpec{"symbols.label", "Panels: Labels and data"},
    TokenSpec{"symbols.namespace", "Panels: Namespaces, classes and libraries"},
    TokenSpec{"ai.unreviewed", "Marks AI changes nobody has reviewed"},
    TokenSpec{"ai.reviewed", "Marks reviewed AI changes"},
    TokenSpec{"ai.diff_removed", "A proposal's old line, in the inline diff"},
    TokenSpec{"ai.diff_added", "A proposal's new line, in the inline diff"},
    TokenSpec{"ai.diff_removed_word", "What a proposal changes, on its old line"},
    TokenSpec{"ai.diff_added_word", "What a proposal changes, on its new line, and a renamed name's other uses"},
    TokenSpec{"types.structure", "Type editors: structures"},
    TokenSpec{"types.union", "Type editors: unions"},
    TokenSpec{"types.enum", "Type editors: enums"},
    TokenSpec{"types.pointer", "Type editors: pointers"},
    TokenSpec{"types.array", "Type editors: arrays"},
    TokenSpec{"types.typedef", "Type editors: typedefs"},
    TokenSpec{"types.function", "Type editors: function definitions"},
    TokenSpec{"types.integer", "Type editors: integers"},
    TokenSpec{"types.float", "Type editors: floating point"},
    TokenSpec{"types.character", "Type editors: characters"},
    TokenSpec{"types.string", "Type editors: strings"},
    TokenSpec{"types.undefined", "Type editors: undefined bytes"},
    TokenSpec{"types.bitfield", "Type editors: bit-fields"},
    TokenSpec{"types.other", "Type editors: other types"},
    TokenSpec{"types.gap", "Type editors: the layout map's undefined bytes"},
    TokenSpec{"types.accessed", "Type editors: the layout map's bytes the code reads and writes"},
    TokenSpec{"types.conflict", "Type editors: an access that conflicts with the layout"},
    TokenSpec{"types.suggestion", "Type editors: a field the evidence suggests"},
    TokenSpec{"types.compare_left", "Compare: a line only the left type has"},
    TokenSpec{"types.compare_right", "Compare: a line only the right type has"},
    // Overlays: each layer's color, over code and graphs, and its weaker values fainter.
    // The Compare tab.
    TokenSpec{"compare.only_a", "Compare tab: an instruction only A has", "@ai.diff_removed"},
    TokenSpec{"compare.only_b", "Compare tab: an instruction only B has", "@ai.diff_added"},
    TokenSpec{"compare.changed", "Compare tab: a matched instruction that changed", "@ai.diff_removed_word"},
    TokenSpec{"compare.unmatched", "Compare tab: a word of A's C with no match in B", "@ai.diff_removed_word"},
    TokenSpec{"compare.unmatched_b", "Compare tab: a word of B's C with no match in A", "@ai.diff_added_word"},
    TokenSpec{"compare.partner", "Compare tab: the clicked word of the C and its partner", "@listing.highlight"},
    TokenSpec{"compare.edge_only_a", "Compare tab's Graph view: an edge only A has", "@graph.edge_false"},
    TokenSpec{"compare.edge_only_b", "Compare tab's Graph view: an edge only B has", "@graph.edge_true"},
    TokenSpec{"compare.edge_changed", "Compare tab's Graph view: an edge both have, of another kind", "@graph.edge_computed"},
    // The Hex tab.
    TokenSpec{"hex.text", "Hex tab: bytes and characters"},
    TokenSpec{"hex.address", "Hex tab: the address column"},
    TokenSpec{"hex.rule", "Hex tab: the rule before each block"},
    TokenSpec{"hex.block_name", "Hex tab: a block's name on its rule"},
    TokenSpec{"hex.pending", "Hex tab: bytes typed and not yet patched"},
    TokenSpec{"hex.cursor", "Hex tab: the cursor"},
    TokenSpec{"hex.cursor_edit", "Hex tab: the cursor while editing"},
    TokenSpec{"hex.cursor_other", "Hex tab: the cursor's bytes in the other columns"},
    TokenSpec{"hex.line", "Hex tab: the cursor's row"},
    TokenSpec{"hex.equal", "Hex tab: values equal to the cursor's (hex.highlight_equal)"},
    TokenSpec{"hex.field", "Hex tab: every other field of a structure (hex.outline_data)"},
    TokenSpec{"hex.outline", "Hex tab: a defined data item's outline (hex.outline_data)"},
    TokenSpec{"overlay.diff_code", "Overlays: Program Diff's bytes, code units and program context that differ", "@overlay.patched"},
    TokenSpec{"overlay.diff_symbols", "Overlays: Program Diff's labels, functions and function tags that differ", "@overlay.bookmarks"},
    TokenSpec{"overlay.diff_comments", "Overlays: Program Diff's comments that differ", "@overlay.coverage"},
    TokenSpec{"overlay.diff_other", "Overlays: Program Diff's references, equates, bookmarks, properties and source map that differ", "@overlay.entropy"},
    TokenSpec{"overlay.search", "Overlays: the Search panel's hits"},
    TokenSpec{"overlay.bookmarks", "Overlays: bookmarked code units"},
    TokenSpec{"overlay.colors", "Overlays: what has a background color", "@overlay.bookmarks"},
    TokenSpec{"overlay.patched", "Overlays: patched bytes"},
    TokenSpec{"overlay.entropy", "Overlays: the entropy of the bytes, stronger as they're more random"},
    TokenSpec{"overlay.highlight", "Overlays: the program's highlight (Ghidra's Program Highlight)"},
    TokenSpec{"overlay.ai_highlight", "Overlays: what the AI's highlight tool points at", "@ai.unreviewed"},
    TokenSpec{"overlay.coverage", "Overlays: what the coverage sets say ran"},
    TokenSpec{"overlay.coverage_frontier", "Overlays: coverage's frontier blocks, which ran with a successor that didn't"},
    TokenSpec{"overlay.heat_instructions", "Overlays: the instructions heat map"},
    TokenSpec{"overlay.heat_calls", "Overlays: the calls heat map"},
    TokenSpec{"overlay.heat_loops", "Overlays: the loop depth heat map"},
    TokenSpec{"overlay.sarif_error", "Overlays: a SARIF log's results of level error", "@red"},
    TokenSpec{"overlay.sarif_warning", "Overlays: a SARIF log's results of level warning", "@amber"},
    TokenSpec{"overlay.sarif_note", "Overlays: a SARIF log's results of level note or none", "@blue"},
    TokenSpec{"overlay.script_1", "Overlays: a script's layer (the first of six they take in turn)"},
    TokenSpec{"overlay.script_2", "Overlays: a script's layer (the second)"},
    TokenSpec{"overlay.script_3", "Overlays: a script's layer (the third)"},
    TokenSpec{"overlay.script_4", "Overlays: a script's layer (the fourth)"},
    TokenSpec{"overlay.script_5", "Overlays: a script's layer (the fifth)"},
    TokenSpec{"overlay.script_6", "Overlays: a script's layer (the sixth)"},
    // Graphs.
    TokenSpec{"graph.background", "Graphs: the background"},
    TokenSpec{"graph.canvas_dot", "Graphs: the dots on the background, faint", "@graph.vertex_border"},
    TokenSpec{"graph.shadow", "Graphs: a vertex's soft shadow", "@ui.shadow"},
    TokenSpec{"graph.vertex", "Graphs: a vertex's fill"},
    TokenSpec{"graph.vertex_border", "Graphs: a vertex's border"},
    TokenSpec{"graph.vertex_text", "Graphs: text in a vertex that has no color of its own"},
    TokenSpec{"graph.vertex_header", "Graphs: a vertex's header"},
    TokenSpec{"graph.vertex_rule", "Graphs: the line under a vertex's header", "@graph.vertex_border"},
    TokenSpec{"graph.entry", "Graphs: an entry vertex's mark (Ghidra's entry fill)"},
    TokenSpec{"graph.exit", "Graphs: an exit vertex's mark (Ghidra's exit fill)"},
    TokenSpec{"graph.focus", "Graphs: the focused vertex's border"},
    TokenSpec{"graph.selected", "Graphs: a selected vertex's fill (Ghidra's picked vertex)"},
    TokenSpec{"graph.hover", "Graphs: the border of the vertex under the mouse"},
    TokenSpec{"graph.greek", "Graphs: rows drawn as bars when too small to read"},
    TokenSpec{"graph.group", "Graphs: a group's or folded region's fill"},
    TokenSpec{"graph.edge", "Graphs: an edge of no particular kind"},
    TokenSpec{"graph.edge_fall", "Graphs: a fall-through edge"},
    TokenSpec{"graph.edge_true", "Graphs: a conditional branch's taken edge; with a block's C, the edge its condition holds on"},
    TokenSpec{"graph.edge_false", "Graphs: a conditional branch's fall-through edge; with a block's C, the edge its condition doesn't hold on"},
    TokenSpec{"graph.edge_jump", "Graphs: an unconditional jump"},
    TokenSpec{"graph.edge_computed", "Graphs: a computed jump (a switch's cases)"},
    TokenSpec{"graph.edge_call", "Graphs: a call"},
    TokenSpec{"graph.edge_label", "Graphs: a card's quieter text (a count, a note)"},
    TokenSpec{"graph.search_hit", "Graphs: a vertex the search found"},
    TokenSpec{"graph.search_current", "Graphs: the search hit stepped to"},
    TokenSpec{"graph.satellite", "Graphs: the map's background"},
    TokenSpec{"graph.satellite_view", "Graphs: the part of the graph in view, in the satellite"},
    TokenSpec{"graph.rubber_band", "Graphs: the rectangle dragged to select"},
    TokenSpec{"graph.call_center", "Call graphs: the function in the middle of the explorer"},
    TokenSpec{"graph.call_external", "Call graphs: an external function, or a library's vertex"},
    TokenSpec{"graph.call_data", "Call graphs: a global a function uses"},
    TokenSpec{"graph.call_string", "Call graphs: a string a function uses"},
    TokenSpec{"graph.call_badge", "Call graphs: a badge that opens or closes callers or callees, or shows more"},
    TokenSpec{"graph.call_edge_indirect", "Call graphs: a call that skips a level or crosses sides (Ghidra's indirect edge)"},
    TokenSpec{"graph.call_edge_address", "Call graphs: a function's address taken, drawn dashed"},
    TokenSpec{"graph.call_edge_data", "Call graphs: a function's use of a global or a string"},
    TokenSpec{"graph.ai_summary", "Graphs: an AI's summary on a folded region, a group or a function's card"},
    TokenSpec{"graph.data_value", "Data Graph: a row's value (Ghidra's datagraph value color)"},
    TokenSpec{"graph.data_code", "Data Graph: code's circle (Ghidra's function vertex fill)"},
    TokenSpec{"graph.data_pointer", "Data Graph: a row's pointer button, and an edge for a pointer's value nothing else refers by"},
    TokenSpec{"graph.type_vertex", "Type graph (Display as Graph): a composite (Ghidra's default vertex color)"},
    TokenSpec{"graph.type_composite", "Type graph: a composite held in another"},
    TokenSpec{"graph.type_reference", "Type graph: a composite pointed to"},
    TokenSpec{"graph.type_array", "Type graph: an array's element"},
    TokenSpec{"graph.type_typedef", "Type graph: a typedef and what it names"},
    TokenSpec{"graph.type_function", "Type graph: a function definition pointed to"},
    TokenSpec{"graph.type_inherits", "Type graph: a C++ base class"},
    TokenSpec{"graph.type_vtable", "Type graph: a C++ class's vtable"},
    TokenSpec{"graph.program_vertex_default", "Program graphs (Graph menu): a vertex of no known type"},
    TokenSpec{"graph.program_vertex_body", "Program graphs (Graph menu): a block in the body (Ghidra's Body)"},
    TokenSpec{"graph.program_vertex_entry", "Program graphs (Graph menu): an entry block"},
    TokenSpec{"graph.program_vertex_exit", "Program graphs (Graph menu): an exit block"},
    TokenSpec{"graph.program_vertex_switch", "Program graphs (Graph menu): a block ending in a switch"},
    TokenSpec{"graph.program_vertex_external", "Program graphs (Graph menu): an external function"},
    TokenSpec{"graph.program_vertex_bad", "Program graphs (Graph menu): a bad block"},
    TokenSpec{"graph.program_vertex_data", "Program graphs (Graph menu): data"},
    TokenSpec{"graph.program_vertex_entry_nexus", "Program graphs (Graph menu): the entry nexus joining a graph's entries"},
    TokenSpec{"graph.program_vertex_instruction", "Program graphs (Graph menu): an instruction"},
    TokenSpec{"graph.program_vertex_stack", "Program graphs (Graph menu): a stack location"},
    TokenSpec{"graph.program_edge_default", "Program graphs: an edge of no known type"},
    TokenSpec{"graph.program_edge_entry", "Program graphs: an edge from the entry nexus"},
    TokenSpec{"graph.program_edge_fall_through", "Program graphs: a fall-through"},
    TokenSpec{"graph.program_edge_unconditional_jump", "Program graphs: an unconditional jump"},
    TokenSpec{"graph.program_edge_unconditional_call", "Program graphs: an unconditional call"},
    TokenSpec{"graph.program_edge_terminator", "Program graphs: a terminator"},
    TokenSpec{"graph.program_edge_jump_terminator", "Program graphs: a jump terminator"},
    TokenSpec{"graph.program_edge_indirection", "Program graphs: an indirection"},
    TokenSpec{"graph.program_edge_conditional_jump", "Program graphs: a conditional jump"},
    TokenSpec{"graph.program_edge_conditional_call", "Program graphs: a conditional call"},
    TokenSpec{"graph.program_edge_conditional_terminator", "Program graphs: a conditional terminator"},
    TokenSpec{"graph.program_edge_conditional_call_terminator", "Program graphs: a conditional call terminator"},
    TokenSpec{"graph.program_edge_computed_jump", "Program graphs: a computed jump"},
    TokenSpec{"graph.program_edge_computed_call", "Program graphs: a computed call"},
    TokenSpec{"graph.program_edge_computed_call_terminator", "Program graphs: a computed call terminator"},
    TokenSpec{"graph.program_edge_conditional_computed_call", "Program graphs: a conditional computed call"},
    TokenSpec{"graph.program_edge_conditional_computed_jump", "Program graphs: a conditional computed jump"},
    TokenSpec{"graph.program_edge_call_override_unconditional", "Program graphs: an overridden call or jump (Ghidra names every override so)"},
    TokenSpec{"graph.program_edge_read", "Program graphs: a read"},
    TokenSpec{"graph.program_edge_write", "Program graphs: a write"},
    TokenSpec{"graph.program_edge_read_write", "Program graphs: a read and write"},
    TokenSpec{"graph.program_edge_data", "Program graphs: a data reference"},
    TokenSpec{"graph.program_edge_external_ref", "Program graphs: an external reference"},
    TokenSpec{"graph.program_edge_read_ind", "Program graphs: an indirect read"},
    TokenSpec{"graph.program_edge_write_ind", "Program graphs: an indirect write"},
    TokenSpec{"graph.program_edge_read_write_ind", "Program graphs: an indirect read and write"},
    TokenSpec{"graph.program_edge_data_ind", "Program graphs: an indirect data reference"},
    TokenSpec{"graph.program_edge_param", "Program graphs: a parameter"},
    TokenSpec{"graph.program_edge_thunk", "Program graphs: a thunk"},
    TokenSpec{"graph.pcode_vertex_default", "P-code data flow graphs (PCodeDfgDisplayOptions): a varnode of no other kind"},
    TokenSpec{"graph.pcode_vertex_constant", "P-code data flow graphs: a constant"},
    TokenSpec{"graph.pcode_vertex_register", "P-code data flow graphs: a register"},
    TokenSpec{"graph.pcode_vertex_unique", "P-code data flow graphs: a temporary (the unique space)"},
    TokenSpec{"graph.pcode_vertex_persistent", "P-code data flow graphs: a persistent varnode (a global)"},
    TokenSpec{"graph.pcode_vertex_address_tied", "P-code data flow graphs: an address-tied varnode"},
    TokenSpec{"graph.pcode_vertex_op", "P-code data flow graphs: an op"},
    TokenSpec{"graph.pcode_edge_default", "P-code data flow graphs: a varnode read or written"},
    TokenSpec{"graph.pcode_edge_within_block", "P-code data flow graphs: an op to the next in its block (the Combined graph)"},
    TokenSpec{"graph.pcode_edge_between_blocks", "P-code data flow graphs: a block's last op to the first of a block it goes to"},
    // A color per kind of view, on its icon, tab and chip.
    TokenSpec{"view.listing", "Views: the listing", "@code.function"},
    TokenSpec{"view.decompiler", "Views: the decompiler", "@code.keyword"},
    TokenSpec{"view.graph", "Views: graphs", "@code.type"},
    TokenSpec{"view.bytes", "Views: bytes (the hex view)", "@code.register"},
    TokenSpec{"view.table", "Views: tables and lists", "@code.string"},
    TokenSpec{"view.other", "Views: anything else", "@ui.icon"},
    // Kind marks: one letter in a tinted square, the same in every table, list and card.
    TokenSpec{"kind.function", "Kind marks: functions", "@symbols.function"},
    TokenSpec{"kind.thunk", "Kind marks: thunks", "@symbols.thunk"},
    TokenSpec{"kind.import", "Kind marks: imports and externals", "@symbols.external"},
    TokenSpec{"kind.default_name", "Kind marks: names nobody gave (FUN_, DAT_)", "@code.comment"},
    TokenSpec{"kind.label", "Kind marks: labels", "@code.label"},
    TokenSpec{"kind.data", "Kind marks: defined data", "@code.global"},
    TokenSpec{"kind.string", "Kind marks: strings", "@code.string"},
    TokenSpec{"kind.struct", "Kind marks: structures and unions", "@types.structure"},
    TokenSpec{"kind.enum", "Kind marks: enums", "@types.enum"},
    TokenSpec{"kind.type", "Kind marks: other data types", "@code.type"},
    TokenSpec{"kind.parameter", "Kind marks: parameters", "@code.parameter"},
    TokenSpec{"kind.variable", "Kind marks: local variables", "@code.variable"},
    TokenSpec{"kind.namespace", "Kind marks: namespaces and classes", "@symbols.namespace"},
    TokenSpec{"kind.command", "Kind marks: commands", "@ui.icon"},
    // Highlight tints a person picks (bookmark and range colors). Stored as the color itself;
    // a stored color equal to one of these is drawn as this theme's.
    TokenSpec{"tint.amber", "Highlight tints: amber", "@overlay.search"},
    TokenSpec{"tint.orange", "Highlight tints: orange", "@overlay.heat_instructions"},
    TokenSpec{"tint.red", "Highlight tints: red", "@ui.error"},
    TokenSpec{"tint.green", "Highlight tints: green", "@ui.success"},
    TokenSpec{"tint.cyan", "Highlight tints: cyan", "@overlay.heat_loops"},
    TokenSpec{"tint.blue", "Highlight tints: blue", "@overlay.bookmarks"},
    TokenSpec{"tint.violet", "Highlight tints: violet", "@overlay.entropy"},
    TokenSpec{"tint.gray", "Highlight tints: gray", "@ui.mid"},
};

/// Tokens renamed, by the names they had: {former, current}.
constexpr std::array<std::pair<std::string_view, std::string_view>, 2> kFormerTokens = {{
    {"graph.call_centre", "graph.call_center"},
    {"tint.grey", "tint.gray"},
}};

constexpr std::array kSections = {std::string_view("ui"), std::string_view("code"), std::string_view("listing"), std::string_view("provenance"), std::string_view("decompiler"),
                                   std::string_view("symbols"), std::string_view("ai"), std::string_view("types"),
                                   std::string_view("graph"), std::string_view("overlay"), std::string_view("hex"), std::string_view("compare"),
                                   std::string_view("view"), std::string_view("kind"), std::string_view("tint")};

int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool known_token(std::string_view name) {
  for (const TokenSpec& t : kTokens) {
    if (t.name == name) return true;
  }
  return false;
}

}  // namespace

double contrast(Rgba a, Rgba b) {
  const auto luminance = [](Rgba c) {
    const auto lin = [](std::uint8_t v) {
      const double s = v / 255.0;
      return s <= 0.03928 ? s / 12.92 : std::pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b);
  };
  const double la = luminance(a), lb = luminance(b);
  return (std::max(la, lb) + 0.05) / (std::min(la, lb) + 0.05);
}

Rgba readable_on(Rgba background, Rgba preferred) {
  if (contrast(background, preferred) >= 4.5) return preferred;
  const Rgba black{0, 0, 0, 255}, white{255, 255, 255, 255};
  return contrast(background, black) >= contrast(background, white) ? black : white;
}

std::optional<Rgba> parse_rgba(std::string_view text) {
  if ((text.size() != 7 && text.size() != 9) || text[0] != '#') return std::nullopt;
  std::array<std::uint8_t, 4> v = {0, 0, 0, 255};
  for (std::size_t i = 1, k = 0; i < text.size(); i += 2, ++k) {
    const int hi = hex_digit(text[i]), lo = hex_digit(text[i + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    v[k] = static_cast<std::uint8_t>(hi * 16 + lo);
  }
  return Rgba{v[0], v[1], v[2], v[3]};
}

std::string format_rgba(Rgba c) {
  char buf[16];
  if (c.a == 255) {
    std::snprintf(buf, sizeof buf, "#%02x%02x%02x", c.r, c.g, c.b);
  } else {
    std::snprintf(buf, sizeof buf, "#%02x%02x%02x%02x", c.r, c.g, c.b, c.a);
  }
  return buf;
}

std::span<const TokenSpec> token_specs() { return kTokens; }

std::string_view current_token_name(std::string_view name) {
  for (const auto& [former, current] : kFormerTokens) {
    if (name == former) return current;
  }
  return name;
}

std::string_view fallback_theme_id(std::string_view missing) {
  return missing.find("light") != std::string_view::npos ? "paper" : "graphite";
}

Result<Theme> Theme::parse(std::string_view toml_text, std::string id,
                           const std::function<const Theme*(std::string_view)>& find) {
  toml::table root;
  try {
    root = toml::parse(toml_text, std::string_view(id));
  } catch (const toml::parse_error& e) {
    return fail(Errc::Parse, "theme " + id + ": " + std::string(e.description()));
  }
  Theme t;
  t.id_ = std::move(id);
  const auto bad = [&](const std::string& what) { return fail(Errc::Parse, "theme " + t.id_ + ": " + what); };

  const toml::table* meta = root["theme"].as_table();
  if (meta == nullptr) return bad("no [theme] table");
  t.inherits_ = (*meta)["inherits"].value_or(std::string());
  if (!t.inherits_.empty()) {
    const Theme* base = find ? find(t.inherits_) : nullptr;
    if (base == nullptr) return bad("inherits unknown theme " + t.inherits_);
    t.kind_ = base->kind_;
    t.high_contrast_ = base->high_contrast_;
    t.palette_ = base->palette_;
    t.tokens_ = base->tokens_;
    t.styles_ = base->styles_;
  }
  t.name_ = (*meta)["name"].value_or(t.id_);
  if (auto kind = (*meta)["kind"].value<std::string>()) {
    if (*kind == "dark") {
      t.kind_ = Theme::Kind::Dark;
    } else if (*kind == "light") {
      t.kind_ = Theme::Kind::Light;
    } else {
      return bad("kind must be \"dark\" or \"light\"");
    }
  } else if (t.inherits_.empty()) {
    return bad("[theme] needs kind = \"dark\" or \"light\"");
  }
  t.high_contrast_ = (*meta)["high_contrast"].value_or(t.high_contrast_);

  const auto read_values = [&](const toml::table& table, const std::string& prefix,
                               std::map<std::string, std::string, std::less<>>& out) -> Result<void> {
    for (const auto& [key, node] : table) {
      const auto* s = node.as_string();
      if (s == nullptr) return bad(prefix + std::string(key.str()) + " must be a string");
      out[prefix + std::string(key.str())] = s->get();
    }
    return {};
  };
  if (const toml::table* p = root["palette"].as_table()) {
    if (auto r = read_values(*p, "", t.palette_); !r) return std::unexpected(r.error());
  }
  std::map<std::string, std::string, std::less<>> own;
  for (std::string_view section : kSections) {
    if (const toml::table* s = root[section].as_table()) {
      if (auto r = read_values(*s, std::string(section) + ".", own); !r) return std::unexpected(r.error());
    }
  }
  for (const auto& [name, raw] : own) {
    // A token named by its former name sets it, unless the file names it by its name as well.
    const std::string_view now = current_token_name(name);
    if (now == name || !own.contains(now)) t.tokens_[std::string(now)] = raw;
  }
  // [styles]: "section.token" = "bold", or the same as [styles.section] token = "bold".
  std::vector<std::pair<std::string, const toml::node*>> styles;
  if (const toml::table* s = root["styles"].as_table()) {
    for (const auto& [key, node] : *s) {
      if (const toml::table* section = node.as_table()) {
        for (const auto& [token, value] : *section) styles.emplace_back(std::string(key.str()) + "." + std::string(token.str()), &value);
      } else {
        styles.emplace_back(std::string(key.str()), &node);
      }
    }
  }
  {
    for (const auto& [name, node] : styles) {
      const auto* v = node->as_string();
      if (v == nullptr) return bad("styles." + name + " must be a string");
      Theme::Style style;
      const std::string& text = v->get();
      if (text == "bold") {
        style.bold = true;
      } else if (text == "italic") {
        style.italic = true;
      } else if (text == "bold italic" || text == "italic bold") {
        style = {true, true};
      } else if (text != "plain") {
        return bad("styles." + name + " must be \"plain\", \"bold\", \"italic\" or \"bold italic\"");
      }
      const std::string now(current_token_name(name));
      if (!known_token(now)) t.warnings_.push_back("styles: unknown token " + name);
      t.styles_[now] = style;
    }
  }
  for (const auto& [key, node] : root) {
    const std::string_view k = key.str();
    if (k != "theme" && k != "palette" && k != "styles" && std::find(kSections.begin(), kSections.end(), k) == kSections.end()) {
      t.warnings_.push_back("unknown table [" + std::string(k) + "]");
    }
  }
  for (const auto& [name, value] : t.tokens_) {
    if (!known_token(name)) t.warnings_.push_back("unknown token " + name);
  }
  std::vector<std::string> missing;
  for (const TokenSpec& spec : kTokens) {
    if (t.tokens_.contains(spec.name)) continue;
    if (spec.fallback.empty()) {
      missing.emplace_back(spec.name);
    } else {
      t.tokens_.emplace(std::string(spec.name), std::string(spec.fallback));
    }
  }
  if (!missing.empty()) {
    std::string list;
    for (const std::string& m : missing) list += (list.empty() ? "" : ", ") + m;
    return bad("missing tokens: " + list);
  }
  if (auto r = t.resolve(); !r) return std::unexpected(r.error());
  return t;
}

Theme::Style Theme::style(std::string_view token) const {
  const std::string_view name = current_token_name(token);
  if (const auto it = styles_.find(name); it != styles_.end()) return it->second;
  // Comments are set one way wherever they're shown, unless a view's own say otherwise.
  if (name.starts_with("listing.comment_") || name == "decompiler.comment") {
    if (const auto it = styles_.find(std::string_view("code.comment")); it != styles_.end()) return it->second;
  }
  return Style{};
}

Result<TokenColors> Theme::resolve(const TokenColors& overrides) const {
  TokenColors out = overrides;
  std::set<std::string, std::less<>> visiting;
  // Resolves one raw value: a color, a palette name or another token.
  std::function<Result<Rgba>(const std::string&, const std::string&)> value_of;
  std::function<Result<Rgba>(const std::string&)> token;
  value_of = [&](const std::string& where, const std::string& raw) -> Result<Rgba> {
    if (!raw.starts_with("@")) {
      if (auto c = parse_rgba(raw)) return *c;
      return fail(Errc::Parse, "theme " + id_ + ": " + where + " = \"" + raw + "\" is not #RRGGBB[AA] or @reference");
    }
    const std::string ref(current_token_name(std::string_view(raw).substr(1)));
    if (tokens_.contains(ref) || out.contains(ref)) return token(ref);
    if (auto p = palette_.find(ref); p != palette_.end()) {
      if (p->second.starts_with("@")) return fail(Errc::Parse, "theme " + id_ + ": palette " + ref + " must be a color");
      return value_of("palette " + ref, p->second);
    }
    return fail(Errc::Parse, "theme " + id_ + ": " + where + " refers to unknown " + ref);
  };
  token = [&](const std::string& name) -> Result<Rgba> {
    if (auto o = out.find(name); o != out.end()) return o->second;
    if (!visiting.insert(name).second) return fail(Errc::Parse, "theme " + id_ + ": " + name + " refers to itself");
    auto c = value_of(name, tokens_.find(name)->second);
    visiting.erase(name);
    if (c) out[name] = *c;
    return c;
  };
  for (const auto& [name, raw] : tokens_) {
    if (auto c = token(name); !c) return std::unexpected(c.error());
  }
  return out;
}

}  // namespace geryon::ui
