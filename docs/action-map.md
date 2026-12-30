# The CodeBrowser's actions in Geryon

Every action of the plugins Ghidra 12.2's CodeBrowser tool loads (129 plugins, 731 actions),
and the Geryon command that does its job, or why there's none. The actions are read from
Ghidra's sources by `tools/ghidra-compat/action_map.py` into
`tools/ghidra-compat/data/codebrowser-actions.json`; `tools/ghidra-compat/action_map_doc.py` writes
this page again from it, keeping the Geryon and Note cells. `tools/lint/check.py` fails when an action
has no row here, a row names a command that isn't in [the commands reference](reference/commands.md),
or a row with no command doesn't say why. Keys are Ghidra's defaults; Geryon's are in its keymaps
(the Ghidra keymap binds Ghidra's).

504 actions have a Geryon command; 227 are covered another way or left out, as their notes say.

## `ghidra.app.plugin.core.algorithmtree`

ModuleAlgorithmPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Modularize By Subroutine |  | `program_trees.organize.subroutine` | by Isolated Entry; the Program Trees panel's Organize > By Subroutine offers each model |

## `ghidra.app.plugin.core.analysis`

AutoAnalysisPlugin, FindPossibleReferencesPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Analyze All Open |  | `analysis.all_open` | the native analyzers on each open program in turn, each with its own options (Ghidra's ask once and apply to all) |
| Auto Analyze | A | `analysis.auto` |  |
| Restore Direct Refs Search Selection |  | `select.restore` | partial: the listing's selection history; the search's targets stay in the Search panel's query |
| Search for Direct References |  | `search.references_to` |  |
| Toggle Editor | Control E | — | covered without a command: Tab moves between the Analysis Options dialog's analyzer list and options |

## `ghidra.app.plugin.core.archive`

ArchivePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Archive Project |  | `project.archive` |  |
| Restore Archived Project |  | `project.restore` |  |

## `ghidra.app.plugin.core.bookmark`

BookmarkPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add Bookmark | ctrl D | `edit.bookmark` |  |
| Delete Bookmarks | DELETE | `edit.remove_bookmark` | partial: removes the bookmarks at the cursor; the Bookmarks panel can't delete its selected rows |
| Filter Bookmarks |  | — | covered without a command: the Bookmarks panel's filter (matches the Type column, among others) |
| Select Bookmark Locations |  | `panel.select` |  |

## `ghidra.app.plugin.core.byteviewer`

ByteViewerPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Byte Viewer Options |  | — | covered without a command: the Hex tab's Columns and Address menus, hex.columns, hex.bytes_per_line |
| ByteViewer Clone | ctrl shift T | `tab.pin` | partial: a pinned tab is Geryon's snapshot; it pins this Hex tab rather than copying it |
| Enable/Disable Byteviewer Editing | ctrl alt E | `hex.edit` |  |
| Shift Alignment Offset Left | ctrl-comma | `hex.shift_left` | the Hex tab's rows, moved a byte |
| Shift Alignment Offset Right | ctrl-period | `hex.shift_right` | the Hex tab's rows, moved a byte |

## `ghidra.app.plugin.core.calltree`

CallTreePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Collapse All |  | — | covered without a command: the Function Call Trees panel's node menu, Collapse All |
| Filter Non-calls |  | — | a setting `calls.trees.filter_non_calls` (the Function Call Trees panel's Options menu) |
| Filter Thunks |  | — | a setting `calls.trees.filter_thunks` (the Function Call Trees panel's Options menu) |
| Fully Expand Selected Nodes |  | — | the Function Call Trees panel's Expand Nodes to Depth Limit button and menu; opens both trees from the roots |
| Go To Destination |  | — | built into the Function Call Trees panel: activating a node, or its menu's Go to the Function |
| Go To Source |  | — | built into the Function Call Trees panel: its menu's Go to a Call Site, or activating the Call sites column |
| Home |  | — | built into the Function Call Trees panel: activating a tree's root goes to its function |
| Navigate Outgoing Nodes |  | — | a setting `calls.trees.navigate` (the Function Call Trees panel's Options menu; off by default) |
| Navigation Incoming Location Changes |  | — | the Function Call Trees panel's Pin button, inverted: unpinned, it follows the cursor |
| Recurse Depth |  | — | a setting `calls.trees.depth` |
| Refresh |  | — | the Function Call Trees panel's Refresh button; it also rebuilds itself after edits |
| Select Call Destination |  | — | covered without a command: the node menu's Select Call Destinations: the selected nodes' functions' bodies |
| Select Call Source |  | — | covered without a command: the node menu's Select Call Sources: the selected nodes' call sites |
| Show Call Trees For Function |  | — | the Function Call Trees panel's menu Show Call Trees for It: pins the panel on it, no second window |
| Show Namespace |  | — | a setting `calls.trees.show_namespace` (the Function Call Trees panel's Options menu) |
| Unify Functions |  | — | a setting `calls.trees.unify` (the Function Call Trees panel's Options menu) |

## `ghidra.app.plugin.core.checksums`

ComputeChecksumsPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Carry Checksum Values |  | — | a setting `checksums.carry` (the Checksums panel's options menu) |
| Compute Checksum |  | — | the Checksums panel's Refresh; it sums again by itself up to `checksums.auto_limit` bytes |
| GenerateChecksum |  | `view.panel.checksums` |  |
| On Selection |  | — | a setting `checksums.source` = selection (the Checksums panel's source picker) |
| Ones Complement |  | — | a setting `checksums.ones_complement` (the Checksums panel's options menu) |
| Show Hex Values |  | — | a setting `checksums.hex` (the Checksums panel's Hex toggle) |
| Twos Complement |  | — | a setting `checksums.twos_complement` (the Checksums panel's options menu) |
| XOR Checksum Values |  | — | a setting `checksums.xor` (the Checksums panel's options menu) |

## `ghidra.app.plugin.core.clear`

ClearPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear Code Bytes | C | `edit.clear` |  |
| Clear Flow and Repair |  | `edit.clear_flow` | ClearFlowDialog's symbols, data and repair choices (the `clear_flow` op) |
| Clear With Options |  | `edit.clear_options` |  |

## `ghidra.app.plugin.core.clipboard`

ClipboardPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Copy | ctrl C | `code.copy` | Ctrl+C in the listing, the decompiler and the Hex tab, which copies its bytes as the column shows them; other formats through Copy As (copy.as.*) |
| Copy Special |  | `copy.as.address`, `copy.as.address_offset`, `copy.as.assembly`, `copy.as.base64`, `copy.as.block_offset`, `copy.as.bytes`, `copy.as.bytes_no_spaces`, `copy.as.c_array`, `copy.as.code`, `copy.as.csharp`, `copy.as.escaped`, `copy.as.file_offset`, `copy.as.function_offset`, `copy.as.go`, `copy.as.imagebase_offset`, `copy.as.java`, `copy.as.pattern`, `copy.as.python_bytes`, `copy.as.python_list`, `copy.as.rust`, `copy.as.yara`, `copy.as.labels_comments`, `copy.as.labels`, `copy.as.comments`, `copy.as.ghidra_url` | split: a command a format in the Copy As submenu; labels and comments go on the clipboard as Geryon's own JSON, so they paste into another program or another Geryon |
| Copy Special Again |  | `copy.again` |  |
| Paste | ctrl V | `edit.paste` |  |
| Paste Task |  | — | not a user action: the background task Ghidra's Paste runs in (Paste is edit.paste) |

## `ghidra.app.plugin.core.codebrowser`

CodeBrowserPlugin, CodeBrowserSelectionPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear Selection |  | `select.clear` |  |
| Close All Functions |  | `listing.close_all_functions` | the cursor goes to its function's entry |
| Code Viewer Clone | ctrl shift T | `tab.split_right`, `tab.split_down` | a new listing of the program beside it; it follows the others until tab.pin (Ghidra's snapshot is disconnected) |
| Collapse All Data |  | `listing.collapse_all_data` | the outermost data at the cursor, or in the selection |
| Create Table From Ranges |  | `select.ranges_table` | a tab of the Search panel |
| Create Table From Selection |  | `select.table` | a tab of the Search panel |
| Expand All Data |  | `listing.expand_all_data` | the data on the cursor's row, or in the selection |
| Go To Next Function | ctrl DOWN | `nav.next_function` |  |
| Go To Previous Function | ctrl UP | `nav.previous_function` |  |
| Listing |  | — | not a tool action: CodeViewerProvider's name; the listing is each program tab's view |
| Mark and Select | m | `select.mark` |  |
| Open All Functions |  | `listing.open_all_functions` | the listing menu's Open and Close |
| Select All | ctrl A | `select.all` |  |
| Select Complement |  | `select.complement` |  |
| Show Function Variables By Default |  | `listing.toggle_variables_shown` | the setting listing.variables.shown |
| Show/Hide Function Variables | SPACE | — | built into the listing: Space on any of a function's variables, or a click on their +/− |
| Toggle |  | `listing.toggle_pcode` | Ghidra's quick Toggle Field is PCode's alone (Toggle PCode, Ctrl+Shift+1) |
| Toggle Expand/Collapse Data |  | — | built into the listing: Space or a click on the +/− opens or closes data; Space on a member doesn't close its parent |
| Toggle Header |  | `listing.toggle_field_header` |  |
| Toggle Mouse Hover Popups |  | — | a setting `listing.hover.enabled` |
| Toggle Open Function | SPACE | — | built into the listing: Space or a click on the function's +/− opens or closes its body |

## `ghidra.app.plugin.core.colorizer`

ColorizingPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear All Colors |  | `edit.clear_color` | partial: clears the selection's colors; after Select All (select.all) it clears them all |
| Clear Color |  | `edit.clear_color` |  |
| Next Color Range |  | `nav.next_range.colors` | background colors are the Background colors layer, which range stepping walks |
| Previous Color Range |  | `nav.previous_range.colors` | as Next Color Range |
| Set Color |  | `edit.set_color` |  |

## `ghidra.app.plugin.core.comments`

CommentsPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Delete Comments | DELETE | `edit.delete_comment` | the comment at the cursor, in the listing or the C; Del deletes it, Remove Label's key handing over on a comment |
| Show Comment History |  | — | covered without a command: the Comments panel's Show History; not in the listing's menu |

## `ghidra.app.plugin.core.console`

ConsolePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear Console |  | — | covered without a command: close a Script Output run's tab; scripting.output.runs_kept trims old runs |
| Find | Ctrl F | `script.find_output` | Script Output's find field (the console's too, where it has the keyboard) |
| Scroll Lock |  | `script.scroll_lock` | on, Script Output stays put as a script prints; off, it follows |

## `ghidra.app.plugin.core.cparser`

CParserPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear Profile |  | — | covered without a command: Parse C Source's Profile menu, Clear: files, include paths, options and maps emptied |
| Delete Profile |  | — | the Parse C Source dialog's Profile > Delete |
| Import C DataTypes |  | `project.parse_c` |  |
| Refresh User Profiles |  | — | built into Parse C Source: the profiles are read again each time it opens |
| Save Profile |  | — | built into Parse C Source: a profile's changes are kept as they're made |
| Save Profile As |  | — | the Parse C Source dialog's Profile > Duplicate… |

## `ghidra.app.plugin.core.data`

DataPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Choose Data Type |  | `edit.retype` |  |
| Create Structure | shift OPEN_BRACKET | `edit.create_structure` | CreateStructureCmd over the listing's selection, a new structure or one of the program's of its shape; { with a selection runs it |
| Cycle: byte,word,dword,qword |  | `edit.cycle_integer` |  |
| Cycle: char,string,unicode |  | `edit.string`, `edit.unicode` | partial: no listing cycle and no char step (Set Type… makes a char) |
| Cycle: float,double,longdouble |  | `edit.cycle_float` |  |
| Data Settings |  | `edit.data_settings` |  |
| Default Settings |  | `edit.data_default_settings`, `data_types.default_settings`, `type_editor.field_settings` | the listing's data, a Data Types panel type, a type editor's component |
| Define <favorite data type> |  | `data.define.byte` | a command per Data Types favorite (data_types.favorites), data.define.<path>; over the selection as a drop |
| Define Array |  | `edit.array` |  |
| Edit Data Type |  | `edit.edit_type` | the type whose name the cursor is on; Follow (or a double-click) on data's type name opens it too |
| Edit Field | ctrl shift E | `edit.label`, `edit.retype` | on a member's row: Label… renames the field, Set Type… retypes it; no field comment, no one dialog |
| Recently Used |  | `edit.retype_last` | the type set last this session (Y in the Ghidra keymap) |

## `datagraph`

DataGraphPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Close Vertex |  | `graph.data_graph.delete` | the vertex header's close button; the command deletes the selected vertices |
| Collapse All |  | `graph.data_graph.collapse_all` | also the vertex header's button |
| Delete Vertices |  | `graph.data_graph.delete` |  |
| Display Data Graph | ctrl G | `graph.data_graph.open` |  |
| Display Popup Windows |  | — | a setting `graph.data.popups` (a toggle on the Data Graph tab's bar) |
| Expand All |  | `graph.data_graph.expand_all` | also the vertex header's button |
| Expand Fully |  | `graph.data_graph.expand_fully` |  |
| Incoming References |  | `graph.data_graph.incoming` | follows `graph.data.depth` levels, uncapped |
| Navigate on Incoming Location Changes |  | — | a setting `graph.data.navigate_in` (a toggle on the Data Graph tab's bar) |
| Outgoing References |  | `graph.data_graph.outgoing` | follows `graph.data.depth` levels, uncapped |
| Relayout Graph |  | `graph.data_graph.relayout` |  |
| Reset Vertex Location |  | `graph.data_graph.reset_location` |  |
| Select Home Vertex |  | `graph.data_graph.home` |  |
| Selection Navigation Action |  | — | a setting `graph.data.navigate_out` (the Data Graph tab's Navigate the Listing toggle) |
| Set Original Vertex |  | `graph.data_graph.set_root` |  |
| Show Expanded Format |  | — | a setting `graph.data.compact` off (a toggle on the Data Graph tab's bar) |

## `ghidra.app.plugin.core.datamgr`

DataTypeManagerPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add Enum Value |  | `enum_editor.add` |  |
| Apply Enum Changes |  | `enum_editor.apply` |  |
| Apply Function Data Types |  | `data_types.apply_functions` |  |
| Associate With Archive |  | `data_types.associate` |  |
| Capture Function Data Types |  | `data_types.capture_functions` |  |
| Choose New Source Archive |  | `data_types.associate` | Ghidra's dialog title, not an action: the archive chooser Associate With Archive opens |
| Clear Archive Architecture |  | `data_types.clear_architecture` |  |
| Clear Cut | ESCAPE | `data_types.clear_cut` |  |
| Clearing Program-Architecture for Archive |  | `data_types.clear_architecture` | Ghidra's task title, not an action: the task Clear Architecture runs |
| Close Archive |  | `data_types.close_archive` |  |
| Collapse All | alt UP | `data_types.collapse` |  |
| Commit Changes To Archive |  | — | the Sync dialog's Commit button: Sync With in the client's menu; no command opens it |
| Commit To Archive |  | `data_types.commit_to_archive` |  |
| Compare |  | `data_types.compare` |  |
| Copy | ctrl C | `data_types.copy` |  |
| Create Labels From Enums |  | `data_types.create_labels_from_enums` |  |
| Create Labels From Selected Enum Data Types |  | `data_types.create_labels_from_enums` | Ghidra's task title, not an action: the task Create Labels from Enums runs |
| Create Pointer | P | `data_types.new_pointer` |  |
| Create Typedef |  | `data_types.new_typedef` |  |
| Create Typedef From Dialog |  | `data_types.new_typedef_named` | New > Typedef… in the category at the row, its name and base type asked |
| Cut | ctrl X | `data_types.cut` |  |
| Data Type Conflict Resolution Mode |  | — | a setting `data_types.conflict_mode`, a choice in the Data Types panel's bar |
| Delete | DELETE | `data_types.delete` |  |
| Delete Archive | DELETE | — | the Data Types panel's archive menu: Delete Archive…; no command |
| Delete Enum Value |  | `enum_editor.delete` |  |
| Deselect All |  | — | the Sync dialog's table menu: Deselect All |
| Disassociate Archive |  | — | the Sync dialog's Disassociate button: Sync With in the client's menu; no command opens it |
| Disassociate From Archive |  | `data_types.disassociate` |  |
| Display Data Type as Graph |  | `graph.type_graph.open` |  |
| Edit |  | `data_types.edit` |  |
| Edit Archive Paths |  | `data_types.edit_archive_paths` | opens the setting `data_types.archive_paths` |
| Edit Data Type | Control Shift D | `data_types.edit` | split: Go to Anything's # selects a program type in Data Types, then Edit; no chooser of all types |
| Edit Data Type Archive Paths |  | `data_types.edit_archive_paths` | Ghidra's dialog title, not an action: Edit Archive Paths, the setting `data_types.archive_paths` |
| Enum |  | `data_types.new_enum` |  |
| Enum Editor |  | — | not a tool action: the Enum Editor provider's name; data_types.edit opens one |
| Enum From Selection |  | `data_types.enum_from_selection` | the selected program enums' values in one new enum of the root category |
| Expand All | alt DOWN | `data_types.expand` |  |
| Export Data Types |  | `data_types.export_c_header` |  |
| Export Data Types (ISF) |  | `data_types.export_isf` | the chosen types of the program in front, or all, with its symbols; `geryon-cli types export-isf` |
| Filter on Name Only |  | — | a setting `data_types.filter.name_only`, in the Data Types filter's menu |
| Find Data Types by Name |  | `data_types.find_by_name` |  |
| Find Enums by Value |  | `data_types.find_enums_by_value` |  |
| Find Structures by Offset |  | `data_types.find_structures_by_offset` |  |
| Find Structures by Size |  | `data_types.find_structures_by_size` |  |
| Find Uses of |  | `type_editor.evidence` | partial: a type editor's evidence view lists the accesses by member; no Find Uses of one field |
| Function Definition |  | `data_types.new_function_definition` |  |
| Include Data Members in Filter |  | — | a setting `data_types.filter.members`, in the Data Types filter's menu |
| Lock Archive |  | `data_types.open_for_editing` |  |
| Merge Data Types |  | `data_types.merge` | Merge… on a program's enum, union or structure: another of its kind merged in by Ghidra's rules, then replaced by it; conflicts refused, listed (no three-pane editor) |
| New Category |  | `data_types.new_category` |  |
| New File Data Type Archive |  | `data_types.new_file_archive` |  |
| New Project Data Type Archive |  | `data_types.new_project_archive` |  |
| Open File Data Type Archive |  | `data_types.open_file_archive` |  |
| Open Project Data Type Archive |  | `data_types.open_project_archive` |  |
| Paste | ctrl V | `data_types.paste` |  |
| Redo | ctrl shift Z | `data_types.redo` |  |
| Refresh |  | — | built into the Compare tab: it reads both types again whenever either side changes |
| Refresh The Sync Indicators For Archive |  | — | the Sync dialog's Refresh button, or the setting `data_types.sync.refresh_on_open`; no command |
| Remove Invalid Archive |  | — | partial: a missing archive's Remove hides it; the Sync dialog's Disassociate of all drops the program's record |
| Rename |  | `data_types.rename` |  |
| Replace |  | `data_types.replace` |  |
| Revert Data Type |  | `data_types.revert_changes` |  |
| Revert Data Type Changes |  | — | the Sync dialog's Revert button: Sync With in the client's menu; no command opens it |
| Save |  | `data_types.save_archive` |  |
| Save As |  | `data_types.save_archive_as` |  |
| Select All |  | — | the Sync dialog's table menu: Select All |
| Set Archive Architecture |  | `data_types.set_architecture` |  |
| Set Favorite Data Type |  | `data_types.favorite` |  |
| Show Base Data Type |  | `data_types.show_base_type` |  |
| Show Data Type |  | — | built into the type comparison: a type named there, clicked, shows in Data Types |
| Show Filter |  | — | the Data Types panel's kind chips, settings `data_types.filter.kinds` and `.typedef_kinds` (no dialog) |
| Show In Data Type Manager |  | `enum_editor.show_in_manager` |  |
| Show Preview Window |  | — | a setting `data_types.preview.show`, the preview button in the Data Types panel's bar |
| Structure |  | `data_types.new_structure` | the Data Types panel's New > Structure |
| Toggle Hex Mode | Shift-H | `enum_editor.hex` |  |
| Undo | ctrl Z | `data_types.undo` |  |
| Union |  | `data_types.new_union` |  |
| Unlock Archive |  | `data_types.close_for_editing` |  |
| Update Data Types From Archive |  | — | the Sync dialog's Update button: Sync With in the client's menu; no command opens it |
| Update From Archive |  | `data_types.update_from_archive` |  |
| Update Source Archive Names |  | — | the client's menu in the Data Types panel: Update Source Archive Names, where a name changed; no command |
| Updating Program-Architecture for Archive |  | `data_types.set_architecture` | Ghidra's task title, not an action: the task Set Architecture runs |

## `ghidra.app.plugin.core.datapreview`

DataTypePreviewPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add | PLUS | `data_type_preview.add` |  |
| Delete | DELETE | `data_type_preview.delete` |  |

## `ghidra.app.plugin.core.datawindow`

DataWindowPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Filter Data Types |  | — | covered without a command: the Data panel's filter matches its Data Type column (no checklist of types) |

## `ghidra.app.plugin.core.decompile`

DecompilePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Commit Locals |  | `edit.commit_locals` |  |
| Commit Params/Return | P | `edit.commit_params` |  |
| Convert To Binary |  | `edit.convert_binary` | the same command in the listing and the decompiler |
| Convert To Char |  | `edit.convert_char` | one command for the listing and the decompiler |
| Convert To Decimal |  | `edit.convert_decimal`, `edit.convert_signed_decimal` | Ghidra's follows the constant's signedness; Geryon has unsigned and signed, in the decompiler too |
| Convert To Double |  | `edit.convert_double` | the same command in the listing and the decompiler |
| Convert To Float |  | `edit.convert_float` | one command for the listing and the decompiler |
| Convert To Hexadecimal |  | `edit.convert_hex`, `edit.convert_signed_hex` | Ghidra's follows the constant's signedness; Geryon has unsigned and signed, in the decompiler too |
| Convert To Octal |  | `edit.convert_octal` | the same command in the listing and the decompiler |
| Create Relative Pointer | ctrl L | `edit.relative_pointer` | Adjust Pointer Offset…: a typedef of a pointer into a type at an offset (component_offset), the variable retyped as it |
| Debug Function Decompilation |  | `decompiler.debug_dump` |  |
| Decompile Clone | ctrl shift T | `tab.split_right`, `tab.pin` | split the decompiler tab, then pin the copy so it stops following, as Ghidra's snapshot does |
| Decompiler Outgoing Events |  | `decompiler.toggle_follow_out` | the setting decompiler.follow_out |
| DecompilerProperties |  | `app.settings` | Settings, the `decompiler.display.*` keys; Options for This Function… opens them for one function |
| Disable Type Casts Display | BACK_SLASH | — | a setting `decompiler.display.disable_casts` |
| Edit Data Type |  | `edit.edit_type` | on a type's or field's name in the C; a double-click there opens its editor too |
| Edit Function Signature |  | `edit.signature`, `edit.function` | the signature line (F), or the whole Edit Function dialog (Shift+F) |
| Edit Signature Override |  | `edit.override_signature` | partial: overrides the call again, seeded with the callee's signature, not the override's |
| Export to C |  | `decompiler.export` | Export View… writes the function as C, HTML or PDF |
| Find | ctrl F | `edit.find` | the find bar of the view in front, the decompiler's included |
| Find References to Symbol |  | `nav.show_references` | the References panel about the function or global the token names (or the function on show) |
| Force Union Field | L | `edit.force_union_field` | the fields that fit the access at the cursor, one chosen and stored as Ghidra's union facet (by address) |
| Go To Next Brace | shift CLOSE_BRACKET | `decompiler.next_brace` | the brace closing the block (DecompilerUtils.getNextBrace) |
| Go To Previous Brace | shift OPEN_BRACKET | `decompiler.previous_brace` | the brace opening the block; unbound in the Ghidra keymap, whose Shift+[ is Auto Create Structure |
| Graph PCode Control Flow |  | `graph.pcode.control_flow` |  |
| Graph PCode Data Flow |  | `graph.pcode.data_flow` |  |
| Highlight Backward Operator Slice |  | `decompiler.slice_backward` | partial: Geryon's slice lights the ops together with the varnodes; no ops-only form |
| Highlight Backward Slice |  | `decompiler.slice_backward` | lights the slice's ops too |
| Highlight Defined Use |  | `decompiler.def_use` | the varnode and the op defining it, as a slice's marks |
| Highlight Forward Operator Slice |  | `decompiler.slice_forward` | partial: Geryon's slice lights the ops together with the varnodes; no ops-only form |
| Highlight Forward Slice |  | `decompiler.slice_forward` | lights the slice's ops too |
| Lock Display |  | — | dropped: Pin stops a tab following, and the view decompiles again after edits |
| Next Highlighted Token | Ctrl period | `decompiler.next_highlight` | a pinned highlight's next token (or the cursor's token's), round the end; Ctrl+. in a decompiler tab |
| Override Signature |  | `edit.override_signature` |  |
| Previous Highlighted Token | Ctrl comma | `decompiler.previous_highlight` | Ctrl+, in a decompiler tab |
| Quick Edit Field | ctrl shift E | `edit.label`, `edit.retype` | split: Label… renames the field, Set Type… retypes it; its comment only in the type editor |
| Recover Structure Variable | shift OPEN_BRACKET | `edit.auto_structure` |  |
| Refresh | F5 | `decompiler.refresh` | decompiled again, what was kept dropped; F5 in a decompiler tab |
| Remove All Secondary Highlights |  | `code.clear_highlights` | also clears a slice's highlight |
| Remove Equate |  | `edit.remove_equate` |  |
| Remove Label |  | `edit.remove_label` |  |
| Remove Secondary Highlight |  | `code.pin_highlight` | Pin Highlight toggles: on a pinned token it unpins it |
| Remove Signature Override |  | `edit.remove_override` |  |
| Rename BitField | L | `edit.label` | L on a bit-field's token renames its member (RenameStructBitFieldTask), by ordinal |
| Rename Field | L | `edit.label` | Label… on a field token renames the field |
| Rename Function | L | `edit.label` | Label… on a function's name |
| Rename Global | L | `edit.label` | Label… on a global names its label |
| Rename Label | L | `edit.label` |  |
| Rename Variable | L | `edit.label` |  |
| Retype Field | ctrl L | `edit.retype` | Set Type… on a field token retypes the field |
| Retype Global | ctrl L | `edit.retype` | Set Type… on a global the decompiler names retypes its data |
| Retype Return | ctrl L | `edit.signature` | partial: change the return in the signature line; Set Type… retypes it only in the listing |
| Retype Variable | ctrl L | `edit.retype` |  |
| Select All | ctrl A | — | built into the decompiler view: Ctrl+A selects all its text |
| Set Equate | E | `edit.equate` | one command for the listing and the decompiler |
| Split Out As New Variable |  | `edit.isolate` |  |
| Toggle Respecting Read-only Flags |  | — | a setting `decompiler.analysis.respect_readonly` (down to one function's) |
| Toggle Unreachable Code |  | — | a setting `decompiler.analysis.eliminate_unreachable` (down to one function's) |

## `ghidra.app.plugin.core.diff`

ProgramDiffPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Apply Differences | F3 | — | the Differences panel's Apply and the Diff tab's Apply Difference Here; no command |
| Apply Differences and Goto Next Difference | shift F3 | — | no one-step command: the Diff tab's menu Apply Difference Here, then a nav.next_range.diff_* step |
| Get Differences |  | `compare.diff_against` | Diff Against… picks the program, kinds and alignment; it can't be limited to a selection |
| Ignore Selection and Goto Next Difference |  | — | the Differences panel's Ignore and the Diff tab's Ignore Difference Here; no command |
| Next Difference |  | `nav.next_range.diff_code`, `nav.next_range.diff_comments`, `nav.next_range.diff_symbols`, `nav.next_range.diff_other` | split by kind of difference; none steps over every kind at once |
| Open/Close Diff View |  | `compare.diff_against` | opens a diff; closing its Diff tab ends it |
| Previous Difference |  | `nav.previous_range.diff_code`, `nav.previous_range.diff_comments`, `nav.previous_range.diff_symbols`, `nav.previous_range.diff_other` | split by kind; no one command steps through every kind |
| Refresh Diff Details |  | — | built into the Differences panel: the selected row's -/+ preview; the diff is redone on edits |
| Save Default Diff Apply Settings |  | — | settings `diff.apply.*`: kept as set, at user or project scope |
| Select All Differences |  | `select.differences` | the Diff layers' ranges made the selection |
| Set All To Ignore |  | — | settings `diff.apply.*` set to ignore one by one (no set-all) |
| Set All To Merge |  | — | settings `diff.apply.*` set to merge one by one where a kind has it (no set-all) |
| Set All To Replace |  | — | settings `diff.apply.*` set to replace one by one (no set-all) |
| Set Program1 Selection On Program2 |  | — | covered without a command: the Diff tab's Apply Difference Here takes this listing's selection's differences |
| Show Diff Apply Settings |  | — | the `diff.apply.*` settings (Settings); no panel of their own |
| Show Diff Location Details | F5 | — | a Differences panel row expands to its details, in place of Ghidra's Details window |
| View Program Differences | 2 | `compare.diff_against` |  |

## `ghidra.app.plugin.core.disassembler`

AutoTableDisassemblerPlugin, DisassembledViewPlugin, DisassemblerPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Disassemble | D | `edit.disassemble` | with a selection it keeps inside it, as Ghidra's Restricted does |
| Disassemble Restricted |  | `edit.disassemble` | partial: Disassemble keeps inside a selection; none for one instruction at the cursor |
| Disassemble Static |  | `edit.disassemble_static` | the selection (else the cursor) swept, falling through only (the `disassemble` op's follow false, sweep) |
| Flow Override |  | `edit.flow_override` | a task inside Modify Instruction Flow, not an action of its own |
| Modify Instruction Flow |  | `edit.flow_override` |  |
| Modify Instruction Length |  | `edit.length_override` |  |
| Processor Options |  | `program.processor_options` | the Program Summary's Program Options tab: the context fields the disassembler starts from, kept per program (Ghidra keeps them in memory only) |
| Search for Address Tables |  | `search.address_tables` |  |

## `ghidra.app.plugin.core.equate`

EquatePlugin, EquateTablePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Apply Enum |  | `edit.apply_enum` | over the selection, else the code unit (the `equate_apply_enum` op, CreateEnumEquateCommand); a program enum |
| Convert To Char |  | `edit.convert_char` |  |
| Convert To Double |  | `edit.convert_double` |  |
| Convert To Float |  | `edit.convert_float` |  |
| Convert To Signed Decimal |  | `edit.convert_signed_decimal` |  |
| Convert To Signed Hex |  | `edit.convert_signed_hex` |  |
| Convert To Unsigned Binary |  | `edit.convert_binary` |  |
| Convert To Unsigned Decimal |  | `edit.convert_decimal` |  |
| Convert To Unsigned Hex |  | `edit.convert_hex` |  |
| Convert To Unsigned Octal |  | `edit.convert_octal` |  |
| Delete Equate |  | `equates.delete` | the Equates panel's selected equates, everywhere |
| Edit Enum |  | `equates.edit_enum` | an enum's equate's enum in its editor |
| Remove Equate | DELETE | `edit.remove_equate` |  |
| Rename Equate | E | `equates.rename` | the Equates panel's equate, everywhere; an enum's is named by its member |
| Set Equate | E | `edit.equate` | partial: the cursor's operand only; no enum values offered, no selection or whole-program scope |
| Show Enum |  | `equates.show_enum` | an enum's equate's enum shown in Data Types |

## `ghidra.app.plugin.core.exporter`

ExporterPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Export |  | `project.export` | Export Program…; SARIF as a program format dropped |
| Export Program | O | `project.export` |  |

## `ghidra.app.plugin.core.fallthrough`

FallThroughPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Auto Set Fallthroughs |  | `edit.auto_fallthroughs` | over the selection, each instruction falling into data set to the next instruction (FallThroughModel.autoOverride) |
| Clear Fallthroughs |  | `edit.fall_through` | partial: Set Fallthrough… left blank clears one instruction's override; not over a selection |
| Set Fallthrough |  | `edit.fall_through` |  |

## `ghidra.app.plugin.core.function`

FunctionPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add VarArgs |  | `edit.function`, `edit.signature` | no one-step command: Edit Function's Takes variable arguments, or `...` typed in the signature |
| Analyze Function Stack References |  | `analysis.one_shot` | One Shot's Stack analyzer, over the selection or the whole program (not the cursor's function alone) |
| Choose Data Type |  | `edit.retype` | on a variable or the return type: a typed name with completion, not Ghidra's chooser dialog |
| Clear Function Return Type |  | `edit.retype` | partial: Set Type… to undefined on the return type; C there clears code bytes |
| Clear Parameter Data Type |  | `edit.retype` | partial: Set Type… on the parameter, to undefined; no one-key clear |
| Clear Variable Data Type |  | `edit.retype` | partial: Set Type… to undefined; no one-step clear of a variable's type |
| Create External Function |  | `symbol_tree.create_external_function` | the Symbol Tree's external label (the `external_location_function` op) |
| Create Function |  | `edit.create_function` |  |
| Create Function Definition |  | `data_types.capture_functions` | partial: from the Data Types panel, the listing selection's functions into the chosen archive or program |
| Create Multiple Functions |  | `edit.create_functions` | over the selection (the `function_create_multiple` op, CreateMultipleFunctionsCmd) |
| Create Thunk Function |  | `edit.create_function`, `edit.set_thunk` | split: Create Function (a thunk where the code is one), then Set Thunked Function… |
| Define Array |  | `edit.retype`, `stack_editor.array` | Set Type with `T[n]` on the return or a variable, or the stack editor's; `[` makes data arrays only |
| Delete Function | DELETE | `edit.delete_function` |  |
| Delete Function Variable | DELETE | `edit.remove_label` | Del on the variable's row |
| Delete Function Variable Comment | DELETE | `edit.comment` | ; on a variable's row, the comment emptied |
| Delete VarArgs |  | `edit.function`, `edit.signature` | no one-step command: clear Edit Function's Takes variable arguments, or drop `...` from the signature |
| Edit Function | F | `edit.function`, `edit.signature` | edit.function is Ghidra's dialog; F is edit.signature's one-line box, which opens it |
| Edit Function Purge |  | `edit.stack_frame` | the stack frame page's Bytes Purged |
| Edit Structure |  | `edit.variable_structure` | on a function variable's row (or the signature's return): its structure or union, or the one it points to, in the type editor |
| Edit Variable Comment | SEMICOLON | `edit.comment` | ; on a variable's row edits its comment |
| Re-create Function |  | `edit.recreate_function` | the function at the cursor, its body found afresh (`function_create_at` with recreate) |
| Recently Used |  | `edit.retype_last` | on a variable's or the return's row, the type set last |
| Remove Stack Depth Change | DELETE | `edit.remove_stack_depth` | the StackDepthChange property at the instruction |
| Rename Function Variable | L | `edit.label` | L on the variable's row; not yet from an operand naming the variable, where Ghidra's works |
| Revert Thunk Function |  | `edit.revert_thunk` |  |
| Set Stack Depth Change |  | `edit.stack_depth` | the StackDepthChange property at the instruction; on a call, or the callee's purge |
| Set Thunked Function |  | `edit.set_thunk` |  |
| Stack Depth Change or Function Purge? |  | `edit.stack_depth` | Set Stack Depth Change's question on a call |

## `ghidra.app.plugin.core.functiongraph`

FunctionGraphPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add to Group |  | `graph.add_to_group` | the graph's context menu |
| Clear Current Selection |  | `select.clear` | partial: clears the whole program selection, not only the function's part |
| Clear Vertex Color |  | `graph.clear_block_color` |  |
| Display Popup Windows |  | — | a setting `graph.view.popups` |
| Edit Code Block Fields |  | `graph.function.edit_fields` | the setting graph.function.fields (the fields blocks show), not a layout editor |
| Edit Code Layout |  | `graph.function.edit_fields` | blocks take the listing's layout, limited to graph.function.fields |
| Edit Vertex Label |  | `edit.label` | at the cursor's row (Ghidra: the block's start); a group's text is set only by Group |
| Function Graph Clone | ctrl shift T | `tab.pin` | partial: pins the one graph tab to its function; no second, disconnected copy |
| Function Graph Options |  | `app.settings` | opens Settings; the graph's options are graph.function.*, graph.view.*, graph.layout.* |
| Go To Function Entry Point |  | `graph.function.go_to_entry` | the listing to the entry, the graph's focus with it |
| Group Selected Vertices |  | `graph.group` |  |
| Group Vertices |  | `graph.group` | a block's Group header button, or the context menu |
| Jump To XRef |  | `nav.show_references` | partial: the References panel at the cursor; on the entry block's first row, the function's xrefs |
| Jump to XRef |  | `nav.show_references` | partial: the References panel at the cursor; on the entry block's first row, the function's xrefs |
| Make Selection From Focused Edges |  | `graph.select_focused_edges` | the blocks the highlighted edges join, as the listing's selection |
| Make Selection From Hovered Edges |  | `graph.select_hovered_edges` |  |
| Regroup Vertices |  | `graph.regroup` | Fold Again, in the context menu; a block's fold header button folds its region |
| Remove From Group |  | `graph.remove_from_group` | the selected blocks out of their groups; a group left with one goes |
| Reset All Formats |  | `graph.function.reset_fields` | graph.function.fields back to its default |
| Reset Format |  | `graph.function.reset_fields` | graph.function.fields back to its default |
| Reset Graph |  | `graph.reset` | moved blocks, groups and Show Only forgotten; how blocks show stays |
| Select All Code Units | ctrl A | `select.function` | partial: the function's body; Ghidra's takes only the selected blocks when there are any |
| Set Graph Vertex Color |  | `graph.block_color` | a block's color header button; the color picked in a dialog, no most-recent-color button |
| Set Vertex Color |  | `graph.block_color` |  |
| SetVertexColor |  | `graph.block_color` | partial: no recent-colors list; the color is picked in a dialog |
| Toggle Listing and Function Graph | control space | `graph.function.toggle` |  |
| Ungroup All Vertices |  | `graph.unfold_all` | also unfolds structural folds, not only groups |
| Ungroup Selected Vertices |  | `graph.unfold` | partial: the focused group only, not every selected one |
| Ungroup Vertices |  | `graph.unfold` | a folded group's fold header button, or the context menu |
| Vertex View Mode |  | — | dropped: Ctrl+Space (graph.function.toggle) shows the listing there |
| View Mode |  | — | dropped: Ctrl+Space (graph.function.toggle) shows the listing there |
| Zoom In | ctrl EQUALS | `graph.zoom_in` |  |
| Zoom Out | ctrl MINUS | `graph.zoom_out` |  |
| Zoom to Vertex |  | `graph.actual_size` | actual size about the focused (right-clicked) block |
| Zoom to Window |  | `graph.fit` |  |

## `ghidra.app.plugin.core.functionwindow`

FunctionWindowPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Compare Functions |  | `panel.compare` | the Functions panel's (or the Symbol Table's) two selected functions, a side each; compare.with for the cursor's against one picked |
| Navigate on Incoming Location Changes |  | `settings.toggle.panels.functions.follow_cursor` | the setting `panels.functions.follow_cursor`: the function holding the cursor selected |

## `ghidra.app.plugin.core.help`

AboutProgramPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| About Program |  | `program.summary` | the Program Summary tab, with the Program Information options |

## `ghidra.app.plugin.core.highlight`

SetHighlightPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add Selection To Highlight |  | `select.highlight_add` |  |
| Remove Highlight |  | `select.highlight_clear` |  |
| Set Highlight From Selection | ctrl H | `select.highlight_set` |  |
| Set Selection From Highlight |  | `select.from_highlight` |  |
| Subtract Selection From Highlight |  | `select.highlight_subtract` |  |

## `ghidra.app.plugin.core.instructionsearch`

InstructionSearchPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Search Instruction Patterns |  | `search.similar_code` | the selection's instructions as masked rows in the Search panel's Instructions mode |
| Selected Instructions |  | `copy.as.pattern` | partial: the listing selection's masked pattern (`copy.mask`) on one line, not a line per instruction |
| Selected instructions (no spaces) |  | `copy.as.pattern` | partial: keeps spaces; Find Similar Code's Copy menu has Ghidra's binary string, without spaces |
| Selected Instructions (with comments) |  | `copy.as.pattern_commented` | the masked pattern a line an instruction, its text after it as a comment |

## `ghidra.app.plugin.core.interpreter`

InterpreterPanelPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear Interpreter |  | — | covered without a command: the Python panel's Clear button (Ctrl+L) |
| Find | Ctrl F | `script.find_output` | the Python console's find field, where it has the keyboard |
| Remove Interpreter |  | — | covered without a command: Geryon has no transient interpreters to remove, only the Python panel |

## `ghidra.app.plugin.core.label`

LabelMgrPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add Label |  | `edit.add_label` | another label, primary or pinned if asked; edit.label still edits the primary |
| Edit External Location |  | `symbol_tree.edit_external_location` | the location the code unit at the cursor refers to |
| Edit Label |  | `edit.label` |  |
| Remove Label |  | `edit.remove_label` |  |
| Set Operand Label |  | `edit.operand_label` | the label at the operand's target it shows, or a new one (the `ref_symbol` op, setAssociation) |
| Show All History | H | `edit.label_history_all` | every address's, newest first |
| Show Label History | H | `edit.label_history` | the code unit's at the cursor, newest first |

## `ghidra.app.plugin.core.memory`

MemoryMapPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add Block |  | `memory.add_block` |  |
| Delete Block |  | `memory.remove` |  |
| Expand Block Down |  | `memory.expand_down` | the `block_expand` op, ExpandBlockCmd's new block joined to it, its name kept; a default block only |
| Expand Block Up |  | `memory.expand_up` | the `block_expand` op, as Expand Block Down |
| Memory Map |  | `view.panel.memory_map` | the provider's show action (Window > Memory Map) |
| Merge Blocks |  | `memory.join` | partial: the block at the cursor with the next, not a table selection of several |
| Move Block |  | `memory.move` |  |
| Navigate on Incoming Location Changes |  | `settings.toggle.panels.memory_map.follow_cursor` | the setting `panels.memory_map.follow_cursor`: the block holding the cursor selected |
| Rename Overlay Space |  | `memory.rename_overlay` | the `overlay_rename` op (Program.renameOverlaySpace), at the cursor's overlay |
| Set Image Base |  | `memory.image_base` |  |
| Split Block |  | `memory.split` |  |

## `ghidra.app.plugin.core.misc`

FontAdjustPlugin, MyProgramChangesDisplayPlugin, RecoverySnapshotMgrPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| CheckIn |  | — | dropped: no Ghidra Server; versioned files open read-only |
| Decrement Font | ctrl MINUS | `view.zoom_out` | every code view together, not only the focused panel |
| Increment Font | ctrl EQUALS | `view.zoom_in` | every code view together, not only the focused panel |
| Reset Font | ctrl 0 | `view.zoom_reset` | every code view together, not only the focused panel |
| Update |  | — | dropped: no Ghidra Server; versioned files open read-only |

## `ghidra.app.plugin.core.module`

AutoRenamePlugin, ModuleSortPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Rename Fragment from Code Browser |  | `program_trees.rename_from_cursor` | the fragment holding the cursor, in the tree shown, named after the label there |
| Rename Fragment from Program Tree View |  | `program_trees.auto_rename` |  |
| Sort Fragments By Address |  | `program_trees.sort.address` |  |
| Sort Fragments By Name |  | `program_trees.sort.name` |  |

## `ghidra.app.plugin.core.navigation`

GoToAddressLabelPlugin, NavigationHistoryPlugin, NextPrevAddressPlugin, NextPrevCodeUnitPlugin, NextPrevHighlightRangePlugin, NextPrevSelectedRangePlugin, ProgramStartingLocationPlugin, ProviderNavigationPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear History Buffer |  | `nav.clear_history` | the listing's Back and Forward places |
| Go To Address/Label | G | `app.go_to` |  |
| Go To Last Active Component | ctrl F6 | `view.focus_last` |  |
| Invert Search Logic |  | `nav.next_non_instruction`, `nav.previous_non_instruction`, `nav.next_non_data`, `nav.previous_non_data`, `nav.next_defined`, `nav.previous_defined`, `nav.next_unlabeled`, `nav.previous_unlabeled`, `nav.next_outside_function`, `nav.previous_outside_function`, `nav.next_different_byte`, `nav.previous_different_byte` | no toggle: each inverse step is a command of its own; no step to the next non-bookmark |
| Next Bookmark |  | `nav.next_bookmark`, `nav.previous_bookmark` | partial: any bookmark type; Ghidra's choice of one type not built |
| Next Data | ctrl alt D | `nav.next_data`, `nav.previous_data`, `nav.next_non_data`, `nav.previous_non_data` | Ghidra's one action by direction and invert; four commands here |
| Next Function | ctrl alt F | `nav.next_function` |  |
| Next Function in History |  | `nav.next_function_in_history` | the nearest later place in another function |
| Next Highlighted Range | ctrl 0 | `nav.next_highlighted_range` | Ctrl+Alt+H; Ghidra's Ctrl+0 stays the zoom reset |
| Next Instruction | ctrl alt I | `nav.next_instruction` |  |
| Next Label | ctrl alt L | `nav.next_label` |  |
| Next Location in History |  | `nav.forward` |  |
| Next Matching Byte Values | ctrl alt V | `nav.next_same_bytes` |  |
| Next Selected Range | ctrl shift OPEN_BRACKET | `nav.next_selected_range` |  |
| Next Undefined | ctrl alt U | `nav.next_undefined`, `nav.previous_undefined`, `nav.next_defined`, `nav.previous_defined` | Ghidra's one action by direction and invert; four commands here |
| Previous Function in History |  | `nav.previous_function_in_history` | the nearest earlier place in another function |
| Previous Highlighted Range | ctrl 9 | `nav.previous_highlighted_range` |  |
| Previous Location in History |  | `nav.back` |  |
| Previous Selected Range | ctrl shift CLOSE_BRACKET | `nav.previous_selected_range` |  |
| Toggle Search Direction | ctrl alt T | — | covered without a command: every Next step has a Previous command of its own (nav.previous_*) |

## `ghidra.app.plugin.core.overview`

OverviewColorPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Overview |  | — | covered without a command: the overview bar is always on; entropy is an overlay layer (`overlays.entropy.show`) |
| Show Legend |  | `listing.overview_legend` | the overview bar's colors, from the theme |

## `pdb`

PdbPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Load PDB File |  | `analysis.load_pdb` |  |
| Symbol Server Config |  | — | settings `analysis.pdb.symbol_storage`, `.symbol_search` (Load PDB's Symbol Locations…); servers dropped |

## `ghidra.app.plugin.core.printing`

PrintingPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Page Setup |  | — | dropped: views are exported to PDF/HTML instead of printed |
| Print | ctrl P | `project.export` | partial: no printing; Export Program writes the listing or a selection as PDF, HTML or text |

## `ghidra.app.plugin.core.processors`

LanguageProviderPlugin, ShowInstructionInfoPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Dynamic Update |  | — | covered without a command: the Instruction panel's Pin button (Dynamic Update off) |
| Set Language |  | `program.set_language` |  |
| Show Instruction Info |  | `instruction.info` |  |
| Show Processor Manual |  | `instruction.manual` |  |

## `ghidra.app.plugin.core.progmgr`

MultiTabPlugin, ProgramManagerPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Close All |  | `program.close_all` | every tab of the window, unsaved programs asked about first |
| Close All Programs |  | `program.close_all` | the same command |
| Close File | ctrl w | `tab.close` | the program closes with its last tab |
| Close Other Programs |  | `tab.close_others` | partial: closes the group's other tabs, graphs and editors too, not only programs |
| Close Others |  | `tab.close_others` | partial: closes the group's other tabs, graphs and editors too, not only programs |
| Close Program |  | `tab.close` |  |
| Go To Last Active Program | ctrl F6 | `view.focus_last` | partial: back to the last panel or tab focused, the last program when moving between program tabs |
| Go To Next Program |  | `tab.next` | partial: the next tab of the group in front, whatever it holds |
| Go To Previous Program |  | `tab.previous` | partial: the previous tab of the group in front, whatever it holds |
| Go To Program | ctrl F7 | `program.go_to` | a list of the open programs; the one picked comes to the front in its window |
| Open File | ctrl O | — | covered without a command: a program opens from the Project panel (double-click, Open in Tab, Open in New Window) |
| Program Options |  | `program.options` | the Program Summary's Program Options tab: each list the program stores, its values edited and written as Ghidra stores them |
| Save All Files |  | `project.save_all` | each open program with unsaved work |
| Save As File |  | `project.save_as` | the program as it is now saved as a new file of the project, which opens in its place; the file itself stays as last saved |
| Save File | ctrl S | `project.save` |  |

## `ghidra.app.plugin.core.programtree`

ProgramTreeModularizationPlugin, ProgramTreePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add to View | A | — | covered without a command: the Program Trees panel's Add to View with `program_trees.view` = ghidra |
| Close Tree View |  | — | built into the Program Trees panel: one tree shown at a time by its picker, none to close |
| Collapse All folders/fragments |  | — | the Program Trees panel's context menu: Collapse All (no command) |
| Copy folder/fragment |  | — | the Program Trees panel: Ctrl-drag a node onto a folder links it there; no command |
| Create Complexity Depth Tree |  | `program_trees.organize.complexity_depth` | a new tree by default; in place as Ghidra by `program_trees.organize.in_place` |
| Create Default Tree View |  | `program_trees.new_tree` |  |
| Create Dominance Tree |  | `program_trees.organize.dominance`, `program_trees.organize.selection` | a new tree by default, in place by `program_trees.organize.in_place`; the selection's only when asked |
| Create Folder |  | `program_trees.new_folder` |  |
| Create Fragment |  | `program_trees.new_fragment` |  |
| Cut folder/fragment |  | — | the Program Trees panel: drag a node onto a folder moves it there; no command |
| Delete folder/fragment | DELETE | `program_trees.delete` |  |
| Delete Tree View |  | `program_trees.delete_tree` |  |
| Expand All folders/fragments |  | — | the Program Trees panel's context menu: Expand All (no command) |
| Go To start of folder/fragment in View | ENTER | — | the Program Trees panel's Go To (its menu, or double-click); no command |
| Merge folder/fragment with Parent |  | `program_trees.merge` |  |
| Navigation |  | — | a setting `program_trees.follow_cursor` (the Program Trees panel's link toggle) |
| Open Tree View |  | — | built into the Program Trees panel: its tree picker, one tree at a time |
| Paste folder/fragment |  | — | the Program Trees panel's drag and drop: move, or copy to link; no cut, copy or paste |
| Remove folder/fragment from View | R | — | the Program Trees panel's Remove from View, with program_trees.view = ghidra; no command |
| Rename folder/fragment |  | `program_trees.rename` |  |
| Rename Tree View |  | `program_trees.rename_tree` |  |
| Set View | S | `program_trees.scope` | Ghidra's Set View when `program_trees.view` is ghidra; by default it scopes the panels |

## `ghidra.app.plugin.core.references`

OffsetTablePlugin, ReferencesPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add External Program Name |  | `libraries.add` | the Libraries panel; a name that's there already is left as it is |
| Add Reference | INSERT | `edit.add_reference` | from the listing's cursor, no References editor; memory references only |
| Add Reference From | M | `edit.add_reference` |  |
| Clear External Name Association |  | `libraries.clear_program` | the selected rows of the Libraries panel |
| Create Default Reference |  | `edit.default_reference` | to the address the operand names, as its default type, primary; memory references (Add Reference… for the rest) |
| Create Offset References |  | `edit.offset_table` |  |
| Delete External Program Name |  | `libraries.delete` | the Libraries panel's selected rows that hold no external locations (the `library_remove` op); the rest stay, said so |
| Delete References | DELETE | `edit.remove_reference` | removes every reference from the cursor's code unit, not rows picked in an editor |
| Delete References From | DELETE | `edit.remove_reference` | removes every reference from the code unit, not just the operand's; not bound to Delete |
| Edit Reference | ENTER | `edit.edit_reference` | edits the primary (else first) reference from the cursor, not one picked in an editor |
| Follow location changes |  | — | a setting `panels.references.follow_cursor` (the References panel) |
| GoTo selected destination |  | — | the References panel: a click on a row goes there (`panels.single_click`) |
| GoTo source location |  | `references.home` | back to the address the References panel is about |
| Move Library Down |  | `libraries.move_down` | the `library_order` op (setLibraryOrdinal) |
| Move Library Up |  | `libraries.move_up` | the `library_order` op; <EXTERNAL> keeps the first place |
| Select Destinations |  | `panel.select` | the References panel's selected rows (an incoming row selects its source) |
| Set External Name Association |  | `libraries.set_program` | a program of the project, the one named like the library first |
| View/Edit References From | R, ctrl alt R | `edit.add_reference`, `edit.edit_reference` | split: add (R), edit the primary or first; no one dialog of every reference from here |

## `ghidra.app.plugin.core.register`

RegisterPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add Register Value Range |  | `edit.register_value` | over the listing's selection (or the cursor), not typed start and end addresses |
| Clear Register Values |  | `edit.register_value` | a blank value clears the register over the selection |
| Delete Register Value Range | DELETE | `edit.register_value` | partial: a blank value clears over the selection or cursor, not the whole range |
| Delete Register Value Ranges |  | — | the Registers panel's Clear button, on the selected row (one at a time) |
| Filter Registers |  | — | built into the Registers panel: it lists only registers with values |
| Follow location changes |  | — | the Registers panel's At Cursor chip: every register's value at the listing's cursor |
| Select Register Value Ranges |  | — | the Registers panel's Select Range button |
| Set Register Values | ctrl R | `edit.register_value` |  |
| Show Default Register Values |  | — | partly: the Registers panel's At Cursor chip shows defaults, marked (not over ranges) |

## `ghidra.app.plugin.core.resources`

ResourceActionsPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Save Image New Format |  | — | Save Image As (`data.save_image`), PNG, JPG or BMP by extension |
| Save Image Original Bytes |  | `memory.save_bytes` | Save Bytes As with the cursor on the image's data item writes its bytes |

## `ghidra.app.plugin.core.scalartable`

ScalarSearchPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Search for Scalars |  | `search.scalars` |  |

## `ghidra.app.plugin.core.scl`

SourceCodeLookupPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Source Code Lookup | F3 | `source.find_symbol` | Geryon looks for the definition in `sources.roots` itself rather than asking Eclipse CDT |

## `ghidra.app.plugin.core.script`

GhidraScriptMgrPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Extract Javadoc Task |  | — | not an action: the task Ghidra API Help runs to unzip the javadoc |
| Ghidra API Help |  | `help.scripting` | gy's reference, built into the app (docs/reference/scripting) |
| Redo | ctrl Y | — | built into the built-in editor: its text's own redo (Ctrl+Shift+Z, its context menu); no command |
| Refresh Script |  | `code_editor.revert` | a file changed outside is also read again by itself (asked when there are edits) |
| Rerun Last Script |  | `script.rerun` | the last script run, with the values it was given |
| Run Script |  | `code_editor.run` |  |
| Save Script | ctrl S | `code_editor.save` |  |
| Save Script As |  | `code_editor.save_as` |  |
| Script Quick Launch | ctrl shift S | `script.quick_launch` | Go to anything after "$": every script, Geryon's and Ghidra's, the most recently run first |
| Select Font |  | — | a setting: `appearance.code_font.*` (every code view's font, the built-in editor's too) |
| Undo | ctrl Z | — | built into the built-in editor: its text's own undo (Ctrl+Z, its context menu); no command |
| Xtra |  | — | not a tool action: Xtra is Rerun Last Script's toolbar group; Geryon's is script.rerun |

## `ghidra.app.plugin.core.search`

DecompilerTextFinderPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Search Decompiled Text |  | `search.decompiled` |  |
| Select Functions |  | — | covered without a command: the Search panel's result menu, Select Functions: the matches' functions' bodies |

## `ghidra.app.plugin.core.searchtext`

SearchTextPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Repeat Text Search |  | `edit.find_next`, `edit.find_previous` | split by direction: the Search panel's front tab when it was used last, else the find bar |
| Search Text | ctrl F | `search.text`, `edit.find` | split: the Search panel's Text mode, and the find bar over the listing as shown (Ctrl+F) |

## `ghidra.app.plugin.core.select`

RestoreSelectionPlugin, SelectBytesPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Restore Selection |  | `select.restore` |  |
| SelectBytes |  | `select.bytes` |  |

## `ghidra.app.plugin.core.sourcefilestable`

SourceFilesTablePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Edit Transform |  | — | the Source Files panel's Transform button (a file); directory maps: setting `sources.path_map` |
| Reload Source File Table |  | — | built into the Source Files panel: rebuilt when the program's sources change |
| Remove Transform |  | — | the Source Files panel's Transform with an empty path; directory maps: setting `sources.path_map` |
| Show Source Map Entries |  | — | the Source Files panel's Show Lines button (the entries in a Search tab) |
| Transform Directory |  | — | a setting `sources.path_map` ("/from/=/to/", user or project scope, not per program) |
| Transform File |  | — | the Source Files panel's Transform button |
| View Source |  | `source.open` |  |
| View Source File |  | — | the Source Files panel's Open Source button |

## `ghidra.app.plugin.core.stackeditor`

StackEditorManagerPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Edit Stack Frame |  | `edit.stack_frame` |  |

## `ghidra.app.plugin.core.string`

StringTablePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Filter: Only Show High Confidence Word Strings |  | — | the Strings panel's Words Only flag, with a word model (Is Word) |
| Make Char Array |  | — | the Strings panel's Make Char Array (Candidates on) |
| Make String | ctrl M | — | the Strings panel's Make String button (Candidates on); its offset, alignment, truncation not built |
| Refresh Strings Table |  | — | built into the Strings panel: candidates found again when code, types or their options change |
| Search for Strings |  | `view.panel.strings` | the Strings panel's candidates, found in the background |
| Show Defined Strings |  | — | built into the Strings panel: defined strings are always listed (no toggle to hide them) |
| Show Partially Defined Strings |  | — | the Strings panel's Candidates chip; Status "Partly defined" (its filter) |
| Show Strings That Conflict With Existing Instructions/Data |  | — | the Strings panel's Candidates chip; Status "Over code or data" (its filter) |
| Show Undefined Strings |  | — | the Strings panel's Candidates chip; Status "Not defined" (its filter) |

## `ghidra.app.plugin.core.strings`

DefinedStringsPlugin, EncodedStringsPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Data Settings |  | `edit.data_settings` | partial: on the listing's cursor or selection, not the Strings panel's rows (panel.select first) |
| Default Settings |  | `edit.data_default_settings` | partial: on the data at the listing's cursor, not a Strings panel row |
| Refresh Strings |  | — | built in: the Strings panel rebuilds after edits |
| Search For Encoded Strings |  | — | covered without a command: Strings panel Candidates, Other Charsets; script filters, trigrams not built |

## `ghidra.app.plugin.core.symboltree`

SymbolTreePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear Pinned Symbol |  | `symbol_tree.unpin` | the tree's selected labels and functions, or the symbol at the listing's cursor (the `symbol_pin` op) |
| Convert to Class |  | `symbol_tree.convert_to_class` | the `namespace_convert_class` op (SymbolManager.convertNamespaceToClass) |
| Create Class |  | `symbol_tree.create_class` | in the namespace, class, library or function at the row, else the global one (`create_namespace` with class) |
| Create External Location |  | `symbol_tree.create_external_location` | library, its program, label, address and function, as Ghidra's dialog asks |
| Create Library |  | `symbol_tree.create_library` | NewLibrary(n) offered; a name that's taken is refused, as createExternalLibrary does |
| Create Namespace |  | `symbol_tree.create_namespace` | in the namespace, class, library or function at the row, else the global one |
| Create Table |  | — | dropped: the Symbol Table panel's filter, and a pinned tab, cover a table of chosen symbols |
| Cut SymbolTree Node | ctrl X | `symbol_tree.cut` | with Paste Symbols: labels, functions, namespaces and classes |
| Delete Symbols | DELETE | `symbol_tree.delete`, `edit.remove_label` | the tree's selected rows, namespaces and classes too; at the listing's cursor edit.remove_label |
| Disable Category |  | — | dropped with Symbol Tree Clone, whose categories these switch |
| Edit External Location |  | `symbol_tree.edit_external_location` | the `external_location_edit` op (updateExternalLocation); from the listing, the location its code unit refers to |
| Enable Category |  | — | dropped with Symbol Tree Clone, whose categories these switch |
| Go To External Location |  | `app.go_to`, `code.follow` | partial: by its name or a reference to it, as `navigation.external` says; Symbol Tree externals go nowhere |
| Make Selection |  | `panel.select` | partial: from the Symbol Table's rows, each its code unit (not a function's body); no Symbol Tree menu |
| Navigate on Incoming |  | `symbol_tree.toggle_follow_cursor` | the setting `panels.symbol_tree.follow_cursor` |
| Navigate on Outgoing |  | — | a setting `panels.single_click`: one click on a row goes there (moving by arrow keys doesn't) |
| Paste Symbols | ctrl V | `symbol_tree.paste` | into the namespace, class, library or function at the row, the global one in a top folder |
| Pin Symbol |  | `symbol_tree.pin` | the tree's selected labels and functions, or the symbol at the listing's cursor |
| Rename Symbol | L | `symbol_tree.rename`, `edit.label` | the tree's row, namespaces and classes too; at the listing's cursor edit.label |
| Set External Program |  | `symbol_tree.set_external_program` | a program of the project, or none to clear it (the `external_library` op's path) |
| Set Label Primary |  | `edit.set_primary` | partial: the label at the listing's cursor, not from the Symbol Tree |
| Symbol Tree Clone |  | — | dropped: the Symbol Table panel's filter, and a pinned tab, cover a disconnected copy |

## `ghidra.app.plugin.core.symtable`

SymbolTablePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Data References From |  | `references.data_from_function` | the References panel, for the function at the cursor |
| Delete |  | `edit.remove_label` | partial: the label under the listing's cursor; no Labels at table from a label field's [more] |
| Delete All References |  | `references.delete_all_to` | every reference to the References panel's address |
| Delete References |  | `references.delete` | the References panel's selected rows |
| Delete Symbols | DELETE | `edit.remove_label` | partial: the label at the listing's cursor; the Symbol Table panel can't delete its selected rows |
| Instruction References From |  | `references.flows_from_function` | the References panel, the function at the cursor's flows |
| Navigate on Incoming Location Changes |  | `settings.toggle.panels.symbol_table.follow_cursor` | the setting `panels.symbol_table.follow_cursor` |
| References To |  | — | the References panel: its Incoming rows for the listing's cursor, which a Symbol Table row's click moves |
| Refresh |  | — | dropped: Geryon's panels refresh themselves; no Labels at table |
| Set Filter |  | — | the Symbol Table panel's filter, matching any shown column (Type, Source); no per-type or per-source checkboxes |
| Symbol References |  | `nav.show_references` | partial: the References panel at the listing's cursor, which a Symbol Table row's click moves |

## `ghidra.app.plugin.core.table`

TableServicePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Go to External Location |  | — | dropped: externals are followed from the listing; tables keep no external addresses |

## `ghidra.app.plugin.core.vscode`

VSCodeIntegrationOptionsPlugin, VSCodeIntegrationPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| CreateVSCodeModuleProject |  | — | dropped: no Java module projects; Geryon's extensions are Python folders |

## `ghidra.app.plugin.core.function.tags`

FunctionTagPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Edit Function Tags |  | `edit.function`, `view.panel.function_tags` | Edit Function…'s Tags field; the Function Tags panel tags the selection's functions |

## `functioncalls.plugin`

FunctionCallGraphPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Display Function Call Graph |  | `graph.call_graph.open` |  |
| Function Call Graph |  | — | not a tool action: FcgProvider's name; its Display Function Call Graph is graph.call_graph.open |
| Function Graph Clone | ctrl shift T | `tab.pin` | partial: a pinned tab is Geryon's snapshot; it pins the one call graph tab, no copy |
| Graph Node Function Calls |  | `graph.call_graph.center` |  |
| Hide Incoming Edges |  | `graph.call_graph.callers` | Show or Hide: closes the card's callers when they're open |
| Hide Incoming Level Edges |  | — | the call graph's Callers chip closes a level from the middle; no per-level command |
| Hide Outgoing Edges |  | `graph.call_graph.callees` | one command shows or hides the function's callees |
| Hide Outgoing Level Edges |  | `graph.call_graph.callees` | partial: closes one card's callees; no whole-level hide (levels open per vertex) |
| Navigate on Incoming Location Changes |  | `tab.pin` | the other way round: a pinned call graph stops following the listing |
| Reset Graph |  | `graph.reset` | moved blocks, groups and Show Only forgotten; how blocks show stays |
| Show Incoming Edges |  | `graph.call_graph.callers` | a toggle: shows or hides the function's callers |
| Show Incoming Level Edges |  | — | the call graph's Callers chip opens a whole level more (graph.calls.caller_depth); no command |
| Show Outgoing Edges |  | `graph.call_graph.callees` | Show or Hide: opens the card's callees when they're closed |
| Show Outgoing Level Edges |  | — | the call graph's Callees chip opens a level from the middle; no per-level command |

## `ghidra.bsfv`

BSimFeatureVisualizerPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear Decompiler Highlights |  | — | dropped: BSim is out of scope |
| Highlight and Graph |  | — | dropped: BSim is out of scope |
| Show BSim Feature Visualizer |  | — | dropped: BSim is out of scope |

## `ghidra.pyghidra`

PyGhidraPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Cancel | I | — | covered without a command: the Python panel's Interrupt button (Ctrl+C) |
| Reset | D | — | covered without a command: the Python panel's button that forgets what the console defined |

## `ghidra.app.plugin.core.navigation.locationreferences`

LocationReferencesPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Highlight Matches |  | `references.highlight` | the References panel's rows' other ends, as the program highlight |
| Home |  | `references.home` |  |
| Location References Provider |  | — | not a tool action: the results provider's name; Show References is nav.show_references |
| Refresh |  | — | built in: the References panel rebuilds after edits and as the cursor moves |
| Show Xrefs |  | `nav.show_references` | the References panel: references to and from the cursor |

## `ghidra.app.plugin.core.select.flow`

SelectByFlowPlugin, SelectByScopedFlowPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Select All Flows From |  | `select.all_flows_from` |  |
| Select All Flows To |  | `select.all_flows_to` |  |
| Select Dead Subroutine |  | `select.dead_subroutines` |  |
| Select Forward Scoped Flow |  | `select.scoped_flow_forward` |  |
| Select Function |  | `select.function` |  |
| Select Limited Flows From |  | `select.limited_flows_from` |  |
| Select Limited Flows To |  | `select.limited_flows_to` |  |
| Select Program Changes |  | `select.unsaved` | what's changed since the program was saved, made the selection |
| Select Reverse Scoped Flow |  | `select.scoped_flow_reverse` |  |
| Select Subroutine |  | `select.subroutine` |  |

## `ghidra.app.plugin.core.select.programtree`

ProgramTreeSelectionPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| select addresses |  | `program_trees.select` |  |

## `ghidra.app.plugin.core.select.qualified`

QualifiedSelectionPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Data |  | `select.data` |  |
| Instructions |  | `select.instructions` |  |
| Undefined |  | `select.undefined` |  |

## `ghidra.app.plugin.core.select.reference`

SelectRefsPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Back Refs | ctrl SEMICOLON | `select.back_refs` |  |
| Forward Refs | ctrl PERIOD, ctrl SEMICOLON | `select.forward_refs` |  |

## `ghidra.app.plugin.core.string.translate`

TranslateStringsPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Clear Translation Value |  | `edit.clear_translation` |  |
| Clear Translations |  | `edit.clear_translation` |  |
| Toggle show translated string |  | `edit.toggle_translation` |  |
| Toggle Show Translated Value |  | `edit.toggle_translation` |  |

## `ghidra.graph.program`

ProgramGraphPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add From References |  | — | covered without a command: a Data References graph's vertex menu, Add From References: the selected vertices' references appended |
| Add To References |  | — | covered without a command: the vertex menu's Add To References |
| Add To/From References |  | — | covered without a command: the vertex menu's Add To and From References |
| Append Graph |  | — | a setting: `graph.display.reuse` = append |
| Graph Block Flow |  | `graph.block_flow` |  |
| Graph Calls using |  | `graph.calls_multiple_entry`, `graph.calls_overlapped_code`, `graph.calls_isolated_entry`, `graph.calls_partitioned_code` | one command per subroutine model, as Ghidra's Calls Using Model submenu |
| Graph Calls Using Default Model |  | `graph.calls` |  |
| Graph Code Flow |  | `graph.code_flow` |  |
| Graph From Data References |  | `graph.data_references_from` |  |
| Graph To Data References |  | `graph.data_references_to` |  |
| Graph To/From Data References |  | `graph.data_references` |  |
| Rename Symbol |  | — | a Graph menu graph's vertex menu, Rename Symbol…: the symbol at its address renamed (a label made where there's none) |
| Reuse Graph |  | — | a setting: `graph.display.reuse` = reuse |
| Show Location in Graph |  | — | a setting: `graph.program.force_location_visible` |

## `ghidra.plugin.importer`

ImporterPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Pick Language |  | — | not a tool action: Enter in the import dialog's language table |

## `ghidra.plugins.fsbrowser`

FileSystemBrowserPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| FSB Add Library Search Path |  | — | covered without a command: the Container tab's Copy FSRL, pasted into the import options' library search paths (an FSRL search path reaches into a common container) |
| FSB Add To Program |  | — | not built: a container's file goes by Extract… in the Container tab, then Add to Program… |
| FSB Clear Cached Passwords |  | `project.clear_container_passwords` | the passwords given for encrypted files this session |
| FSB Close |  | — | covered without a command: closing the Container tab |
| FSB Export |  | — | covered without a command: the Container tab's Extract… with files selected (a link is never written through) |
| FSB Export All |  | — | covered without a command: the Container tab's Extract… with nothing selected: the folder's files, folders with what's in them |
| FSB Get Info |  | — | covered without a command: the Container tab's preview gives a file's path, kind, mode, size, SHA-256 and FSRL; `geryon-cli fs info` |
| FSB Import Batch |  | — | covered without a command: the Container tab's Import… with several files selected, through the import dialog |
| FSB Import Single |  | — | covered without a command: the Container tab's Import… with one file selected, through the import dialog |
| FSB List Mounted Filesystems |  | — | covered without a command: each open container is a Container tab in the editor area |
| FSB Open Directory In New Window |  | — | dropped: a Container tab walks a container's folders in place; Open as Container again goes to its tab |
| FSB Open File System Chooser |  | `project.open_container` |  |
| FSB Open File System In New Window |  | `project.open_container` | each container in a tab of its own |
| FSB Open File System Nested |  | — | covered without a command: double-clicking a container file in the Container tab opens it in place |
| FSB Open My Computer |  | — | dropped: Open as Container… opens a file on disk; folders on disk are the desktop's file manager's |
| FSB Open With |  | — | covered without a command: the Container tab's Import…, the program then opening |
| FSB Refresh |  | — | covered without a command: the Container tab's Refresh |
| FSB View As Image |  | — | covered without a command: the Container tab's preview shows a PNG, JPEG, GIF or BMP as a picture (`container.preview.images`) |
| FSB View As Text |  | — | covered without a command: the Container tab's preview shows a text file as text |
| Open File System | ctrl I | `project.open_container` |  |
| Redo | ctrl shift z | — | dropped: the preview is read-only; a file to edit is extracted first |
| Save File | ctrl-s | — | dropped: the preview is read-only; a file to edit is extracted first |
| Save File As |  | — | dropped: the preview is read-only; a file to edit is extracted first |
| Select Font |  | — | covered without a command: the preview is in the code font (`appearance` settings) |
| Undo | ctrl z | — | dropped: the preview is read-only; a file to edit is extracted first |

## `ghidra.feature.fid.plugin`

FidPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Attach existing FidDb |  | `fid.databases` | Attach… there; the setting `analysis.function_id.added` |
| Choose Active FidDbs |  | `fid.databases` | each database's switch there; the setting `analysis.function_id.inactive` |
| Create new empty FidDb |  | `fid.new_database` | made, added and opened in its tab |
| Detach attached FidDb |  | `fid.databases` | Detach there |
| FidDbHash Function |  | `fid.explain` | the hash and every record sharing it, with scores and verdicts |
| Launch Debug Search Window |  | `fid.open_database` | the database's tab filters its records by name, library, path or hash, and sets their flags |
| Populate FidDb from programs |  | `fid.open_database` | Populate… in the database's tab: from a project folder, or from files |
| raw file |  | `fid.open_database` | Save Read-only Copy… in the database's tab |

## `ghidra.features.base.replace`

SearchAndReplacePlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Search And Replace |  | `search.text` | the Text mode's Replace chip; no command opens Replace itself |

## `ghidra.features.bsim.gui`

BSimSearchPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add BSim Database |  | — | BSim is out of scope |
| Apply Function Name |  | — | BSim is out of scope |
| Apply Function Signature |  | — | BSim is out of scope |
| Apply Signature and Datatypes |  | — | BSim is out of scope |
| BSim Overview |  | — | BSim is out of scope |
| BSim Search From Decompiler |  | — | BSim is out of scope |
| BSim Search From Listing |  | — | BSim is out of scope |
| BSim Search From Listing With Dialog |  | — | BSim is out of scope |
| BSim Search Functions |  | — | BSim is out of scope |
| Change User Password |  | — | BSim is out of scope |
| Clear BSim Error Status |  | — | BSim is out of scope |
| Compare Functions | shift c | — | BSim is out of scope |
| Compare new structure |  | — | BSim is out of scope |
| Delete BSim Database |  | — | BSim is out of scope |
| Filter Executable |  | — | BSim is out of scope |
| Filter Results |  | — | BSim is out of scope |
| Function matches: bookmarks to map |  | — | BSim is out of scope |
| Function matches: map to bookmarks |  | — | BSim is out of scope |
| Function matches: remove bookmarks |  | — | BSim is out of scope |
| Generate structure |  | — | BSim is out of scope |
| Load Executable |  | — | BSim is out of scope |
| Make Selection |  | — | BSim is out of scope |
| Manage BSim Servers |  | — | BSim is out of scope |
| Match functions |  | — | BSim is out of scope |
| Overview BSim Search |  | — | BSim is out of scope |
| Overview BSim Search From Dialog |  | — | BSim is out of scope |
| Search Info |  | — | BSim is out of scope |
| Show Executables Table |  | — | BSim is out of scope |
| Show Searched Functions |  | — | BSim is out of scope |
| Structure uses: bookmarks to map |  | — | BSim is out of scope |
| Structure uses: map to bookmarks |  | — | BSim is out of scope |
| Structure uses: remove bookmarks |  | — | BSim is out of scope |
| Tag structure use |  | — | BSim is out of scope |
| Toggle Database Connection |  | — | BSim is out of scope |

## `ghidra.features.codecompare.plugin`

FunctionComparisonPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Add Functions To Comparison |  | — | dropped: the Compare tab holds one function a side |
| Compare Next Function | control shift N | — | dropped: one function a side, no set to step through |
| Compare Previous Function | control shift P | — | dropped: one function a side, no set to step through |
| Function Comparison |  | `panel.compare` | the Functions panel's or Symbol Table's two selected functions; compare.with from the listing's cursor |
| Function Comparison (Listing) |  | `compare.with` | partial: a new Compare tab, the cursor's function and one picked; nothing to add to |
| Navigate to Selected Function |  | — | built into the Compare tab: double-clicking a row or block moves that program's cursor (no toggle) |
| New Function Comparison |  | `panel.compare` | as Function Comparison |
| New Function Comparison (Listing) |  | `compare.with` | the cursor's function and one picked, in a new Compare tab |
| Remove Function | control shift R | — | dropped: the Compare tab's two sides are fixed; close the tab |

## `ghidra.features.base.memsearch.gui`

MemorySearchPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Memory Search | s | `search.memory` |  |
| Refresh Results |  | — | the Search tab menu's Search Again runs the query again; no re-read of each match marking changes |
| Repeat Memory Search Backwards | shift F3 | `search.previous_result`, `edit.find_previous` | the front Search tab's match before the cursor; Shift+F3 does it when the panel was used last |
| Repeat Memory Search Forwards | F3 | `search.next_result`, `edit.find_next` | the front Search tab's match after the cursor; F3 does it when the panel was used last |
| Search Next |  | `search.next_result` | steps the front tab's matches from the cursor rather than searching for one more |
| Search Previous |  | `search.previous_result` | steps the front tab's matches from the cursor rather than searching for one more |
| Show Memory Scan Controls |  | — | dropped: no memory Scan and Compare (they need a debugger) |
| Show Memory Search Controls |  | — | built into the Search panel: its query form always shows above the result tabs |
| Show Options |  | — | built into the Search panel: each mode's options sit in its form |

## `ghidra.features.base.memsearch.mnemonic`

MnemonicSearchPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| Exclude Operands |  | `search.similar_code` | its rows with the Operands mask on |
| Include Operands |  | `search.similar_code` | Find Similar Code with the Operands mask off |
| Include Operands (except constants) |  | `search.similar_code` | Find Similar Code with the Scalars and Addresses masks on (Ghidra's constants) |

## `ghidra.app.util.bin.format.dwarf.external`

DWARFExternalDebugFilesPlugin

| Ghidra action | Keys | Geryon | Note |
|---|---|---|---|
| DWARF External Debug Config |  | — | settings `analysis.debug_files.search` and `.storage`; debuginfod servers dropped |
