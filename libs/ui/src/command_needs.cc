#include "command_needs.hh"

#include <functional>
#include <initializer_list>
#include <memory>

#include "geryon/ui/call_graph_tab.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/compare_tab.hh"
#include "geryon/ui/data_graph_tab.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/graph_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/hex_tab.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/matches_tab.hh"
#include "geryon/ui/pcode_graph_tab.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

void set_command_needs(MainWindow& window, CommandRegistry& commands) {
  using Ids = std::initializer_list<const char*>;  // whole ids, or how they start
  const auto need = [&commands](Ids ids, const QString& words, const std::function<bool()>& met) { commands.set_needs(ids, words, met); };
  const EditorArea& editor = window.editor();

  need({"project.new_folder", "project.rename", "project.delete", "project.extract_import", "data_types.open_project_archive", "data_types.new_project_archive"},
       MainWindow::tr("open a project first"), [&window] { return window.session().is_open(); });

  // What's about a program: the one in front, read.
  const Ids of_a_program = {"nav.", "select.", "search.", "source.", "code.", "copy.", "data.", "listing.", "decompiler.", "hex.", "view.hex", "references.", "equates.", "instruction.",
                            "panel.", "libraries.", "classes.", "symbol_tree.", "program_trees.", "data_type_preview.", "sarif.", "overlays.", "program.summary",
                            "program.options", "program.processor_options", "project.save_as", "project.export", "compare.with", "compare.diff_against", "compare.ai.",
                            "graph.function.open", "graph.function.toggle", "graph.call_graph.", "graph.program_calls", "graph.program_calls.", "graph.block_flow",
                            "graph.code_flow", "graph.calls", "graph.calls_", "graph.data_", "graph.type_graph.", "graph.pcode.", "graph.ai.", "analysis.", "ai.action.",
                            "ai.triage", "ai.ask_here", "ai.ghost.", "ai.mark_", "ai.next_", "ai.previous_", "ai.revert", "ai.open_transcript", "ai.review.accept_here",
                            "ai.review.reject_here", "ai.review.next_here", "ai.review.previous_here"};
  need(of_a_program, MainWindow::tr("open a program first"), [&window] { return window.current_document() != nullptr; });
  need(of_a_program, MainWindow::tr("the program is still loading"), [&window] {
    const std::shared_ptr<ProgramDocument> document = window.current_document();
    return document == nullptr || document->loaded();
  });

  // The listing's selection.
  need({"select.clear", "select.highlight_set", "select.highlight_add", "select.highlight_subtract", "select.table", "select.ranges_table",
        "program_trees.fragment_from_selection", "program_trees.move_selection", "program_trees.organize.selection"},
       MainWindow::tr("nothing is selected"), [&window] {
         const ListingView* view = window.current_view();
         return view != nullptr && !view->selection().empty();
       });

  // The C, in front or beside the listing.
  const Ids of_the_c = {"decompiler.export", "decompiler.function_options", "decompiler.compare", "decompiler.debug_dump", "decompiler.which_rule", "decompiler.slice_",
                        "decompiler.def_use", "decompiler.next_", "decompiler.previous_", "decompiler.refresh"};
  need(of_the_c, MainWindow::tr("open the decompiler first"), [&editor] { return shown_tab<DecompilerTab>(editor) != nullptr; });
  need(of_the_c, MainWindow::tr("the C shows no function"), [&editor] {
    const auto* c = shown_tab<DecompilerTab>(editor);
    return c == nullptr || c->function() != nullptr;
  });
  need({"hex.shift_", "hex.edit", "hex.file_mode"}, MainWindow::tr("open a hex view first"), [&editor] { return shown_tab<HexTab>(editor) != nullptr; });

  // The code views: what they show can only be changed where it's seen.
  need({"listing.toggle_", "listing.open_all_functions", "listing.close_all_functions", "listing.expand_all_data", "listing.collapse_all_data"},
       MainWindow::tr("show the listing first"), [&editor] { return shown_tab<ProgramTab>(editor) != nullptr; });
  // The C's where it's in front, else the listing's.
  need({"code.pin_highlight", "code.clear_highlights"}, MainWindow::tr("show the listing or the C first"),
       [&editor] { return qobject_cast<const DecompilerTab*>(editor.current_page()) != nullptr || shown_tab<ProgramTab>(editor) != nullptr; });
  need({"view.zoom_in", "view.zoom_out"}, MainWindow::tr("no code is shown"), [&editor] {
    return std::ranges::any_of(editor.all_tabs(), [](const EditorTab* tab) { return tab->isVisible() && tab->graph_canvas() == nullptr; });
  });
  need({"program.go_to"}, MainWindow::tr("no program is open"), [&window] { return !window.workspace().open_documents().empty(); });

  // Graphs: what any of them does, what the graphs of the Graph menu do, and what one kind does.
  const auto graph = [&editor] {
    const EditorTab* front = editor.current_page();
    return (front != nullptr && front->graph_canvas() != nullptr) || shown_tab<FunctionGraphTab>(editor) != nullptr;
  };
  need({"graph.zoom_", "graph.fit", "graph.actual_size", "graph.successor", "graph.predecessor", "graph.next_block", "graph.previous_block", "graph.export",
        "graph.export_image"},
       MainWindow::tr("open a graph first"), graph);
  const Ids of_a_drawn_graph = {"graph.select_targets", "graph.select_sources", "graph.select_component", "graph.invert_selection", "graph.hide_selected", "graph.hide_unselected",
                                "graph.show_hidden", "graph.filter", "graph.selection_as_graph"};
  need(of_a_drawn_graph, MainWindow::tr("open a graph first"), graph);
  need(of_a_drawn_graph, MainWindow::tr("not in this kind of graph"), [&editor] { return qobject_cast<const GraphTab*>(editor.current_page()) != nullptr; });
  need({"graph.block_color", "graph.clear_block_color", "graph.fold", "graph.fold_", "graph.unfold", "graph.unfold_all", "graph.regroup", "graph.group", "graph.add_to_group", "graph.remove_from_group", "graph.reset",
        "graph.function.go_to_entry", "graph.select_focused_edges", "graph.select_hovered_edges", "graph.show_reaching", "graph.show_reachable", "graph.show_paths",
        "graph.show_region", "graph.show_all", "graph.view.", "graph.ai."},
       MainWindow::tr("open a function graph first"), [&editor] { return shown_tab<FunctionGraphTab>(editor) != nullptr; });
  need({"graph.call_graph.callers", "graph.call_graph.callees", "graph.call_graph.more", "graph.call_graph.center", "graph.call_graph.go_to", "graph.call_graph.call_trees",
        "graph.call_graph.function_graph", "graph.call_graph.fold", "graph.call_graph.unfold", "graph.call_graph.paths_", "graph.call_graph.from_exports",
        "graph.call_graph.reset", "graph.call_graph.ai."},
       MainWindow::tr("open a call graph first"), [&editor] { return shown_tab<CallGraphTab>(editor) != nullptr; });
  need({"graph.program_calls."}, MainWindow::tr("open the program's call graph"), [&editor] { return shown_tab<ProgramCallGraphTab>(editor) != nullptr; });
  need({"graph.data_graph.outgoing", "graph.data_graph.incoming", "graph.data_graph.delete", "graph.data_graph.set_root", "graph.data_graph.reset_location",
        "graph.data_graph.expand_", "graph.data_graph.collapse_all", "graph.data_graph.home", "graph.data_graph.relayout"},
       MainWindow::tr("open a data graph first"), [&editor] { return shown_tab<DataGraphTab>(editor) != nullptr; });
  need({"graph.pcode.previous_style", "graph.pcode.next_style"}, MainWindow::tr("open a p-code graph first"), [&editor] { return shown_tab<PcodeGraphTab>(editor) != nullptr; });

  // Comparisons.
  need({"compare.next_change", "compare.previous_change"}, MainWindow::tr("open a comparison first"),
       [&editor] { return shown_tab<CompareTab>(editor) != nullptr || shown_tab<MatchesTab>(editor) != nullptr; });
  need({"compare.ai."}, MainWindow::tr("compare two functions first"), [&editor] { return shown_tab<CompareTab>(editor) != nullptr; });
  need({"compare.matches."}, MainWindow::tr("open two programs' matches"), [&editor] { return shown_tab<MatchesTab>(editor) != nullptr; });
}

}  // namespace geryon::ui
