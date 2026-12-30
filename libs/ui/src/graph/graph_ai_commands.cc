// The AI in the graphs' commands: Summarize with AI, its pre-comment, Explain the Path and Ask AI
// About the Selected Blocks in the function graph; the cards' summaries and Explain the Call Path
// in the call graph explorer; Ask Afresh. Each makes what's asked and its context (graph_ai.hh),
// and AiWork asks it, from the cache or anew.

#include <QRegularExpression>
#include <QPointer>

#include <DockWidget.h>

#include <algorithm>

#include "geryon/ui/messages.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/context.hh"
#include "geryon/ai/graph_ai.hh"
#include "geryon/analysis/flow_graph.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/call_graph_tab.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/compare_tab.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/function_graph_tab.hh"
#include "geryon/ui/graph_view.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

namespace {

using json = nlohmann::json;
using program::Address;
using program::Function;

QString q(const std::string& s) { return QString::fromStdString(s); }
QString shown(Address a) { return q(program::ghidra_address_string(a)); }

QString function_name(const listing::ListingModel& model, const Function& f) { return f.symbol != nullptr ? q(model.symbols().name(*f.symbol)) : shown(f.entry); }

/// The function graph (the call graph explorer) the commands act on: the one in front, else the
/// window's first.
FunctionGraphTab* function_graph(MainWindow& window) {
  if (auto* front = qobject_cast<FunctionGraphTab*>(window.editor().current_page())) return front;
  for (EditorTab* t : window.editor().all_tabs()) {
    if (auto* g = qobject_cast<FunctionGraphTab*>(t)) return g;
  }
  return nullptr;
}

CallGraphTab* call_graph(MainWindow& window) {
  if (auto* front = qobject_cast<CallGraphTab*>(window.editor().current_page())) return front;
  for (EditorTab* t : window.editor().all_tabs()) {
    if (auto* g = qobject_cast<CallGraphTab*>(t)) return g;
  }
  return nullptr;
}

const char* how_of(analysis::EdgeRole role) {
  switch (role) {
    case analysis::EdgeRole::Fall: return "falls through";
    case analysis::EdgeRole::True: return "true";
    case analysis::EdgeRole::False: return "false";
    case analysis::EdgeRole::Jump: return "jump";
    case analysis::EdgeRole::Computed: return "switch case";
    case analysis::EdgeRole::Call: return "call";
  }
  return "flow";
}

/// Blocks of a flow graph as the AI is told of them: each one's span and where it goes.
std::vector<ai::BlockSpan> spans_of(const analysis::FlowGraph& flow, const std::vector<graph::Vertex>& blocks) {
  std::vector<ai::BlockSpan> out;
  for (const graph::Vertex b : blocks) {
    if (b >= flow.blocks.size()) continue;
    ai::BlockSpan s{flow.blocks[b].first, flow.blocks[b].last, {}};
    for (const graph::EdgeId e : flow.graph.out(b)) s.next.emplace_back(flow.blocks[flow.graph.edge(e).to].first, how_of(analysis::edge_role(flow, e)));
    out.push_back(std::move(s));
  }
  return out;
}

QString starts_text(const std::vector<Address>& starts) {
  QStringList out;
  for (const Address& a : starts) out << q(a.str());
  return out.join(QLatin1Char(','));
}

}  // namespace

void AiCommands::add_graph_commands(CommandRegistry& commands) {
  const QString category = tr("AI");
  // The function graph's (its context menu, ui.menu.graph).
  commands.add(QStringLiteral("graph.ai.summarize"), tr("Summarize with AI"), category, [this] { summarize_blocks(); }, "sparkles")
      ->setToolTip(tr("Summarize the focused fold or group, or the selected blocks, with the AI: the summary labels them"));
  commands.add(QStringLiteral("graph.ai.block_summaries"), tr("Block Summaries"), category, [this] { block_summaries(); }, "sparkles")
      ->setToolTip(tr("A line of what each block does, in its header: kept with the function's answers, asked for once"));
  commands.add(QStringLiteral("graph.ai.comment"), tr("Make the AI Summary a Pre-comment"), category, [this] { comment_summary(); }, "message-square")
      ->setToolTip(tr("Propose the focused fold's or group's AI summary as the pre-comment at its first address"));
  commands.add(QStringLiteral("graph.ai.explain_path"), tr("Explain the Path with AI"), category, [this] { explain_block_path(); }, "route")
      ->setToolTip(tr("Explain the paths from the selected block (else the entry) to the focused one: the answer shows in the Assistant"));
  commands.add(QStringLiteral("graph.ai.ask"), tr("Ask AI About the Selected Blocks"), category, [this] { ask_about_blocks(); }, "message-square")
      ->setToolTip(tr("The chat, with the selected blocks' disassembly and C as its context"));
  // The call graph explorer's (graph.calls.menu).
  commands.add(QStringLiteral("graph.call_graph.ai.summarize"), tr("Summarize This Function's Card with AI"), category, [this] { summarize_cards(Cards::Focused); }, "sparkles")
      ->setToolTip(tr("A line of what the function does, on its card: kept, so the card shows it again"));
  commands.add(QStringLiteral("graph.call_graph.ai.summarize_selected"), tr("Summarize the Selected Cards with AI"), category, [this] { summarize_cards(Cards::Selected); }, "sparkles");
  commands.add(QStringLiteral("graph.call_graph.ai.summarize_visible"), tr("Summarize the Cards in View with AI"), category, [this] { summarize_cards(Cards::Visible); }, "sparkles")
      ->setToolTip(tr("A line for each function in view, at most ai.graph.max_cards, on the batch role's profile"));
  commands.add(QStringLiteral("graph.call_graph.ai.explain_path"), tr("Explain the Call Path with AI"), category, [this] { explain_call_path(); }, "route")
      ->setToolTip(tr("Explain the call path the path finder picks out: the answer shows in the Assistant"));
  // The Compare tab's.
  QAction* explain = commands.add(QStringLiteral("compare.ai.explain"), tr("Explain the Change"), category, [this] { explain_change(); }, "sparkles");
  explain->setToolTip(tr("Ask the AI what changed between the two functions and what it does: both C texts and their diff, the answer in the Assistant"));
  explain->setIconText(tr("Explain"));  // on the comparison's bar
  // The AI panel's answer, asked again.
  commands.add(QStringLiteral("ai.ask_afresh"), tr("Ask AI Afresh, Not from the Answers Kept"), category, [this] { ask_afresh(); }, "rotate-ccw")
      ->setToolTip(tr("Ask the graph's question of the answer in the Assistant again, even though an answer to it is kept"));
}

void AiCommands::say(const QString& text) { window_.edit_commands().say(text); }

bool AiCommands::ask(GraphAsk ask, bool in_the_graph) {
  const std::string role = work_.host().workspace_store().get(ask.batch ? ai::keys::batch_profile : ai::keys::actions_profile, window_.workspace().session().context());
  const auto go = [this, ask, in_the_graph](const QString& instead) {
    GraphAsk on = ask;
    on.profile = instead;
    (void)started(work_.ask_graph(std::move(on)), in_the_graph);
  };
  if (ask.document != nullptr && ask_first(role, ask.document->name(), go)) return true;
  return started(work_.ask_graph(std::move(ask)), in_the_graph);
}

bool AiCommands::started(Result<int> answer, bool in_the_graph) {
  if (!answer) {
    cannot_ask(answer.error());
    return false;
  }
  if (!in_the_graph) {
    reveal_answer(*answer);
    return true;
  }
  // It's drawn where it was asked: the view stays, its answer a click away.
  notify(&window_, tr("Asked the AI: it shows in the graph as it comes"), Tone::Neutral, {.action = tr("Show the Answer"), .act = [this, id = *answer] { reveal_answer(id); }});
  return true;
}

namespace {

/// The lines of a block summaries answer: "00101139: checks the count", by the block's start.
std::map<Address, QString> block_lines_of(const QString& text, const program::Program& program) {
  std::map<Address, QString> out;
  static const QRegularExpression line(QStringLiteral(R"(^\s*(?:[-*]\s*)?`?(?:[A-Za-z_]\w*:)?(?:0x)?([0-9A-Fa-f]{4,16})`?\s*[:\x{2013}-]\s*(.+?)\s*$)"));
  for (const QString& raw : text.split(QLatin1Char('\n'))) {
    const QRegularExpressionMatch m = line.match(raw);
    if (!m.hasMatch()) continue;
    if (auto a = changeset::parse_address(program, m.captured(1).toStdString())) {
      QString said = m.captured(2);
      said.remove(QStringLiteral("**")).remove(QLatin1Char('`'));
      out[*a] = said.simplified();
    }
  }
  return out;
}

}  // namespace

void AiCommands::block_summaries() {
  FunctionGraphTab* tab = function_graph(window_);
  if (tab == nullptr || tab->function() == nullptr || tab->flow() == nullptr || tab->document() == nullptr) return window_.refuse(tr("Open a function's graph first"));
  if (tab->has_block_lines()) return tab->set_block_lines({});
  const std::shared_ptr<ProgramDocument> document = tab->document();
  const Address entry = tab->function()->entry;
  const QString subject = QStringLiteral("block_lines:") + q(entry.str());
  // Kept: as they were said.
  if (const std::optional<QString> kept = work_.kept_answer(document->path(), subject)) return tab->set_block_lines(block_lines_of(*kept, document->program()));
  const analysis::FlowGraph& flow = *tab->flow();
  std::vector<graph::Vertex> all;
  for (graph::Vertex b = 0; b < flow.blocks.size(); ++b) all.push_back(b);
  const std::vector<ai::BlockSpan> spans = spans_of(flow, all);
  const QString name = function_name(document->listing(), *tab->function());
  GraphAsk ask;
  ask.action = QStringLiteral("graph.block_lines");
  ask.title = tr("Block summaries of %1").arg(name);
  ask.document = document;
  ask.entry = entry;
  GraphAsk::Item item;
  item.subject = subject;
  item.name = ask.title;
  item.decompile = {entry};
  const settings::Store* store = &window_.workspace().ai().workspace_store();
  const settings::Context scope = window_.workspace().session().context();
  item.context = [entry, spans, store, scope](listing::ListingModel& model, const std::vector<const decomp::DecodedFunction*>& decompiled) -> Result<json> {
    const Function* f = model.function_at(entry);
    if (f == nullptr) return fail(Errc::NotFound, "the function is gone");
    return ai::blocks_context(model, *f, decompiled.empty() ? nullptr : decompiled.front(), spans, "blocks", {}, ai::GraphContextOptions::from(*store, scope));
  };
  ask.items.push_back(std::move(item));
  QPointer<FunctionGraphTab> target(tab);
  const std::weak_ptr<ProgramDocument> weak = document;
  ask.answered = [target, weak](const GraphAsk::Item&, const QString& text, const QString&, const QString&) {
    const std::shared_ptr<ProgramDocument> doc = weak.lock();
    if (target != nullptr && doc != nullptr) target->set_block_lines(block_lines_of(text, doc->program()));
  };
  (void)this->ask(std::move(ask), true);
}

bool AiCommands::summarize_blocks() {
  FunctionGraphTab* tab = function_graph(window_);
  if (tab == nullptr || tab->function() == nullptr || tab->flow() == nullptr || tab->document() == nullptr) {
    window_.refuse(tr("Open a function's graph first"));
    return false;
  }
  const std::optional<FunctionGraphTab::Picked> picked = tab->picked();
  if (!picked) {
    window_.refuse(tr("Focus a fold or a group, or select blocks, to summarize"));
    return false;
  }
  const analysis::FlowGraph& flow = *tab->flow();
  const std::shared_ptr<ProgramDocument> document = tab->document();
  const Address entry = tab->function()->entry;
  std::vector<Address> starts;
  for (const graph::Vertex b : picked->blocks) starts.push_back(flow.blocks[b].first);
  const Address first = *std::ranges::min_element(starts);
  const std::vector<ai::BlockSpan> spans = spans_of(flow, picked->blocks);
  const QString name = function_name(document->listing(), *tab->function());
  // A selection the summary groups is named for its first block, as a fold is for its head.
  const bool selection = picked->kind == QStringLiteral("blocks");
  const QString label = !picked->label.isEmpty() ? picked->label : selection && picked->blocks.size() > 1 ? tr("group at %1").arg(q(first.str())) : QString();
  GraphAsk ask;
  ask.action = QStringLiteral("graph.blocks");
  ask.title = !picked->label.isEmpty() ? tr("Summarize %1 in %2").arg(picked->label, name) : tr("Summarize %n block(s) of %1", nullptr, static_cast<int>(spans.size())).arg(name);
  ask.document = document;
  ask.entry = entry;
  ask.comment_at = first;
  GraphAsk::Item item;
  item.subject = QStringLiteral("blocks:%1:%2").arg(q(entry.str()), starts_text(starts));
  item.name = ask.title;
  item.decompile = {entry};
  const settings::Store* store = &window_.workspace().ai().workspace_store();
  const settings::Context scope = window_.workspace().session().context();
  const std::string kind = picked->kind.toStdString(), said_label = label.toStdString();
  item.context = [entry, spans, kind, said_label, store, scope](listing::ListingModel& model, const std::vector<const decomp::DecodedFunction*>& decompiled) -> Result<json> {
    const Function* f = model.function_at(entry);
    if (f == nullptr) return fail(Errc::NotFound, "the function is gone");
    return ai::blocks_context(model, *f, decompiled.empty() ? nullptr : decompiled.front(), spans, kind, said_label, ai::GraphContextOptions::from(*store, scope));
  };
  ask.items.push_back(std::move(item));
  // The summary labels them: their fold or group, or a group of the selection.
  QPointer<FunctionGraphTab> target(tab);
  const QString group_kind = selection ? QStringLiteral("group") : picked->kind;
  ask.answered = [target, entry, starts, group_kind, label](const GraphAsk::Item&, const QString& text, const QString& model, const QString& profile) {
    if (target != nullptr) target->set_summary(entry, starts, text, model, profile, group_kind, label);
  };
  return this->ask(std::move(ask), true);
}

bool AiCommands::comment_summary() {
  FunctionGraphTab* tab = function_graph(window_);
  if (tab == nullptr || tab->document() == nullptr) {
    window_.refuse(tr("Open a function's graph first"));
    return false;
  }
  const std::optional<FunctionGraphTab::Summary> summary = tab->focused_summary();
  if (!summary) {
    window_.refuse(tr("Focus a fold or a group the AI has summarized"));
    return false;
  }
  const int waiting = work_.pending();
  if (auto done = work_.propose_pre_comment(tab->document(), summary->at, summary->text, summary->label.isEmpty() ? tr("a graph's summary") : summary->label, summary->model, summary->profile);
      !done) {
    window_.refuse(tr("keep the summary as a comment"), done.error());
    return false;
  }
  say(work_.pending() > waiting ? tr("The pre-comment at %1 waits for review").arg(shown(summary->at)) : tr("The pre-comment at %1 is applied, AI · unreviewed").arg(shown(summary->at)));
  return true;
}

bool AiCommands::explain_block_path() {
  FunctionGraphTab* tab = function_graph(window_);
  if (tab == nullptr || tab->function() == nullptr || tab->flow() == nullptr || tab->document() == nullptr) {
    window_.refuse(tr("Open a function's graph first"));
    return false;
  }
  const std::optional<FunctionGraphTab::PickedPath> path = tab->picked_path();
  if (!path || path->from == path->to) {
    window_.refuse(tr("Focus the block the path goes to, and select the one it comes from (else it's from the entry)"));
    return false;
  }
  const analysis::FlowGraph& flow = *tab->flow();
  const std::shared_ptr<ProgramDocument> document = tab->document();
  const Address entry = tab->function()->entry;
  const Address from = flow.blocks[path->from].first, to = flow.blocks[path->to].first;
  const std::vector<ai::BlockSpan> spans = spans_of(flow, path->blocks);
  GraphAsk ask;
  ask.action = QStringLiteral("graph.block_path");
  ask.title = tr("Explain the paths from %1 to %2 in %3").arg(shown(from), shown(to), function_name(document->listing(), *tab->function()));
  ask.document = document;
  ask.entry = entry;
  GraphAsk::Item item;
  item.subject = QStringLiteral("block_path:%1:%2-%3").arg(q(entry.str()), q(from.str()), q(to.str()));
  item.name = ask.title;
  item.decompile = {entry};
  const settings::Store* store = &window_.workspace().ai().workspace_store();
  const settings::Context scope = window_.workspace().session().context();
  item.context = [entry, spans, from, to, store, scope](listing::ListingModel& model, const std::vector<const decomp::DecodedFunction*>& decompiled) -> Result<json> {
    const Function* f = model.function_at(entry);
    if (f == nullptr) return fail(Errc::NotFound, "the function is gone");
    return ai::block_path_context(model, *f, decompiled.empty() ? nullptr : decompiled.front(), spans, from, to, ai::GraphContextOptions::from(*store, scope));
  };
  ask.items.push_back(std::move(item));
  return this->ask(std::move(ask));
}

bool AiCommands::explain_change() {
  CompareTab* tab = qobject_cast<CompareTab*>(window_.editor().current_page());
  if (tab == nullptr) {
    for (EditorTab* t : window_.editor().all_tabs()) {
      if ((tab = qobject_cast<CompareTab*>(t)) != nullptr) break;
    }
  }
  if (tab == nullptr || tab->document(0) == nullptr || tab->document(1) == nullptr || tab->diff() == nullptr) {
    window_.refuse(tr("Compare two functions first"));
    return false;
  }
  if (!tab->c_ready()) {
    window_.refuse(tr("The two functions are still being decompiled"));
    return false;
  }
  listing::ListingModel& ma = tab->document(0)->listing();
  listing::ListingModel& mb = tab->document(1)->listing();
  const Function* fa = ma.function_at(tab->entry(0));
  const Function* fb = mb.function_at(tab->entry(1));
  if (fa == nullptr || fb == nullptr) {
    window_.refuse(tr("A compared function is gone"));
    return false;
  }
  // What the tab has made: the instruction rows, the blocks where the Graph view was made, and the
  // decompiles (one that failed goes as no C).
  const compare::FunctionDiff& d = *tab->diff();
  ai::CompareCounts counts{d.same, d.changed, d.only_a, d.only_b, d.similarity(), std::nullopt};
  if (const compare::GraphDiff* g = tab->graph_diff()) counts.blocks = ai::CompareCounts::Blocks{g->identical, g->changed, g->only_a, g->only_b};
  const std::shared_ptr<const decomp::DecodedFunction> ca = tab->decoded(0), cb = tab->decoded(1);
  const settings::Store* store = &window_.workspace().ai().workspace_store();
  const settings::Context scope = window_.workspace().session().context();
  const json context = ai::compare_context({&ma, fa, ca.get()}, {&mb, fb, cb.get()}, counts, ai::GraphContextOptions::from(*store, scope));
  GraphAsk ask;
  ask.action = QStringLiteral("compare.explain");
  ask.title = tr("Explain the change from %1 to %2").arg(function_name(ma, *fa), function_name(mb, *fb));
  ask.document = tab->document(0);
  ask.entry = fa->entry;
  GraphAsk::Item item;
  item.subject = QStringLiteral("compare:%1:%2@%3").arg(q(fa->entry.str()), tab->document(1)->path(), q(fb->entry.str()));
  item.name = ask.title;
  item.context = [context](listing::ListingModel&, const std::vector<const decomp::DecodedFunction*>&) -> Result<json> { return context; };
  ask.items.push_back(std::move(item));
  return this->ask(std::move(ask));
}

bool AiCommands::ask_about_blocks() {
  FunctionGraphTab* tab = function_graph(window_);
  if (tab == nullptr || tab->function() == nullptr || tab->flow() == nullptr || tab->document() == nullptr) {
    window_.refuse(tr("Open a function's graph first"));
    return false;
  }
  const std::optional<FunctionGraphTab::Picked> picked = tab->picked();
  ProgramTab* listing = tab->source();
  if (!picked || listing == nullptr || listing->view() == nullptr) {
    window_.refuse(tr("Select blocks to ask about"));
    return false;
  }
  const analysis::FlowGraph& flow = *tab->flow();
  AiBlocks blocks{tab->function()->entry, spans_of(flow, picked->blocks)};
  program::AddressSet selection;
  for (const ai::BlockSpan& s : blocks.spans) selection.add(s.first, s.last);
  // The listing's selection is the blocks: the chat's selection chip attaches them.
  listing->view()->set_selection(selection);
  reveal(Assistant::Section::Chat);
  assistant_->chat()->attach_blocks(tab->document(), blocks, selection);
  assistant_->chat()->show_chat();
  return true;
}

bool AiCommands::summarize_cards(Cards which) {
  CallGraphTab* tab = call_graph(window_);
  if (tab == nullptr || tab->document() == nullptr || !tab->document()->loaded()) {
    window_.refuse(tr("Open the call graph first"));
    return false;
  }
  std::vector<const Function*> functions;
  switch (which) {
    case Cards::Focused: {
      graph::Vertex v = tab->view()->focused();
      if (v == graph::kNoVertex && tab->center() != nullptr) v = tab->drawn_of(*tab->center());
      if (const Function* f = tab->function_of(v); f != nullptr && !f->external) functions.push_back(f);
      break;
    }
    case Cards::Selected: functions = tab->selected_functions(); break;
    case Cards::Visible: functions = tab->visible_functions(); break;
  }
  if (functions.empty()) {
    window_.refuse(which == Cards::Selected ? tr("Select the functions' cards to summarize") : tr("No function's card to summarize (externals have no code)"));
    return false;
  }
  const settings::Store* store = &window_.workspace().ai().workspace_store();
  const settings::Context scope = window_.workspace().session().context();
  const auto most = static_cast<std::size_t>(std::max<std::int64_t>(1, store->get(ai::keys::graph_max_cards, scope)));
  const std::size_t found = functions.size();
  if (functions.size() > most) functions.resize(most);
  const std::shared_ptr<ProgramDocument> document = tab->document();
  const listing::ListingModel& listing = document->listing();
  GraphAsk ask;
  ask.action = QStringLiteral("graph.card");
  ask.document = document;
  ask.batch = functions.size() > 1;  // several: the batch role's profile, at its concurrency
  ask.title = functions.size() == 1 ? tr("Card summary of %1").arg(function_name(listing, *functions.front())) : tr("Card summaries of %n function(s)", nullptr, static_cast<int>(functions.size()));
  if (functions.size() == 1) ask.entry = functions.front()->entry;
  for (const Function* f : functions) {
    GraphAsk::Item item;
    item.subject = CallGraphTab::card_subject(f->entry);
    item.name = function_name(listing, *f);
    item.decompile = {f->entry};
    const Address entry = f->entry;
    item.context = [entry, store, scope](listing::ListingModel& model, const std::vector<const decomp::DecodedFunction*>& decompiled) -> Result<json> {
      const Function* fn = model.function_at(entry);
      if (fn == nullptr) return fail(Errc::NotFound, "the function is gone");
      return ai::card_context(model, *fn, decompiled.empty() ? nullptr : decompiled.front(), ai::ContextOptions::from(*store, scope), ai::GraphContextOptions::from(*store, scope));
    };
    ask.items.push_back(std::move(item));
  }
  // Each card shows its line as it comes, kept for when it's drawn again.
  QPointer<CallGraphTab> target(tab);
  ask.answered = [target](const GraphAsk::Item&, const QString&, const QString&, const QString&) {
    if (target != nullptr) target->refresh_cards();
  };
  const bool ok = this->ask(std::move(ask), true);
  if (ok && found > functions.size()) {
    notify(&window_, tr("Summarizing the first %1 of %2 cards").arg(functions.size()).arg(found), Tone::Neutral,
           {.action = tr("Change the Limit"), .act = [w = QPointer<MainWindow>(&window_)] {
              if (w != nullptr) w->show_setting(QString::fromLatin1(ai::keys::graph_max_cards.name));
            }});
  }
  return ok;
}

bool AiCommands::explain_call_path() {
  CallGraphTab* tab = call_graph(window_);
  if (tab == nullptr || tab->document() == nullptr || !tab->document()->loaded()) {
    window_.refuse(tr("Open the call graph first"));
    return false;
  }
  const std::vector<const Function*> path = tab->shown_path_functions();
  if (path.size() < 2) {
    window_.refuse(tr("Find paths with the path finder, and pick one to explain"));
    return false;
  }
  const std::shared_ptr<ProgramDocument> document = tab->document();
  const listing::ListingModel& listing = document->listing();
  QStringList names, entries;
  std::vector<Address> all, code;
  for (const Function* f : path) {
    names << function_name(listing, *f);
    entries << q(f->entry.str());
    all.push_back(f->entry);
    if (!f->external) code.push_back(f->entry);
  }
  GraphAsk ask;
  ask.action = QStringLiteral("graph.call_path");
  ask.title = tr("Explain the call path %1").arg(names.join(QStringLiteral(" → ")));
  ask.document = document;
  ask.entry = path.front()->entry;
  GraphAsk::Item item;
  item.subject = QStringLiteral("call_path:") + entries.join(QLatin1Char('>'));
  item.name = ask.title;
  item.decompile = code;  // an external has no code to decompile
  const settings::Store* store = &window_.workspace().ai().workspace_store();
  const settings::Context scope = window_.workspace().session().context();
  item.context = [all, code, store, scope](listing::ListingModel& model, const std::vector<const decomp::DecodedFunction*>& decompiled) -> Result<json> {
    std::vector<ai::PathStep> steps;
    for (const Address& entry : all) {
      ai::PathStep step;
      step.function = model.function_at(entry);
      if (step.function == nullptr) {
        for (const Function& f : model.functions().all()) {
          if (f.entry == entry) step.function = &f;
        }
      }
      if (step.function == nullptr) return fail(Errc::NotFound, "a function on the path is gone");
      if (const auto at = std::ranges::find(code, entry); at != code.end()) {
        const auto k = static_cast<std::size_t>(at - code.begin());
        step.decompiled = k < decompiled.size() ? decompiled[k] : nullptr;
      }
      steps.push_back(step);
    }
    return ai::call_path_context(model, steps, ai::GraphContextOptions::from(*store, scope));
  };
  ask.items.push_back(std::move(item));
  return this->ask(std::move(ask));
}

bool AiCommands::ask_afresh() {
  reveal(Assistant::Section::Chat);
  return assistant_->chat()->ask_afresh();
}

}  // namespace geryon::ui
