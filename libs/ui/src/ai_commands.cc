#include "geryon/ui/project_session.hh"
#include "geryon/ui/review_tab.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/review_bar.hh"
#include "geryon/ui/review_list.hh"
#include "geryon/ui/ai_commands.hh"

#include <QAction>
#include <QApplication>

#include <utility>
#include <QMenu>
#include <QPointer>

#include <DockWidget.h>

#include "geryon/ai/actions.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/decomp/high.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_changes_panel.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/run_changes.hh"
#include "geryon/ui/run_follow.hh"
#include "geryon/ui/thread_list.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

AiCommands::AiCommands(MainWindow& window, CommandRegistry& commands, AiWork& work) : QObject(&window), window_(window), work_(work) {
  // Each action, and all of them as a submenu for the context menus.
  menu_ = new ItemMenu(tr("AI"), &window);
  for (const ai::ActionSpec& a : ai::actions()) {
    const QString id = QStringLiteral("ai.action.") + QString::fromStdString(a.id);
    const QString title = a.target ? tr("%1 (on a Variable)").arg(QString::fromStdString(a.title)) : QString::fromStdString(a.title);
    QAction* action = commands.add(id, title, tr("AI"), [this, action_id = QString::fromStdString(a.id)] { run(action_id); }, "sparkles");
    action->setToolTip(a.answer == ai::ActionSpec::Answer::Text ? tr("Ask the AI about the function here: the answer shows in the Assistant")
                                                                 : tr("Ask the AI for proposals for the function here: they go to review"));
    menu_->addAction(action);
  }
  // The program's triage: what it does, kept as its brief.
  QAction* triage = commands.add(QStringLiteral("ai.triage"), tr("Triage the Program"), tr("AI"), [this] {
    const std::shared_ptr<ProgramDocument> document = window_.current_document();
    const auto go = [this](const QString& profile) { return began(start_triage({}, profile)); };
    if (document == nullptr || !ask_first(work_.host().workspace_store().get(ai::keys::actions_profile, window_.workspace().session().context()), document->name(), go)) go({});
  }, "notebook-text");
  triage->setToolTip(tr("Ask the AI what the program in front does: its answer opens as a brief that stays with the program"));
  QAction* submenu = commands.add(QStringLiteral("ai.actions"), tr("AI"), tr("AI"), [] {}, "sparkles");
  submenu->setMenu(menu_);
  // The proposals of the inline diff's row the cursor's on, or the one of its word.
  const auto here = [this](bool accept) {
    auto* view = qobject_cast<DecompilerView*>(QApplication::focusWidget());
    if (view == nullptr && QApplication::focusWidget() != nullptr) view = qobject_cast<DecompilerView*>(QApplication::focusWidget()->parentWidget());
    const auto proposals = view != nullptr ? view->proposals_at_cursor() : DecompilerView::Proposals{};
    if (proposals.empty()) return window_.edit_commands().refuse(tr("Put the cursor on a proposal's row of the diff"));
    if (!accept) return work_.reject(proposals);
    if (auto done = work_.accept(proposals); !done) window_.edit_commands().refuse(tr("accept the proposal"), done.error());
  };
  commands.add(QStringLiteral("ai.review.accept_here"), tr("Accept the Proposal Here"), tr("AI"), [here] { here(true); }, "sparkles");
  commands.add(QStringLiteral("ai.review.reject_here"), tr("Reject the Proposal Here"), tr("AI"), [here] { here(false); }, "x");
  // The review bar's steps, in the code view in front.
  const auto step = [this](int by) {
    for (QWidget* w = QApplication::focusWidget(); w != nullptr; w = w->parentWidget()) {
      if (auto* bar = w->findChild<ReviewBar*>(QStringLiteral("AiReviewBar"), Qt::FindDirectChildrenOnly); bar != nullptr && bar->isVisible()) {
        Q_EMIT bar->step(by);
        return;
      }
    }
    window_.refuse(tr("No proposal waits in this function"));
  };
  // The project notes of the program in front.
  commands.add(QStringLiteral("ai.notes"), tr("Project Notes"), tr("AI"), [this] {
    ProgramTab* tab = window_.editor().current_tab();
    const QString program = tab != nullptr && tab->document() != nullptr ? tab->document()->path() : work_.chat().program;
    if (program.isEmpty()) return window_.edit_commands().refuse(tr("Open a program first: its notes are kept with it"));
    window_.open_notes(program);
  }, "notebook-text")->setToolTip(tr("Notes on the program in front, yours and the AI's, kept with the project; pinned, they go with its chats"));
  // Review as a tab.
  commands.add(QStringLiteral("ai.review.tab"), tr("Open Review as a Tab"), tr("AI"), [this] { window_.open_review_tab()->show_only({}); }, "list-checks")
      ->setToolTip(tr("Every waiting proposal by function, the function beside them, a confidence threshold and keys"));
  // A run that brings more than the threshold: the tab by itself.
  connect(&work_, &AiWork::review_changed, this, [this] {
    const std::int64_t most = window_.workspace().ai().workspace_store().get(ai::keys::review_tab_threshold);
    if (most <= 0 || work_.review().empty() || !window_.isActiveWindow()) return;
    const ReviewRun& newest = work_.review().back();
    if (static_cast<std::int64_t>(newest.items.size()) <= most || tab_opened_for_.contains(newest.id)) return;
    tab_opened_for_.insert(newest.id);
    window_.open_review_tab()->show_only({.run = newest.id});
  });
  // The ask box in the code view in front.
  commands.add(QStringLiteral("ai.ask_here"), tr("Ask Here"), tr("AI"), [this] {
    for (QWidget* w = QApplication::focusWidget(); w != nullptr; w = w->parentWidget()) {
      if (auto* d = qobject_cast<DecompilerTab*>(w)) return d->open_ask();
      if (auto* p = qobject_cast<ProgramTab*>(w)) return p->open_ask();
    }
    if (ProgramTab* tab = window_.editor().current_tab()) tab->open_ask();
  }, "sparkles")->setToolTip(tr("Ask the AI about the function here, in a box under the line"));
  commands.add(QStringLiteral("ai.review.next_here"), tr("Next Proposal in This Function"), tr("AI"), [step] { step(1); }, "chevron-right");
  commands.add(QStringLiteral("ai.review.previous_here"), tr("Previous Proposal in This Function"), tr("AI"), [step] { step(-1); }, "chevron-left");
  // The names it suggests for default ones, in the code. Tab and Shift+Tab are the views' own,
  // only on such a name, so they're shown here but not bound.
  const auto ghost = [this](bool take) {
    const std::optional<Ghost> found = ghost_here();
    if (!found || found->name.isEmpty()) return window_.edit_commands().refuse(tr("No name is suggested here"));
    answer_ghost(found->program, found->entry, found->name, take);
  };
  QAction* take_name = commands.add(QStringLiteral("ai.ghost.take"), tr("Take Suggested Name"), tr("AI"), [ghost] { ghost(true); }, "check");
  take_name->setToolTip(tr("Gives the name at the cursor the one the AI suggests for it"));
  take_name->setProperty("shown_keys", QVariant::fromValue(QKeySequence(Qt::Key_Tab)));  // lint:allow(raw-keys): shown, not bound
  QAction* drop_name = commands.add(QStringLiteral("ai.ghost.dismiss"), tr("Dismiss Suggestion"), tr("AI"), [ghost] { ghost(false); }, "x");
  drop_name->setToolTip(tr("Drops the name the AI suggests at the cursor; it isn't suggested again for this code"));
  drop_name->setProperty("shown_keys", QVariant::fromValue(QKeySequence(Qt::SHIFT | Qt::Key_Tab)));  // lint:allow(raw-keys): shown, not bound
  commands.add(QStringLiteral("ai.ghost.take_all"), tr("Take All Suggestions in This Function"), tr("AI"), [this] {
    const std::optional<Ghost> found = ghost_here();
    if (!found) return window_.edit_commands().refuse(tr("No names are suggested in this function"));
    answer_ghost(found->program, found->entry, {}, true);
  }, "check-check")->setToolTip(tr("Takes every name the AI suggests in the function here, as one change"));
  // What an AI changed, after the fact.
  commands.add(QStringLiteral("ai.mark_reviewed"), tr("Mark AI Change Reviewed"), tr("AI"), [this] { mark(true); }, "sparkles");
  commands.add(QStringLiteral("ai.mark_mine"), tr("Mark AI Change as Mine"), tr("AI"), [this] { mark(false); });
  commands.add(QStringLiteral("ai.revert"), tr("Revert AI Change"), tr("AI"), [this] { revert(); }, "rotate-ccw");
  commands.add(QStringLiteral("ai.open_transcript"), tr("Open AI Change's Transcript"), tr("AI"), [this] { open_transcript(); }, "message-square");
  commands.add(QStringLiteral("ai.next_unreviewed"), tr("Next Unreviewed AI Change"), tr("AI"), [this] { next_unreviewed(true); }, "arrow-down");
  commands.add(QStringLiteral("ai.previous_unreviewed"), tr("Previous Unreviewed AI Change"), tr("AI"), [this] { next_unreviewed(false); }, "arrow-up");

  // The AI in the graphs.
  add_graph_commands(commands);

  // The Assistant: a sidebar at the window's right, closed at first. Its command shows and hides
  // it (the rail's button, a key), the cursor in the section's own control.
  assistant_ = new Assistant(work_, window_, &window_);
  assistant_dock_ = window_.add_panel(QStringLiteral("assistant"), tr("Assistant"), "sparkles", assistant_, MainWindow::PanelArea::Right, QStringLiteral("assistant.toggle"));
  assistant_dock_->toggleView(false);
  if (QAction* toggle = commands.action(QStringLiteral("assistant.toggle"))) {
    toggle->setText(tr("Toggle Assistant"));
    // Opened at Chat, the cursor goes in the composer.
    connect(toggle, &QAction::triggered, this, [this] {
      if (!assistant_dock_->isClosed() && assistant_->section() == Assistant::Section::Chat) assistant_->chat()->show_chat();
    });
  }
  connect(assistant_, &Assistant::title_changed, this, [this] {
    assistant_dock_->setWindowTitle(assistant_->title());
    assistant_dock_->setIcon(assistant_->mark());
    window_.schedule_panel_headers();  // its tab back, or its header in the tab's place
  });
  connect(assistant_, &Assistant::float_requested, this, &AiCommands::toggle_float);
  connect(assistant_, &Assistant::agent_view_requested, this, [this] { window_.toggle_agent_view(); });
  const auto section = [this](Assistant::Section s) {
    return [this, s] {
      reveal(s);
      assistant_->setFocus(Qt::ShortcutFocusReason);
    };
  };
  QAction* chat = commands.add(QStringLiteral("assistant.chat"), tr("Show the Assistant's Chat"), tr("AI"), [this] {
    reveal(Assistant::Section::Chat);
    assistant_->chat()->show_chat();
  }, "message-square");
  chat->setToolTip(tr("Ask the AI about the program in front; with Agent on, it can change it, for review"));
  commands.add(QStringLiteral("assistant.add_context"), tr("Add to the Assistant's Chat"), tr("AI"), [this] {
    const QString why = assistant_->chat()->attach_here();
    if (!why.isEmpty()) return window_.edit_commands().refuse(why);
    reveal(Assistant::Section::Chat);
    assistant_->chat()->show_chat();
  }, "message-square-plus")->setToolTip(tr("The selection, or the function the cursor is in, goes with the next message in the chat"));
  commands.add(QStringLiteral("assistant.review"), tr("Show Review"), tr("View"), section(Assistant::Section::Review), "list-checks")
      ->setToolTip(tr("The proposals waiting for review, what the AI applied, and what was rejected"));
  commands.add(QStringLiteral("assistant.applied"), tr("Show the AI's Applied Changes"), tr("AI"), [this] {
    reveal_review(Assistant::ReviewPage::Applied);
    assistant_->setFocus(Qt::ShortcutFocusReason);
  }, "list");
  commands.add(QStringLiteral("assistant.runs"), tr("Show the AI's Runs"), tr("AI"), section(Assistant::Section::Runs), "activity");
  commands.add(QStringLiteral("assistant.history"), tr("Show the Assistant's History"), tr("AI"), section(Assistant::Section::History), "clock");
  commands.add(QStringLiteral("assistant.function_threads"), tr("Open the Function's Thread"), tr("AI"), [this] {
    ProgramTab* tab = window_.editor().current_tab();
    const std::shared_ptr<ProgramDocument> document = tab != nullptr && tab->view() != nullptr ? tab->document() : nullptr;
    const program::Function* function = document != nullptr && document->loaded() ? document->listing().function_containing(tab->view()->cursor_address()) : nullptr;
    if (function == nullptr) return window_.edit_commands().refuse(tr("Put the cursor in a function first"));
    const std::vector<QString> threads = work_.threads_about(document->path(), function->entry);
    if (threads.empty()) return window_.edit_commands().refuse(tr("No thread is about this function yet"));
    if (auto opened = work_.open_chat(threads.front()); !opened) return window_.edit_commands().refuse(tr("open the thread"), opened.error());
    reveal(Assistant::Section::Chat);
  }, "message-square")->setToolTip(tr("The newest Assistant thread about the function the cursor is in"));
  commands.add(QStringLiteral("assistant.new_thread"), tr("New Assistant Thread"), tr("AI"), [this] {
    work_.new_chat();
    reveal(Assistant::Section::Chat);
    assistant_->setFocus(Qt::ShortcutFocusReason);
  }, "square-pen");
  commands.add(QStringLiteral("assistant.float"), tr("Float or Dock the Assistant"), tr("View"), [this] { toggle_float(); }, "maximize-2");
  commands.add(QStringLiteral("assistant.agent_view"), tr("AI Layout"), tr("View"), [this] { window_.toggle_agent_view(); }, "panel-left")
      ->setToolTip(tr("The threads, the conversation, the code following the run and its changes; again, the Code layout"));
  commands.add(QStringLiteral("assistant.follow_run"), tr("Follow the Run"), tr("AI"), [this] {
    if (follower_ != nullptr) follower_->toggle();
  }, "sparkles")->setToolTip(tr("In the AI layout, the code follows the function the run works on; again, it stops"));
  commands.set_need(QStringLiteral("assistant.follow_run"), tr("no run is going on"), [this](QWidget*) { return follower_ != nullptr && follower_->has_run(); });
  // Pause All AI Work: checked while it's paused, whichever way it was switched.
  QAction* pause_all = commands.add(QStringLiteral("assistant.pause_all"), tr("Pause All AI Work"), tr("AI"), [this] { work_.set_all_paused(!work_.all_paused()); }, "pause");
  pause_all->setCheckable(true);
  pause_all->setChecked(work_.all_paused());
  pause_all->setToolTip(tr("Every batch pauses and new requests wait, the chat's too; those under way finish. Switch it off to go on"));
  connect(&work_, &AiWork::all_paused_changed, pause_all, [this, pause_all] { pause_all->setChecked(work_.all_paused()); });
  // Proposals a port or a diff sends to review open Review, in the window in front: they were
  // asked for. What arrives in the background (an MCP client's, a batch's) doesn't open it.
  connect(&work_, &AiWork::review_asked, this, [this] {
    if (window_.isActiveWindow()) reveal_review();
  });
  connect(&work_, &AiWork::review_changed, this, [this] { update_visibility(ai_on_); });  // a run that isn't the AI's shows Review, the AI off too
  // The Assistant goes with the switch, Review staying while a run that isn't the AI's waits.
  hold_ai_surface(work_.host().surfaces(), assistant_dock_,
                  {"panel:assistant", AiSurfaceKind::Panel, [this](bool on) { update_visibility(on); },
                   [this, d = QPointer(assistant_dock_), a = QPointer(assistant_)] {
                     if (d == nullptr || a == nullptr) return false;
                     // Review alone isn't the AI's.
                     return !a->review_only() && (!d->isClosed() || d->toggleViewAction()->isVisible());
                   }});

  // The AI layout's own panels: the threads at its left, the run's changes under its code. Docked
  // where the layout puts them; closed in Code, where View has them like any panel's.
  threads_ = new ThreadsPanel(work_, window_, &window_);
  threads_->list()->set_here([this] { return assistant_->chat()->function_in_front(); });
  connect(assistant_->chat(), &AiPanel::function_changed, threads_->list(), &ThreadList::refresh_soon);
  threads_dock_ = window_.add_panel(QStringLiteral("threads"), tr("Threads"), "messages-square", threads_, MainWindow::PanelArea::Left, QStringLiteral("assistant.threads"));
  threads_dock_->toggleView(false);
  connect(threads_, &ThreadsPanel::thread_opened, this, [this] {
    if (threads_->list()->by_mouse() && !assistant_dock_->isClosed()) {
      assistant_->show_section(Assistant::Section::Chat);
      return;
    }
    reveal(Assistant::Section::Chat);
    assistant_->chat()->show_chat();
  });
  connect(threads_, &ThreadsPanel::runs_asked, this, [this] { reveal(Assistant::Section::Runs); });
  run_changes_ = new RunChangesPanel(work_, window_, &window_);
  run_changes_dock_ = window_.add_panel(QStringLiteral("run_changes"), tr("Changes from this run"), "git-pull-request-arrow", run_changes_, MainWindow::PanelArea::Bottom,
                                        QStringLiteral("assistant.run_changes"));
  run_changes_dock_->toggleView(false);
  for (auto [dock, id] : {std::pair{threads_dock_, "panel:threads"}, std::pair{run_changes_dock_, "panel:run_changes"}}) {
    hold_ai_surface(work_.host().surfaces(), dock,
                    {id, AiSurfaceKind::Panel,
                     [d = QPointer(dock)](bool on) {
                       if (d == nullptr) return;
                       d->toggleViewAction()->setVisible(on);
                       if (!on && !d->isClosed()) d->toggleView(false);
                     },
                     [d = QPointer(dock)] { return d != nullptr && (!d->isClosed() || d->toggleViewAction()->isVisible()); }});
  }
  if (QAction* a = window_.commands().action(QStringLiteral("assistant.run_changes"))) a->setText(tr("Toggle Run Changes Panel"));
  for (const char* id : {"assistant.threads", "assistant.run_changes"}) {
    if (QAction* a = window_.commands().action(QLatin1String(id))) hold_ai_command(work_.host().surfaces(), a);
  }
  // The code following the run, and the title bar's switch, there while the AI's on.
  follower_ = new RunFollower(work_, window_);
  if (QWidget* layouts = window_.layout_switch()) hold_ai_widget(work_.host().surfaces(), layouts, "control:layout_switch");
  connect(&window_, &MainWindow::window_layout_changed, this, [this] {
    assistant_->set_agent_layout(window_.agent_view());
    follower_->set_active(window_.agent_view());
  });
}

void AiCommands::open_assistant() {
  if (assistant_dock_->isClosed()) assistant_dock_->toggleView(true);
  assistant_dock_->setAsCurrentTab();
  assistant_dock_->raise();
}

void AiCommands::reveal_answer(int answer) {
  open_assistant();
  assistant_->show_section(Assistant::Section::Chat);
  assistant_->chat()->show_answer(answer);
}

void AiCommands::reveal(Assistant::Section section) {
  open_assistant();
  assistant_->show_section(section);
}

void AiCommands::cannot_ask(const Error& why) {
  // What to ask about may be missing instead, or the AI kept from it: those say so themselves.
  if (why.code != Errc::NotFound || !window_.workspace().ai().profiles().profiles.empty()) return window_.edit_commands().refuse(tr("ask the AI"), why);
  Note note;
  note.action = tr("Connect…");
  note.act = [this] {
    // An empty conversation's page has the card that connects one.
    reveal(Assistant::Section::Chat);
    assistant_->chat()->new_thread();
  };
  notify(&window_, tr("No model is connected"), Tone::Warning, std::move(note));
}

void AiCommands::reveal_review(Assistant::ReviewPage page) {
  open_assistant();
  assistant_->show_section(Assistant::Section::Review);
  assistant_->show_review(page);
}

void AiCommands::toggle_float() {
  if (assistant_dock_->isInFloatingContainer()) {
    window_.dock_panel(assistant_dock_);
    return;
  }
  if (assistant_dock_->isClosed()) assistant_dock_->toggleView(true);
  assistant_dock_->setFloating();
}

bool AiCommands::ask_first(const std::string& profile, const QString& program, std::function<void(const QString& instead)> go) {
  if (!assistant_->chat()->ask_first(QString::fromStdString(profile), program, std::move(go))) return false;
  reveal(Assistant::Section::Chat);
  return true;
}

bool AiCommands::began(const Result<int>& answer) {
  if (!answer) {
    if (!answer.error().message.empty()) cannot_ask(answer.error());
    return false;
  }
  reveal_answer(*answer);
  return true;
}

bool AiCommands::run(const QString& action_id) {
  const Result<Subject> on = subject(action_id);
  if (!on) return began(std::unexpected(on.error()));
  // Its function as it is once it's asked about: a question may have to be answered first.
  const auto go = [this, action_id, on = *on](const QString& profile) {
    const program::Function* f = on.document->loaded() ? on.document->listing().function_at(on.function) : nullptr;
    return began(f != nullptr ? work_.run(on.document, *f, action_id, on.target, {}, {}, profile) : Result<int>(fail(Errc::NotFound, tr("The function is gone").toStdString())));
  };
  return ask_first(work_.host().workspace_store().get(ai::keys::actions_profile, window_.workspace().session().context()), on->document->name(), go) || go({});
}

Result<int> AiCommands::start_triage(const QString& thread, const QString& profile) {
  const std::shared_ptr<ProgramDocument> document = window_.current_document();
  if (document == nullptr || !document->loaded()) return fail(Errc::InvalidArgument, tr("Open a program to triage").toStdString());
  return work_.triage(document, thread, profile);
}

Result<int> AiCommands::start(const QString& action_id, const QString& thread, const QString& also, const QString& profile) {
  const Result<Subject> on = subject(action_id);
  if (!on) return std::unexpected(on.error());
  return work_.run(on->document, *on->document->listing().function_at(on->function), action_id, on->target, thread, also, profile);
}

Result<AiCommands::Subject> AiCommands::subject(const QString& action_id) const {
  const ai::ActionSpec* action = ai::find_action(action_id.toStdString());
  if (action == nullptr) return fail(Errc::NotFound, "there's no AI action " + action_id.toStdString());
  EditCommands& edits = window_.edit_commands();
  const std::optional<EditCommands::Spot> spot = edits.spot();
  if (!spot) return fail(Errc::Canceled, "");  // it said why
  if (spot->function == nullptr) return fail(Errc::InvalidArgument, tr("Put the cursor in a function").toStdString());
  QString target;
  if (action->target) {
    if (spot->high_symbol != nullptr) {
      target = QString::fromStdString(spot->high_symbol->name);
    } else if (spot->variable != 0) {
      if (const program::Symbol* s = spot->document->listing().symbols().find(spot->variable)) target = QString::fromStdString(spot->document->listing().symbols().name(*s));
    }
    if (target.isEmpty()) return fail(Errc::InvalidArgument, tr("Put the cursor on the variable that points to the structure").toStdString());
  }
  return Subject{spot->document, spot->function->entry, target};
}

void AiCommands::update_visibility(bool ai_on) {
  ai_on_ = ai_on;
  const settings::Store& store = window_.workspace().ai().workspace_store();
  // Proposals collect in Review's Waiting while review is on (the code views' review is as well
  // as it, not instead of it).
  const bool review_on = store.get(ai::keys::review_enabled);
  const bool other = work_.has_other_runs();
  const bool waiting = (ai_on && review_on) || other;
  const bool shown = ai_on || other;
  // The AI layout goes with it: back in Code.
  if (!ai_on && window_.agent_view()) window_.set_window_layout(MainWindow::WindowLayout::Code);
  assistant_->set_review_only(!ai_on && other);
  assistant_->set_waiting_shown(waiting);
  assistant_dock_->setWindowTitle(assistant_->title());
  assistant_dock_->toggleViewAction()->setVisible(shown);
  // Its commands that aren't the AI's alone; the rest go with the switch as commands.
  for (const char* id : {"assistant.toggle", "assistant.review", "assistant.float", "assistant.agent_view"}) {
    if (QAction* a = window_.commands().action(QLatin1String(id))) a->setVisible(shown);
  }
  if (!shown && !assistant_dock_->isClosed()) assistant_dock_->toggleView(false);
}

void AiCommands::act_on(const QString& command, const std::shared_ptr<ProgramDocument>& document, program::Address at, const QString& about) {
  if (document == nullptr) return;
  picked_ = Picked{document, at, about.toStdString()};
  if (command == QLatin1String("ai.mark_reviewed")) {
    mark(true);
  } else if (command == QLatin1String("ai.mark_mine")) {
    mark(false);
  } else if (command == QLatin1String("ai.revert")) {
    revert();
  } else if (command == QLatin1String("ai.open_transcript")) {
    open_transcript();
  }
  picked_.reset();
}

std::shared_ptr<ProgramDocument> AiCommands::document_here() const {
  if (picked_) return picked_->document;
  const std::optional<EditCommands::Spot> spot = window_.edit_commands().spot();
  return spot ? spot->document : nullptr;
}

std::vector<std::pair<program::Address, std::string>> AiCommands::changes_here() {
  std::vector<std::pair<program::Address, std::string>> out;
  if (picked_) return {{picked_->at, picked_->about}};
  const std::optional<EditCommands::Spot> spot = window_.edit_commands().spot();
  if (!spot) return out;
  const listing::ListingModel& model = spot->document->listing();
  const auto take = [&](program::Address at, const std::string& about) {
    const std::optional<std::string> resolved = listing::resolve_about(model, at, about);
    if (!resolved) return;
    const program::ProvenanceRecord* r = model.provenance_records().find(at, *resolved);
    if (r != nullptr && r->ai && std::ranges::find(out, std::pair{at, *resolved}) == out.end()) out.emplace_back(at, *resolved);
  };
  const program::SymbolTable& symbols = model.symbols();
  if (spot->label) {
    if (const program::Symbol* s = symbols.find(spot->label->id)) take(symbols.record_address(*s), program::about_name(s->id));
  }
  if (spot->function != nullptr) {
    const program::Address entry = spot->function->entry;
    const program::Symbol* variable = spot->variable != 0 ? symbols.find(spot->variable) : nullptr;
    const std::string name = spot->high_symbol != nullptr ? spot->high_symbol->name : variable != nullptr ? symbols.name(*variable) : std::string();
    if (!name.empty()) {
      take(entry, "var:@" + name);
      take(entry, "vartype:@" + name);
    }
    // At its entry: everything an AI changed of the function itself, its variables too.
    if (spot->address == entry || (spot->named && *spot->named == entry)) {
      if (const auto* records = model.provenance_records().at(entry)) {
        for (const auto& [about, record] : *records) take(entry, about);
      }
    }
  }
  for (const char* kind : {"eol", "pre", "post", "plate", "repeatable"}) take(spot->address, program::about_comment(kind));
  return out;
}

std::optional<AiCommands::Ghost> AiCommands::ghost_here() const {
  EditorTab* page = window_.editor().current_page();
  for (QWidget* w = QApplication::focusWidget(); w != nullptr; w = w->parentWidget()) {
    if (auto* tab = qobject_cast<EditorTab*>(w)) page = tab;
  }
  Ghost out;
  if (auto* d = qobject_cast<DecompilerTab*>(page); d != nullptr && d->document() != nullptr && d->function_entry()) {
    out.program = d->document()->path();
    out.entry = *d->function_entry();
    if (const auto at = d->view()->ghost_at_cursor()) out.name = at->first;
  } else if (auto* p = qobject_cast<ProgramTab*>(page); p != nullptr && p->view() != nullptr) {
    out.program = p->path();
    if (const auto at = p->view()->ghost_at_cursor()) {
      out.entry = at->first;
      out.name = at->second;
    } else if (const program::Function* f = p->view()->model().function_containing(p->view()->cursor_address())) {
      out.entry = f->entry;
    }
  }
  if (!out.entry.valid() || work_.ghosts_of(out.program, out.entry).empty()) return std::nullopt;
  return out;
}

void AiCommands::answer_ghost(const QString& program, program::Address entry, const QString& name, bool take) {
  if (!take) return work_.drop_ghost(program, entry, name);
  const std::map<QString, QString> suggested = work_.ghosts_of(program, entry);
  const bool all = name.isEmpty();
  const Result<int> done = all ? work_.take_ghosts(program, entry) : [&]() -> Result<int> {
    if (auto one = work_.take_ghost(program, entry, name); !one) return std::unexpected(one.error());
    return 1;
  }();
  if (!done) return window_.edit_commands().refuse(tr("take the name"), done.error());
  // The first says it was taken, and how to go back; after that the name changing says it.
  if (!all && std::exchange(told_of_ghosts_, true)) return;
  const auto to = suggested.find(name);
  const QString said = all ? tr("Took %n suggested name(s)", nullptr, *done) : tr("Took “%1”").arg(to != suggested.end() ? to->second : name);
  Note undo;
  undo.undo = [this] {
    if (QAction* a = window_.commands().action(QStringLiteral("edit.undo"))) a->trigger();
  };
  notify(&window_, said, Tone::Success, std::move(undo));
}

void AiCommands::mark(bool reviewed) {
  EditCommands& edits = window_.edit_commands();
  const std::shared_ptr<ProgramDocument> document = document_here();
  // A type the AI defined: its record in the sidecar.
  std::optional<std::string> type;
  if (picked_) {
    if (!picked_->at.valid()) type = picked_->about;
  } else if (const std::optional<EditCommands::Spot> spot = edits.spot(); spot && spot->token && spot->token->kind == decomp::CToken::Kind::Type) {
    if (const auto record = work_.type_record(*spot->document, spot->token->text); record && record->ai) type = record->path;
  }
  if (type) {
    if (auto r = work_.mark_type(*document, *type, reviewed); !r) edits.refuse(tr("mark the type"), r.error());
    return;
  }
  const auto changes = changes_here();
  if (changes.empty()) return edits.refuse(tr("No AI change here"));
  if (document == nullptr) return;
  const changeset::ChangeSet cs = ai::review_changeset(document->listing(), changes, reviewed, {}, reviewed ? "Mark AI Change Reviewed" : "Mark AI Change as Mine");
  if (auto r = document->apply_changeset(cs); !r) edits.refuse(tr("mark the change"), r.error());
}

void AiCommands::revert() {
  const auto changes = changes_here();
  EditCommands& edits = window_.edit_commands();
  if (changes.empty()) return edits.refuse(tr("No AI change here"));
  const std::shared_ptr<ProgramDocument> document = document_here();
  if (document == nullptr) return;
  const changeset::ChangeSet cs = ai::revert_changeset(document->listing(), changes, "Revert AI Change");
  if (cs.items.empty()) return edits.refuse(tr("There's nothing kept to put back"));
  if (auto r = document->apply_changeset(cs); !r) edits.refuse(tr("put back what was there"), r.error());
}

void AiCommands::open_transcript() {
  const auto changes = changes_here();
  EditCommands& edits = window_.edit_commands();
  if (changes.empty()) return edits.refuse(tr("No AI change here"));
  const std::shared_ptr<ProgramDocument> document = document_here();
  if (document == nullptr) return;
  const listing::ListingModel& model = document->listing();
  const program::ProvenanceRecord* record = model.provenance_records().find(changes.front().first, changes.front().second);
  if (record == nullptr || record->run.empty()) return edits.refuse(tr("This AI change names no run to find its transcript by"));
  auto opened = work_.open_transcript(QString::fromStdString(record->run));
  if (!opened) {
    return edits.refuse(QString::fromStdString(opened.error().message) +
                     QStringLiteral(" (%1, %2)").arg(QString::fromStdString(record->model), QString::fromStdString(record->client)));
  }
  if (*opened == 0) {
    reveal(Assistant::Section::Chat);
    assistant_->chat()->show_chat();
  } else {
    reveal_answer(*opened);
  }
}

void AiCommands::next_unreviewed(bool forward) {
  ListingView* view = window_.current_view();
  if (view == nullptr) return;
  const listing::ListingModel& model = view->model();
  const program::Address from = view->cursor_address();
  std::optional<program::Address> best;
  const auto consider = [&](const program::Address& at) {
    if (forward ? !(from < at) : !(at < from)) return;
    if (!best || (forward ? at < *best : *best < at)) best = at;
  };
  for (const auto& [at, records] : model.provenance_records().all()) {
    const bool unreviewed = std::ranges::any_of(records, [&](const auto& entry) { return listing::recorded_provenance(model, at, entry.first) == program::Provenance::AiUnreviewed; });
    if (unreviewed) consider(at);
  }
  // And the proposals waiting for review in this program, where Review shows them.
  const ProgramTab* tab = window_.editor().current_tab();
  const std::shared_ptr<ProgramDocument> document = tab != nullptr && tab->view() == view ? tab->document() : nullptr;
  const bool ai_on = window_.workspace().ai().surfaces().on();
  for (const ReviewRun& run : work_.review()) {
    if (document == nullptr || run.program != document->path() || (run.ai && !ai_on)) continue;
    for (const ReviewRun::Item& item : run.items) {
      const QString where = !item.at.isEmpty() ? item.at : !item.entry.isEmpty() ? item.entry : run.entry;
      if (where.isEmpty()) continue;  // a type's
      if (const auto at = changeset::parse_address(document->program(), where.toStdString())) consider(*at);
    }
  }
  if (!best) return window_.edit_commands().refuse(forward ? tr("No unreviewed AI change after here") : tr("No unreviewed AI change before here"));
  view->go_to(*best);
}

}  // namespace geryon::ui
