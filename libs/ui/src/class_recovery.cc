#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/class_recovery.hh"

#include <QAction>
#include <QFrame>
#include <QHBoxLayout>
#include <QCheckBox>
#include <QDialog>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

#include <algorithm>
#include <set>
#include <string>

#include "geryon/analysis/manager.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/db/writer.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "geryon/graph/attributed.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/classes_panel.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/words.hh"

namespace geryon::ui {

namespace {

constexpr const char* kStepName = "Recover Classes";

/// Says what was done, or why it wasn't.
void tell(MainWindow& window, const QString& problem, const QString& done) {
  problem.isEmpty() ? window.say(done) : window.refuse(problem);
}

}  // namespace

ClassRecovery::ClassRecovery(settings::Store& store, MainWindow& window, ClassesPanel& panel, QObject* parent)
    : QObject(parent), store_(store), window_(window), panel_(panel) {
  connect(&panel_, &ClassesPanel::recover_wanted, this, [this](std::int64_t ns) {
    const QString problem = recover(ns);
    if (!problem.isEmpty()) window_.refuse(problem);
  });
  connect(&panel_, &ClassesPanel::apply_wanted, this, [this] {
    const QString problem = apply();
    if (!problem.isEmpty()) window_.refuse(problem);
  });
  connect(&panel_, &ClassesPanel::discard_wanted, this, [this] {
    const QString problem = discard();
    if (!problem.isEmpty()) window_.refuse(problem);
  });
  connect(&panel_, &ClassesPanel::graph_wanted, this, &ClassRecovery::graph);
  // The vtable sync's bar, under the editors: it comes and goes, and the code stays where it is.
  sync_bar_ = new QFrame(&window_);
  sync_bar_->setObjectName(QStringLiteral("vtableSyncBar"));
  QHBoxLayout* bar = bar_layout(sync_bar_);
  sync_text_ = new QLabel(sync_bar_);
  sync_text_->setWordWrap(true);
  bar->addWidget(sync_text_, 1);
  sync_all_ = new QPushButton(tr("Update"), sync_bar_);
  sync_definition_ = new QPushButton(tr("Definition only"), sync_bar_);
  auto* later = new QPushButton(tr("Not now"), sync_bar_);
  bar->addWidget(sync_all_);
  bar->addWidget(sync_definition_);
  bar->addWidget(later);
  connect(sync_all_, &QPushButton::clicked, this, [this] {
    tell(window_, sync(true), tr("Updated the class signatures"));
  });
  connect(sync_definition_, &QPushButton::clicked, this, [this] {
    tell(window_, sync(false), tr("Updated the slot's definition"));
  });
  connect(later, &QPushButton::clicked, this, &ClassRecovery::dismiss_sync);
  sync_bar_->hide();
  window_.add_editor_bar(sync_bar_);
}

ClassRecovery::~ClassRecovery() = default;

void ClassRecovery::add_commands(CommandRegistry& commands) {
  command_ = commands.add(QStringLiteral("analysis.recover_classes"), tr("Recover Classes…"), tr("Analysis"), [this] {
    const QString problem = recover(0);
    if (!problem.isEmpty()) window_.refuse(problem);
  }, {}, &window_.editor());
}

std::shared_ptr<ProgramDocument> ClassRecovery::current() const {
  if (const std::shared_ptr<ProgramDocument> doc = document_.lock()) return doc;
  const ProgramTab* tab = window_.editor().current_tab();
  return tab != nullptr ? tab->document() : nullptr;
}

void ClassRecovery::set_document(const std::shared_ptr<ProgramDocument>& document) {
  document_ = document;
  if (document != nullptr) watch(document);
  if (offer_ && offer_->document.lock() != document) dismiss_sync();
  show(document.get());
}

void ClassRecovery::watch(const std::shared_ptr<ProgramDocument>& document) {
  // Once per document: this object hears how each of its runs ends, and what its user edits.
  ProgramDocument* doc = document.get();
  if (doc->property("class_recovery_watched").toBool()) return;
  doc->setProperty("class_recovery_watched", true);
  std::weak_ptr<ProgramDocument> weak = document;
  connect(doc, &ProgramDocument::analysis_finished, this, [this, weak](const QString& error, bool canceled) {
    if (const std::shared_ptr<ProgramDocument> d = weak.lock()) finished(d, error, canceled);
  });
  connect(doc, &ProgramDocument::user_edited, this, [this, weak](const db::Changes& changes) {
    if (const std::shared_ptr<ProgramDocument> d = weak.lock()) edited(d, changes);
  });
  connect(doc, &QObject::destroyed, this, [this, doc] {
    runs_.erase(doc);
    reviews_.erase(doc);
    if (offer_ && offer_->document.expired()) dismiss_sync();
  });
}

void ClassRecovery::edited(const std::shared_ptr<ProgramDocument>& document, const db::Changes& changes) {
  const std::string mode = store_.get(analysis::keys::classes_vtable_sync);
  if (syncing_ || mode == "never" || document->analyzing() || !document->loaded()) return;
  const listing::ListingModel& model = document->listing();
  const program::SymbolTable& table = model.symbols();
  // The functions whose signature the edit changed: their own records, their parameters'.
  std::set<std::int64_t> changed;
  for (const db::RecordChange& c : changes.records) {
    if (c.table == "Function Data") {
      changed.insert(c.key.integer);
    } else if (c.table == "Symbols") {
      const db::Record* r = c.after ? &*c.after : c.before ? &*c.before : nullptr;
      if (r != nullptr && r->values.size() > 3 && r->values[3].integer == table.parameter_type) changed.insert(r->values[2].integer);
    }
  }
  std::optional<Offer> found;
  for (const std::int64_t id : changed) {
    const program::Symbol* s = table.find(id);
    if (s == nullptr || s->type != table.function_type) continue;
    std::optional<analysis::SlotSync> slots = analysis::slot_sync(model, s->address);
    if (!slots || std::ranges::none_of(slots->slots, [](const analysis::SlotSync::Slot& x) { return x.definition != 0; })) continue;
    found = Offer{document, std::move(slots), 0, {}};
    break;
  }
  if (!found) {
    // A slot's function definition changed: its functions may follow it.
    for (const std::int64_t id : model.types().affected_by(changes.records)) {
      std::vector<program::Address> functions = analysis::definition_functions(model, id);
      if (functions.empty()) continue;
      found = Offer{document, std::nullopt, id, std::move(functions)};
      break;
    }
  }
  if (!found) return;
  offer_ = std::move(found);
  if (mode == "always") {
    tell(window_, sync(true), tr("Updated the class signatures to match, as Settings says to"));
    return;
  }
  const auto name_at = [&](program::Address a) {
    const program::Symbol* s = model.primary_symbol(a);
    return s != nullptr ? QString::fromStdString(table.name(*s)) : QString::fromStdString(program::ghidra_address_string(a));
  };
  QString text;
  if (offer_->slots) {
    const analysis::SlotSync& s = *offer_->slots;
    const analysis::SlotSync::Slot& first = s.slots.front();
    text = tr("%1 is slot %2 of %3's vftable").arg(name_at(s.function)).arg(first.index).arg(QString::fromStdString(first.class_path));
    if (s.slots.size() > 1) text += tr(" (and %n more)", nullptr, static_cast<int>(s.slots.size() - 1));
    text += s.overrides.empty() ? tr(": update its definition to the new signature?")
                                : tr(": update its definition and the %n overrides in the classes below?", nullptr, static_cast<int>(s.overrides.size()));
    sync_definition_->setVisible(!s.overrides.empty());
  } else {
    text = tr("%1 is the definition of %n slots' functions: update them to it?", nullptr, static_cast<int>(offer_->functions.size()))
               .arg(QString::fromStdString(model.types().path(offer_->definition)));
    sync_definition_->hide();
  }
  sync_text_->setText(text);
  sync_bar_->show();
}

QString ClassRecovery::sync_offer() const { return sync_bar_->isVisible() ? sync_text_->text() : QString(); }

void ClassRecovery::dismiss_sync() {
  offer_.reset();
  sync_bar_->hide();
}

QString ClassRecovery::sync(bool overrides) {
  if (!offer_) return {};
  const Offer offer = std::move(*offer_);
  dismiss_sync();
  const std::shared_ptr<ProgramDocument> doc = offer.document.lock();
  if (doc == nullptr) return {};
  syncing_ = true;
  auto done = doc->edit(tr("Update Class Signatures"), [&](edit::Editor& e) -> Result<void> {
    if (offer.slots) return analysis::sync_slots(e, doc->listing(), *offer.slots, overrides);
    return analysis::apply_definition(e, doc->listing(), offer.definition, offer.functions);
  });
  syncing_ = false;
  return done ? QString() : QString::fromStdString(done.error().message);
}

void ClassRecovery::show(const ProgramDocument* document) {
  const auto it = reviews_.find(document);
  if (it == reviews_.end() || document == nullptr) {
    panel_.show_review(std::nullopt);
    return;
  }
  const std::shared_ptr<ProgramDocument> doc = current();
  if (doc == nullptr || doc.get() != document) return;
  ClassesPanel::Review review;
  review.result = it->second.result;
  review.changes = class_changes(doc->listing(), it->second.result, doc->last_changes());
  panel_.show_review(std::move(review));
}

QString ClassRecovery::recover(std::int64_t ns, bool ask) {
  const std::shared_ptr<ProgramDocument> doc = current();
  if (doc == nullptr || !doc->loaded()) return tr("Open a program to recover its classes.");
  if (reviews_.contains(doc.get())) return tr("A recovery is waiting for review: Apply or Discard it first.");
  analysis::ClassRecoveryOptions options;
  options.fixup = store_.get(analysis::keys::classes_fixup);
  options.data_members = store_.get(analysis::keys::classes_members);
  options.commit_signatures = store_.get(analysis::keys::classes_signatures);
  options.thiscalls = store_.get(analysis::keys::classes_thiscalls);
  options.bookmarks = store_.get(analysis::keys::classes_bookmarks);
  options.short_template_names = store_.get(analysis::keys::classes_short_templates);
  options.virtual_inheritance = store_.get(analysis::keys::classes_virtual_inheritance);
  options.library_bases = store_.get(analysis::keys::classes_library_bases);
  if (ns != 0) {
    options.scope = analysis::ClassScope::Hierarchy;
    options.hierarchy_of = ns;
  }
  bool review = store_.get(analysis::keys::classes_review);
  if (ask) {
    FormDialog dialog(&window_, QStringLiteral("recover_classes"), QSize(640, 0));
    dialog.setObjectName(QStringLiteral("RecoverClasses"));
    dialog.set_title(tr("Recover the classes of %1").arg(doc->name()));
    dialog.set_icon("boxes");
    QVBoxLayout* layout = dialog.body();
    QString scope = tr("Every class the RTTI names that isn't recovered yet.");
    if (ns != 0) {
      const program::SymbolTable& table = doc->listing().symbols();
      const program::Symbol* s = table.find(ns);
      scope = tr("The hierarchy of %1: its ancestors, descendants and their relatives.").arg(s != nullptr ? QString::fromStdString(table.path(*s)) : QString());
    }
    dialog.set_state(scope);
    const auto box = [&](const QString& text, const QString& about, bool on) {
      auto* b = new Switch(&dialog);
      b->setChecked(on);
      layout->addWidget(option_row(text, about, b, &dialog));
      return b;
    };
    layout->addWidget(form_heading(tr("Functions"), &dialog));
    Switch* fixup = box(tr("Make functions from vftable references"), tr("Where code outside any function refers to a vftable, and analyze them"), options.fixup);
    Switch* signatures = box(tr("Commit constructors' and destructors' signatures"), tr("As the decompiler has them"), options.commit_signatures);
    Switch* thiscalls = box(tr("Virtual functions as __thiscall"), {}, options.thiscalls);
    Switch* bookmarks = box(tr("Bookmark the functions found"), {}, options.bookmarks);
    layout->addWidget(form_heading(tr("Structures"), &dialog));
    Switch* members = box(tr("Members the decompiler shows"), tr("In the classes' structures"), options.data_members);
    Switch* templates = box(tr("Shorten template names"), tr("In the names of structure fields"), options.short_template_names);
    Switch* virtual_inheritance = box(tr("Lay out virtual inheritance"), tr("As g++, clang and MinGW do"), options.virtual_inheritance);
    Switch* library_bases = box(tr("Keep classes whose base is a library's"), tr("With a stand-in for the base"), options.library_bases);
    layout->addWidget(form_heading(tr("Before it's applied"), &dialog));
    Switch* reviewed = box(tr("Review what's found"), tr("In the Classes panel, before any of it is kept"), review);
    dialog.set_accept(tr("Recover"));
    if (dialog.exec() != QDialog::Accepted) return {};
    options.fixup = fixup->isChecked();
    options.data_members = members->isChecked();
    options.commit_signatures = signatures->isChecked();
    options.thiscalls = thiscalls->isChecked();
    options.bookmarks = bookmarks->isChecked();
    options.short_template_names = templates->isChecked();
    options.virtual_inheritance = virtual_inheritance->isChecked();
    options.library_bases = library_bases->isChecked();
    review = reviewed->isChecked();
    // The choices are kept for next time.
    (void)store_.set(analysis::keys::classes_fixup.name, options.fixup, settings::Scope::User);
    (void)store_.set(analysis::keys::classes_members.name, options.data_members, settings::Scope::User);
    (void)store_.set(analysis::keys::classes_signatures.name, options.commit_signatures, settings::Scope::User);
    (void)store_.set(analysis::keys::classes_thiscalls.name, options.thiscalls, settings::Scope::User);
    (void)store_.set(analysis::keys::classes_bookmarks.name, options.bookmarks, settings::Scope::User);
    (void)store_.set(analysis::keys::classes_short_templates.name, options.short_template_names, settings::Scope::User);
    (void)store_.set(analysis::keys::classes_virtual_inheritance.name, options.virtual_inheritance, settings::Scope::User);
    (void)store_.set(analysis::keys::classes_library_bases.name, options.library_bases, settings::Scope::User);
    (void)store_.set(analysis::keys::classes_review.name, review, settings::Scope::User);
  }
  return run(doc, options, review);
}

QString ClassRecovery::run(const std::shared_ptr<ProgramDocument>& document, const analysis::ClassRecoveryOptions& options, std::optional<bool> review) {
  if (document->analyzing()) return tr("Unable to recover classes while analysis is running.");
  auto editor = document->editor();
  if (!editor) return QString::fromStdString(editor.error().message);
  Run r;
  r.options = options;
  r.review = review.value_or(store_.get(analysis::keys::classes_review));
  r.result = std::make_shared<analysis::ClassRecoveryResult>();
  r.commits_before = document->commits();
  r.undo_before = (*editor)->undo_names();
  const std::shared_ptr<analysis::ClassRecoveryResult> out = r.result;
  ProgramDocument* doc = document.get();
  watch(document);
  runs_[doc] = std::move(r);
  auto started = document->start_analysis({}, std::nullopt, std::nullopt, {}, [options, out](analysis::Manager& manager) -> Result<void> {
    // One step of undo, whatever the run writes in its steps.
    manager.editor().group_steps(std::string(kStepName));
    auto recovered = analysis::recover_classes(manager, options);
    manager.editor().group_steps(std::nullopt);
    if (!recovered) return std::unexpected(recovered.error());
    *out = std::move(*recovered);
    return {};
  });
  if (!started) {
    runs_.erase(doc);
    return QString::fromStdString(started.error().message);
  }
  Q_EMIT message(tr("Recovering classes…"));
  return {};
}

void ClassRecovery::finished(const std::shared_ptr<ProgramDocument>& document, const QString& error, bool canceled) {
  const auto it = runs_.find(document.get());
  if (it == runs_.end()) return;  // another run's
  Run r = std::move(it->second);
  runs_.erase(it);
  // The run worked on a program of its own, which goes on the event loop's next turn: what's kept
  // for the review points into the document's.
  analysis::rebase(*r.result, document->program().addresses());
  if (!error.isEmpty()) {
    window_.refuse(refusal_text(tr("recover the classes"), error));
    panel_.refresh();
    return;
  }
  const std::size_t found = r.result->classes.size();
  if (canceled) {
    Q_EMIT message(tr("Recover Classes stopped: what it did stays, one step of undo"));
    panel_.refresh();
    return;
  }
  if (document->commits() == r.commits_before || found == 0) {
    Q_EMIT message(found == 0 ? tr("Recover Classes found no class to recover") : tr("Recover Classes changed nothing"));
    panel_.refresh();
    return;
  }
  if (!r.review) {
    Q_EMIT message(tr("%n class(es) recovered", nullptr, static_cast<int>(found)));
    panel_.refresh();
    return;
  }
  // The run is one step on top of what was there, unless an edit came in between: then
  // it can't be taken back whole, and stays.
  auto editor = document->editor();
  if (!editor) return;
  const std::vector<std::string> now = (*editor)->undo_names();
  const bool whole = !now.empty() && now.front() == kStepName &&
                     std::equal(now.begin() + 1, now.end(), r.undo_before.begin(), r.undo_before.begin() + static_cast<std::ptrdiff_t>(std::min(r.undo_before.size(), now.size() - 1)));
  if (!whole) {
    Q_EMIT message((tr("%n class(es) recovered", nullptr, static_cast<int>(found))) + tr("; an edit made during the run keeps it applied"));
    panel_.refresh();
    return;
  }
  if (auto undone = document->undo(); !undone) {
    window_.refuse(refusal_text(tr("take the recovered classes back"), undone.error()));
    return;
  }
  Review review;
  review.options = r.options;
  review.result = std::move(*r.result);
  review.commits = document->commits();
  reviews_[document.get()] = std::move(review);
  // The panel has it before it's told of, so it can be brought up with it.
  show(document.get());
  Q_EMIT review_waiting(tr("%n class(es) recovered", nullptr, static_cast<int>(found)) + tr(", waiting for review"));
}

QString ClassRecovery::apply() {
  const std::shared_ptr<ProgramDocument> doc = current();
  if (doc == nullptr) return {};
  const auto it = reviews_.find(doc.get());
  if (it == reviews_.end()) return tr("No recovery is waiting for review.");
  Review review = std::move(it->second);
  reviews_.erase(it);
  // Redo takes the run back if nothing has been done since; else it runs again, as it comes.
  if (doc->can_redo() && doc->redo_name() == QString::fromLatin1(kStepName) && doc->commits() == review.commits) {
    if (auto r = doc->redo(); !r) return QString::fromStdString(r.error().message);
    panel_.show_review(std::nullopt);
    Q_EMIT message(tr("%n class(es) recovered", nullptr, static_cast<int>(review.result.classes.size())));
    return {};
  }
  panel_.show_review(std::nullopt);
  return run(doc, review.options, false);
}

QString ClassRecovery::discard() {
  const std::shared_ptr<ProgramDocument> doc = current();
  if (doc == nullptr) return {};
  const auto it = reviews_.find(doc.get());
  if (it == reviews_.end()) return tr("No recovery is waiting for review.");
  const std::uint64_t commits = it->second.commits;
  reviews_.erase(it);
  if (doc->can_redo() && doc->redo_name() == QString::fromLatin1(kStepName) && doc->commits() == commits) doc->discard_redo();
  panel_.show_review(std::nullopt);
  Q_EMIT message(tr("The recovery was discarded"));
  return {};
}

void ClassRecovery::graph(std::int64_t ns) {
  const std::shared_ptr<ProgramDocument> doc = current();
  if (doc == nullptr || !doc->loaded()) return;
  std::vector<analysis::ClassInfo> classes = analysis::stored_classes(doc->listing());
  if (const auto it = reviews_.find(doc.get()); it != reviews_.end()) {
    for (const analysis::ClassInfo& c : it->second.result.classes) {
      if (std::ranges::none_of(classes, [&](const analysis::ClassInfo& x) { return x.ns == c.ns; })) classes.push_back(c);
    }
  }
  if (classes.empty()) {
    window_.refuse(tr("No class is recovered yet: Recover Classes first"));
    return;
  }
  const program::SymbolTable& table = doc->listing().symbols();
  auto g = std::make_shared<graph::AttributedGraph>();
  g->name = "Class Hierarchy";
  g->type = "Class Hierarchy";
  std::map<std::int64_t, graph::Vertex> vertex;
  const auto vertex_of = [&](std::int64_t id) {
    if (const auto it = vertex.find(id); it != vertex.end()) return it->second;
    const program::Symbol* s = table.find(id);
    const graph::Vertex v = g->add_vertex(std::to_string(id), s != nullptr ? table.path(*s) : std::to_string(id));
    g->vertices[v].set("VertexType", "Class");
    vertex[id] = v;
    return v;
  };
  for (const analysis::ClassInfo& c : classes) {
    const graph::Vertex child = vertex_of(c.ns);
    for (std::size_t i = 0; i < c.parents.size(); ++i) {
      const graph::EdgeId e = g->add_edge(vertex_of(c.parents[i]), child);
      g->edges[e].set("EdgeType", i < c.virtual_parents.size() && c.virtual_parents[i] ? "Virtual Inheritance" : "Inheritance");
    }
  }
  std::weak_ptr<ProgramDocument> weak = doc;
  window_.show_graph(g, {}, [this, weak](const QString& id) {
    const std::shared_ptr<ProgramDocument> d = weak.lock();
    if (d == nullptr) return;
    bool ok = false;
    const std::int64_t picked = id.toLongLong(&ok);
    if (!ok) return;
    if (const program::Symbol* s = d->listing().symbols().find(picked)) panel_.select_class(QString::fromStdString(d->listing().symbols().path(*s)));
  });
  (void)ns;
}

}  // namespace geryon::ui
