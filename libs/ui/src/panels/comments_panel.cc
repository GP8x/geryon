#include "comments_panel.hh"

#include <QDateTime>
#include <QHBoxLayout>
#include <QLabel>
#include <QItemSelectionModel>
#include <QMenu>
#include <QSignalBlocker>
#include <QToolButton>
#include <QTreeView>
#include <QVBoxLayout>
#include <algorithm>
#include <map>

#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

using program::Address;

QString qs(const std::string& s) { return QString::fromStdString(s); }

constexpr std::string_view kKinds[] = {"eol", "pre", "post", "plate", "repeatable", "parameter", "variable"};
constexpr std::string_view kChipKinds[] = {"eol", "pre", "post", "plate"};  ///< with a chip of their own

// The kind as a word inside a sentence.
QString kind_word(std::string_view kind) {
  if (kind == "eol") return QObject::tr("EOL");
  if (kind == "pre") return QObject::tr("pre");
  if (kind == "post") return QObject::tr("post");
  if (kind == "plate") return QObject::tr("plate");
  if (kind == "repeatable") return QObject::tr("repeatable");
  if (kind == "parameter") return QObject::tr("parameter");
  return QObject::tr("variable");
}

QString kind_title(std::string_view kind) {
  if (kind == "eol") return QObject::tr("EOL");
  if (kind == "pre") return QObject::tr("Pre");
  if (kind == "post") return QObject::tr("Post");
  if (kind == "plate") return QObject::tr("Plate");
  if (kind == "repeatable") return QObject::tr("Repeatable");
  if (kind == "parameter") return QObject::tr("Parameter");
  return QObject::tr("Variable");
}

// CommentType's ordinal for the listing's kinds.
int listing_kind(std::string_view kind) {
  for (int i = 0; i < 5; ++i) {
    if (kKinds[i] == kind) return i;
  }
  return -1;
}

}  // namespace

CommentsPanel::CommentsPanel(settings::Store& store, TablePanel& panel, QObject* parent)
    : QObject(parent), store_(store), panel_(panel), rows_(std::make_shared<std::vector<Row>>()) {
  // Each kind shown or hidden, kept in panels.comments.kinds: the listing's own a chip each, the
  // others in one chip's menu.
  auto* others = new ItemMenu(&panel_);
  for (const std::string_view kind : kKinds) {
    const QString id = QString::fromUtf8(kind.data(), static_cast<qsizetype>(kind.size()));
    if (std::ranges::find(kChipKinds, kind) != std::end(kChipKinds)) {
      ChipButton* chip = bar_chip(kind_title(kind), tr("Show or hide the %1 comments").arg(kind_word(kind)), false, &panel_);
      chip->setProperty("kind", id);
      connect(chip, &QAbstractButton::toggled, this, [this, name = std::string(kind)](bool on) { show_kind(name, on); });
      panel_.bar()->addWidget(chip);
      chips_.push_back(chip);
    } else {
      QAction* entry = others->addAction(kind_title(kind));
      entry->setCheckable(true);
      entry->setData(id);
      connect(entry, &QAction::toggled, this, [this, name = std::string(kind)](bool on) { show_kind(name, on); });
    }
  }
  more_kinds_ = bar_chip(tr("More kinds"), tr("The other kinds: repeatable comments, and those of parameters and variables"), false, &panel_);
  more_kinds_->set_menu(others);
  others_ = others;
  panel_.bar()->addWidget(more_kinds_);
  show_kinds();
  const auto button = [&](const QString& text, std::string_view icon_name, const QString& tip) {
    QToolButton* b = bar_icon(icon_name, text, tip, &panel_);
    panel_.bar()->addWidget(b);
    return b;
  };
  QToolButton* edit = button(tr("Edit Comment"), "pencil", tr("change the selected comment, one step"));
  connect(edit, &QToolButton::clicked, this, [this] {
    const Row* r = selected();
    if (r == nullptr) return;
    Prompt p;
    if (listing_kind(r->kind) >= 0) {
      p.title = tr("Edit the %1 comment at %2?").arg(kind_word(r->kind), qs(program::ghidra_address_string(r->address)));
    } else {
      QString function = qs(program::ghidra_address_string(r->address));
      if (document_ != nullptr && document_->loaded()) {
        const listing::ListingModel& m = document_->listing();
        if (const program::Function* f = m.function_containing(r->address); f != nullptr && f->symbol != nullptr) function = qs(m.symbols().shown_path(*f->symbol));
      }
      p.title = tr("Edit the comment on the %1 %2 in %3?").arg(kind_word(r->kind), qs(r->variable), function);
    }
    p.value = qs(r->text);
    p.accept = tr("Set comment");
    p.hint = tr("Left empty, the comment is deleted.");
    p.multiline = true;
    p.allow_empty = true;
    // Emptied, it deletes the comment (undo brings it back), and the button says so.
    p.live = [had = !p.value.trimmed().isEmpty()](const QString& typed) {
      PromptLive live;
      if (had && typed.trimmed().isEmpty()) live.accept = tr("Delete comment");
      return live;
    };
    const std::optional<QString> text = prompt(&panel_, p);
    if (text) {
      if (const QString why = edit_selected(*text); !why.isEmpty()) Q_EMIT message(why);
    }
  });
  QToolButton* history = button(tr("Show History"), "clock", tr("every version of the selected comment, who wrote it and when"));
  // Variables' and parameters' comments keep no history: off for them, as for no selection.
  const auto history_on = [this, history] {
    const Row* r = selected();
    history->setEnabled(r != nullptr && listing_kind(r->kind) >= 0);
  };
  history_on();
  connect(panel_.view()->selectionModel(), &QItemSelectionModel::selectionChanged, this, history_on);
  connect(panel_.view(), &QAbstractItemView::clicked, this, history_on);
  connect(history, &QToolButton::clicked, this, [this, history] {
    const Row* r = selected();
    if (r == nullptr || document_ == nullptr || listing_kind(r->kind) < 0) return;
    const Result<QStringList> versions = versions_of(*r);
    if (!versions) return notify_error(&panel_, tr("Couldn't read the comment's history"), qs(versions.error().message));
    if (versions->isEmpty()) return notify_refusal(&panel_, tr("This comment has no history"));
    // Nothing to decide: the versions in a popover under the button, newest first.
    auto* shown = new Popover(history);
    shown->setObjectName(QStringLiteral("CommentHistory"));
    auto* inside = new QWidget(shown);
    auto* rows = new QVBoxLayout(inside);
    rows->setContentsMargins(space(Space::M), space(Space::M), space(Space::L), space(Space::M));
    rows->setSpacing(space(Space::S));
    auto* heading = new QLabel(tr("History of the %1 comment at %2").arg(kind_word(r->kind), qs(program::ghidra_address_string(r->address))), inside);
    set_text_role(heading, TextRole::Strong);
    rows->addWidget(heading);
    for (const QString& version : *versions) {
      auto* line = new QLabel(version, inside);
      line->setTextFormat(Qt::PlainText);
      line->setWordWrap(true);
      line->setTextInteractionFlags(Qt::TextSelectableByMouse);
      line->setMaximumWidth(480);  // lint:allow(raw-size): a readable line
      rows->addWidget(line);
    }
    shown->body()->addWidget(inside);
    shown->open_at(history);
  });
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::find(changed, std::string(keys::comments_kinds.name)) == changed.end()) return;
    QMetaObject::invokeMethod(this, [this] {
      show_kinds();
      Q_EMIT kinds_changed();
    }, Qt::QueuedConnection);
  });
}

CommentsPanel::~CommentsPanel() = default;

std::vector<std::string> CommentsPanel::kinds_shown() const {
  const settings::StringList shown = store_.get(keys::comments_kinds);
  std::vector<std::string> out;
  for (const std::string_view kind : kKinds) {
    if (std::ranges::find(shown, kind) != shown.end()) out.emplace_back(kind);
  }
  return out;
}

void CommentsPanel::show_kind(const std::string& kind, bool on) {
  const std::vector<std::string> before = kinds_shown();
  settings::StringList kinds;
  for (const std::string_view k : kKinds) {
    if (k == kind ? on : std::ranges::find(before, k) != before.end()) kinds.emplace_back(k);
  }
  if (kinds == before) return;
  if (store_.set(keys::comments_kinds.name, kinds, settings::Scope::User)) {
    (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
  }
}

void CommentsPanel::show_kinds() {
  const std::vector<std::string> shown = kinds_shown();
  const auto on = [&shown](const QString& kind) { return std::ranges::find(shown, kind.toStdString()) != shown.end(); };
  for (ChipButton* chip : chips_) {
    const QSignalBlocker quiet(chip);
    chip->setChecked(on(chip->property("kind").toString()));
  }
  bool any = false;
  for (QAction* entry : others_->actions()) {
    const QSignalBlocker quiet(entry);
    entry->setChecked(on(entry->data().toString()));
    any = any || entry->isChecked();
  }
  more_kinds_->setProperty("on", any);
  more_kinds_->update();
}

TableRows CommentsPanel::rows(ListingView& view, std::shared_ptr<ProgramDocument> document) {
  document_ = std::move(document);
  listing::ListingModel* m = &view.model();
  const program::Program& p = m->program();
  const std::vector<std::string> kinds = kinds_shown();
  const auto wanted = [&](std::string_view k) { return std::ranges::find(kinds, std::string(k)) != kinds.end(); };
  rows_ = std::make_shared<std::vector<Row>>();
  if (auto all = p.comments()) {
    for (const program::Comment& c : *all) {
      const std::string kind = c.kind >= 0 && c.kind < 5 ? std::string(kKinds[c.kind]) : std::string();
      if (kind.empty() || !wanted(kind)) continue;
      rows_->push_back({c.address, kind, c.text, {}, 0});
    }
  }
  // The parameters' and variables' comments (Ghidra's window has none), at their function.
  const program::SymbolTable& st = m->symbols();
  if (wanted("parameter") || wanted("variable")) {
    for (const program::Function& f : m->functions().all()) {
      if (f.external) continue;
      for (const auto* list : {&f.params, &f.locals}) {
        const bool params = list == &f.params;
        if (!wanted(params ? "parameter" : "variable")) continue;
        for (const program::Variable& v : *list) {
          const program::Symbol* s = v.symbol != 0 ? st.find(v.symbol) : nullptr;
          if (s == nullptr || !s->comment || s->comment->empty()) continue;
          rows_->push_back({f.entry, params ? "parameter" : "variable", *s->comment, v.name, v.symbol});
        }
      }
    }
  }
  std::ranges::stable_sort(*rows_, {}, &Row::address);
  // The newest history entry of each, for the author and date.
  struct Newest {
    std::string user;
    std::int64_t date = 0;
  };
  auto newest = std::make_shared<std::map<std::pair<Address, int>, Newest>>();
  if (auto h = p.comment_history()) {
    for (const program::CommentHistoryEntry& e : *h) {
      if (e.absent) continue;
      auto [it, fresh] = newest->try_emplace({e.address, e.kind}, Newest{e.user, e.date});
      if (!fresh && e.date > it->second.date) it->second = {e.user, e.date};
    }
  }
  const program::ProvenanceRecords* records = &m->provenance_records();
  const auto rows = rows_;
  const auto row = [rows](int r) -> const Row& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows_->size());
  t.columns = {
      {"location", tr("Location"), [row](int r) { return qs(program::ghidra_address_string(row(r).address)); },
       [row](int a, int b) { return row(a).address < row(b).address; }, false, true},
      {"kind", tr("Kind"), [row](int r) {
         const Row& x = row(r);
         return x.variable.empty() ? kind_title(x.kind) : kind_title(x.kind) + QStringLiteral(" ") + qs(x.variable);
       }},
      {"comment", tr("Comment"), [row](int r) {
         const std::string& text = row(r).text;
         const std::size_t nl = text.find('\n');
         return nl == std::string::npos ? qs(text) : qs(text.substr(0, nl)) + QStringLiteral(" …");
       }},
      {"function", tr("Function"), [m, row](int r) {
         const program::Function* f = m->function_containing(row(r).address);
         return f == nullptr || f->symbol == nullptr ? QString() : qs(m->symbols().shown_path(*f->symbol));
       }},
      // Who made it: the AI's as its review left it, or edited since.
      {"made_by", tr("Made By"), [records, row](int r) {
         const Row& x = row(r);
         if (listing_kind(x.kind) < 0) return QString();
         const program::ProvenanceRecord* rec = records->find(x.address, program::about_comment(x.kind));
         if (rec == nullptr || !rec->ai) return QString();
         if (!rec->hash.empty() && rec->hash != program::content_hash(x.text)) return tr("AI, edited since");
         return rec->reviewed ? tr("AI, reviewed") : tr("AI");
       }},
      // Where the listing doesn't show it: inside a code unit, not at its start.
      {"shown", tr("Shown"), [m, row](int r) {
         const Row& x = row(r);
         if (listing_kind(x.kind) < 0) return QString();
         const std::optional<Address> unit = m->containing(x.address);
         if (!unit) return tr("outside memory");
         return *unit == x.address ? QString() : tr("not shown: inside %1").arg(qs(program::ghidra_address_string(*unit)));
       }},
      {"author", tr("Author"), [newest, row](int r) {
         const Row& x = row(r);
         const auto it = newest->find({x.address, listing_kind(x.kind)});
         return it == newest->end() ? QString() : qs(it->second.user);
       }},
      {"date", tr("Date"), [newest, row](int r) {
         const Row& x = row(r);
         const auto it = newest->find({x.address, listing_kind(x.kind)});
         return it == newest->end() ? QString() : date_text(QDateTime::fromMSecsSinceEpoch(it->second.date));
       }},
  };
  t.columns.back().sort_number = [newest, row](int r) -> std::int64_t {
    const auto it = newest->find({row(r).address, listing_kind(row(r).kind)});
    return it == newest->end() ? 0 : it->second.date;
  };
  t.address = [row, m](int r) -> std::optional<Address> {
    const Address a = row(r).address;
    if (m->program().block_at(a) == nullptr) return std::nullopt;
    return a;
  };
  t.stretch = "comment";
  return t;
}

const CommentsPanel::Row* CommentsPanel::selected() const {
  const std::vector<int> chosen = panel_.selected_rows();
  if (chosen.empty() || chosen.front() < 0 || static_cast<std::size_t>(chosen.front()) >= rows_->size()) return nullptr;
  return &(*rows_)[static_cast<std::size_t>(chosen.front())];
}

QString CommentsPanel::edit_selected(const QString& text) {
  const Row* r = selected();
  if (r == nullptr) return tr("Select a comment first");
  if (document_ == nullptr) return tr("No program is open");
  changeset::ChangeSet cs;
  cs.label = "Edit Comment";
  if (listing_kind(r->kind) >= 0) {
    std::string kind = r->kind;
    std::ranges::transform(kind, kind.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    changeset::Item item;
    item.op = "comment";
    item.fields = {{"address", changeset::Value::text(r->address.str())}, {"kind", changeset::Value::text(kind)},
                   {"text", text.isEmpty() ? changeset::Value() : changeset::Value::text(text.toStdString())}};
    cs.items.push_back(std::move(item));
  } else {
    changeset::Item item;
    item.op = "variable_comment";
    item.fields = {{"entry", changeset::Value::text(r->address.str())}, {"name", changeset::Value::text(r->variable)},
                   {"comment", changeset::Value::text(text.toStdString())}};
    cs.items.push_back(std::move(item));
  }
  if (auto done = document_->apply_changeset(cs); !done) return QString::fromStdString(done.error().message);
  return {};
}

Result<QStringList> CommentsPanel::versions_of(const Row& r) const {
  auto h = document_->program().comment_history();
  if (!h) return std::unexpected(h.error());
  std::vector<const program::CommentHistoryEntry*> mine;
  for (const program::CommentHistoryEntry& e : *h) {
    if (e.address == r.address && e.kind == listing_kind(r.kind) && !e.absent) mine.push_back(&e);
  }
  std::ranges::sort(mine, std::greater{}, &program::CommentHistoryEntry::date);
  QStringList out;
  for (const program::CommentHistoryEntry* e : mine) {
    out << QStringLiteral("%1  %2\n%3").arg(date_text(QDateTime::fromMSecsSinceEpoch(e->date)), qs(e->user), qs(e->text));
  }
  return out;
}

QString CommentsPanel::history_selected() const {
  const Row* r = selected();
  if (r == nullptr || document_ == nullptr || listing_kind(r->kind) < 0) return {};
  const Result<QStringList> versions = versions_of(*r);
  if (!versions) return QString::fromStdString(versions.error().message);
  return versions->isEmpty() ? tr("No history kept for this comment") : versions->join(QStringLiteral("\n\n"));
}

}  // namespace geryon::ui
