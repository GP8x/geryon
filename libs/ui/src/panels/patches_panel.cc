#include "patches_panel.hh"

#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QToolButton>
#include <set>

#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/describe.hh"
#include "geryon/changeset/patches.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

using program::Address;

QString hex_text(const std::vector<std::byte>& bytes) {
  QString out;
  for (std::size_t i = 0; i < bytes.size() && i < 64; ++i) {
    if (i > 0) out += QLatin1Char(' ');
    out += QStringLiteral("%1").arg(static_cast<unsigned>(bytes[i]), 2, 16, QLatin1Char('0'));
  }
  if (bytes.size() > 64) out += QStringLiteral(" …");
  return out;
}

QString source_text(const listing::PatchRow& row) {
  if (!row.record) return QObject::tr("unrecorded");
  const std::string& s = row.record->source;
  if (s == "ai") return row.record->reviewed ? QObject::tr("AI · reviewed") : QObject::tr("AI");
  if (s == "script") return QObject::tr("script");
  if (s == "analysis") return QObject::tr("analysis");
  return QObject::tr("user");
}

/// What the bytes are in: code, data, undefined, or several.
QString kind_text(const listing::ListingModel& m, const listing::PatchRow& row) {
  std::set<int> kinds;
  for (std::uint64_t i = 0; i < row.length && i < 4096 && kinds.size() < 3; ++i) {
    const auto unit = m.defined_unit(Address{row.address.space, row.address.offset + i});
    kinds.insert(!unit ? 2 : unit->instruction ? 0 : 1);
  }
  if (kinds.size() > 1) return QObject::tr("mixed");
  switch (kinds.empty() ? 2 : *kinds.begin()) {
    case 0: return QObject::tr("code");
    case 1: return QObject::tr("data");
    default: return QObject::tr("undefined");
  }
}

}  // namespace

PatchesPanel::PatchesPanel(settings::Store& store, TablePanel& panel, QObject* parent) : QObject(parent), store_(store), panel_(panel) {
  unrecorded_ = bar_chip(tr("Unrecorded"), tr("Show bytes that differ from the file with no record to explain them: a loader's, an analyzer's or Ghidra's changes"),
                         store_.get(keys::patches_unrecorded), &panel_);
  connect(unrecorded_, &QAbstractButton::toggled, this, [this](bool on) {
    (void)store_.set(keys::patches_unrecorded.name, settings::Value(on), settings::Scope::User);
    Q_EMIT filter_changed();
  });
  const auto button = [&](const QString& text, std::string_view icon_name, const QString& tip) {
    QToolButton* b = bar_icon(icon_name, text, tip, &panel_);
    panel_.bar()->addWidget(b);
    return b;
  };
  panel_.bar()->addWidget(unrecorded_);
  QToolButton* revert = button(tr("Revert"), "rotate-ccw", tr("put back what was there before the selected patches, one step"));
  connect(revert, &QToolButton::clicked, this, [this] { Q_EMIT message(revert_selected()); });
  QToolButton* note = button(tr("Note"), "notebook-pen", tr("say why the selected patch was made"));
  connect(note, &QToolButton::clicked, this, &PatchesPanel::edit_note);
  QToolButton* out = button(tr("Export"), "file-output", tr("write the patches (the selected ones, else all) as a ChangeSet or an x64dbg .1337 file"));
  connect(out, &QToolButton::clicked, this, &PatchesPanel::export_menu);
  QToolButton* in = button(tr("Apply a Patch File"), "file-input", tr("apply a .1337 file or a ChangeSet, after showing what it changes"));
  connect(in, &QToolButton::clicked, this, &PatchesPanel::import_file);
}

PatchesPanel::~PatchesPanel() = default;

TableRows PatchesPanel::rows(ListingView& view, std::shared_ptr<ProgramDocument> document) {
  view_ = &view;
  document_ = std::move(document);
  listing::ListingModel* m = &view.model();
  listing::PatchQuery q;
  q.unrecorded = store_.get(keys::patches_unrecorded);
  rows_ = std::make_shared<std::vector<listing::PatchRow>>();
  if (auto found = listing::find_patches(*m, q)) {
    *rows_ = std::move(found->rows);
    if (found->more) Q_EMIT message(tr("More than %1 patches: the first are shown").arg(q.max));
  } else {
    notify_refusal(&panel_, QString::fromStdString(found.error().message));
  }
  // What the bytes read as before and now, worked out once.
  struct Shown {
    QString before, after, function, kind;
  };
  auto shown = std::make_shared<std::vector<Shown>>();
  shown->reserve(rows_->size());
  for (const listing::PatchRow& row : *rows_) {
    Shown s;
    if (shown->size() < 2000) {
      s.before = QString::fromStdString(listing::code_text(*m, row.address, row.original));
      s.after = QString::fromStdString(listing::code_text(*m, row.address, row.current));
    }
    if (const program::Function* f = m->function_containing(row.address); f != nullptr && f->symbol != nullptr) s.function = QString::fromStdString(m->symbols().shown_name(*f->symbol));
    s.kind = kind_text(*m, row);
    shown->push_back(std::move(s));
  }
  const auto rows = rows_;
  const auto row = [rows](int r) -> const listing::PatchRow& { return (*rows)[static_cast<std::size_t>(r)]; };
  const auto at = [shown](int r) -> const Shown& { return (*shown)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows_->size());
  t.columns = {
      {"location", tr("Location"), [row](int r) { return QString::fromStdString(program::ghidra_address_string(row(r).address)); },
       [row](int a, int b) { return row(a).address < row(b).address; }, false, true},
      {"file_offset", tr("File Offset"), [row](int r) { return row(r).file_offset ? QStringLiteral("0x") + QString::number(*row(r).file_offset, 16) : QString(); },
       [row](int a, int b) { return row(a).file_offset < row(b).file_offset; }, true, true},
      {"length", tr("Length"), [row](int r) { return QString::number(row(r).length); }, [row](int a, int b) { return row(a).length < row(b).length; }, true},
      {"original", tr("Original"), [row](int r) { return hex_text(row(r).original); }, {}, false, true},
      {"current", tr("Current"), [row](int r) { return hex_text(row(r).current); }, {}, false, true},
      {"before", tr("Before"), [at](int r) { return at(r).before; }, {}, false, true},
      {"after", tr("After"), [at](int r) { return at(r).after; }, {}, false, true},
      {"function", tr("Function"), [at](int r) { return at(r).function; }},
      {"in", tr("In"), [at](int r) { return at(r).kind; }},
      {"source", tr("Source"), [row](int r) {
         QString s = source_text(row(r));
         if (row(r).changed_since) s += QObject::tr(" · changed since");
         return s;
       }},
      {"note", tr("Note"), [row](int r) { return row(r).record ? QString::fromStdString(row(r).record->note) : QString(); }},
      {"time", tr("Time"), [row](int r) { return row(r).record ? QString::fromStdString(row(r).record->time) : QString(); }},
  };
  t.address = [row](int r) { return std::optional<Address>(row(r).address); };
  t.tinted = "source";
  t.tint = [row](int r) -> std::string_view {
    if (!row(r).record || row(r).changed_since) return "ui.warning";
    return "";
  };
  t.stretch = "note";
  return t;
}

std::vector<const listing::PatchRow*> PatchesPanel::selected() const {
  std::vector<const listing::PatchRow*> out;
  const std::vector<Address> chosen = panel_.selected_addresses();
  for (const Address& a : chosen) {
    for (const listing::PatchRow& row : *rows_) {
      if (row.address == a) out.push_back(&row);
    }
  }
  return out;
}

QString PatchesPanel::revert_selected() {
  if (document_ == nullptr) return tr("No program is open");
  const std::vector<const listing::PatchRow*> chosen = selected();
  if (chosen.empty()) return tr("Select the patches to revert");
  changeset::ChangeSet cs;
  cs.label = chosen.size() == 1 ? tr("Revert Patch at %1").arg(QString::fromStdString(program::ghidra_address_string(chosen.front()->address))).toStdString()
                                : tr("Revert %n Patch(es)", nullptr, static_cast<int>(chosen.size())).toStdString();
  for (const listing::PatchRow* row : chosen) {
    if (row->original.size() != row->length) return tr("Nothing is known to put back at %1").arg(QString::fromStdString(program::ghidra_address_string(row->address)));
    changeset::Value::Bytes bytes;
    for (const std::byte b : row->original) bytes.push_back(static_cast<std::uint8_t>(b));
    changeset::Item item;
    item.op = "patch";
    item.fields.emplace_back("address", changeset::Value::text(row->address.str()));
    item.fields.emplace_back("hex", changeset::Value::bytes(std::move(bytes)));
    // A recorded patch written back drops its record; a change no record explains makes none.
    item.fields.emplace_back("record", changeset::Value::boolean(row->record.has_value()));
    cs.items.push_back(std::move(item));
  }
  if (auto done = document_->apply_changeset(cs); !done) return QString::fromStdString(done.error().message);
  if (auto analyzed = document_->analyze_changes(document_->last_changes()); !analyzed) return QString::fromStdString(analyzed.error().message);
  return tr("%n patch(es) reverted", nullptr, static_cast<int>(chosen.size()));
}

QString PatchesPanel::set_note(const QString& note) {
  const QString why = write_note(note);
  return why.isEmpty() ? tr("Note kept") : why;
}

QString PatchesPanel::write_note(const QString& note) {
  if (document_ == nullptr) return tr("No program is open");
  const std::vector<const listing::PatchRow*> chosen = selected();
  if (chosen.size() != 1) return tr("Select one patch");
  if (!chosen.front()->record) return tr("No record explains this change: patch it again to record it");
  program::ProvenanceRecord record = *chosen.front()->record;
  record.note = note.trimmed().toStdString();
  changeset::ChangeSet cs;
  cs.label = tr("Patch Note").toStdString();
  changeset::Item item;
  item.op = "provenance_set";
  item.fields.emplace_back("address", changeset::Value::text(chosen.front()->address.str()));
  item.fields.emplace_back("about", changeset::Value::text(std::string(program::kAboutPatch)));
  item.fields.emplace_back("record", changeset::Value::text(record.to_json()));
  cs.items.push_back(std::move(item));
  if (auto done = document_->apply_changeset(cs); !done) return QString::fromStdString(done.error().message);
  return {};
}

void PatchesPanel::edit_note() {
  const std::vector<const listing::PatchRow*> chosen = selected();
  if (chosen.size() != 1 || !chosen.front()->record) {
    Q_EMIT message(chosen.size() != 1 ? tr("Select one patch") : tr("No record explains this change: patch it again to record it"));
    return;
  }
  Prompt p;
  p.title = tr("Why was the patch at %1 made?").arg(QString::fromStdString(program::ghidra_address_string(chosen.front()->address)));
  p.value = QString::fromStdString(chosen.front()->record->note);
  p.accept = tr("Set note");
  p.allow_empty = true;
  const std::optional<QString> text = prompt(&panel_, p);
  if (!text) return;
  // The note shows in its row: only a refusal is said.
  if (const QString why = write_note(*text); !why.isEmpty()) notify_refusal(&panel_, why);
}

QString PatchesPanel::export_to(const QString& path, bool x64dbg, bool selected_only) {
  if (view_ == nullptr) return tr("No program is open");
  std::vector<listing::PatchRow> rows;
  if (selected_only) {
    for (const listing::PatchRow* r : selected()) rows.push_back(*r);
  } else {
    rows = *rows_;
  }
  if (rows.empty()) return tr("There are no patches to export");
  const program::Program& p = view_->model().program();
  std::string text;
  std::vector<std::string> left_out;
  if (x64dbg) {
    text = changeset::patches_1337(p, rows, store_.get(keys::patches_1337_offsets) != "file", &left_out);
  } else {
    changeset::ChangeSet cs = changeset::patches_changeset(rows, "Patches of " + p.name());
    cs.origin = "Geryon Patches panel";
    text = changeset::to_json(cs, true) + "\n";
  }
  QFile f(path);
  if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return tr("Couldn't write %1").arg(path);
  f.write(text.data(), static_cast<qint64>(text.size()));
  if (!left_out.empty()) return tr("Exported; %n byte(s) with no number in the file left out", nullptr, static_cast<int>(left_out.size()));
  return tr("%n patch(es) exported to %1", nullptr, static_cast<int>(rows.size())).arg(QFileInfo(path).fileName());
}

void PatchesPanel::export_menu() {
  ItemMenu menu;
  QAction* as_changeset = menu.addAction(tr("As a ChangeSet…"));
  QAction* as_1337 = menu.addAction(tr("As an x64dbg .1337 File…"));
  QAction* chosen = menu.exec(QCursor::pos());
  if (chosen == nullptr) return;
  const bool x64dbg = chosen == as_1337;
  (void)as_changeset;
  const QString path = QFileDialog::getSaveFileName(&panel_, tr("Export Patches"), QString(),
                                                    x64dbg ? tr("x64dbg Patches (*.1337)") : tr("ChangeSets (*.json)"));
  if (path.isEmpty()) return;
  Q_EMIT message(export_to(path, x64dbg, !selected().empty()));
}

QString PatchesPanel::apply_file(const QString& path, const std::function<bool(const QString&)>& confirm) {
  return apply_counted(path, [&confirm](const QString& summary, std::size_t) { return confirm(summary); });
}

QString PatchesPanel::apply_counted(const QString& path, const std::function<bool(const QString& summary, std::size_t count)>& confirm) {
  if (document_ == nullptr || view_ == nullptr) return tr("No program is open");
  QFile f(path);
  if (!f.open(QIODevice::ReadOnly)) return tr("Couldn't read %1").arg(path);
  const QByteArray raw = f.readAll();
  const std::string text(raw.constData(), static_cast<std::size_t>(raw.size()));
  const listing::ListingModel& m = view_->model();
  const std::string name = QFileInfo(path).fileName().toStdString();
  Result<changeset::ChangeSet> made = changeset::looks_like_1337(text)
                                          ? changeset::changeset_from_1337(m.program(), text, store_.get(keys::patches_1337_offsets) != "file", false, "from " + name,
                                                                           "Patches from " + name)
                                          : changeset::from_json(text);
  if (!made) return QString::fromStdString(made.error().message);
  if (made->items.empty()) return tr("The file has no changes");
  QStringList lines;
  for (std::size_t i = 0; i < made->items.size() && i < 40; ++i) lines << QString::fromStdString(changeset::describe(made->items[i], &m.program(), &m));
  if (made->items.size() > 40) lines << tr("… and %n more", nullptr, static_cast<int>(made->items.size() - 40));
  if (!confirm(lines.join(QLatin1Char('\n')), made->items.size())) return tr("Nothing applied");
  if (made->label.empty()) made->label = "Patches from " + name;
  if (auto done = document_->apply_changeset(*made); !done) return QString::fromStdString(done.error().message);
  if (auto analyzed = document_->analyze_changes(document_->last_changes()); !analyzed) return QString::fromStdString(analyzed.error().message);
  return tr("%n change(s) applied from %1", nullptr, static_cast<int>(made->items.size())).arg(QString::fromStdString(name));
}

void PatchesPanel::import_file() {
  const QString path = QFileDialog::getOpenFileName(&panel_, tr("Apply a Patch File"), QString(), tr("Patch Files (*.1337 *.json *.jsonl);;All Files (*)"));
  if (path.isEmpty()) return;
  Q_EMIT message(apply_counted(path, [this, &path](const QString& summary, std::size_t count) {
    const QString file = QFileInfo(path).fileName();
    const QString n = QString::number(count);
    Ask a;
    a.title = count == 1 ? tr("Apply 1 change from %1?").arg(file) : tr("Apply %1 changes from %2?").arg(n, file);
    a.body = count == 1 ? tr("It lands as one step: Undo takes it back.") : tr("They land as one step: Undo takes them all back.");
    a.accept = tr("Apply %n change(s)", nullptr, static_cast<int>(count));
    // The first changes under the body, every one listed under Details.
    auto* first = new QLabel(summary.section(QLatin1Char('\n'), 0, 5));
    first->setTextFormat(Qt::PlainText);
    first->setWordWrap(true);
    first->setTextInteractionFlags(Qt::TextSelectableByMouse);
    a.content = first;
    a.details = summary;
    a.width = AskWidth::Medium;
    return ask(&panel_, a).accepted();
  }));
}

}  // namespace geryon::ui
