#include "registers_panel.hh"

#include <QHBoxLayout>
#include <QToolButton>
#include <algorithm>
#include <set>

#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

}  // namespace

RegistersPanel::RegistersPanel(settings::Store& store, TablePanel& panel, EditCommands& edits, QObject* parent)
    : QObject(parent), store_(store), panel_(panel), edits_(edits), rows_(std::make_shared<std::vector<Row>>()) {
  picker_ = new ChoiceChip(tr("One register's values, or all of them"), &panel_);
  picker_->add(tr("All registers"));
  picker_->set_plain(0);
  connect(picker_, &ChoiceChip::picked, this, [this] { Q_EMIT wanted(); });
  panel_.bar()->addWidget(picker_);
  cursor_ = bar_chip(tr("At the cursor"), tr("Every register's value at the listing's cursor, defaults too"), false, &panel_);
  connect(cursor_, &QAbstractButton::toggled, this, [this](bool on) {
    at_cursor_ = on;
    Q_EMIT wanted();
  });
  panel_.bar()->addWidget(cursor_);
  const auto button = [&](const QString& text, std::string_view icon_name, const QString& tip) {
    QToolButton* b = bar_icon(icon_name, text, tip, &panel_);
    panel_.bar()->addWidget(b);
    return b;
  };
  connect(button(tr("Edit Value"), "pencil", tr("give the selected range another value")), &QToolButton::clicked, this, [this] {
    const Row* r = selected();
    if (r == nullptr) return;
    Prompt p;
    p.title = tr("Set %1's value over %2–%3?").arg(qs(r->reg), qs(program::ghidra_address_string(r->first)), qs(program::ghidra_address_string(r->last)));
    p.value = QStringLiteral("0x") + qs(r->value);
    p.hint = tr("Hex with 0x, or decimal.");
    p.accept = tr("Set value");
    p.check = [](const QString& v) {
      bool number = false;
      (void)v.trimmed().toULongLong(&number, 0);
      return number ? QString() : tr("%1 isn't a number").arg(v.trimmed());
    };
    const std::optional<QString> text = prompt(&panel_, p);
    if (!text) return;
    bool number = false;
    const std::uint64_t v = text->trimmed().toULongLong(&number, 0);
    if (!number) return;
    Q_EMIT message(set_selected(v));
  });
  connect(button(tr("Clear"), "eraser", tr("clear the selected range's value")), &QToolButton::clicked, this, [this] { Q_EMIT message(set_selected(std::nullopt)); });
  connect(button(tr("Select Range"), "between-horizontal-start", tr("select the selected row's range in the listing")), &QToolButton::clicked, this, [this] {
    if (const Row* r = selected()) Q_EMIT selection_wanted(r->first, r->last);
  });
  connect(button(tr("Show as Layer"), "layers", tr("draw the picked register's ranges over the views, or stop")), &QToolButton::clicked, this, [this] {
    if (view_ == nullptr || view_->overlays() == nullptr || picker_->current() <= 0) return Q_EMIT message(tr("Pick a register first"));
    const std::string reg = picker_->current_text().toStdString();
    const std::string id = "register:" + reg;
    if (view_->overlays()->remove_script_layer(id)) return;
    ProgramOverlays::ScriptLayer layer;
    layer.id = id;
    layer.name = "Register: " + reg;
    layer.on = true;
    program::AddressSet set;
    for (const Row& r : *rows_) {
      if (r.reg == reg && r.stored) set.add(r.first, r.last);
    }
    layer.addresses = std::move(set);
    if (auto done = view_->overlays()->put_script_layer(layer); !done) Q_EMIT message(QString::fromStdString(done.error().message));
  });
}

RegistersPanel::~RegistersPanel() = default;

void RegistersPanel::set_at_cursor(bool on) { cursor_->setChecked(on); }

TableRows RegistersPanel::rows(ListingView& view, std::shared_ptr<ProgramDocument> document) {
  view_ = &view;
  document_ = std::move(document);
  const listing::ListingModel& m = view.model();
  const program::RegisterModel& regs = m.program().registers();
  const program::ProgramContext& context = m.register_context();
  rows_ = std::make_shared<std::vector<Row>>();
  const QString picked = picker_->current() > 0 ? picker_->current_text() : QString();
  std::set<std::string> names;
  for (const program::Register* r : context.with_values()) names.insert(r->name);
  if (at_cursor_) {
    // Each register with a value at the cursor, the stored ones first.
    const program::Address at = view.cursor_address();
    for (const program::Register* r : context.with_values()) {
      if (!picked.isEmpty() && picked.toStdString() != r->name) continue;
      const auto stored = context.stored(*r, at);
      const auto value = context.value(*r, at);
      if (!value || !value->has_any_value()) continue;
      const auto [first, last] = context.range_containing(*r, at);
      rows_->push_back({r->name, first, last, value->unsigned_hex(), stored && stored->has_any_value()});
    }
  } else {
    for (const program::Register* r : context.with_values()) {
      // A context register by its fields (TMode, ISA_MODE …), each with its own value.
      std::vector<const program::Register*> shown_as;
      if (r->context && regs.is_base(*r)) {
        for (const program::Register& field : regs.all()) {
          if (&field != r && field.context && &regs.base(field) == r && field.bit_length < r->bit_length) shown_as.push_back(&field);
        }
      }
      if (shown_as.empty()) shown_as.push_back(r);
      for (const program::Register* show : shown_as) {
        names.insert(show->name);
        if (!picked.isEmpty() && picked.toStdString() != show->name) continue;
        for (const auto& [first, last] : context.ranges(*r)) {
          const auto v = context.stored(*r, first);
          if (!v || !v->has_any_value()) continue;
          const program::RegisterValue mine = show == r ? *v : v->as(*show);
          if (!mine.has_any_value()) continue;
          rows_->push_back({show->name, first, last, mine.unsigned_hex(), true});
        }
      }
    }
  }
  std::ranges::stable_sort(*rows_, [](const Row& a, const Row& b) { return a.reg != b.reg ? a.reg < b.reg : a.first < b.first; });
  // The picker: every register with a value, as it was picked.
  {
    const QSignalBlocker quiet(picker_);
    picker_->clear();
    picker_->add(tr("All registers"));
    for (const std::string& n : names) picker_->add(qs(n));
    picker_->set_current(picked.isEmpty() ? 0 : std::max(0, picker_->find_text(picked)));
  }
  const auto rows = rows_;
  const auto row = [rows](int r) -> const Row& { return (*rows)[static_cast<std::size_t>(r)]; };
  const listing::ListingModel* model = &m;
  TableRows t;
  t.count = static_cast<int>(rows_->size());
  t.columns = {
      {"register", tr("Register"), [row](int r) { return qs(row(r).reg); }, {}, false, true},
      {"start", tr("Start"), [row](int r) { return qs(program::ghidra_address_string(row(r).first)); }, [row](int a, int b) { return row(a).first < row(b).first; }, false, true},
      {"end", tr("End"), [row](int r) { return qs(program::ghidra_address_string(row(r).last)); }, [row](int a, int b) { return row(a).last < row(b).last; }, false, true},
      {"value", tr("Value"), [row](int r) { return QStringLiteral("0x") + qs(row(r).value); }, {}, true, true},
      {"default", tr("Default"), [row](int r) { return row(r).stored ? QString() : tr("default"); }},
      {"function", tr("Function"), [model, row](int r) {
         const program::Function* f = model->function_containing(row(r).first);
         return f == nullptr || f->symbol == nullptr ? QString() : qs(model->symbols().shown_name(*f->symbol));
       }},
  };
  t.address = [row](int r) { return std::optional<program::Address>(row(r).first); };
  t.stretch = "function";
  return t;
}

const RegistersPanel::Row* RegistersPanel::selected() const {
  const std::vector<int> rows = panel_.selected_rows();
  if (rows.empty() || rows.front() < 0 || static_cast<std::size_t>(rows.front()) >= rows_->size()) return nullptr;
  return &(*rows_)[static_cast<std::size_t>(rows.front())];
}

QString RegistersPanel::set_selected(std::optional<std::uint64_t> value) {
  const Row* r = selected();
  if (r == nullptr) return tr("Select a range first");
  if (document_ == nullptr) return tr("No program is open");
  program::AddressSet range;
  range.add(r->first, r->last);
  const std::string reg = r->reg;
  auto done = document_->edit(value ? tr("Set Register Value") : tr("Clear Register Value"), [&](edit::Editor& e) -> Result<void> {
    return e.set_register_value(reg, range.first(), range.last(), value);
  });
  if (!done && done.error().code == Errc::Locked) return edits_.set_context_over_code(document_, reg, range, value);
  if (!done) return QString::fromStdString(done.error().message);
  return {};
}

}  // namespace geryon::ui
