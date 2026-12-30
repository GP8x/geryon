// The settings dialog: Ghidra's AbstractSettingsDialog as described rows, one for each of the
// definitions.

#include "type_editor/settings_dialog.hh"

#include "charset_picker.hh"

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QToolButton>
#include <QVBoxLayout>
#include <limits>

#include "geryon/program/data_types.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"

namespace geryon::ui {

namespace {

using SettingKind = program::SettingDefinition::Kind;

QString qs(const std::string& s) { return QString::fromStdString(s); }

/// A number as typed: 0x for hex, else decimal, a sign where the definition allows one.
std::optional<std::int64_t> parse_number(const QString& typed, const program::SettingDefinition& d) {
  QString t = typed.trimmed();
  const bool negative = t.startsWith(QLatin1Char('-'));
  if (negative || t.startsWith(QLatin1Char('+'))) t = t.mid(1);
  if (negative && !d.allow_negative) return std::nullopt;
  bool ok = false;
  const qulonglong magnitude = t.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? t.mid(2).toULongLong(&ok, 16) : t.toULongLong(&ok, 10);
  if (!ok) return std::nullopt;
  if (d.max && !negative && magnitude > *d.max) return std::nullopt;
  return negative ? static_cast<std::int64_t>(~static_cast<std::uint64_t>(magnitude) + 1) : static_cast<std::int64_t>(magnitude);
}

}  // namespace

SettingsDialog::SettingsDialog(const QString& title, std::vector<Row> rows, QWidget* parent)
    : FormDialog(parent, QStringLiteral("data_settings"), QSize(560, 0)), rows_(std::move(rows)), edits_(rows_.size()) {
  setObjectName(QStringLiteral("SettingsDialog"));
  set_title(title);
  set_icon("sliders-horizontal");
  for (int r = 0; r < static_cast<int>(rows_.size()); ++r) {
    lines_.push_back(add_row(r));
    show_row(r);
  }
  set_accept(tr("Save settings"));
  set_accept_check([this] {
    // A value being typed counts.
    if (QWidget* w = focusWidget(); w != nullptr) w->clearFocus();
    return true;
  });
}

SettingsDialog::Line SettingsDialog::add_row(int r) {
  const Row& row = rows_[static_cast<std::size_t>(r)];
  const program::SettingDefinition& d = row.definition;
  const QString key = qs(d.key);
  Line line;
  if (d.kind == SettingKind::Choice || d.kind == SettingKind::Charset) {
    auto* box = new QComboBox(this);
    box->setSizeAdjustPolicy(QComboBox::AdjustToContents);  // a long choice isn't cut while there's room
    if (row.mixed) box->addItem(tr("(mixed)"), QVariant());
    for (const program::SettingChoice& c : d.choices) box->addItem(qs(c.name), QVariant::fromValue<qlonglong>(c.value));
    // A charset stored by another tool that isn't offered is kept and shown as stored.
    if (d.kind == SettingKind::Charset && row.text && box->findText(qs(*row.text)) < 0) box->addItem(qs(*row.text), QVariant::fromValue<qlonglong>(-1));
    connect(box, &QComboBox::activated, this, [this, r, box](int index) {
      if (showing_) return;
      const Row& rw = rows_[static_cast<std::size_t>(r)];
      if (!box->itemData(index).isValid()) return;  // "(mixed)" again: nothing to write
      if (rw.definition.kind == SettingKind::Charset) return changed(r, std::variant<std::int64_t, std::string>(box->itemText(index).toStdString()));
      const std::optional<std::int64_t> stored = rw.definition.stored(box->itemData(index).toLongLong());
      changed(r, stored ? std::optional<std::variant<std::int64_t, std::string>>(*stored) : std::nullopt);
    });
    line.value = box;
  } else {
    auto* field = new QLineEdit(this);
    if (row.mixed) field->setPlaceholderText(tr("(mixed)"));
    if (d.kind == SettingKind::Number) connect(field, &QLineEdit::textChanged, this, &SettingsDialog::judge);
    connect(field, &QLineEdit::editingFinished, this, [this, r, field] {
      if (showing_) return;
      const Row& rw = rows_[static_cast<std::size_t>(r)];
      const QString typed = field->text().trimmed();
      if (rw.definition.kind == SettingKind::Text) {
        if (typed == text_of(rw) && !edits_[static_cast<std::size_t>(r)]) return;
        return changed(r, typed.isEmpty() ? std::nullopt : std::optional<std::variant<std::int64_t, std::string>>(typed.toStdString()));
      }
      if (typed.isEmpty()) return show_row(r);
      if (!rw.mixed && typed == text_of(rw)) {
        edits_[static_cast<std::size_t>(r)].reset();  // as it was
        return show_row(r);
      }
      const std::optional<std::int64_t> n = parse_number(typed, rw.definition);
      if (!n) return;  // said under the field, which keeps what was typed
      const std::optional<std::int64_t> stored = rw.definition.stored(*n);
      changed(r, stored ? std::optional<std::variant<std::int64_t, std::string>>(*stored) : std::nullopt);
    });
    line.value = field;
  }
  line.value->setObjectName(QStringLiteral("SettingValue_") + key);
  QWidget* shown = option_row(qs(d.name), qs(d.description), line.value, this);
  body()->addWidget(shown);
  // Before the value on its line: where it's from, and the way back.
  auto* head = static_cast<QBoxLayout*>(shown->layout()->itemAt(0)->layout());
  line.source = new QLabel(shown);
  line.source->setObjectName(QStringLiteral("SettingSource_") + key);
  line.source->setTextFormat(Qt::PlainText);
  line.source->setProperty("quiet", true);
  set_text_role(line.source, TextRole::Small);
  head->insertWidget(1, line.source);
  line.reset = new QToolButton(shown);
  line.reset->setObjectName(QStringLiteral("SettingReset_") + key);
  line.reset->setIcon(icon("rotate-ccw"));
  line.reset->setAutoRaise(true);
  line.reset->setToolTip(tr("Clear what's set here, so it's inherited again"));
  connect(line.reset, &QToolButton::clicked, this, [this, r] {
    const Row& rw = rows_[static_cast<std::size_t>(r)];
    auto& e = edits_[static_cast<std::size_t>(r)];
    // Stored here: clearing it is the edit; only chosen in this dialog: dropping that.
    if (rw.here) {
      e = std::optional<std::variant<std::int64_t, std::string>>{};
    } else {
      e.reset();
    }
    show_row(r);
  });
  head->insertWidget(2, line.reset);
  if (d.kind == SettingKind::Charset) {
    // The charset picker, once the bytes it reads are given (set_charset_preview).
    line.choose = new QPushButton(shown);
    line.choose->setObjectName(QStringLiteral("SettingChoose_") + key);
    line.choose->setMinimumWidth(line.value->minimumWidth());
    line.choose->setToolTip(tr("Choose by reading the bytes in each charset"));
    line.choose->hide();
    connect(line.choose, &QPushButton::clicked, this, [this, r, button = line.choose] {
      // The bytes read in each charset, the most readable first, the one in use lit.
      QString what = charset_what_;
      if (!what.isEmpty()) what[0] = what[0].toLower();
      const std::optional<std::string> got = pick_charset(this, charset_bytes_, charset_big_endian_, tr("Read %1 as").arg(what), button->text().toStdString());
      if (!got) return;
      changed(r, std::variant<std::int64_t, std::string>(*got));
    });
    head->addWidget(line.choose);
  }
  return line;
}

void SettingsDialog::judge() {
  bool good = true;
  for (std::size_t i = 0; i < lines_.size(); ++i) {
    const program::SettingDefinition& d = rows_[i].definition;
    const auto* field = qobject_cast<QLineEdit*>(lines_[i].value);
    if (field == nullptr || d.kind != SettingKind::Number) continue;
    const QString typed = field->text().trimmed();
    const bool bad = !typed.isEmpty() && typed != text_of(rows_[i]) && !parse_number(typed, d);
    set_field_problem(lines_[i].value, bad ? (d.allow_negative ? tr("A whole number, or hex after 0x") : tr("A whole number, not below 0, or hex after 0x")) : QString());
    good = good && !bad;
  }
  if (accept_button() != nullptr) accept_button()->setEnabled(good);
}

std::vector<SettingsDialog::Row> SettingsDialog::rows_for(const program::DataTypeManager& types, const program::DataSettings& settings,
                                                         const std::vector<program::SettingDefinition>& definitions, program::DataSettings::Level from,
                                                         program::Address at, std::int64_t component_key, std::int64_t type) {
  using L = program::DataSettings::Level;
  const auto said = [&](L found) -> QString {
    if (found == from) return tr("set here");
    switch (found) {
      case L::Instance: return tr("set on the data");
      case L::Component: return tr("the field's default");
      case L::Type: return tr("the type's default");
      case L::Base: return tr("a base type's default");
      case L::None: break;
    }
    return {};  // the built-in default
  };
  // Where a reset at `from` leaves the lookup to start: the next level down.
  std::int64_t below = type;
  for (int depth = 0; depth < 64; ++depth) {
    const program::DataTypeRecord* r = types.find(below);
    if (r == nullptr || r->kind != program::TypeKind::Array) break;
    below = r->target;
  }
  const program::DataTypeRecord* typedef_record = types.find(below);
  const bool has_base = typedef_record != nullptr && typedef_record->kind == program::TypeKind::Typedef;
  std::vector<Row> out;
  for (const program::SettingDefinition& d : definitions) {
    Row row;
    row.definition = d;
    const auto found = settings.trace(types, from, at, component_key, type, d.key);
    if (found.value != nullptr) {
      row.number = found.value->number;
      row.text = found.value->text;
    }
    row.source = said(found.value != nullptr ? found.level : L::None);
    row.here = found.value != nullptr && found.level == from;
    program::DataSettings::Traced next;
    if (from == L::Instance) {
      next = settings.trace(types, component_key != 0 ? L::Component : L::Type, at, component_key, type, d.key);
    } else if (from == L::Component) {
      next = settings.trace(types, L::Type, at, 0, type, d.key);
    } else if (from == L::Type && has_base) {
      next = settings.trace(types, L::Type, at, 0, typedef_record->target, d.key);
      if (next.value != nullptr) next.level = L::Base;
    }
    if (next.value != nullptr) {
      row.inherited_number = next.value->number;
      row.inherited_text = next.value->text;
    }
    row.inherited_source = said(next.value != nullptr ? next.level : L::None);
    out.push_back(std::move(row));
  }
  return out;
}

QString SettingsDialog::text_of(const Row& r) const {
  const program::SettingDefinition& d = r.definition;
  if (d.kind == SettingKind::Text) return qs(r.text.value_or(""));
  return qs(d.value_text(d.read(r.number)));
}

void SettingsDialog::changed(int row, std::optional<std::variant<std::int64_t, std::string>> value) {
  edits_[static_cast<std::size_t>(row)] = std::move(value);
  show_row(row);
}

void SettingsDialog::show_row(int r) {
  showing_ = true;
  const Row& row = rows_[static_cast<std::size_t>(r)];
  const program::SettingDefinition& d = row.definition;
  const auto& e = edits_[static_cast<std::size_t>(r)];
  // What the row shows: an edit's value, a reset's inherited one, or the value as found.
  std::optional<std::int64_t> number = row.number;
  std::optional<std::string> text = row.text;
  QString from = row.mixed ? tr("differs between the items") : row.source;
  bool mixed = row.mixed;
  if (e) {
    mixed = false;
    if (*e) {
      if (const auto* n = std::get_if<std::int64_t>(&**e)) number = *n;
      if (const auto* t = std::get_if<std::string>(&**e)) text = *t;
      from = tr("set here");
    } else {
      number = row.inherited_number;
      text = row.inherited_text;
      // Cleared: a reset, or a choice that clears (Pointer Type's default, an Offset Mask of 0).
      from = row.inherited_source;
    }
  }
  const Line& line = lines_.at(static_cast<std::size_t>(r));
  if (auto* box = qobject_cast<QComboBox*>(line.value)) {
    if (mixed) {
      box->setCurrentIndex(0);
    } else if (d.kind == SettingKind::Charset) {
      const QString name = qs(text.value_or(d.default_text));
      const int at = box->findText(name);
      box->setCurrentIndex(at >= 0 ? at : 0);
    } else {
      const int at = box->findData(QVariant::fromValue<qlonglong>(d.read(number)));
      box->setCurrentIndex(at >= 0 ? at : 0);
    }
    if (line.choose != nullptr) line.choose->setText(box->currentText());
  } else if (auto* field = qobject_cast<QLineEdit*>(line.value)) {
    if (mixed) {
      field->clear();
    } else if (d.kind == SettingKind::Text) {
      field->setText(qs(text.value_or("")));
    } else {
      field->setText(qs(d.value_text(d.read(number))));
    }
  }
  line.source->setText(from);
  line.source->setVisible(!from.isEmpty());
  line.reset->setVisible(e ? e->has_value() : row.here);  // set here, or by a choice just made
  showing_ = false;
}

void SettingsDialog::set_charset_preview(std::vector<std::uint8_t> bytes, bool big_endian, const QString& what) {
  charset_bytes_ = std::move(bytes);
  charset_big_endian_ = big_endian;
  charset_what_ = what;
  for (const Line& line : lines_) {
    if (line.choose == nullptr) continue;
    line.choose->setVisible(!charset_bytes_.empty());
    line.value->setVisible(charset_bytes_.empty());
  }
}

std::vector<SettingsDialog::Edit> SettingsDialog::edits() const {
  std::vector<Edit> out;
  for (std::size_t i = 0; i < rows_.size(); ++i) {
    if (edits_[i]) out.push_back({rows_[i].definition.key, *edits_[i]});
  }
  return out;
}

}  // namespace geryon::ui
