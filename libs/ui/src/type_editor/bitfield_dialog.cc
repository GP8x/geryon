// Add Bitfield and Edit Bitfield (BitFieldEditorPanel): a form over a strip of the storage's bits.

#include "type_editor/bitfield_dialog.hh"

#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>
#include <algorithm>

#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/drop_down.hh"

namespace geryon::ui {

using changeset::EditorRow;

namespace {
QColor token(std::string_view name, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(name) : fallback;
}
}  // namespace

/// The storage's bits, the highest at the left: what other members hold in it, and the bit-field
/// being placed. A click puts its lowest bit there.
class BitStrip : public QWidget {
 public:
  explicit BitStrip(QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("TypeEditorBitStrip"));
    setMinimumHeight(54);
  }
  struct Taken {
    int from = 0, to = 0;  ///< bits of the storage, [from, to)
    QString what;
  };
  void show_bits(int bytes, std::vector<Taken> taken, int bit_offset, int bits, std::function<void(int)> clicked) {
    bytes_ = std::max(1, bytes);
    taken_ = std::move(taken);
    bit_offset_ = bit_offset;
    bits_ = bits;
    clicked_ = std::move(clicked);
    update();
  }
  [[nodiscard]] QSize sizeHint() const override { return {std::max(320, bytes_ * 8 * 14), 54}; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const int total = bytes_ * 8;
    const double cell = static_cast<double>(width() - 2) / total;
    const auto x_of = [&](int bit) { return 1 + (total - bit) * cell; };  // bit 0 at the right
    const QColor line = palette().color(QPalette::Mid);
    p.setFont(role_font(TextRole::Small, font()));
    for (int b = 0; b < total; ++b) {
      const QRectF r(x_of(b + 1), 16, cell, 24);
      p.setPen(line);
      p.setBrush(palette().color(QPalette::Base));
      p.drawRect(r);
    }
    // Each byte's number over its eight bits, and a stronger line between it and the next.
    const QColor quiet = token("ui.placeholder_text", palette().color(QPalette::PlaceholderText));
    for (int byte = 0; byte < bytes_; ++byte) {
      p.setPen(quiet);
      p.drawText(QRectF(x_of(byte * 8 + 8), 0, cell * 8, 14), Qt::AlignCenter, QString::number(byte));
      if (byte > 0) p.drawLine(QLineF(x_of(byte * 8), 14, x_of(byte * 8), 42));
    }
    const QColor other = token("types.other", palette().color(QPalette::Mid));
    for (const Taken& t : taken_) {
      QColor fill = other;
      fill.setAlphaF(0.35);
      p.setBrush(fill);
      p.setPen(Qt::NoPen);
      p.drawRect(QRectF(x_of(t.to), 18, (t.to - t.from) * cell, 20));
    }
    QColor mine = token("types.bitfield", palette().color(QPalette::Highlight));
    const bool clash = std::ranges::any_of(taken_, [&](const Taken& t) { return t.from < bit_offset_ + bits_ && bit_offset_ < t.to; });
    if (clash) mine = token("ui.error", mine);
    QColor fill = mine;
    fill.setAlphaF(0.5);
    p.setBrush(fill);
    p.setPen(QPen(mine, 1.5));
    p.drawRoundedRect(QRectF(x_of(std::min(total, bit_offset_ + bits_)), 17, std::max(1, bits_) * cell, 22), 3, 3);
  }
  void mousePressEvent(QMouseEvent* event) override {
    const int total = bytes_ * 8;
    const double cell = static_cast<double>(width() - 2) / total;
    const int bit = std::clamp(total - 1 - static_cast<int>((event->position().x() - 1) / cell), 0, total - 1);
    if (clicked_) clicked_(bit);
  }

 private:
  int bytes_ = 4, bit_offset_ = 0, bits_ = 1;
  std::vector<Taken> taken_;
  std::function<void(int)> clicked_;
};

BitFieldDialog::BitFieldDialog(std::vector<EditorRow> rows, std::optional<int> editing, int start, std::function<int(const QString&)> measure,
                               const QStringList& types, QWidget* parent)
    : FormDialog(parent, QStringLiteral("bit_field"), QSize(560, 0)), rows_(std::move(rows)), editing_(editing), measure_(std::move(measure)) {
  setObjectName(QStringLiteral("TypeEditorBitField"));
  set_title(editing ? tr("Edit this bit-field") : tr("Add a bit-field"));
  set_icon("binary");
  QVBoxLayout* layout = body();
  QFormLayout* form = form_rows(layout);
  base_ = new QLineEdit(this);
  new Completions(base_, types);
  bits_ = new QSpinBox(this);
  bits_->setRange(0, 64);
  offset_ = new QSpinBox(this);
  offset_->setRange(0, 1 << 24);
  width_ = new QSpinBox(this);
  width_->setRange(1, 8);
  bit_offset_ = new QSpinBox(this);
  bit_offset_->setRange(0, 63);
  name_ = new QLineEdit(this);
  comment_ = new QLineEdit(this);
  form->addRow(tr("Base type"), base_);
  form->addRow(tr("Bits"), bits_);
  form->addRow(tr("Byte offset"), offset_);
  form->addRow(tr("Storage, in bytes"), width_);
  form->addRow(tr("Bit offset"), bit_offset_);
  form->addRow(tr("Name"), name_);
  form->addRow(tr("Comment"), comment_);
  strip_ = new BitStrip(this);
  layout->addWidget(strip_);
  set_accept(editing ? tr("Save") : tr("Add"));

  // Where it starts: the bit-field edited, or a new int:1 at the row.
  if (editing && *editing >= 0 && *editing < static_cast<int>(rows_.size())) {
    const EditorRow& r = rows_[static_cast<std::size_t>(*editing)];
    base_->setText(QString::fromStdString(r.bitfield_base_path.starts_with("/") ? r.bitfield_base_path.substr(1) : r.bitfield_base_path));
    bits_->setValue(r.bit_size);
    offset_->setValue(r.offset);
    width_->setValue(std::max(1, r.length));
    bit_offset_->setValue(r.bit_offset);
    if (r.name) name_->setText(QString::fromStdString(*r.name));
    if (r.comment) comment_->setText(QString::fromStdString(*r.comment));
  } else {
    base_->setText(QStringLiteral("int"));
    bits_->setValue(1);
    offset_->setValue(start);
    width_->setValue(4);
    bit_offset_->setValue(0);
  }
  for (QSpinBox* box : {bits_, offset_, width_, bit_offset_}) connect(box, &QSpinBox::valueChanged, this, &BitFieldDialog::changed);
  connect(base_, &QLineEdit::textChanged, this, &BitFieldDialog::changed);
  changed();
}

void BitFieldDialog::changed() {
  // The base's size bounds the bits and the storage; what overlaps is shown, and said.
  const int base_length = measure_ ? measure_(base_->text().trimmed()) : 0;
  if (base_length > 0) bits_->setMaximum(8 * base_length);
  bit_offset_->setMaximum(std::max(0, 8 * width_->value() - 1));
  const int from = offset_->value(), bytes = width_->value();
  std::vector<BitStrip::Taken> taken;
  QStringList clashes;
  for (int i = 0; i < static_cast<int>(rows_.size()); ++i) {
    const EditorRow& r = rows_[static_cast<std::size_t>(i)];
    if (r.blank || r.undefined || (editing_ && *editing_ == i)) continue;
    const int lo = r.offset, hi = r.offset + std::max(r.length, 1);
    if (hi <= from || lo >= from + bytes) continue;
    BitStrip::Taken t;
    if (r.bitfield && r.offset == from && r.length == bytes) {
      t.from = r.bit_offset;
      t.to = r.bit_offset + r.bit_size;
    } else {
      t.from = std::max(0, (lo - from) * 8);
      t.to = std::min(bytes * 8, (hi - from) * 8);
    }
    t.what = QString::fromStdString(r.name.value_or(r.default_name));
    if (t.from < bit_offset_->value() + bits_->value() && bit_offset_->value() < t.to) clashes << t.what;
    taken.push_back(t);
  }
  strip_->show_bits(bytes, std::move(taken), bit_offset_->value(), bits_->value(), [this](int bit) { bit_offset_->setValue(bit); });
  // What it can't be holds the button; what it lies over is only said.
  if (base_length <= 0) return set_check(tr("%1 isn't a type a bit-field can have").arg(base_->text().trimmed()));
  set_check(clashes.isEmpty() ? QString() : tr("Overlaps %1").arg(clashes.join(QStringLiteral(", "))), false);
}

BitFieldDialog::Placement BitFieldDialog::placement() const {
  Placement p;
  p.base = base_->text().trimmed().toStdString();
  p.bits = bits_->value();
  p.byte_offset = offset_->value();
  p.byte_width = width_->value();
  p.bit_offset = bit_offset_->value();
  if (!name_->text().trimmed().isEmpty()) p.name = name_->text().trimmed().toStdString();
  if (!comment_->text().trimmed().isEmpty()) p.comment = comment_->text().trimmed().toStdString();
  return p;
}

}  // namespace geryon::ui
