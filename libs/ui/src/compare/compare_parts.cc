#include "compare/compare_parts.hh"

#include <QEvent>
#include <QFontMetricsF>
#include <QLabel>
#include <QPainter>

#include <algorithm>
#include <cmath>
#include <iterator>
#include <utility>

#include "decompiler/code_export.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

constexpr std::string_view kPlain = "code.text";

QColor themed(std::string_view token) {
  const ThemeManager* tm = ThemeManager::instance();
  return tm != nullptr ? tm->color(token) : QColor();
}

/// The chip before a count: a square as tall as small letters are, about.
int chip_side(const QFontMetrics& fm) { return fm.xHeight() + metrics::tight; }

}  // namespace

QString text_of(const std::vector<CodeRun>& runs) {
  QString text;
  for (const CodeRun& run : runs) text += run.text;
  return text;
}

// --- Code in its colors ---------------------------------------------------------------------

CodeLines::CodeLines(listing::ListingModel& model)
    : model_(&model), formats_(listing::graph_formats(model.default_formats(), {"Address", "Mnemonic", "Operands"})) {}

CodeLine CodeLines::at(program::Address a) const {
  CodeLine line;
  line.address = QString::fromStdString(program::ghidra_address_string(a));
  if (const std::optional<listing::Layout> laid = model_->layout_with(a, formats_)) {
    for (const listing::Field& field : laid->fields) {
      std::vector<CodeRun>* into = field.name == "Mnemonic" ? &line.mnemonic : field.name == "Operands" ? &line.operands : nullptr;
      if (into == nullptr) continue;
      for (const listing::Element& element : field.elements) {
        for (const listing::Run& run : element.runs) {
          if (!run.symbol) into->push_back({QString::fromStdString(run.text), style_token(run.style)});
        }
      }
    }
  }
  if (line.mnemonic.empty()) line.mnemonic.push_back({QString::fromStdString(model_->code_unit_text(a)), kPlain});
  return line;
}

std::vector<CodeRun> runs_of(const decomp::CLine& line) {
  std::vector<CodeRun> runs;
  if (line.indent > 0) runs.push_back({QString(line.indent, QLatin1Char(' ')), kPlain});
  for (const decomp::CToken& token : line.tokens) runs.push_back({QString::fromStdString(token.text), syntax_color_token(token)});
  return runs;
}

QColor code_color(std::string_view token, bool over_color) {
  const bool quiet = token.starts_with("listing.address") || token.starts_with("listing.bytes") || token.starts_with("listing.comment") || token == "decompiler.comment";
  return themed(over_color && quiet ? std::string_view("ui.secondary_text") : token);
}

void paint_runs(QPainter& p, QPointF at, double room, const std::vector<CodeRun>& runs, const QFont& font, bool over_color) {
  const QFontMetricsF metrics(font);
  const ThemeManager* tm = ThemeManager::instance();
  double whole = 0;
  for (const CodeRun& run : runs) whole += metrics.horizontalAdvance(run.text);
  const double dots = metrics.horizontalAdvance(QChar(0x2026));
  const double end = at.x() + room - (whole > room ? dots : 0);
  double x = at.x();
  for (const CodeRun& run : runs) {
    const Theme::Style style = tm != nullptr ? tm->active().style(run.token) : Theme::Style{};
    QFont face = font;
    if (style.bold) face.setBold(true);  // lint:allow(raw-size): a syntax style's weight, from the theme
    if (style.italic) face.setItalic(true);
    p.setFont(face);
    p.setPen(code_color(run.token, over_color));
    const double w = metrics.horizontalAdvance(run.text);
    if (x + w <= end + 0.5) {
      p.drawText(QPointF(x, at.y()), run.text);
      x += w;
      continue;
    }
    // As much of it as there's room for.
    qsizetype n = run.text.size();
    while (n > 0 && x + metrics.horizontalAdvance(run.text.left(n)) > end) --n;
    p.drawText(QPointF(x, at.y()), run.text.left(n) + QChar(0x2026));
    break;
  }
  p.setFont(font);
}

// --- The names over the sides ---------------------------------------------------------------

SideHeads::SideHeads(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("SideHeads"));
  setAttribute(Qt::WA_StyledBackground);
  for (QLabel*& label : labels_) {
    label = new QLabel(this);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    label->setTextFormat(Qt::PlainText);
  }
  setFixedHeight(control_height(font()));
}

QString SideHeads::name(int side) const {
  const Name& n = names_[static_cast<std::size_t>(side)];
  QString text = QLatin1Char(side == 0 ? 'A' : 'B') + QStringLiteral(" · ") + n.path;
  if (!n.rest.isEmpty()) text += QStringLiteral(" · ") + n.rest;
  return text;
}

void SideHeads::set_name(int side, const QString& path, const QString& rest) {
  names_[static_cast<std::size_t>(side)] = {path, rest};
  place();
}

void SideHeads::set_split(std::function<int()> at, std::initializer_list<QWidget*> watched) {
  split_ = std::move(at);
  for (QWidget* w : watched) w->installEventFilter(this);
  place();
}

void SideHeads::place() {
  const int split = split_ ? std::clamp(split_(), 0, width()) : width() / 2;
  const int pad = space(Space::S);
  const std::array<QRect, 2> parts{QRect(0, 0, split, height()), QRect(split, 0, width() - split, height())};
  for (int side = 0; side < 2; ++side) {
    const auto i = static_cast<std::size_t>(side);
    QLabel* label = labels_[i];
    label->setGeometry(parts[i].adjusted(pad, 0, -pad, 0));
    const int room = std::max(0, label->width());
    const QFontMetrics fm(label->font());
    const QString whole = name(side);
    QString shown = whole;
    if (fm.horizontalAdvance(shown) > room) {
      // The program without its folders, then as much as fits.
      const Name& n = names_[i];
      shown = QLatin1Char(side == 0 ? 'A' : 'B') + QStringLiteral(" · ") + n.path.section(QLatin1Char('/'), -1);
      if (!n.rest.isEmpty()) shown += QStringLiteral(" · ") + n.rest;
      shown = fm.elidedText(shown, Qt::ElideRight, room);
    }
    if (label->text() != shown) label->setText(shown);
    label->setToolTip(shown == whole ? QString() : whole);
  }
}

bool SideHeads::eventFilter(QObject* watched, QEvent* event) {
  if (event->type() == QEvent::Resize || event->type() == QEvent::Move || event->type() == QEvent::Show) place();
  return QWidget::eventFilter(watched, event);
}

void SideHeads::resizeEvent(QResizeEvent* event) {
  QWidget::resizeEvent(event);
  place();
}

void SideHeads::changeEvent(QEvent* event) {
  QWidget::changeEvent(event);
  if (event->type() != QEvent::FontChange && event->type() != QEvent::StyleChange) return;
  setFixedHeight(control_height(font()));
  place();
}

// --- How much differs -----------------------------------------------------------------------

DiffCounts::DiffCounts(QWidget* parent) : QWidget(parent) {
  setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
  if (ThemeManager* tm = ThemeManager::instance()) connect(tm, &ThemeManager::changed, this, qOverload<>(&QWidget::update));
}

void DiffCounts::set(std::vector<Part> parts) {
  parts_ = std::move(parts);
  setAccessibleName(text());
  updateGeometry();
  update();
}

QString DiffCounts::text() const {
  QStringList out;
  for (const Part& part : parts_) out << part.text;
  return out.join(QStringLiteral(" · "));
}

int DiffCounts::width_of(const Part& part) const {
  const QFontMetrics fm(font());
  return fm.horizontalAdvance(part.text) + (part.fill.empty() ? 0 : chip_side(fm) + space(Space::XS));
}

int DiffCounts::width_of(const std::vector<Part>& parts) const {
  int width = 0;
  for (const Part& part : parts) width += width_of(part) + (width > 0 ? space(Space::M) : 0);
  return width;
}

std::vector<DiffCounts::Part> DiffCounts::fitted(int room) const {
  std::vector<Part> colored;
  std::ranges::copy_if(parts_, std::back_inserter(colored), [](const Part& part) { return !part.fill.empty(); });
  if (colored.empty() || width_of(parts_) <= room) return parts_;
  if (width_of(colored) <= room) return colored;
  for (Part& part : colored) part.text = part.text.section(QLatin1Char(' '), 0, 0);
  return colored;
}

QSize DiffCounts::sizeHint() const { return {width_of(parts_), fontMetrics().height()}; }

QSize DiffCounts::minimumSizeHint() const { return {0, fontMetrics().height()}; }

void DiffCounts::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setFont(font());
  const QFontMetrics fm(font());
  const QColor quiet = themed("ui.secondary_text");
  const int gap = space(Space::M), chip = chip_side(fm);
  const QString dots(QChar(0x2026));
  const std::vector<Part> parts = fitted(width());
  const int need = width_of(parts);
  // At the right where all of it fits; cut short, from the left.
  int x = std::max(0, width() - need);
  const int end = need > width() ? width() - fm.horizontalAdvance(dots) - gap / 2 : width();
  const int base = (height() - fm.height()) / 2 + fm.ascent();
  for (std::size_t i = 0; i < parts.size(); ++i) {
    const Part& part = parts[i];
    p.setPen(quiet);
    if (x + width_of(part) > end) {
      // Words alone may be cut; a chip and its count go together.
      const QString cut = i == 0 && part.fill.empty() ? fm.elidedText(part.text, Qt::ElideRight, width() - x) : dots;
      if (x + fm.horizontalAdvance(cut) <= width()) p.drawText(x, base, cut);
      return;
    }
    if (!part.fill.empty()) {
      const QRectF box(x, base - chip, chip, chip);
      p.save();
      p.setRenderHint(QPainter::Antialiasing);
      p.setPen(themed(part.edge));
      p.setBrush(themed(part.fill));
      p.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), metrics::tight, metrics::tight);
      p.restore();
      x += chip + space(Space::XS);
    }
    p.drawText(x, base, part.text);
    x += fm.horizontalAdvance(part.text) + gap;
  }
}

bool DiffCounts::event(QEvent* event) {
  if (event->type() == QEvent::ToolTip) setToolTip(sizeHint().width() > width() ? text() : QString());
  return QWidget::event(event);
}

DiffCounts::Part only_a_part(int n) { return {QObject::tr("%1 only in A").arg(n), "compare.only_a", "compare.edge_only_a"}; }
DiffCounts::Part only_b_part(int n) { return {QObject::tr("%1 only in B").arg(n), "compare.only_b", "compare.edge_only_b"}; }
DiffCounts::Part changed_part(int n) { return {QObject::tr("%1 changed").arg(n), "compare.changed", "compare.edge_changed"}; }

}  // namespace geryon::ui
