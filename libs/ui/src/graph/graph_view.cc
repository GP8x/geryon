// The graph view: any laid-out graph on screen.

#include "geryon/ui/graph_view.hh"

#include <limits>
#include <QButtonGroup>
#include <QContextMenuEvent>
#include <QElapsedTimer>
#include <QFontInfo>
#include <QFontMetricsF>
#include <QFrame>
#include <QHBoxLayout>
#include <QHelpEvent>
#include <QImage>
#include <QKeyEvent>
#include <QLabel>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QPageSize>
#include <QPainterPath>
#include <QPdfWriter>
#include <QPolygonF>
#include <QRegularExpression>
#include <QSvgGenerator>
#include <QTimer>
#include <QToolButton>
#include <QVariantAnimation>
#include <QWheelEvent>

#include <algorithm>
#include <cmath>
#include <map>
#include <numbers>
#include <set>
#include <string>
#include <utility>

#include "geryon/graph/labels.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/find_bar.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "overlays/overlay_paint.hh"
#include "theme/shadow.hh"
#include "theme/tips.hh"

namespace geryon::ui {

std::optional<VertexShape> vertex_shape_by_name(std::string_view name) {
  std::string plain;
  for (const char c : name) {
    if (c != ' ' && c != '_' && c != '-') plain += static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
  }
  static constexpr std::pair<std::string_view, VertexShape> kNames[] = {
      {"rectangle", VertexShape::Rectangle}, {"ellipse", VertexShape::Ellipse}, {"triangleup", VertexShape::TriangleUp},
      {"triangledown", VertexShape::TriangleDown}, {"star", VertexShape::Star}, {"diamond", VertexShape::Diamond},
      {"pentagon", VertexShape::Pentagon}, {"hexagon", VertexShape::Hexagon}, {"octagon", VertexShape::Octagon},
  };
  for (const auto& [n, shape] : kNames) {
    if (plain == n) return shape;
  }
  return std::nullopt;
}

namespace {

constexpr double kCell = 256;          // the grid index's cells, in scene units
constexpr double kWheelStep = 1.15;    // a wheel notch's zoom
constexpr int kSettleMs = 150;         // after this long without zooming, vertices are drawn sharp again
constexpr double kArrow = 9;           // arrowheads, in pixels
constexpr double kButtonSize = 18;     // header buttons, in pixels: square, no bigger than this
constexpr double kButtonLeast = 12;    // and gone when smaller than this,
constexpr double kButtonMargin = 2;    // clear of the header over and under them,
constexpr double kButtonGap = 2;       // apart,
constexpr double kButtonInset = 3;     // in from the right end,
constexpr double kButtonClear = 8;     // and clear of a header's text
// A vertex drawn as a card, in scene units: its corners, and its shadow (blurred over 18, 6
// below it, stretched from an image whose middle is past the blur's reach from every side).
constexpr double kRadius = 8;
constexpr int kShadowBlur = 18;
constexpr int kShadowDrop = 6;
constexpr int kShadowReach = 18;   // where the blur has all but faded
constexpr int kShadowMargin = 20;  // the image's room round what casts it
constexpr double kBend = 9;        // an edge's bends, rounded
// An edge's label: a tag round its text, in scene units: the room beside the text and over and
// under it, and its corners. No longer than so many characters, nor cut to fewer than so many.
constexpr double kLabelPad = 5;
constexpr double kLabelPadY = 1;
constexpr double kLabelRadius = 4;
constexpr int kLabelMost = 40;
constexpr int kLabelLeast = 5;
constexpr float kHeaderTint = 0.5F;  // how much of a colored card's tint its header takes
// While a click lights a vertex: how much of the rest still shows.
constexpr double kFadedVertex = 0.3;
constexpr float kFadedEdge = 0.25F;
// What floats on the canvas (the bar, the map): how far in from its corner, its corners, and
// its shadow, as a menu's (blurred over 12, 4 below).
constexpr int kFloatMargin = 12;
constexpr double kFloatRadius = 8;
constexpr int kFloatShadowMargin = 16;
// The map: no wider than this much of the view, nor taller than that much of it, and none in a
// view narrower than this.
constexpr double kMapWidth = 0.35;
constexpr double kMapHeight = 0.5;
constexpr int kMapView = 300;
constexpr int kEdgeReach = 5;  // how near an edge the pointer is on it, in pixels
// The canvas's dots: one every 20 scene units, spread out further while they'd be closer than
// 10 pixels.
constexpr double kDotStep = 20;
constexpr double kDotMinPx = 10;

std::int64_t cell_key(std::int64_t cx, std::int64_t cy) { return (cy << 32) ^ (cx & 0xffffffff); }

/// A cached drawing's zoom, in steps of a quarter of a doubling.
int bucket_of(double scale) { return static_cast<int>(std::lround(std::log2(scale) * 4)); }
double scale_of(int bucket) { return std::exp2(bucket / 4.0); }

/// A shadow image cut in nine where its blur is even, its corners and sides stretched round
/// `r`: an image of a rounded square `reach` from its blur on every side, `margin` round it and
/// `drop` more below.
void stretch_shadow(QPainter& p, const QPixmap& image, double margin, double reach, double drop, const QRectF& r) {
  const double dpr = image.devicePixelRatio();
  const double m = margin;
  const double w = image.width() / dpr, h = image.height() / dpr;
  const double sx[4] = {0, m + reach, w - (m + reach), w};
  const double sy[4] = {0, m + drop + reach, h - (m + reach), h};
  // A card smaller than the blur's reach squeezes the corners.
  const double kx = std::min(1.0, r.width() / (2 * reach)), ky = std::min(1.0, r.height() / (2 * reach));
  const QRectF t = r.adjusted(-m, -m, m, m + drop);
  const double tx[4] = {t.left(), t.left() + m + reach * kx, t.right() - (m + reach * kx), t.right()};
  const double ty[4] = {t.top(), t.top() + m + (drop + reach) * ky, t.bottom() - (m + reach * ky), t.bottom()};
  for (int i = 0; i < 3; ++i) {
    for (int j = 0; j < 3; ++j) {
      if (i == 1 && j == 1) continue;  // under the card
      const QRectF target(QPointF(tx[i], ty[j]), QPointF(tx[i + 1], ty[j + 1]));
      const QRectF source(QPointF(sx[i] * dpr, sy[j] * dpr), QPointF(sx[i + 1] * dpr, sy[j + 1] * dpr));
      if (target.width() > 0 && target.height() > 0) p.drawPixmap(target, image, source);
    }
  }
}

/// The labels' font: the code's, a little smaller, as the headers' is.
QFont label_font(const settings::Store& store) {
  QFont f = code_font(store);
  if (f.pointSizeF() > 0) f.setPointSizeF(f.pointSizeF() * (11.0 / 11.5));  // lint:allow(raw-size): a label's text against the rows', a scale of the code font
  return f;
}

double label_height(const QFont& font) { return std::ceil(QFontMetricsF(font).height()) + 2 * kLabelPadY; }

/// Calls `f` with the key of each of the index's cells that `r` meets.
template <class F>
void each_cell(const QRectF& r, F&& f) {
  const auto x0 = static_cast<std::int64_t>(std::floor(r.left() / kCell)), x1 = static_cast<std::int64_t>(std::floor(r.right() / kCell));
  const auto y0 = static_cast<std::int64_t>(std::floor(r.top() / kCell)), y1 = static_cast<std::int64_t>(std::floor(r.bottom() / kCell));
  for (std::int64_t y = y0; y <= y1; ++y) {
    for (std::int64_t x = x0; x <= x1; ++x) f(cell_key(x, y));
  }
}

/// A card's outline: `r` with its corners rounded, no more than its sides allow.
double card_radius(const QRectF& r) { return std::min({kRadius, r.width() / 2, r.height() / 2}); }

/// A card's header: the top `height` of `r`, its upper corners rounded as the card's are.
QPainterPath header_path(const QRectF& r, double height, double radius) {
  const double rr = std::min(radius, height);
  QPainterPath path;
  path.moveTo(r.left(), r.top() + height);
  path.lineTo(r.left(), r.top() + rr);
  path.arcTo(QRectF(r.left(), r.top(), 2 * rr, 2 * rr), 180, -90);
  path.lineTo(r.right() - rr, r.top());
  path.arcTo(QRectF(r.right() - 2 * rr, r.top(), 2 * rr, 2 * rr), 90, -90);
  path.lineTo(r.right(), r.top() + height);
  path.closeSubpath();
  return path;
}

/// A route with each jog narrower than `jog` taken out: a step sideways between two runs the same
/// way, too short for its two bends, which would squeeze into an S. The run into the target moves
/// over (its tip slides along the target's edge); a jog at the start moves the start instead, so a
/// branch's ports stay where they are unless the jog is all there is; elsewhere the bend after it.
/// An end other edges share stays with them: the other end moves for it, or the jog is kept.
struct Ends {
  bool start_shared = false, tip_shared = false;
  double left = -1e300, right = 1e300;  ///< how far the start can go along its vertex
};
std::vector<graph::Point> straightened(std::vector<graph::Point> pts, double jog, const Ends& ends) {
  constexpr double kSame = 0.01;
  for (std::size_t i = 1; i + 2 < pts.size(); ++i) {
    const graph::Point a = pts[i - 1], b = pts[i], c = pts[i + 1], d = pts[i + 2];
    const bool down = std::abs(b.x - a.x) < kSame && std::abs(d.x - c.x) < kSame && std::abs(c.y - b.y) < kSame && (b.y - a.y) * (d.y - c.y) > 0;
    const bool across = std::abs(b.y - a.y) < kSame && std::abs(d.y - c.y) < kSame && std::abs(c.x - b.x) < kSame && (b.x - a.x) * (d.x - c.x) > 0;
    const double step = down ? std::abs(c.x - b.x) : across ? std::abs(c.y - b.y) : jog;
    if (step >= jog || step < kSame) continue;
    const auto onto = [&](graph::Point& p, const graph::Point& line) { (down ? p.x : p.y) = down ? line.x : line.y; };
    const bool first = i == 1, last = i + 2 == pts.size() - 1;
    const bool start_moves = first && !ends.start_shared && (!down || (c.x >= ends.left && c.x <= ends.right));
    if (start_moves && (!last || ends.tip_shared)) {
      onto(pts[0], c);
    } else if (!last || !ends.tip_shared) {
      onto(pts[i + 2], b);
    } else {
      continue;
    }
    pts.erase(pts.begin() + static_cast<std::ptrdiff_t>(i), pts.begin() + static_cast<std::ptrdiff_t>(i) + 2);
    i = 0;  // what's left looked at again
  }
  return pts;
}

/// An edge's route as a path, each bend rounded by up to `radius` (half of a shorter run at most).
void add_route(QPainterPath& path, const std::vector<graph::Point>& points, double radius) {
  path.moveTo(points.front().x, points.front().y);
  for (std::size_t i = 1; i + 1 < points.size(); ++i) {
    const QPointF a(points[i - 1].x, points[i - 1].y), b(points[i].x, points[i].y), c(points[i + 1].x, points[i + 1].y);
    const QPointF in = b - a, out = c - b;
    const double l_in = std::hypot(in.x(), in.y()), l_out = std::hypot(out.x(), out.y());
    const double r = std::min({radius, l_in / 2, l_out / 2});
    const double turn = std::abs(in.x() * out.y() - in.y() * out.x());
    if (r < 0.01 || turn < 1e-6 * l_in * l_out) {
      path.lineTo(b);
      continue;
    }
    path.lineTo(b - in / l_in * r);
    path.quadTo(b, b + out / l_out * r);
  }
  path.lineTo(points.back().x, points.back().y);
}

}  // namespace

// --- TextGraphContent ---

TextGraphContent::TextGraphContent(std::vector<QStringList> lines, std::vector<QString> names, QFont font)
    : lines_(std::move(lines)), names_(std::move(names)), font_(std::move(font)) {
  const QFontMetricsF m(font_);
  line_height_ = std::ceil(m.height());
  char_width_ = m.horizontalAdvance(QLatin1Char('M'));
  ascent_ = m.ascent();
}

void TextGraphContent::paint_rows(QPainter& p, graph::Vertex v, const QRectF& rect) {
  if (v >= lines_.size()) return;
  p.setFont(font_);
  double y = rect.top() + padding() + ascent_;
  for (const QString& line : lines_[v]) {
    if (y - ascent_ > rect.bottom()) break;
    p.drawText(QPointF(rect.left() + padding(), y), line);
    y += line_height_;
  }
}

std::vector<float> TextGraphContent::row_lengths(graph::Vertex v) {
  std::vector<float> out;
  if (v >= lines_.size()) return out;
  qsizetype widest = 1;
  for (const QString& line : lines_[v]) widest = std::max(widest, line.size());
  for (const QString& line : lines_[v]) out.push_back(static_cast<float>(line.size()) / static_cast<float>(widest));
  return out;
}

QString TextGraphContent::name(graph::Vertex v) { return v < names_.size() ? names_[v] : QString::number(v); }

QString TextGraphContent::text(graph::Vertex v) { return v < lines_.size() ? lines_[v].join(QLatin1Char('\n')) : QString(); }

std::vector<graph::Size> TextGraphContent::sizes() const {
  std::vector<graph::Size> out;
  for (const QStringList& lines : lines_) {
    qsizetype widest = 0;
    for (const QString& line : lines) widest = std::max(widest, line.size());
    out.push_back({static_cast<double>(widest) * char_width_ + 2 * padding(), static_cast<double>(std::max<qsizetype>(1, lines.size())) * line_height_ + 2 * padding()});
  }
  return out;
}

// --- The satellite view ---

/// The map: the whole graph small in a corner, its vertices as shapes, the focused one marked
/// and what's in view outlined; a click or a drag moves the view.
class GraphView::Satellite : public QWidget {
 public:
  explicit Satellite(GraphView* view) : QWidget(view), view_(view) {
    setObjectName(QStringLiteral("GraphSatellite"));
    setCursor(Qt::PointingHandCursor);
  }

  void invalidate() {
    image_ = QPixmap();
    update();
  }

  void place() {
    const GraphScene* s = view_->scene();
    // With all of the graph in view it would show the same again, over it.
    if (s == nullptr || !view_->satellite_on_ || !view_->satellite_allowed_ || view_->width() < kMapView || s->layout.bounds.w <= 0 || s->layout.bounds.h <= 0 ||
        view_->whole_in_view()) {
      if (!isHidden()) {
        hide();
        view_->update();  // its shadow
      }
      return;
    }
    // The graph inside a frame of kPad, its longer side as long as asked, in a small view less.
    const graph::Rect b = s->layout.bounds;
    const double k = std::min({(view_->satellite_size_ - 2 * kPad) / std::max(b.w, b.h), (view_->width() * kMapWidth - 2 * kPad) / b.w, (view_->height() * kMapHeight - 2 * kPad) / b.h});
    const QSize size(std::max(32, static_cast<int>(b.w * k + 2 * kPad)), std::max(32, static_cast<int>(b.h * k + 2 * kPad)));
    const int margin = kFloatMargin;
    const QString& corner = view_->satellite_corner_;
    const int x = corner.endsWith(QStringLiteral("left")) ? margin : view_->width() - size.width() - margin;
    int y = corner.startsWith(QStringLiteral("top")) ? margin : view_->height() - size.height() - margin;
    // In the bar's corner, under the bar.
    if (const QWidget* bar = view_->tools(); corner == QStringLiteral("top-left") && bar != nullptr && !bar->isHidden()) y = bar->geometry().bottom() + 1 + margin;
    if (size != this->size()) image_ = QPixmap();
    setGeometry(x, y, size.width(), size.height());
    if (!isHidden()) return;
    show();
    raise();
    view_->update();
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    const GraphScene* s = view_->scene();
    if (s == nullptr) return;
    const graph::Rect b = s->layout.bounds;
    const double k = scale();
    const QPointF at = offset();
    const auto mapped = [&](const QRectF& r) { return QRectF(at + QPointF((r.left() - b.x) * k, (r.top() - b.y) * k), r.size() * k); };
    const auto block = [&](QPainter& p, graph::Vertex v) {
      const QRectF r = mapped(view_->vertex_rect(v));
      const double radius = std::min({2.0, r.width() / 2, r.height() / 2});
      p.drawRoundedRect(r, radius, radius);
    };
    if (image_.isNull() || generation_ != view_->theme_generation_) {
      // Its frame and the vertices, drawn once; the focus and the view drawn over them.
      generation_ = view_->theme_generation_;
      image_ = QPixmap(size() * devicePixelRatioF());
      image_.setDevicePixelRatio(devicePixelRatioF());
      image_.fill(Qt::transparent);
      QPainter p(&image_);
      p.setRenderHint(QPainter::Antialiasing);
      p.setPen(QPen(view_->color("graph.vertex_border"), 1));
      p.setBrush(view_->color("graph.satellite"));
      p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), kFloatRadius, kFloatRadius);
      p.setPen(Qt::NoPen);
      p.setBrush(view_->color("graph.greek"));
      for (graph::Vertex v = 0; v < s->graph.size(); ++v) block(p, v);
    }
    QPainter p(this);
    p.drawPixmap(0, 0, image_);
    p.setRenderHint(QPainter::Antialiasing);
    const graph::Vertex focus = view_->focus_;
    if (focus != graph::kNoVertex && focus < s->graph.size()) {
      p.setPen(Qt::NoPen);
      p.setBrush(view_->color("graph.focus"));
      block(p, focus);
    }
    // What's in view, inside the frame: all of it, when the view takes in more than the graph.
    const QRectF in_view = mapped(QRectF(view_->to_scene(QPointF(0, 0)), view_->to_scene(QPointF(view_->width(), view_->height())))) & QRectF(rect()).adjusted(3, 3, -3, -3);
    if (in_view.isEmpty()) return;
    QColor line = view_->color("graph.satellite_view");
    QColor wash = line;
    wash.setAlphaF(0.12F);
    p.setPen(QPen(line, 1.5));
    p.setBrush(wash);
    p.drawRoundedRect(in_view.adjusted(0.75, 0.75, -0.75, -0.75), 3, 3);
  }

  void mousePressEvent(QMouseEvent* e) override { move_view(e->position()); }
  void mouseMoveEvent(QMouseEvent* e) override {
    if (e->buttons() & Qt::LeftButton) move_view(e->position());
  }

 private:
  static constexpr double kPad = 8;  ///< round the graph, inside the frame

  /// Scene units to the map's, and where the graph's top left is in it.
  [[nodiscard]] double scale() const {
    const graph::Rect b = view_->scene()->layout.bounds;
    return std::min((width() - 2 * kPad) / std::max(b.w, 1.0), (height() - 2 * kPad) / std::max(b.h, 1.0));
  }
  [[nodiscard]] QPointF offset() const {
    const graph::Rect b = view_->scene()->layout.bounds;
    const double k = scale();
    return {(width() - b.w * k) / 2, (height() - b.h * k) / 2};
  }

  void move_view(QPointF at) {
    const GraphScene* s = view_->scene();
    if (s == nullptr) return;
    const graph::Rect b = s->layout.bounds;
    const double k = scale();
    const QPointF center = QPointF(b.x, b.y) + (at - offset()) / k;
    view_->set_origin(center - QPointF(view_->width(), view_->height()) / (2 * view_->scale_));
  }

  GraphView* view_;
  QPixmap image_;
  std::uint64_t generation_ = 0;
};

// --- The floating bar ---

/// On the canvas's top left: a tab's own controls, then zoom out, the zoom (a click: actual
/// size), zoom in, fit, the map and the key, and how much of the graph is shown where that's not
/// all of it.
class GraphView::Tools : public QWidget {
 public:
  explicit Tools(GraphView* view) : QWidget(view), view_(view) {
    setObjectName(QStringLiteral("GraphTools"));
    setAttribute(Qt::WA_NoMousePropagation);  // a click between its buttons isn't one on the canvas
    row_ = new QHBoxLayout(this);
    row_->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, metrics::bar_margin);
    row_->setSpacing(metrics::tight);
    lead_rule_ = rule();
    out_ = bar_button("zoom-out", GraphView::tr("Zoom Out"), this);
    zoom_ = new QToolButton(this);
    zoom_->setObjectName(QStringLiteral("GraphToolsZoom"));
    zoom_->setToolTip(GraphView::tr("Actual Size"));
    zoom_->setAutoRaise(true);
    in_ = bar_button("zoom-in", GraphView::tr("Zoom In"), this);
    zoom_rule_ = rule();
    auto* fit = bar_button("scan", GraphView::tr("Zoom to Window"), this);
    map_ = bar_button("map", GraphView::tr("Map: the whole graph, with what's in view outlined"), this);
    map_->setObjectName(QStringLiteral("GraphToolsMap"));
    map_->setCheckable(true);
    key_ = bar_button("swatch-book", GraphView::tr("Key: What the Colors Mean"), this);
    key_->setObjectName(QStringLiteral("GraphToolsKey"));
    part_rule_ = rule();
    part_ = new QToolButton(this);
    part_->setObjectName(QStringLiteral("GraphToolsPart"));
    part_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    part_->setLayoutDirection(Qt::RightToLeft);  // the cross after the words
    part_->setIcon(icon("x"));
    part_->setIconSize(QSize(metrics::close_icon, metrics::close_icon));
    part_->setAutoRaise(true);
    for (QWidget* w : std::initializer_list<QWidget*>{lead_rule_, out_, zoom_, in_, zoom_rule_, fit, map_, key_, part_rule_, part_}) row_->addWidget(w);
    for (QWidget* w : std::initializer_list<QWidget*>{lead_rule_, part_rule_, part_}) w->hide();
    set_tip_command(out_, QStringLiteral("graph.zoom_out"));
    set_tip_command(zoom_, QStringLiteral("graph.actual_size"));
    set_tip_command(in_, QStringLiteral("graph.zoom_in"));
    set_tip_command(fit, QStringLiteral("graph.fit"));
    connect(out_, &QToolButton::clicked, view, &GraphView::zoom_out);
    connect(zoom_, &QToolButton::clicked, view, &GraphView::actual_size);
    connect(in_, &QToolButton::clicked, view, &GraphView::zoom_in);
    connect(fit, &QToolButton::clicked, view, &GraphView::fit);
    connect(map_, &QToolButton::clicked, this, [this](bool on) {
      if (view_->store_.set(keys::graph_satellite.name, on, settings::Scope::User)) {
        (void)settings::save_scope(view_->store_, settings::Scope::User, settings::standard_dirs().user);
      }
    });
    connect(key_, &QToolButton::clicked, this, [this] { open_key(); });
    connect(part_, &QToolButton::clicked, view, &GraphView::everything_requested);
  }

  /// A tab's own control, before the rest; a rule between them and the zoom.
  void insert(QWidget* w, QWidget* narrow) {
    for (QWidget* each : {w, narrow}) {
      if (each == nullptr) continue;
      each->setParent(this);
      row_->insertWidget(leading_++, each);
    }
    own_.push_back({w, narrow});
    place();
  }

  void show_part(int shown, int total, const QString& what) {
    part_short_ = total > 0 ? GraphView::tr("%1 of %2").arg(shown).arg(total) : QString();
    part_long_ = total > 0 ? part_short_ + QLatin1Char(' ') + what : QString();
    part_->setToolTip(total > 0 ? GraphView::tr("%1 shown: show them all").arg(part_long_) : QString());
    place();
  }

  void refresh() {
    zoom_->setText(QStringLiteral("%1%").arg(std::lround(view_->scale_ * 100)));
    map_->setChecked(view_->satellite_on_);
  }

  void place() {
    if (view_->scene() == nullptr || !view_->tools_on_) {
      hide();
      return;
    }
    // The zoom as wide as its widest, as the style draws it: nothing moves as the zoom changes.
    zoom_->ensurePolished();
    zoom_->setText(QStringLiteral("%1%").arg(std::lround(view_->max_zoom_ * 100)));
    zoom_->setFixedWidth(zoom_->sizeHint().width());
    refresh();
    has_key_ = !view_->key().empty();
    // One part less at a time till the rest fits.
    const int room = view_->width() - 2 * kFloatMargin;
    for (int gone = 0; gone <= kAllGone; ++gone) {
      leave_out(gone);
      if (sizeHint().width() <= room) break;
    }
    resize(sizeHint());
    move(kFloatMargin, kFloatMargin);
    show();
    raise();
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(view_->color("ui.raised_border"), 1));
    p.setBrush(view_->color("ui.floating"));
    p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), kFloatRadius, kFloatRadius);
  }

 private:
  struct Own {
    QWidget* whole = nullptr;
    QWidget* narrow = nullptr;
  };

  /// The bar with the first `gone` of its parts left out or made shorter, the least missed first.
  static constexpr int kAllGone = 7;
  void leave_out(int gone) {
    for (const Own& own : own_) {
      const bool narrow = gone >= 1 && own.narrow != nullptr;
      own.whole->setVisible(!narrow);
      if (own.narrow != nullptr) own.narrow->setVisible(narrow);
    }
    const bool part = !part_long_.isEmpty() && gone < 7;
    if (part) part_->setText(gone < 2 ? part_long_ : part_short_);
    part_->setVisible(part);
    part_rule_->setVisible(part);
    map_->setVisible(view_->satellite_allowed_ && view_->width() >= kMapView && gone < 3);  // a graph too narrow for a map has no button for it
    key_->setVisible(has_key_ && gone < 4);
    zoom_->setVisible(gone < 5);
    const bool zooms = gone < 6;
    for (QWidget* w : std::initializer_list<QWidget*>{out_, in_, zoom_rule_}) w->setVisible(zooms);
    lead_rule_->setVisible(!own_.empty());
  }

  void open_key() {
    auto* card = new Popover(key_);
    card->setObjectName(QStringLiteral("GraphKey"));
    QVBoxLayout* rows = card->padded();
    rows->setSpacing(space(Space::XS));
    const int high = icon_px(IconSize::Row), wide = high * 3 / 2;
    const qreal dpr = devicePixelRatioF();
    for (const KeyRow& row : view_->key()) {
      // An edge as a stretch of it, a vertex as a small card in its fill.
      QPixmap swatch(QSize(wide, high) * dpr);
      swatch.setDevicePixelRatio(dpr);
      swatch.fill(Qt::transparent);
      {
        QPainter p(&swatch);
        p.setRenderHint(QPainter::Antialiasing);
        if (row.vertex) {
          const QRectF box = QRectF(0, 0, wide, high).adjusted(1.5, 1.5, -1.5, -1.5);
          p.setPen(QPen(view_->color("graph.vertex_border"), 1));
          p.setBrush(view_->color("graph.vertex"));
          p.drawRoundedRect(box, 3, 3);
          p.setBrush(row.color);
          p.drawRoundedRect(box, 3, 3);
        } else {
          p.setPen(QPen(row.color, 2, row.dashed ? Qt::DashLine : Qt::SolidLine, Qt::FlatCap));
          p.drawLine(QPointF(0, high / 2.0), QPointF(wide, high / 2.0));
        }
      }
      auto* line = new QHBoxLayout;
      line->setSpacing(space(Space::S));
      auto* mark = new QLabel(card);
      mark->setPixmap(swatch);
      line->addWidget(mark);
      line->addWidget(new QLabel(row.name, card), 1);
      rows->addLayout(line);
    }
    card->open_at(key_);
  }

  QFrame* rule() {
    auto* line = new QFrame(this);
    line->setObjectName(QStringLiteral("GraphToolsRule"));
    line->setFixedSize(1, 16);
    return line;
  }

  GraphView* view_;
  QHBoxLayout* row_ = nullptr;
  QFrame *lead_rule_ = nullptr, *zoom_rule_ = nullptr, *part_rule_ = nullptr;
  QToolButton *out_ = nullptr, *zoom_ = nullptr, *in_ = nullptr, *map_ = nullptr, *key_ = nullptr, *part_ = nullptr;
  std::vector<Own> own_;  ///< the tab's controls
  int leading_ = 0;
  bool has_key_ = false;
  QString part_long_, part_short_;
};

// --- GraphView ---

GraphView::GraphView(settings::Store& store, QWidget* parent) : QWidget(parent), store_(store) {
  setObjectName(QStringLiteral("GraphView"));
  setFocusPolicy(Qt::StrongFocus);
  setMouseTracking(true);
  setAttribute(Qt::WA_OpaquePaintEvent);
  read_settings();
  card_font_ = font();
  card_font_.setPixelSize(11);  // lint:allow(raw-size): the cards' text at zoom 1, scaled with the zoom
  settle_ = new QTimer(this);
  settle_->setSingleShot(true);
  settle_->setInterval(kSettleMs);
  connect(settle_, &QTimer::timeout, this, [this] {
    interacting_ = false;
    update();
  });
  satellite_ = new Satellite(this);
  satellite_->hide();
  tools_ = new Tools(this);
  tools_->hide();
  connect(this, &GraphView::view_changed, tools_, [this] {
    tools_->refresh();
    satellite_->place();
  });
  if (auto* themes = ThemeManager::instance()) {
    theme_generation_ = themes->generation();
    connect(themes, &ThemeManager::changed, this, [this] {
      if (auto* t = ThemeManager::instance()) theme_generation_ = t->generation();
      drop_cache();
      satellite_->invalidate();
      update();
    });
  }
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& key : changed) {
      if (!key.starts_with("graph.view.")) continue;
      QMetaObject::invokeMethod(this, [this] {
        read_settings();
        drop_cache();
        satellite_->invalidate();
        place_floats();
        update();
      }, Qt::QueuedConnection);
      return;
    }
  });
}

GraphView::~GraphView() = default;

QWidget* GraphView::satellite() const { return satellite_; }

QWidget* GraphView::tools() const { return tools_; }

void GraphView::add_tool(QWidget* w, QWidget* narrow) { tools_->insert(w, narrow); }

void GraphView::add_choice(QWidget* switched, QButtonGroup* buttons) {
  auto* one = new QToolButton;
  one->setObjectName(QStringLiteral("GraphToolsChoice"));
  one->setPopupMode(QToolButton::InstantPopup);
  one->setAutoRaise(true);
  auto* menu = new ItemMenu(one);
  connect(menu, &QMenu::aboutToShow, buttons, [menu, buttons] {
    menu->clear();
    for (QAbstractButton* b : buttons->buttons()) {
      QAction* a = menu->addAction(b->text(), b, [b] { b->click(); });
      a->setToolTip(b->toolTip());
      a->setCheckable(true);
      a->setChecked(b->isChecked());
    }
  });
  one->setMenu(menu);
  const auto say = [one, buttons] {
    const QAbstractButton* on = buttons->checkedButton();
    one->setText(on != nullptr ? on->text() : tr("Shown"));
  };
  say();
  connect(buttons, &QButtonGroup::idToggled, one, [this, say] {
    say();
    tools_->place();
  });
  tools_->insert(switched, one);
}

void GraphView::set_part_shown(int shown, int total, const QString& what) { tools_->show_part(shown, total, what); }

void GraphView::set_all_shown() { tools_->show_part(0, 0, {}); }

void GraphView::place_floats() {
  tools_->place();
  satellite_->place();
  place_find_bar();
  update();  // their shadows
}

void GraphView::place_find_bar() {
  if (find_bar_ == nullptr) return;
  const QSize wanted = find_bar_->sizeHint();
  const int w = std::min(wanted.width(), width() - 2 * kFloatMargin);
  const int x = width() - w - kFloatMargin;
  // Under the bar where the two would meet.
  const bool meets = !tools_->isHidden() && tools_->geometry().right() + kFloatMargin >= x;
  find_bar_->setGeometry(x, meets ? tools_->geometry().bottom() + 1 + kFloatMargin : kFloatMargin, w, wanted.height());
}

bool GraphView::whole_in_view() const {
  const graph::Rect b = layout_.bounds;
  return QRectF(rect()).adjusted(-1, -1, 1, 1).contains(QRectF(to_view(QPointF(b.x, b.y)), to_view(QPointF(b.right(), b.bottom()))));
}

// --- Finding -------------------------------------------------------------------------------------

FindBar& GraphView::find_bar() {
  if (find_bar_ == nullptr) {
    FindBar::Target target;
    target.set = [this](const QString& text, bool case_sensitive, bool regex) { return find(text, case_sensitive, regex); };
    target.next = [this](bool forward, bool from_focus) { find_next(forward, from_focus); };
    target.cancel = [] {};
    target.placeholder = tr("Find in graph");
    find_bar_ = new FindBar(std::move(target), this);
    find_bar_->setAttribute(Qt::WA_NoMousePropagation);
    place_find_bar();
  }
  return *find_bar_;
}

QString GraphView::find(const QString& text, bool case_sensitive, bool regex) {
  QString wrong;
  const Qt::CaseSensitivity sensitivity = case_sensitive ? Qt::CaseSensitive : Qt::CaseInsensitive;
  if (text.isEmpty()) {
    finds_ = nullptr;
  } else if (regex) {
    const QRegularExpression pattern(text, case_sensitive ? QRegularExpression::NoPatternOption : QRegularExpression::CaseInsensitiveOption);
    if (!pattern.isValid()) wrong = pattern.errorString();
    finds_ = [pattern](const QString& in) { return pattern.isValid() && pattern.match(in).hasMatch(); };
  } else {
    finds_ = [text, sensitivity](const QString& in) { return in.contains(text, sensitivity); };
  }
  mark_found();
  return wrong;
}

void GraphView::mark_found() {
  std::vector<graph::Vertex> found;
  if (finds_ && scene_ && content_) {
    for (graph::Vertex v = 0; v < scene_->graph.size(); ++v) {
      if (finds_(content_->text(v))) found.push_back(v);
    }
  }
  // The one stepped to stays: the bar asks for the same words again before each step.
  set_marked(found, std::ranges::find(found, current_hit_) != found.end() ? current_hit_ : graph::kNoVertex);
}

void GraphView::find_next(bool forward, bool from_focus) {
  const auto n = static_cast<long long>(hits_.size());
  // On from the last match, or from the focused vertex, that one too.
  const bool on = !from_focus && current_hit_ != graph::kNoVertex;
  const long long from = on ? static_cast<long long>(current_hit_) + (forward ? 1 : -1) : focus_ != graph::kNoVertex ? focus_ : forward ? 0 : n - 1;
  for (long long i = 0; i < n; ++i) {
    const long long at = from + (forward ? i : -i);
    const auto v = static_cast<graph::Vertex>((at % n + n) % n);
    if (hits_[v] == 0) continue;
    current_hit_ = v;
    set_focused(v, true);
    update();
    const auto marked = [this](graph::Vertex to) { return std::count_if(hits_.begin(), hits_.begin() + static_cast<std::ptrdiff_t>(to), [](auto hit) { return hit != 0; }); };
    find_bar_->finished(true, at < 0 || at >= n, FindBar::which_of(marked(v + 1), marked(static_cast<graph::Vertex>(n))));
    return;
  }
  find_bar_->finished(false, false);
}

void GraphView::select_all() {
  std::ranges::fill(selected_, 1);
  update();
  Q_EMIT selection_changed();
}

// --- The key -------------------------------------------------------------------------------------

std::vector<GraphView::KeyRow> GraphView::key() const {
  std::vector<KeyRow> out;
  if (!scene_) return out;
  std::set<QString> used(scene_->edge_tokens.begin(), scene_->edge_tokens.end());
  std::vector<QStringList> names;
  // Kinds that share a color share a row.
  const auto add = [&](const QColor& c, const QString& name, bool vertex) {
    for (std::size_t i = 0; i < out.size(); ++i) {
      if (out[i].color != c || out[i].vertex != vertex) continue;
      if (!names[i].contains(name)) names[i] << name;
      return;
    }
    out.push_back({c, name, vertex, false});
    names.push_back({name});
  };
  for (const GraphKey& k : scene_->key) {
    if (!k.vertex && !used.contains(k.token)) continue;
    QColor c = color(k.token.toLatin1().constData());
    if (k.vertex) c.setAlphaF(kVertexTint);
    add(c, k.name, k.vertex);
  }
  // An entry's and an exit's fills, where they're not said in words.
  const GraphDetail d = detail();
  if (d == GraphDetail::Card || d == GraphDetail::Shape || content_ == nullptr || content_->header_height() <= 0) {
    const auto any = [](const std::vector<bool>& flags) { return std::ranges::find(flags, true) != flags.end(); };
    if (any(scene_->entries)) add(color("graph.entry"), tr("Entry"), true);
    if (any(scene_->exits)) add(color("graph.exit"), tr("Exit"), true);
  }
  for (std::size_t i = 0; i < out.size(); ++i) {
    for (qsizetype k = 1; k < names[i].size(); ++k) {
      const QString& name = names[i][k];
      out[i].name += (k + 1 == names[i].size() ? tr(" or ") : QStringLiteral(", ")) + name.left(1).toLower() + name.mid(1);
    }
  }
  if (!out.empty() && std::ranges::any_of(layout_.routes, [](const graph::EdgeRoute& r) { return r.back; })) {
    out.push_back({color("graph.edge"), tr("Back to an earlier one"), false, true});
  }
  return out;
}

void GraphView::paint_float_shadow(QPainter& p, const QRectF& r) {
  if (colors_.shadow.alpha() == 0) return;
  const double dpr = devicePixelRatioF();
  if (float_shadow_.isNull() || float_shadow_.devicePixelRatio() != dpr) {
    const int side = 2 * kMenuShadowBlur + 2;
    const QSize size(side + 2 * kFloatShadowMargin, side + 2 * kFloatShadowMargin + kMenuShadowDrop);
    QColor c = colors_.shadow;
    c.setAlphaF(c.alphaF() * 0.6F);  // lighter than a card's: it floats over them
    float_shadow_ = QPixmap::fromImage(drop_shadow(size, QRect(kFloatShadowMargin, kFloatShadowMargin, side, side), kFloatRadius, kMenuShadowBlur, kMenuShadowDrop, c, dpr));
  }
  p.setRenderHint(QPainter::SmoothPixmapTransform, true);
  stretch_shadow(p, float_shadow_, kFloatShadowMargin, kMenuShadowBlur, kMenuShadowDrop, r);
}

void GraphView::read_settings() {
  animation_on_ = store_.get(keys::graph_animation);
  mouse_relative_ = store_.get(keys::graph_mouse_relative_zoom);
  wheel_pans_ = store_.get(keys::graph_scroll_wheel_pans);
  on_open_ = QString::fromStdString(store_.get(keys::graph_on_open));
  readable_px_ = store_.get(keys::graph_readable_px);
  greek_px_ = store_.get(keys::graph_greek_px);
  label_px_ = store_.get(keys::graph_label_px);
  card_px_ = static_cast<int>(store_.get(keys::graph_card_px));
  max_zoom_ = store_.get(keys::graph_max_zoom);
  edge_width_ = store_.get(keys::graph_edge_width);
  satellite_on_ = store_.get(keys::graph_satellite);
  tools_on_ = store_.get(keys::graph_tools);
  satellite_corner_ = QString::fromStdString(store_.get(keys::graph_satellite_corner));
  satellite_size_ = static_cast<int>(store_.get(keys::graph_satellite_size));
  popups_ = store_.get(keys::graph_popups);
  cache_limit_ = static_cast<std::size_t>(store_.get(keys::graph_cache_mb)) << 20;
}

void GraphView::set_satellite_allowed(bool on) {
  satellite_allowed_ = on;
  place_floats();
}

QColor GraphView::color(const char* token) const {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return palette().color(QPalette::Text);
}

void GraphView::refresh_colors() {
  colors_generation_ = theme_generation_;
  colors_ = {color("graph.background"), color("graph.vertex"), color("graph.vertex_border"), color("graph.vertex_text"), color("graph.entry"), color("graph.exit"),
              color("graph.focus"), color("graph.selected"), color("graph.hover"), color("graph.greek"), color("ui.secondary_text"),
              color("graph.search_hit"), color("graph.search_current"), color("graph.satellite"), color("graph.satellite_view"),
              color("graph.rubber_band"), color("graph.group"), color("graph.vertex_header"), color("graph.vertex_rule"), color("graph.canvas_dot"),
              color("graph.shadow")};
  shadow_ = {};
  float_shadow_ = {};
  dot_ = {};
  edge_colors_.clear();
  if (!scene_) return;
  std::unordered_map<QString, QColor> by_token;
  for (graph::EdgeId e = 0; e < scene_->graph.edge_count(); ++e) {
    const QString token = e < scene_->edge_tokens.size() && !scene_->edge_tokens[e].isEmpty() ? scene_->edge_tokens[e] : QStringLiteral("graph.edge");
    auto it = by_token.find(token);
    if (it == by_token.end()) it = by_token.emplace(token, color(token.toLatin1().constData())).first;
    QColor c = it->second;
    if (e < scene_->edge_alpha.size()) c.setAlphaF(c.alphaF() * std::clamp(scene_->edge_alpha[e], 0.0F, 1.0F));
    edge_colors_.push_back(c);
  }
}

void GraphView::set_scene(std::shared_ptr<const GraphScene> scene, std::shared_ptr<GraphContent> content) {
  scene_ = std::move(scene);
  content_ = std::move(content);
  drop_cache();
  card_text_.clear();
  layout_ = scene_ ? scene_->layout : graph::Layout{};
  label_font_ = label_font(store_);
  straighten_routes();
  refresh_colors();
  const std::size_t n = scene_ ? scene_->graph.size() : 0;
  const std::size_t m = scene_ ? scene_->graph.edge_count() : 0;
  selected_.assign(n, 0);
  hits_.assign(n, 0);
  vertex_colors_.clear();
  if (scene_) vertex_colors_ = scene_->vertex_colors;
  vertex_colors_.resize(n);
  overlays_.clear();
  hover_edges_.assign(m, 0);
  focus_edges_.assign(m, 0);
  focus_ = hover_ = current_hit_ = graph::kNoVertex;
  spotlight_ = false;
  fitted_ = false;
  build_index();
  if (finds_) mark_found();  // the find bar's, in the new graph
  satellite_->invalidate();
  place_floats();
  if (scene_ && n > 0) {
    if (on_open_ == QStringLiteral("actual")) {
      scale_ = 1;
      const QRectF first = vertex_rect(0);
      origin_ = QPointF(first.center().x() - width() / 2.0, first.top() - top_margin());
      clamp_origin();
    } else {
      fit();
    }
  }
  update();
  Q_EMIT view_changed();
  Q_EMIT scene_changed();
}

void GraphView::straighten_routes() {
  // How many edges start or end at each place, a sixteenth of a unit apart at most.
  std::map<std::pair<long long, long long>, int> starts, tips;
  const auto place = [](const graph::Point& p) { return std::pair{std::llround(p.x * 16), std::llround(p.y * 16)}; };
  for (const graph::EdgeRoute& r : layout_.routes) {
    if (r.points.size() < 2) continue;
    ++starts[place(r.points.front())];
    ++tips[place(r.points.back())];
  }
  routes_.clear();
  routes_.reserve(layout_.routes.size());
  for (graph::EdgeId e = 0; e < layout_.routes.size(); ++e) {
    const std::vector<graph::Point>& points = layout_.routes[e].points;
    Ends ends;
    if (points.size() >= 2) {
      const QRectF from = vertex_rect(scene_->graph.edge(e).from);
      ends = {starts[place(points.front())] > 1, tips[place(points.back())] > 1, from.left() + kRadius, from.right() - kRadius};
    }
    routes_.push_back(straightened(points, 2 * kBend, ends));
  }
  label_rects_.clear();
}

// --- The edges' labels ---------------------------------------------------------------------------

double GraphView::label_room(settings::Store& store) { return label_height(label_font(store)) + 2 * graph::LabelOptions{}.clear + 1; }

bool GraphView::labels_shown(double scale) const { return QFontInfo(label_font_).pixelSize() * scale >= label_px_; }

void GraphView::place_labels() {
  label_rects_.assign(routes_.size(), QRectF());
  if (!scene_) return;
  const QFontMetricsF m(label_font_);
  const double h = label_height(label_font_), most = m.averageCharWidth() * kLabelMost;
  std::vector<graph::EdgeLabel> labels(routes_.size());
  for (graph::EdgeId e = 0; e < routes_.size() && e < scene_->edge_labels.size(); ++e) {
    const QString& text = scene_->edge_labels[e];
    if (text.isEmpty()) continue;
    const double whole = std::min(m.horizontalAdvance(text), most);
    const double least = std::min(whole, m.horizontalAdvance(text.left(kLabelLeast) + QChar(0x2026)));
    labels[e] = {{std::ceil(whole) + 2 * kLabelPad, h}, std::ceil(least) + 2 * kLabelPad, e < scene_->edge_labels_at_end.size() && scene_->edge_labels_at_end[e]};
  }
  std::vector<graph::Rect> vertices;
  vertices.reserve(scene_->graph.size());
  for (graph::Vertex v = 0; v < scene_->graph.size(); ++v) {
    const QRectF r = vertex_rect(v);
    vertices.push_back({r.x(), r.y(), r.width(), r.height()});
  }
  // Arrowheads are the same size on screen at any zoom: room for them at the furthest out that
  // labels are drawn.
  graph::LabelOptions options;
  options.bend = kBend;
  options.arrow = kArrow * std::max(1.0, QFontInfo(label_font_).pixelSize() / std::max(label_px_, 1.0));
  options.gap = options.arrow / 2 + options.clear + 0.5;
  const std::vector<std::optional<graph::Rect>> at = graph::place_labels(scene_->graph, routes_, vertices, labels, options);
  for (graph::EdgeId e = 0; e < at.size(); ++e) {
    if (!at[e]) continue;
    label_rects_[e] = QRectF(at[e]->x, at[e]->y, at[e]->w, at[e]->h);
    // Its edge is drawn while its label is in view.
    each_cell(label_rects_[e], [&](std::int64_t k) {
      auto& list = edge_cells_[k];
      if (std::ranges::find(list, e) == list.end()) list.push_back(e);
    });
  }
}

QRectF GraphView::label_rect(graph::EdgeId e) {
  if (label_rects_.empty()) place_labels();
  return e < label_rects_.size() ? label_rects_[e] : QRectF();
}

graph::EdgeId GraphView::edge_at(QPointF at, double within) const {
  graph::EdgeId nearest = graph::kNoEdge;
  double best = within;
  for_edges(QRectF(at, QSizeF(0, 0)).adjusted(-within, -within, within, within), [&](graph::EdgeId e) {
    const std::vector<graph::Point>& p = routes_[e];
    for (std::size_t i = 0; i + 1 < p.size(); ++i) {
      const QPointF a(p[i].x, p[i].y), d(p[i + 1].x - p[i].x, p[i + 1].y - p[i].y);
      const double length = QPointF::dotProduct(d, d);
      const double t = length > 0 ? std::clamp(QPointF::dotProduct(at - a, d) / length, 0.0, 1.0) : 0;
      const QPointF off = at - (a + d * t);
      if (const double far = std::hypot(off.x(), off.y()); far <= best) {
        best = far;
        nearest = e;
      }
    }
  });
  return nearest;
}

void GraphView::build_index() {
  vertex_cells_.clear();
  edge_cells_.clear();
  label_rects_.clear();  // in the index too
  if (!scene_) return;
  for (graph::Vertex v = 0; v < scene_->graph.size(); ++v) {
    each_cell(vertex_rect(v), [&](std::int64_t k) { vertex_cells_[k].push_back(v); });
  }
  for (graph::EdgeId e = 0; e < routes_.size(); ++e) {
    const auto& pts = routes_[e];
    for (std::size_t i = 0; i + 1 < pts.size(); ++i) {
      const QRectF seg = QRectF(QPointF(pts[i].x, pts[i].y), QPointF(pts[i + 1].x, pts[i + 1].y)).normalized().adjusted(-kArrow, -kArrow, kArrow, kArrow);
      each_cell(seg, [&](std::int64_t k) {
        auto& list = edge_cells_[k];
        if (list.empty() || list.back() != e) list.push_back(e);
      });
    }
  }
  vertex_stamp_.assign(scene_->graph.size(), 0);
  edge_stamp_.assign(layout_.routes.size(), 0);
}

template <class F>
void GraphView::for_vertices(const QRectF& r, F&& f) const {
  if (!scene_) return;
  ++stamp_;
  const auto x0 = static_cast<std::int64_t>(std::floor(r.left() / kCell)), x1 = static_cast<std::int64_t>(std::floor(r.right() / kCell));
  const auto y0 = static_cast<std::int64_t>(std::floor(r.top() / kCell)), y1 = static_cast<std::int64_t>(std::floor(r.bottom() / kCell));
  const auto visit = [&](const std::vector<graph::Vertex>& list) {
    for (graph::Vertex v : list) {
      if (vertex_stamp_[v] == stamp_) continue;
      vertex_stamp_[v] = stamp_;
      if (vertex_rect(v).intersects(r)) f(v);
    }
  };
  // Zoomed out the rectangle spans more cells than there are: every vertex, in order.
  if (static_cast<double>(x1 - x0 + 1) * static_cast<double>(y1 - y0 + 1) > static_cast<double>(vertex_cells_.size())) {
    for (graph::Vertex v = 0; v < scene_->graph.size(); ++v) {
      if (vertex_rect(v).intersects(r)) f(v);
    }
    return;
  }
  for (std::int64_t y = y0; y <= y1; ++y) {
    for (std::int64_t x = x0; x <= x1; ++x) {
      const auto it = vertex_cells_.find(cell_key(x, y));
      if (it != vertex_cells_.end()) visit(it->second);
    }
  }
}

template <class F>
void GraphView::for_edges(const QRectF& r, F&& f) const {
  if (!scene_) return;
  ++stamp_;
  const auto x0 = static_cast<std::int64_t>(std::floor(r.left() / kCell)), x1 = static_cast<std::int64_t>(std::floor(r.right() / kCell));
  const auto y0 = static_cast<std::int64_t>(std::floor(r.top() / kCell)), y1 = static_cast<std::int64_t>(std::floor(r.bottom() / kCell));
  if (static_cast<double>(x1 - x0 + 1) * static_cast<double>(y1 - y0 + 1) > static_cast<double>(edge_cells_.size())) {
    for (graph::EdgeId e = 0; e < layout_.routes.size(); ++e) f(e);
    return;
  }
  for (std::int64_t y = y0; y <= y1; ++y) {
    for (std::int64_t x = x0; x <= x1; ++x) {
      const auto it = edge_cells_.find(cell_key(x, y));
      if (it == edge_cells_.end()) continue;
      for (graph::EdgeId e : it->second) {
        if (edge_stamp_[e] == stamp_) continue;
        edge_stamp_[e] = stamp_;
        f(e);
      }
    }
  }
}

void GraphView::set_header_buttons(std::vector<HeaderButton> buttons) {
  header_buttons_ = std::move(buttons);
  update();
}

void GraphView::set_header_show(HeaderShow show) {
  header_show_ = show;
  update();
}

bool GraphView::shows_header(graph::Vertex v) const {
  if (header_buttons_.empty() || header_show_ == HeaderShow::Never || v == graph::kNoVertex) return false;
  return header_show_ == HeaderShow::Always || v == hover_ || v == focus_;
}

double GraphView::header_buttons_width() const {
  const auto n = static_cast<double>(header_buttons_.size());
  return n > 0 ? kButtonInset + n * kButtonSize + (n - 1) * kButtonGap + kButtonClear : 0;
}

QRectF GraphView::header_button_rect(graph::Vertex v, int button) const {
  if (!scene_ || button < 0 || button >= static_cast<int>(header_buttons_.size()) || !shows_header(v) || detail() != GraphDetail::Full) return {};
  // As big as the header lets them be, right to left from its right end (past what the content
  // keeps there); from the top right where the content has no header.
  const QRectF r = vertex_rect(v);
  const QPointF corner = (r.topRight() - origin_) * scale_;
  if (content_ && !content_->has_button(v, button)) return {};
  const double header = header_of(v) * scale_;
  const double trailing = header > 0 ? content_->header_trailing(v) * scale_ : 0;
  const double size = header > 0 ? std::min(kButtonSize, header - 2 * kButtonMargin) : kButtonSize;
  if (size < kButtonLeast) return {};
  const double top = corner.y() + (header > 0 ? (header - size) / 2 : kButtonInset);
  int from_right = 0;
  for (int i = button + 1; i < static_cast<int>(header_buttons_.size()); ++i) from_right += content_ == nullptr || content_->has_button(v, i) ? 1 : 0;
  const QRectF b(corner.x() - kButtonInset - trailing - size - from_right * (size + kButtonGap), top, size, size);
  // Not wider than the vertex itself.
  if (b.left() < (r.left() - origin_.x()) * scale_ + kButtonInset) return {};
  return b;
}

QRectF GraphView::vertex_rect(graph::Vertex v) const {
  if (!scene_ || v >= layout_.positions.size()) return {};
  const graph::Point p = layout_.positions[v];
  const graph::Size s = v < scene_->sizes.size() ? scene_->sizes[v] : graph::Size{};
  return {p.x, p.y, s.w, s.h};
}

graph::Vertex GraphView::vertex_at(QPointF scene_point) const {
  graph::Vertex found = graph::kNoVertex;
  for_vertices(QRectF(scene_point, QSizeF(0.01, 0.01)), [&](graph::Vertex v) {
    if (vertex_rect(v).contains(scene_point)) found = v;
  });
  return found;
}

GraphDetail GraphView::detail_at(double scale) const {
  const double line = (content_ ? content_->letter_height() : 16) * scale;
  if (line >= readable_px_) return GraphDetail::Full;
  if (line >= greek_px_) return GraphDetail::Greeked;
  // A card while the narrowest vertices are wide enough for a name.
  double narrow = 1e300;
  if (scene_) {
    for (const graph::Size& s : scene_->sizes) narrow = std::min(narrow, s.w);
  }
  return scene_ && narrow * scale >= card_px_ ? GraphDetail::Card : GraphDetail::Shape;
}

double GraphView::top_margin() const {
  constexpr double margin = 24;
  if (tools_ == nullptr || tools_->isHidden()) return margin;
  return std::max(margin, static_cast<double>(tools_->geometry().bottom() + 1 + kFloatMargin));
}

double GraphView::fit_zoom() const {
  if (!scene_ || layout_.bounds.w <= 0 || width() <= 0) return 1;
  const graph::Rect b = layout_.bounds;
  const double margin = 24;
  // A view narrower than its margins still fits the graph at a small scale, never a mirrored one.
  const double w = std::max(1.0, width() - 2 * margin), h = std::max(1.0, height() - top_margin() - margin);
  return std::min({1.0, w / b.w, h / b.h});
}

double GraphView::min_zoom() const { return std::max(0.002, std::min(fit_zoom() * 0.5, 0.5)); }

QPointF GraphView::clamped(QPointF origin) const {
  if (!scene_) return origin;
  // Some of the graph always stays in view.
  const graph::Rect b = layout_.bounds;
  const double w = width() / scale_, h = height() / scale_;
  const double slack_x = std::max(w * 0.8, 1.0), slack_y = std::max(h * 0.8, 1.0);
  return {std::clamp(origin.x(), b.x - slack_x, std::max(b.x - slack_x, b.right() - w + slack_x)),
          std::clamp(origin.y(), b.y - slack_y, std::max(b.y - slack_y, b.bottom() - h + slack_y))};
}

void GraphView::clamp_origin() { origin_ = clamped(origin_); }

void GraphView::set_origin(QPointF origin) {
  fitted_ = false;
  origin_ = origin;
  clamp_origin();
  update();
  satellite_->update();
  Q_EMIT view_changed();
}

void GraphView::set_zoom(double z, std::optional<QPointF> anchor) {
  if (!scene_) return;
  z = std::clamp(z, min_zoom(), max_zoom_);
  const QPointF at = anchor.value_or(QPointF(width() / 2.0, height() / 2.0));
  const QPointF fixed = to_scene(at);
  fitted_ = false;
  scale_ = z;
  origin_ = fixed - at / scale_;
  clamp_origin();
  interacting();
  update();
  satellite_->update();
  Q_EMIT view_changed();
}

void GraphView::zoom_in() { set_zoom(scale_ * kWheelStep * kWheelStep); }
void GraphView::zoom_out() { set_zoom(scale_ / (kWheelStep * kWheelStep)); }

void GraphView::fit() {
  if (!scene_) return;
  fitted_ = true;
  scale_ = fit_zoom();
  const graph::Rect b = layout_.bounds;
  // In the middle of what's clear of the bar.
  origin_ = QPointF(b.x + b.w / 2, b.y + b.h / 2) - QPointF(width(), height() + top_margin() - 24) / (2 * scale_);
  clamp_origin();
  update();
  satellite_->update();
  Q_EMIT view_changed();
}

void GraphView::actual_size() {
  const QPointF center = focus_ != graph::kNoVertex ? to_view(vertex_rect(focus_).center()) : QPointF(width() / 2.0, height() / 2.0);
  set_zoom(1, center);
  if (focus_ != graph::kNoVertex) center_on(focus_);
}

void GraphView::animate_to(QPointF target) {
  if (!animation_on_ || !isVisible()) {
    set_origin(target);
    return;
  }
  if (animation_ == nullptr) {
    animation_ = new QVariantAnimation(this);
    animation_->setDuration(220);
    animation_->setEasingCurve(QEasingCurve::OutCubic);
    connect(animation_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { set_origin(v.toPointF()); });
  }
  animation_->stop();
  animation_->setStartValue(origin_);
  animation_->setEndValue(target);
  animation_->start();
}

QPointF GraphView::destination() const {
  const bool moving = animation_ != nullptr && animation_->state() == QAbstractAnimation::Running;
  return moving ? clamped(animation_->endValue().toPointF()) : origin_;
}

void GraphView::center_on(graph::Vertex v) {
  if (!scene_ || v >= scene_->graph.size()) return;
  const QRectF r = vertex_rect(v);
  // A vertex taller than the view shows its top.
  const double h = height() / scale_;
  const QPointF center = r.height() < h ? r.center() : QPointF(r.center().x(), r.top() + h / 2 - top_margin() / scale_);
  animate_to(center - QPointF(width(), height()) / (2 * scale_));
}

void GraphView::ensure_visible(graph::Vertex v) {
  if (!scene_ || v >= scene_->graph.size()) return;
  const QRectF r = vertex_rect(v);
  const QRectF in_view(to_scene(QPointF(0, 0)), to_scene(QPointF(width(), height())));
  // Under the bar counts as out of view.
  const bool under_bar = !tools_->isHidden() && QRectF(to_scene(QPointF(tools_->geometry().topLeft())), to_scene(QPointF(tools_->geometry().bottomRight()))).intersects(r);
  if (in_view.contains(r) && !under_bar) return;
  center_on(v);
}

void GraphView::set_focused(graph::Vertex v, bool reveal) {
  if (v != focus_) spotlight_ = false;
  move_focus(v, reveal);
}

void GraphView::clear_spotlight() {
  if (!spotlight_) return;
  spotlight_ = false;
  update();
}

std::vector<char> GraphView::lit_vertices() const {
  std::vector<char> lit(scene_ ? scene_->graph.size() : 0, 0);
  if (!spotlit() || focus_ >= lit.size()) return lit;
  lit[focus_] = 1;
  for (graph::EdgeId e : scene_->graph.out(focus_)) lit[scene_->graph.edge(e).to] = 1;
  for (graph::EdgeId e : scene_->graph.in(focus_)) lit[scene_->graph.edge(e).from] = 1;
  return lit;
}

void GraphView::move_focus(graph::Vertex v, bool reveal) {
  if (!scene_ || (v != graph::kNoVertex && v >= scene_->graph.size())) return;
  if (v == focus_) {
    if (reveal && v != graph::kNoVertex) ensure_visible(v);
    return;
  }
  focus_ = v;
  if (reveal && v != graph::kNoVertex) ensure_visible(v);
  update();
  satellite_->update();
  Q_EMIT focus_changed(v);
}

std::vector<graph::Vertex> GraphView::selected() const {
  std::vector<graph::Vertex> out;
  for (graph::Vertex v = 0; v < selected_.size(); ++v) {
    if (selected_[v]) out.push_back(v);
  }
  return out;
}

void GraphView::set_selected(const std::vector<graph::Vertex>& vertices) {
  std::ranges::fill(selected_, 0);
  for (graph::Vertex v : vertices) {
    if (v < selected_.size()) selected_[v] = 1;
  }
  update();
  Q_EMIT selection_changed();
}

std::vector<graph::EdgeId> GraphView::highlighted_edges(bool hovered) const {
  const std::vector<char>& flags = hovered ? hover_edges_ : focus_edges_;
  std::vector<graph::EdgeId> out;
  for (std::size_t e = 0; e < flags.size(); ++e) {
    if (flags[e] != 0) out.push_back(static_cast<graph::EdgeId>(e));
  }
  return out;
}

void GraphView::set_highlighted(std::vector<graph::EdgeId> hover, std::vector<graph::EdgeId> focus) {
  std::ranges::fill(hover_edges_, 0);
  std::ranges::fill(focus_edges_, 0);
  for (graph::EdgeId e : hover) {
    if (e < hover_edges_.size()) hover_edges_[e] = 1;
  }
  for (graph::EdgeId e : focus) {
    if (e < focus_edges_.size()) focus_edges_[e] = 1;
  }
  update();
}

void GraphView::set_marked(const std::vector<graph::Vertex>& hits, graph::Vertex current) {
  std::ranges::fill(hits_, 0);
  for (graph::Vertex v : hits) {
    if (v < hits_.size()) hits_[v] = 1;
  }
  current_hit_ = current;
  if (current != graph::kNoVertex) ensure_visible(current);
  update();
}

void GraphView::follow_out(int which) {
  if (!scene_ || focus_ == graph::kNoVertex) return;
  const auto out = scene_->graph.out(focus_);
  if (out.empty()) return;
  graph::EdgeId chosen = out.front();
  if (which >= 0 && static_cast<std::size_t>(which) < out.size()) {
    chosen = out[static_cast<std::size_t>(which)];
  } else {
    // The edge drawn straightest: the one leaving nearest the vertex's middle. Not one back to
    // the vertex itself, which leads nowhere.
    const double middle = vertex_rect(focus_).center().x();
    double best = 1e300;
    for (graph::EdgeId e : out) {
      const auto& pts = routes_[e];
      const double off = pts.empty() ? 1e300 : std::abs(pts.front().x - middle);
      if (scene_->graph.edge(e).to != focus_ && (off < best || scene_->graph.edge(chosen).to == focus_)) {
        best = off;
        chosen = e;
      }
    }
  }
  move_focus(scene_->graph.edge(chosen).to, true);
}

void GraphView::follow_in(int which) {
  if (!scene_ || focus_ == graph::kNoVertex) return;
  const auto in = scene_->graph.in(focus_);
  if (in.empty()) return;
  graph::EdgeId chosen = in.front();
  if (which >= 0 && static_cast<std::size_t>(which) < in.size()) {
    chosen = in[static_cast<std::size_t>(which)];
  } else if (const auto other = std::ranges::find_if(in, [this](graph::EdgeId e) { return scene_->graph.edge(e).from != focus_; }); other != in.end()) {
    chosen = *other;
  }
  move_focus(scene_->graph.edge(chosen).from, true);
}

void GraphView::step(int by) {
  if (!scene_ || scene_->graph.size() == 0) return;
  const auto n = static_cast<long long>(scene_->graph.size());
  const long long at = focus_ == graph::kNoVertex ? (by > 0 ? -1 : n) : focus_;
  move_focus(static_cast<graph::Vertex>(((at + by) % n + n) % n), true);
}

void GraphView::interacting() {
  interacting_ = true;
  settle_->start();
}

void GraphView::set_vertex_color(graph::Vertex v, std::optional<QColor> color) {
  if (v >= vertex_colors_.size() || vertex_colors_[v] == color) return;
  vertex_colors_[v] = color;
  overview_ = {};
  satellite_->invalidate();
  update();
}

void GraphView::set_overlays(std::vector<VertexOverlay> overlays) {
  if (!scene_) overlays.clear();
  if (scene_ && overlays.size() > scene_->graph.size()) overlays.resize(scene_->graph.size());
  if (overlays == overlays_) return;
  overlays_ = std::move(overlays);
  overview_ = {};
  satellite_->invalidate();
  update();
}

void GraphView::move_vertex(graph::Vertex v, graph::Point top_left) {
  if (!scene_ || v >= layout_.positions.size()) return;
  graph::move_vertex(layout_, scene_->graph, scene_->sizes, v, top_left);
  straighten_routes();
  overview_ = {};
  satellite_->invalidate();
  update();
}

void GraphView::invalidate(graph::Vertex v) {
  if (auto it = cache_.find(v); it != cache_.end()) {
    cache_bytes_ -= static_cast<std::size_t>(it->second.pixmap.width()) * static_cast<std::size_t>(it->second.pixmap.height()) * 4;
    lru_.erase(it->second.lru);
    cache_.erase(it);
  }
  overview_ = {};
  update();
}

void GraphView::invalidate_all() {
  drop_cache();
  card_text_.clear();
  satellite_->invalidate();
  update();
}

void GraphView::drop_cache() {
  overview_ = {};
  cache_.clear();
  lru_.clear();
  cache_bytes_ = 0;
}

const QPixmap* GraphView::cached_rows(graph::Vertex v, double scale) {
  const int want = bucket_of(scale);
  auto it = cache_.find(v);
  if (it != cache_.end()) {
    // While zooming, a drawing from near this zoom will do; sharp again once it settles.
    if (it->second.bucket == want || (interacting_ && std::abs(it->second.bucket - want) <= 4)) {
      lru_.splice(lru_.begin(), lru_, it->second.lru);
      ++stats_.cached;
      return &it->second.pixmap;
    }
    cache_bytes_ -= static_cast<std::size_t>(it->second.pixmap.width()) * static_cast<std::size_t>(it->second.pixmap.height()) * 4;
    lru_.erase(it->second.lru);
    cache_.erase(it);
  }
  const QRectF r = vertex_rect(v);
  const double s = scale_of(want);
  const double dpr = devicePixelRatioF();
  const QSize size(std::max(1, static_cast<int>(std::ceil(r.width() * s * dpr))), std::max(1, static_cast<int>(std::ceil(r.height() * s * dpr))));
  if (static_cast<double>(size.width()) * size.height() > 16e6) return nullptr;  // too big to keep: drawn directly
  QPixmap pixmap(size);
  pixmap.fill(Qt::transparent);
  {
    QPainter p(&pixmap);
    p.setRenderHint(QPainter::TextAntialiasing);
    p.scale(s * dpr, s * dpr);
    p.setPen(colors_.text);
    paint_inside(p, v, QRectF(0, 0, r.width(), r.height()));
  }
  ++stats_.rendered;
  const std::size_t bytes = static_cast<std::size_t>(size.width()) * static_cast<std::size_t>(size.height()) * 4;
  while (cache_bytes_ + bytes > cache_limit_ && !lru_.empty()) {
    const graph::Vertex old = lru_.back();
    const auto gone = cache_.find(old);
    cache_bytes_ -= static_cast<std::size_t>(gone->second.pixmap.width()) * static_cast<std::size_t>(gone->second.pixmap.height()) * 4;
    cache_.erase(gone);
    lru_.pop_back();
  }
  lru_.push_front(v);
  Cached& c = cache_[v];
  c.bucket = want;
  c.pixmap = std::move(pixmap);
  c.lru = lru_.begin();
  cache_bytes_ += bytes;
  return &c.pixmap;
}

void GraphView::paint_edges(QPainter& p, const QRectF& visible, double scale, GraphDetail detail, Layer layer, bool spot) {
  const GraphScene& s = *scene_;
  const bool fine = detail == GraphDetail::Full || detail == GraphDetail::Greeked;
  p.setRenderHint(QPainter::Antialiasing, fine);
  // Edges drawn in batches, a pen each: one call for every edge of a color and style. Close
  // enough to read, their bends are rounded; further out, straight lines are quicker.
  enum Style : std::uint8_t { Solid, Dashed, Dotted, DashDotted };
  struct Batch {
    QRgb rgba;
    Style style;
    bool emphasis;
    std::vector<QLineF> lines;
    QPainterPath path, heads;
  };
  std::vector<Batch> batches;
  const auto batch = [&](const QColor& c, Style style, bool emphasis) -> Batch& {
    for (Batch& b : batches) {
      if (b.rgba == c.rgba() && b.style == style && b.emphasis == emphasis) return b;
    }
    Batch& made = batches.emplace_back(Batch{c.rgba(), style, emphasis, {}, {}, {}});
    // Two edges drawn alike (a fall-through and a jump to one fold) keep their arrowhead.
    made.heads.setFillRule(Qt::WindingFill);
    return made;
  };
  const bool labels = fine && !s.edge_labels.empty() && labels_shown(scale);
  if (labels && label_rects_.empty()) place_labels();
  std::vector<std::pair<graph::EdgeId, QColor>> labeled;  ///< and the color each is drawn in
  const double a = kArrow / scale;
  const auto each = [&](auto&& f) {
    if (layer != Layer::Marked) {
      for_edges(visible, f);
      return;
    }
    for (graph::EdgeId e = 0; e < focus_edges_.size(); ++e) {
      if (focus_edges_[e] || hover_edges_[e]) f(e);
    }
  };
  each([&](graph::EdgeId e) {
    const graph::EdgeRoute& route = layout_.routes[e];
    const std::vector<graph::Point>& points = routes_[e];
    if (points.size() < 2) return;
    bool focus = layer != Layer::Plain && focus_edges_.size() > e && focus_edges_[e];
    const bool hover = layer != Layer::Plain && hover_edges_.size() > e && hover_edges_[e];
    if (layer == Layer::Marked && !focus && !hover) return;
    // Highlighted, an edge is drawn heavier in its own color, which says what it is. Spotlit,
    // the focused vertex's own are too, the rest faded but the mouse's.
    const bool own_edge = spot && (s.graph.edge(e).from == focus_ || s.graph.edge(e).to == focus_);
    const bool faded = spot && !own_edge && !hover;
    if (faded) focus = false;
    QColor c = e < edge_colors_.size() ? edge_colors_[e] : colors_.text;
    if (faded) c.setAlphaF(c.alphaF() * kFadedEdge);
    // A back edge dashed, a not-taken edge dotted (where asked), one that's both dash-dotted.
    const bool dotted = e < s.edge_dotted.size() && s.edge_dotted[e];
    const Style style = route.back ? (dotted ? DashDotted : Dashed) : (dotted ? Dotted : Solid);
    Batch& b = batch(c, style, focus || hover || own_edge);
    if (fine) {
      add_route(b.path, points, kBend);
    } else {
      for (std::size_t i = 0; i + 1 < points.size(); ++i) b.lines.emplace_back(points[i].x, points[i].y, points[i + 1].x, points[i + 1].y);
    }
    // The arrowhead, a fixed size on screen.
    if (detail != GraphDetail::Shape) {
      const QPointF tip(points.back().x, points.back().y);
      const graph::Point& before = points[points.size() - 2];
      const QPointF d = tip - QPointF(before.x, before.y);
      const double len = std::hypot(d.x(), d.y());
      if (len > 0) {
        const QPointF u = d / len, n(-u.y(), u.x());
        b.heads.moveTo(tip);
        b.heads.lineTo(tip - u * a + n * a * 0.5);
        b.heads.lineTo(tip - u * a - n * a * 0.5);
        b.heads.closeSubpath();
      }
    }
    if (labels && !label_rects_[e].isEmpty()) labeled.emplace_back(e, c);
    ++stats_.edges;
  });
  // Highlighted edges last, over the rest.
  std::ranges::stable_sort(batches, {}, &Batch::emphasis);
  // Cosmetic pens' widths are the device's pixels: the view's, scaled to them.
  const double dpr = p.device() != nullptr ? p.device()->devicePixelRatioF() : 1;
  for (const Batch& b : batches) {
    QPen pen{QColor::fromRgba(b.rgba)};
    pen.setCosmetic(true);
    pen.setWidthF((b.emphasis ? edge_width_ * 2 : edge_width_) * dpr);
    switch (b.style) {
      case Solid: break;
      case Dashed: pen.setStyle(Qt::DashLine); break;
      case DashDotted: pen.setStyle(Qt::DashDotLine); break;
      case Dotted:
        // Round dots, a pen's width across, two and a bit apart.
        pen.setCapStyle(Qt::RoundCap);
        pen.setDashPattern({0.01, 2.2});
        break;
    }
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    if (!b.lines.empty()) p.drawLines(b.lines.data(), static_cast<int>(b.lines.size()));
    if (!b.path.isEmpty()) p.drawPath(b.path);
    if (!b.heads.isEmpty()) p.fillPath(b.heads, QColor::fromRgba(b.rgba));
  }
  if (!labeled.empty()) {
    // A label is a tag by its edge, in its color or a quiet one, cut short where there was no room for all of it.
    p.setFont(label_font_);
    const QFontMetricsF m(label_font_);
    QPen border(colors_.border);
    border.setCosmetic(true);
    border.setWidthF(dpr);
    for (const auto& [e, color] : labeled) {
      const QRectF& r = label_rects_[e];
      QColor fill = colors_.background, line = colors_.border;
      fill.setAlphaF(fill.alphaF() * color.alphaF());
      line.setAlphaF(line.alphaF() * color.alphaF());
      border.setColor(line);
      p.setPen(border);
      p.setBrush(fill);
      p.drawRoundedRect(r, kLabelRadius, kLabelRadius);
      QColor ink = s.quiet_labels ? colors_.quiet : color;
      ink.setAlphaF(color.alphaF());
      p.setPen(ink);
      p.drawText(r, Qt::AlignCenter, m.elidedText(s.edge_labels[e], Qt::ElideRight, r.width() - 2 * kLabelPad + 1));
    }
  }
}

namespace {

/// A shape's outline filling `r`, as Ghidra's VertexShape draws it (its polygons' points
/// starting at the top).
QPainterPath shape_path(VertexShape shape, const QRectF& r) {
  QPainterPath path;
  const QPointF c = r.center();
  const auto polygon = [&](int sides, double turn) {
    QPolygonF points;
    for (int i = 0; i < sides; ++i) {
      const double a = turn + 2 * std::numbers::pi * i / sides;
      points << QPointF(c.x() + r.width() / 2 * std::cos(a), c.y() + r.height() / 2 * std::sin(a));
    }
    path.addPolygon(points);
    path.closeSubpath();
  };
  switch (shape) {
    case VertexShape::Rectangle: path.addRect(r); break;
    case VertexShape::Ellipse: path.addEllipse(r); break;
    case VertexShape::TriangleUp: path.addPolygon(QPolygonF{{QPointF(c.x(), r.top()), r.bottomRight(), r.bottomLeft(), QPointF(c.x(), r.top())}}); break;
    case VertexShape::TriangleDown: path.addPolygon(QPolygonF{{r.topLeft(), r.topRight(), QPointF(c.x(), r.bottom()), r.topLeft()}}); break;
    case VertexShape::Diamond:
      path.addPolygon(QPolygonF{{QPointF(c.x(), r.top()), QPointF(r.right(), c.y()), QPointF(c.x(), r.bottom()), QPointF(r.left(), c.y()), QPointF(c.x(), r.top())}});
      break;
    case VertexShape::Star: {
      QPolygonF points;
      for (int i = 0; i < 10; ++i) {
        const double a = -std::numbers::pi / 2 + std::numbers::pi * i / 5, k = i % 2 == 0 ? 1.0 : 0.45;
        points << QPointF(c.x() + r.width() / 2 * k * std::cos(a), c.y() + r.height() / 2 * k * std::sin(a));
      }
      path.addPolygon(points);
      path.closeSubpath();
      break;
    }
    case VertexShape::Pentagon: polygon(5, -std::numbers::pi / 2); break;
    case VertexShape::Hexagon: polygon(6, 0); break;
    case VertexShape::Octagon: polygon(8, std::numbers::pi / 8); break;
  }
  return path;
}

}  // namespace

double text_middle(VertexShape shape, const QRectF& rect) {
  const double share = shape == VertexShape::TriangleUp ? 2.0 / 3 : shape == VertexShape::TriangleDown ? 1.0 / 3 : 0.5;
  return rect.top() + rect.height() * share;
}

double GraphView::header_of(graph::Vertex v) const {
  const bool card = !scene_ || v >= scene_->shapes.size() || scene_->shapes[v] == VertexShape::Rectangle;
  const double header = card && content_ ? content_->header_height() : 0;
  return header < vertex_rect(v).height() ? header : 0;
}

void GraphView::paint_inside(QPainter& p, graph::Vertex v, const QRectF& rect) {
  const double header = header_of(v);
  if (header > 0) content_->paint_header(p, v, QRectF(rect.left(), rect.top(), rect.width(), header));
  content_->paint_rows(p, v, rect.adjusted(0, header, 0, 0));
}

void GraphView::paint_vertex(QPainter& p, graph::Vertex v, double scale, GraphDetail detail, bool use_cache, bool plain) {
  const GraphScene& s = *scene_;
  const bool selected = !plain && v < selected_.size() && selected_[v];
  const QRectF r = vertex_rect(v);
  const bool entry = v < s.entries.size() && s.entries[v];
  const bool exit = v < s.exits.size() && s.exits[v];
  const bool own = v < vertex_colors_.size() && vertex_colors_[v];
  // A group filled apart, where cards have no header to say what it is.
  const bool group = v < s.groups.size() && s.groups[v] && (content_ == nullptr || content_->header_height() <= 0);
  const bool readable = detail == GraphDetail::Full || detail == GraphDetail::Greeked;
  const bool absent = v < s.absent.size() && s.absent[v];
  const double dpr = p.device() != nullptr ? p.device()->devicePixelRatioF() : 1;
  QColor fill = own ? *vertex_colors_[v] : group ? colors_.group : colors_.vertex;
  if (absent) fill = Qt::transparent;
  if (selected) fill = colors_.selected;
  // Too small for text, an entry's or exit's shape takes its color, as Ghidra's compact vertices do.
  if ((detail == GraphDetail::Shape || detail == GraphDetail::Card) && !selected && !own && !absent) {
    if (entry) fill = colors_.entry;
    if (exit && !entry) fill = colors_.exit;
  }
  // A rectangle is drawn as a card: round corners, a header where the content has one; other
  // shapes as Ghidra draws them.
  const VertexShape shape = v < s.shapes.size() ? s.shapes[v] : VertexShape::Rectangle;
  const bool card = shape == VertexShape::Rectangle;
  // As shapes alone, too small for corners to show: plain rectangles, quickest to draw.
  const bool smooth = !card || detail != GraphDetail::Shape;
  const double radius = card && smooth ? card_radius(r) : 0;
  const double header = readable ? header_of(v) : 0;
  const double hair = 0.5 / scale;  // half a pixel: a 1-pixel line inside the edge, on whole pixels
  const auto outline_path = [&](double inset) {
    QPainterPath path;
    const QRectF in = r.adjusted(inset, inset, -inset, -inset);
    if (card) {
      path.addRoundedRect(in, std::max(0.0, radius - inset), std::max(0.0, radius - inset));
    } else {
      path = shape_path(shape, in);
    }
    return path;
  };
  p.setRenderHint(QPainter::Antialiasing, smooth);
  p.setPen(Qt::NoPen);
  const auto fill_with = [&](const QColor& c) {
    p.setBrush(c);
    if (card) {
      p.drawRoundedRect(r, radius, radius);
    } else {
      p.drawPath(shape_path(shape, r));
    }
  };
  // A tint goes over the card's own fill, not over what's behind it.
  if (fill.alpha() < 255) fill_with(colors_.vertex);
  fill_with(fill);
  if (header > 0) {
    const QPainterPath top = header_path(r, header, radius);
    p.fillPath(top, selected ? fill : colors_.header);
    if (own && !selected) {
      QColor faint = fill;
      faint.setAlphaF(faint.alphaF() * kHeaderTint);
      p.fillPath(top, faint);
    }
    QPen rule(colors_.rule);
    rule.setCosmetic(true);
    rule.setWidthF(dpr);  // a pixel of the view's
    rule.setCapStyle(Qt::FlatCap);  // no further than the card's sides
    p.setPen(rule);
    p.drawLine(QPointF(r.left(), r.top() + header - hair), QPointF(r.right(), r.top() + header - hair));
    p.setPen(Qt::NoPen);
  }
  // The overlays over its own fill, not over a selection's: the topmost's color, and a bar for
  // each at its left, wide enough to see from far out.
  const VertexOverlay* marks = !selected && v < overlays_.size() ? &overlays_[v] : nullptr;
  if (marks != nullptr && !marks->fills.empty()) {
    const QPainterPath whole = outline_path(0);
    p.fillPath(whole, marks->fills.back());
    p.save();
    p.setClipPath(whole, Qt::IntersectClip);
    paint_overlay_bars(p, r, marks->fills, std::max<double>(2 * metrics::tight, 2 * hair));
    p.restore();
  }
  if (content_ && !absent) {
    if (detail == GraphDetail::Full) {
      const QPixmap* rows = use_cache ? cached_rows(v, scale) : nullptr;
      if (rows != nullptr) {
        p.drawPixmap(r, *rows, QRectF(QPointF(0, 0), QSizeF(rows->size())));
      } else {
        p.save();
        p.setRenderHint(QPainter::TextAntialiasing);
        p.setPen(colors_.text);
        p.setClipRect(r);
        p.translate(r.topLeft());
        paint_inside(p, v, QRectF(0, 0, r.width(), r.height()));
        p.restore();
      }
    } else if (detail == GraphDetail::Greeked) {
      const double lh = content_->line_height(), thick = content_->letter_height() * 0.4, pad = content_->padding(), inset = content_->inset();
      const double width = r.width() - 2 * inset;
      const QColor bar = colors_.greek;
      if (header > 0) p.fillRect(QRectF(r.left() + inset, r.top() + header * 0.35, width * 0.35, header * 0.3), bar);
      const std::vector<float> rows = content_->row_lengths(v);
      if (card) {
        double y = r.top() + header + pad + (lh - thick) / 2;
        for (float share : rows) {
          if (y + thick > r.bottom()) break;
          if (share > 0) p.fillRect(QRectF(r.left() + inset, y, width * share, thick), bar);
          y += lh;
        }
      } else {
        // In another shape, about where its text is, and no further out than its sides.
        double y = text_middle(shape, r) - static_cast<double>(rows.size()) * lh / 2 + (lh - thick) / 2;
        p.save();
        p.setClipPath(outline_path(0), Qt::IntersectClip);
        for (float share : rows) {
          p.fillRect(QRectF(r.center().x() - width * share / 2, y, width * share, thick), bar);
          y += lh;
        }
        p.restore();
      }
    } else if (detail == GraphDetail::Card) {
      // The name, at a fixed size on screen, where there's room for it.
      const QRectF on_screen = p.transform().mapRect(r);
      if (on_screen.height() >= 14 && on_screen.width() >= 24) {
        auto it = card_text_.find(v);
        if (it == card_text_.end()) {
          QStaticText t(content_->name(v));
          t.setTextFormat(Qt::PlainText);
          t.prepare(QTransform(), card_font_);
          it = card_text_.emplace(v, std::move(t)).first;
        }
        const QSizeF size = it->second.size();
        p.save();
        p.resetTransform();
        p.setClipRect(on_screen.adjusted(2, 2, -2, -2));
        p.setFont(card_font_);
        p.setPen(colors_.text);
        p.drawStaticText(QPointF(on_screen.center().x() - std::min(size.width(), on_screen.width() - 4) / 2, on_screen.center().y() - size.height() / 2), it->second);
        p.restore();
      }
    }
  }
  if (readable && header == 0 && !absent) {
    // Without a header to say so: entry and exit as a strip down the left side, inside its
    // rounded corners, over its rows, which may have colors of their own.
    const QPainterPath inside = outline_path(0);
    const double strip = 4 / scale;
    const auto band = [&](const QRectF& part, const QColor& c) {
      QPainterPath piece;
      piece.addRect(part);
      p.fillPath(inside.intersected(piece), c);
    };
    if (entry) band(QRectF(r.left(), r.top(), strip, r.height() / (exit ? 2 : 1)), colors_.entry);
    if (exit) band(QRectF(r.left(), entry ? r.center().y() : r.top(), strip, entry ? r.height() / 2 : r.height()), colors_.exit);
  }
  // Its border, over what's inside.
  {
    QPen border(colors_.border);
    border.setCosmetic(true);
    border.setWidthF(dpr);
    if (absent) border.setStyle(Qt::DashLine);
    p.setPen(border);
    p.setBrush(Qt::NoBrush);
    p.drawPath(outline_path(hair));
  }
  // Edges to what's left out of the graph: three dots under it, at its right end, where no edge
  // leaves it.
  if (v < s.partial.size() && s.partial[v]) {
    const double dot = 2.5 / scale, gap = 7 / scale;
    const double last = std::max(r.center().x(), r.right() - radius - dot);
    p.setPen(Qt::NoPen);
    p.setBrush(colors_.greek);
    for (int i = 0; i < 3; ++i) p.drawEllipse(QPointF(last - i * gap, r.bottom() + 6 / scale), dot, dot);
  }
  // Search marks, the mouse, the focus: borders over everything, just outside it.
  const auto outline = [&](const QColor& c, double px) {
    QPen pen(c);
    pen.setCosmetic(true);
    pen.setWidthF(px);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    p.drawPath(outline_path(-px / (2 * scale)));
  };
  // An overlay's frame (a coverage frontier block's), dashed inside the border, so it reads
  // without its color too.
  if (v < overlays_.size() && overlays_[v].frame) {
    QPen pen(*overlays_[v].frame);
    pen.setCosmetic(true);
    pen.setWidthF(2.5);
    pen.setStyle(Qt::DashLine);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    p.drawPath(outline_path(2.5 / scale));
  }
  // The header's buttons, in the view's own pixels.
  if (!plain && detail == GraphDetail::Full && shows_header(v)) {
    p.save();
    p.resetTransform();
    for (int i = 0; i < static_cast<int>(header_buttons_.size()); ++i) {
      const QRectF b = header_button_rect(v, i);
      if (b.isEmpty()) continue;
      QPen pen(colors_.border);
      pen.setCosmetic(true);
      p.setPen(pen);
      p.setBrush(header > 0 && !selected ? colors_.header : fill.alpha() < 255 ? colors_.vertex : fill);
      p.drawRoundedRect(b, 3, 3);
      if (v == hover_ && i == hot_button_) {
        p.setBrush(look(drag_ == Drag::Header ? "press" : "hover"));
        p.drawRoundedRect(b, 3, 3);
      }
      icon(header_buttons_[static_cast<std::size_t>(i)].icon).paint(&p, b.adjusted(2, 2, -2, -2).toAlignedRect());
    }
    p.restore();
  }
  if (!plain) {
    if (v < hits_.size() && hits_[v]) outline(v == current_hit_ ? colors_.current : colors_.hit, v == current_hit_ ? 3 : 2);
    if (v == hover_ && v != focus_) outline(colors_.hover, 1.5);
    if (v == focus_) outline(colors_.focus, 2.5);
  }
  ++stats_.vertices;
}

const QPixmap& GraphView::shadow_pixmap() {
  const double dpr = devicePixelRatioF();
  if (shadow_.isNull() || shadow_.devicePixelRatio() != dpr) {
    const int side = 2 * kShadowReach + 2;  // its middle past the blur from either side
    const QSize size(side + 2 * kShadowMargin, side + 2 * kShadowMargin + kShadowDrop);
    shadow_ = QPixmap::fromImage(drop_shadow(size, QRect(kShadowMargin, kShadowMargin, side, side), kRadius, kShadowBlur, kShadowDrop, colors_.shadow, dpr));
  }
  return shadow_;
}

void GraphView::paint_shadows(QPainter& p, const std::vector<graph::Vertex>& vertices, double scale) {
  (void)scale;
  if (colors_.shadow.alpha() == 0 || !scene_) return;
  const QPixmap& image = shadow_pixmap();
  p.setRenderHint(QPainter::SmoothPixmapTransform, true);
  for (graph::Vertex v : vertices) {
    if (v < scene_->shapes.size() && scene_->shapes[v] != VertexShape::Rectangle) continue;
    stretch_shadow(p, image, kShadowMargin, kShadowReach, kShadowDrop, vertex_rect(v));
  }
}

void GraphView::paint_canvas(QPainter& p) {
  if (colors_.dot.alpha() == 0 || !scene_ || !(scale_ > 0)) return;
  double step = kDotStep;
  while (step * scale_ < kDotMinPx) step *= 2;
  const double dpr = devicePixelRatioF();
  if (dot_.isNull() || dot_.devicePixelRatio() != dpr) {
    // A disc a pixel across each way from its middle, soft at its edge.
    QImage image(QSize(4, 4) * static_cast<int>(std::ceil(dpr)), QImage::Format_ARGB32_Premultiplied);
    image.setDevicePixelRatio(std::ceil(dpr));
    image.fill(Qt::transparent);
    {
      QPainter d(&image);
      d.setRenderHint(QPainter::Antialiasing);
      d.setPen(Qt::NoPen);
      d.setBrush(colors_.dot);
      d.drawEllipse(QPointF(2, 2), 1.1, 1.1);
    }
    dot_ = QPixmap::fromImage(image);
  }
  const QPointF top_left = to_scene(QPointF(0, 0)), bottom_right = to_scene(QPointF(width(), height()));
  std::vector<QPainter::PixmapFragment> dots;
  const QRectF source(QPointF(0, 0), QSizeF(dot_.size()));
  const double shrink = 1 / dot_.devicePixelRatio();
  for (double y = std::floor(top_left.y() / step) * step; y <= bottom_right.y(); y += step) {
    for (double x = std::floor(top_left.x() / step) * step; x <= bottom_right.x(); x += step) {
      const QPointF at = to_view(QPointF(x, y));
      dots.push_back(QPainter::PixmapFragment::create(at, source, shrink, shrink));
    }
  }
  if (!dots.empty()) p.drawPixmapFragments(dots.data(), static_cast<int>(dots.size()), dot_);
}

void GraphView::paint_scene(QPainter& p, const QRectF& visible, double scale, bool use_cache, Layer layer, bool spot) {
  const GraphDetail d = detail_at(scale);
  spot = spot && spotlit() && layer != Layer::Plain;
  QElapsedTimer edges;
  edges.start();
  paint_edges(p, visible, scale, d, layer, spot);
  stats_.edges_ms += static_cast<double>(edges.nsecsElapsed()) / 1e6;
  std::vector<graph::Vertex> in_view;
  if (layer == Layer::Marked) {
    // Over the overview, only what's marked: focused, under the mouse, selected or found.
    for (graph::Vertex v = 0; v < selected_.size(); ++v) {
      if ((v == focus_ || v == hover_ || selected_[v] || hits_[v]) && vertex_rect(v).intersects(visible)) in_view.push_back(v);
    }
  } else {
    for_vertices(visible, [&](graph::Vertex v) { in_view.push_back(v); });
  }
  std::ranges::sort(in_view);
  const bool shadows = d == GraphDetail::Full || d == GraphDetail::Greeked;
  if (!spot) {
    if (shadows) paint_shadows(p, in_view, scale);
    for (graph::Vertex v : in_view) paint_vertex(p, v, scale, d, use_cache, layer == Layer::Plain);
    return;
  }
  // Spotlit: the rest faded first, then the focused vertex and its neighbors over them.
  const std::vector<char> lit = lit_vertices();
  const auto [near, far] = [&] {
    std::vector<graph::Vertex> in, out;
    for (graph::Vertex v : in_view) (v < lit.size() && lit[v] ? in : out).push_back(v);
    return std::pair{in, out};
  }();
  // A card stays solid, washed over with the canvas; a shape is drawn faint.
  const double was = p.opacity();
  p.setOpacity(was * kFadedVertex);
  if (shadows) paint_shadows(p, far, scale);
  p.setOpacity(was);
  QColor wash = colors_.background;
  wash.setAlphaF(static_cast<float>(1 - kFadedVertex));
  for (graph::Vertex v : far) {
    const bool card = v >= scene_->shapes.size() || scene_->shapes[v] == VertexShape::Rectangle;
    if (!card) p.setOpacity(was * kFadedVertex);
    paint_vertex(p, v, scale, d, use_cache, false);
    p.setOpacity(was);
    if (card) {
      const QRectF r = vertex_rect(v);
      const double radius = card_radius(r);
      p.save();
      p.setRenderHint(QPainter::Antialiasing);
      p.setPen(Qt::NoPen);
      p.setBrush(wash);
      p.drawRoundedRect(r, radius, radius);
      p.restore();
    }
  }
  if (shadows) paint_shadows(p, near, scale);
  for (graph::Vertex v : near) paint_vertex(p, v, scale, d, use_cache, false);
}

bool GraphView::paint_overview(QPainter& p, GraphDetail detail) {
  const graph::Rect b = layout_.bounds;
  const double dpr = devicePixelRatioF();
  const bool same = !overview_.pixmap.isNull() && overview_.generation == theme_generation_ && detail_at(overview_.scale) == detail;
  if (!same || (overview_.scale != scale_ && !interacting_)) {
    const double w = std::ceil(b.w * scale_ * dpr) + 2, h = std::ceil(b.h * scale_ * dpr) + 2;
    if (w * h > 4096.0 * 4096.0 || w * h * 4 > static_cast<double>(cache_limit_)) return false;
    QPixmap image(static_cast<int>(w), static_cast<int>(h));
    image.setDevicePixelRatio(dpr);
    image.fill(Qt::transparent);  // over the canvas
    {
      QPainter q(&image);
      q.translate(-b.x * scale_, -b.y * scale_);
      q.scale(scale_, scale_);
      paint_scene(q, QRectF(b.x, b.y, b.w, b.h), scale_, false, Layer::Plain);
    }
    overview_ = {std::move(image), scale_, theme_generation_};
  }
  const QSizeF size = QSizeF(overview_.pixmap.size()) / dpr * (scale_ / overview_.scale);
  p.drawPixmap(QRectF(to_view(QPointF(b.x, b.y)), size), overview_.pixmap, QRectF(QPointF(0, 0), QSizeF(overview_.pixmap.size())));
  stats_.overview = true;
  return true;
}

void GraphView::paintEvent(QPaintEvent*) {
  QElapsedTimer timer;
  timer.start();
  stats_ = {};
  QPainter p(this);
  if (colors_generation_ != theme_generation_) refresh_colors();
  p.fillRect(rect(), colors_.background);
  if (!scene_) return;
  if (const ThemeManager* t = ThemeManager::instance(); t != nullptr && t->generation() != theme_generation_) {
    theme_generation_ = t->generation();
    drop_cache();
    refresh_colors();
  }
  paint_canvas(p);
  const QRectF visible = QRectF(to_scene(QPointF(0, 0)), to_scene(QPointF(width(), height()))).adjusted(-kArrow / scale_, -kArrow / scale_, kArrow / scale_, kArrow / scale_);
  const GraphDetail d = detail_at(scale_);
  // Spotlit, the whole is drawn: the zoomed-out image has nothing faded.
  const bool overview = !spotlit() && (d == GraphDetail::Card || d == GraphDetail::Shape) && paint_overview(p, d);
  p.save();
  p.translate(-origin_ * scale_);
  p.scale(scale_, scale_);
  paint_scene(p, visible, scale_, true, overview ? Layer::Marked : Layer::All, true);
  p.restore();
  if (drag_ == Drag::Band && !band_.isNull()) {
    QColor c = colors_.band;
    p.setPen(c);
    c.setAlphaF(0.15);
    p.setBrush(c);
    p.drawRect(band_.normalized());
  }
  // What floats on the canvas casts its shadow here, under it.
  for (const QWidget* w : {static_cast<const QWidget*>(tools_), static_cast<const QWidget*>(satellite_)}) {
    if (w->isVisible()) paint_float_shadow(p, QRectF(w->geometry()));
  }
  stats_.ms = static_cast<double>(timer.nsecsElapsed()) / 1e6;
}

void GraphView::render(QPainter& p, const QRectF& scene_rect, double scale) {
  if (!scene_) return;
  stats_ = {};
  p.save();
  p.fillRect(QRectF(0, 0, scene_rect.width() * scale, scene_rect.height() * scale), colors_.background);
  p.translate(-scene_rect.topLeft() * scale);
  p.scale(scale, scale);
  paint_scene(p, scene_rect, scale, false);
  p.restore();
}

void GraphView::resizeEvent(QResizeEvent*) {
  tools_->place();
  if (fitted_) {
    fit();  // still all of it
  } else {
    clamp_origin();
  }
  place_floats();
}

void GraphView::set_hover(graph::Vertex v) {
  if (v == hover_) return;
  hover_ = v;
  update();
  Q_EMIT hovered_changed(v);
}

void GraphView::mousePressEvent(QMouseEvent* e) {
  if (e->button() == Qt::BackButton || e->button() == Qt::ForwardButton) return e->ignore();  // the window's
  setFocus(Qt::MouseFocusReason);
  press_ = e->position().toPoint();
  press_origin_ = origin_;
  moved_ = false;
  if (animation_ != nullptr) animation_->stop();
  // A header's button: its own, not a click in the vertex.
  if (e->button() == Qt::LeftButton && !header_buttons_.empty()) {
    const graph::Vertex v = vertex_at(to_scene(e->position()));
    for (int i = 0; i < static_cast<int>(header_buttons_.size()); ++i) {
      if (v != graph::kNoVertex && header_button_rect(v, i).contains(e->position())) {
        drag_ = Drag::Header;
        Q_EMIT header_clicked(v, i);
        return;
      }
    }
  }
  if (e->button() == Qt::LeftButton && (e->modifiers() & Qt::ShiftModifier)) {
    drag_ = Drag::Band;
    band_ = QRect(press_, press_);
    return;
  }
  if (e->button() == Qt::LeftButton && !(e->modifiers() & Qt::ControlModifier)) {
    // On a vertex, Ghidra's drag moves it; on the background it pans.
    const graph::Vertex v = vertex_at(to_scene(e->position()));
    if (v != graph::kNoVertex) {
      drag_ = Drag::Move;
      dragged_ = v;
      dragged_from_ = layout_.positions[v];
      return;
    }
  }
  if (e->button() == Qt::LeftButton || e->button() == Qt::MiddleButton) drag_ = Drag::Pan;
}

void GraphView::mouseMoveEvent(QMouseEvent* e) {
  const QPoint at = e->position().toPoint();
  if (drag_ == Drag::Pan) {
    if ((at - press_).manhattanLength() > 3) moved_ = true;
    if (moved_) {
      setCursor(Qt::ClosedHandCursor);
      set_origin(press_origin_ - QPointF(at - press_) / scale_);
    }
    return;
  }
  if (drag_ == Drag::Band) {
    band_ = QRect(press_, at);
    moved_ = true;
    update();
    return;
  }
  if (drag_ == Drag::Move) {
    if ((at - press_).manhattanLength() > 4) moved_ = true;
    if (moved_) {
      const QPointF delta = QPointF(at - press_) / scale_;
      move_vertex(dragged_, {dragged_from_.x + delta.x(), dragged_from_.y + delta.y()});
    }
    return;
  }
  set_hover(vertex_at(to_scene(e->position())));
  int hot = -1;
  for (int i = 0; hover_ != graph::kNoVertex && i < static_cast<int>(header_buttons_.size()); ++i) {
    if (header_button_rect(hover_, i).contains(e->position())) hot = i;
  }
  if (std::exchange(hot_button_, hot) != hot) update();
}

void GraphView::mouseReleaseEvent(QMouseEvent* e) {
  const Drag was = drag_;
  drag_ = Drag::None;
  unsetCursor();
  if (was == Drag::Header) return;
  if (was == Drag::Move && moved_) {
    // Where it went, and what's under it now, for the index.
    build_index();
    Q_EMIT vertex_moved(dragged_, layout_.positions[dragged_]);
    dragged_ = graph::kNoVertex;
    return;
  }
  dragged_ = graph::kNoVertex;
  if (was == Drag::Band) {
    band_ = QRect(press_, e->position().toPoint());
    const QRectF r(to_scene(QPointF(band_.normalized().topLeft())), to_scene(QPointF(band_.normalized().bottomRight())));
    std::vector<graph::Vertex> in;
    for_vertices(r, [&](graph::Vertex v) {
      if (r.contains(vertex_rect(v))) in.push_back(v);
    });
    band_ = QRect();
    for (graph::Vertex v : in) selected_[v] = 1;
    update();
    Q_EMIT selection_changed();
    return;
  }
  if (moved_ || e->button() != Qt::LeftButton) return;
  const graph::Vertex v = vertex_at(to_scene(e->position()));
  if (e->modifiers() & Qt::ControlModifier) {
    if (v != graph::kNoVertex) {
      selected_[v] = !selected_[v];
      update();
      Q_EMIT selection_changed();
    }
    return;
  }
  if (v != graph::kNoVertex) {
    // A click lights it, fading the rest; one on the empty canvas puts them back.
    move_focus(v, false);
    spotlight_ = true;
    update();
    Q_EMIT vertex_clicked(v, to_scene(e->position()) - vertex_rect(v).topLeft());
  } else {
    clear_spotlight();
  }
  if (std::ranges::any_of(selected_, [](char c) { return c != 0; })) {
    std::ranges::fill(selected_, 0);
    update();
    Q_EMIT selection_changed();
  }
}

void GraphView::mouseDoubleClickEvent(QMouseEvent* e) {
  const graph::Vertex v = vertex_at(to_scene(e->position()));
  if (v != graph::kNoVertex) Q_EMIT vertex_activated(v);
}

void GraphView::wheelEvent(QWheelEvent* e) {
  const QPoint degrees = e->angleDelta();
  const bool zooming = wheel_pans_ == static_cast<bool>(e->modifiers() & Qt::ControlModifier);
  if (zooming) {
    const double notches = degrees.y() / 120.0;
    set_zoom(scale_ * std::pow(kWheelStep, notches), mouse_relative_ ? std::optional<QPointF>(e->position()) : std::nullopt);
  } else {
    const QPointF pixels = e->pixelDelta().isNull() ? QPointF(degrees) / 120.0 * 48.0 : QPointF(e->pixelDelta());
    set_origin(origin_ - QPointF(pixels) / scale_);
  }
  e->accept();
}

void GraphView::leaveEvent(QEvent*) {
  hot_button_ = -1;
  set_hover(graph::kNoVertex);
}

void GraphView::contextMenuEvent(QContextMenuEvent* e) {
  if (e->reason() == QContextMenuEvent::Keyboard && scene_ != nullptr && focus_ < scene_->graph.size()) {
    // The menu key: about the focused one, at its top.
    const QRectF r = vertex_rect(focus_);
    const QPointF at = (r.topLeft() + QPointF(std::min(16.0, r.width() / 2), std::min(12.0, r.height() / 2)) - origin_) * scale_;
    Q_EMIT context_menu_requested(focus_, mapToGlobal(QPoint(std::clamp(static_cast<int>(at.x()), 0, width()), std::clamp(static_cast<int>(at.y()), 0, height()))));
    return;
  }
  const graph::Vertex v = vertex_at(to_scene(QPointF(e->pos())));
  if (v != graph::kNoVertex && v != focus_) move_focus(v, false);
  Q_EMIT context_menu_requested(v, e->globalPos());
}

void GraphView::keyPressEvent(QKeyEvent* e) {
  if (e->key() == Qt::Key_Escape && spotlit()) {
    clear_spotlight();
    e->accept();
    return;
  }
  if (scene_ != nullptr && e->modifiers() == Qt::NoModifier) {
    const double page = height() * 0.8;
    switch (e->key()) {
      case Qt::Key_Up: return step_focus(0, -1), e->accept();
      case Qt::Key_Down: return step_focus(0, 1), e->accept();
      case Qt::Key_Left: return step_focus(-1, 0), e->accept();
      case Qt::Key_Right: return step_focus(1, 0), e->accept();
      case Qt::Key_PageUp: return set_origin(origin_ - QPointF(0, page / scale_)), e->accept();
      case Qt::Key_PageDown: return set_origin(origin_ + QPointF(0, page / scale_)), e->accept();
      case Qt::Key_Return:
      case Qt::Key_Enter:
        if (focus_ == graph::kNoVertex) break;
        Q_EMIT vertex_activated(focus_);
        return e->accept();
      default: break;
    }
  }
  QWidget::keyPressEvent(e);
}

void GraphView::step_focus(int across, int down) {
  if (focus_ == graph::kNoVertex || focus_ >= scene_->graph.size()) {
    // Nothing to go from: the canvas moves.
    set_origin(origin_ + QPointF(across, down) * (48.0 / scale_));
    return;
  }
  const QPointF from = vertex_rect(focus_).center();
  // Along an edge first (down to where it goes, up to what leads here), the nearest of them;
  // else, and sideways, the nearest that way.
  graph::Vertex best = graph::kNoVertex;
  double nearest = std::numeric_limits<double>::max();
  const auto offer = [&](graph::Vertex v) {
    if (v == focus_) return;
    const QPointF by = vertex_rect(v).center() - from;
    const double ahead = across != 0 ? by.x() * across : by.y() * down, aside = std::abs(across != 0 ? by.y() : by.x());
    if (ahead <= 1) return;
    if (const double far = ahead + 2 * aside; far < nearest) {
      nearest = far;
      best = v;
    }
  };
  if (down != 0) {
    for (const graph::EdgeId edge : down > 0 ? scene_->graph.out(focus_) : scene_->graph.in(focus_)) offer(down > 0 ? scene_->graph.edge(edge).to : scene_->graph.edge(edge).from);
  }
  if (best == graph::kNoVertex) {
    for (graph::Vertex v = 0; v < scene_->graph.size(); ++v) offer(v);
  }
  if (best == graph::kNoVertex) return;
  move_focus(best, true);
  spotlight_ = true;
  update();
}

QString GraphView::edge_tip(QPointF at) const {
  if (!scene_) return {};
  graph::EdgeId e = graph::kNoEdge;
  if (labels_shown(scale_)) {
    for (graph::EdgeId k = 0; k < label_rects_.size() && e == graph::kNoEdge; ++k) {
      if (label_rects_[k].contains(at)) e = k;
    }
  }
  if (e == graph::kNoEdge) e = edge_at(at, kEdgeReach / scale_);
  if (e == graph::kNoEdge) return {};
  // Its label, whole, and what its color means.
  QStringList said;
  if (e < scene_->edge_labels.size() && !scene_->edge_labels[e].isEmpty()) said << scene_->edge_labels[e];
  for (const GraphKey& k : scene_->key) {
    if (!k.vertex && e < scene_->edge_tokens.size() && k.token == scene_->edge_tokens[e] && !said.contains(k.name)) {
      said << k.name;
      break;
    }
  }
  return said.join(QLatin1Char('\n'));
}

bool GraphView::event(QEvent* e) {
  // Esc ends the spotlight before any shortcut on it.
  if (e->type() == QEvent::ShortcutOverride && static_cast<QKeyEvent*>(e)->key() == Qt::Key_Escape && spotlit()) {
    e->accept();
    return true;
  }
  if (e->type() == QEvent::ToolTip && !header_buttons_.empty()) {
    // A header button's tip.
    const auto* help = static_cast<QHelpEvent*>(e);
    const graph::Vertex v = vertex_at(to_scene(QPointF(help->pos())));
    for (int i = 0; i < static_cast<int>(header_buttons_.size()); ++i) {
      if (v != graph::kNoVertex && header_button_rect(v, i).contains(QPointF(help->pos()))) {
        Tips::show(this, header_buttons_[static_cast<std::size_t>(i)].tip, header_button_rect(v, i).toAlignedRect());
        return true;
      }
    }
  }
  if (e->type() == QEvent::ToolTip && content_) {
    // Too small to read: the vertex's text in a popup (Ghidra's Display Popup Windows).
    const QPoint at_pointer = static_cast<QHelpEvent*>(e)->pos();
    const graph::Vertex v = vertex_at(to_scene(QPointF(at_pointer)));
    if (popups_ && v != graph::kNoVertex && detail() != GraphDetail::Full) {
      const QRectF at = vertex_rect(v);
      Tips::show(this, Tip().add_code(content_->text(v), code_font(store_)), QRectF(to_view(at.topLeft()), to_view(at.bottomRight())).toAlignedRect());
    } else if (const QString said = v == graph::kNoVertex ? edge_tip(to_scene(QPointF(at_pointer))) : QString(); !said.isEmpty()) {
      Tips::show(this, said, QRect(at_pointer, QSize(1, 1)));
    } else {
      Tips::hide();
    }
    return true;
  }
  return QWidget::event(e);
}

Result<void> export_image(GraphView& view, const QString& path, const QString& title) {
  if (view.scene() == nullptr) return fail(Errc::InvalidArgument, "no graph to export");
  const graph::Rect b = view.layout().bounds;
  const QRectF whole(b.x - 16, b.y - 16, b.w + 32, b.h + 32);
  const QString lower = path.toLower();
  if (lower.endsWith(QStringLiteral(".png"))) {
    if (whole.width() * whole.height() > 400e6) return fail(Errc::InvalidArgument, "the graph is too big for one image at actual size; export it as SVG or PDF");
    QImage image(whole.size().toSize(), QImage::Format_ARGB32_Premultiplied);
    QPainter p(&image);
    view.render(p, whole, 1);
    p.end();
    if (!image.save(path)) return fail(Errc::Io, "couldn't write " + path.toStdString());
    return {};
  }
  if (lower.endsWith(QStringLiteral(".svg"))) {
    QSvgGenerator svg;
    svg.setFileName(path);
    svg.setSize(whole.size().toSize());
    svg.setViewBox(QRectF(QPointF(0, 0), whole.size()));
    svg.setTitle(title);
    QPainter p(&svg);
    view.render(p, whole, 1);
    return {};
  }
  if (!lower.endsWith(QStringLiteral(".pdf"))) return fail(Errc::InvalidArgument, "an image is .png, .svg or .pdf");
  QPdfWriter pdf(path);
  pdf.setTitle(title);
  pdf.setCreator(QStringLiteral("Geryon"));
  pdf.setResolution(72);
  pdf.setPageSize(QPageSize(whole.size(), QPageSize::Point));
  pdf.setPageMargins(QMarginsF(0, 0, 0, 0));
  QPainter p(&pdf);
  view.render(p, whole, 1);
  return {};
}

}  // namespace geryon::ui
