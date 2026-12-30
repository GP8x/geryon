#include "listing_pdf.hh"

#include <QCoreApplication>
#include <QPageLayout>
#include <QPageSize>
#include <QPainter>
#include <QPdfWriter>

#include <cmath>
#include <filesystem>

#include "geryon/listing/model.hh"
#include "geryon/ui/row_painter.hh"

namespace geryon::ui {

namespace {

using program::Address;

QPageSize::PageSizeId page_id(const QString& name) {
  if (name.compare(QLatin1String("Letter"), Qt::CaseInsensitive) == 0) return QPageSize::Letter;
  if (name.compare(QLatin1String("A3"), Qt::CaseInsensitive) == 0) return QPageSize::A3;
  if (name.compare(QLatin1String("Legal"), Qt::CaseInsensitive) == 0) return QPageSize::Legal;
  return QPageSize::A4;
}

QString tr(const char* text) { return QCoreApplication::translate("geryon::ui::ListingPdf", text); }

}  // namespace

QString write_listing_pdf(listing::ListingModel& model, const std::optional<program::AddressSet>& within, const QString& path, const ListingPdf& options,
                          const std::function<bool(double)>& progress, int* pages) {
  const std::filesystem::path out = path.toStdString();
  const std::filesystem::path part = out.string() + ".part";
  bool stopped = false;
  int page = 1;
  {
    QPdfWriter writer(QString::fromStdString(part.string()));
    writer.setCreator(QStringLiteral("Geryon"));
    writer.setTitle(options.title);
    QPageLayout layout(QPageSize(page_id(options.page)), options.landscape ? QPageLayout::Landscape : QPageLayout::Portrait, QMarginsF(0, 0, 0, 0), QPageLayout::Millimeter);
    layout.setMode(QPageLayout::FullPageMode);
    writer.setPageLayout(layout);
    const int dpi = writer.resolution();
    const QRectF paper = writer.pageLayout().fullRectPixels(dpi);
    const double margin = 12.0 / 25.4 * dpi;  // 12 mm
    const QRectF area = paper.adjusted(margin, margin, -margin, -margin);
    QPainter p;
    if (!p.begin(&writer)) return tr("Couldn't write %1").arg(path);
    // The type: as large as lets the widest format row fit the page, between 5 and 10 points.
    double widest = 0;
    for (const listing::FormatModel& m : model.formats().models) {
      for (const listing::RowSpec& row : m.rows) {
        if (!row.fields.empty()) widest = std::max(widest, static_cast<double>(row.fields.back().x + row.fields.back().width));
      }
    }
    widest = std::max(widest, 600.0);
    QFont font = options.font;
    font.setPixelSize(100);  // lint:allow(raw-size): measured at 100 px, then scaled to the page
    const double digit = QFontMetricsF(font).horizontalAdvance(QLatin1Char('0'));
    const double wanted = area.width() / (widest / listing::kGhidraCharWidth);
    const double points = std::clamp(100.0 * wanted / std::max(digit, 1.0) * 72.0 / dpi, 5.0, 10.0);
    font.setPixelSize(std::max(1, static_cast<int>(std::lround(points / 72.0 * dpi))));  // lint:allow(raw-size): the print size in points at the page's resolution
    RowPainter painter;
    painter.set_font(font);
    std::vector<QColor> colors;
    for (const std::string& c : options.palette.styles) colors.emplace_back(QString::fromStdString(c));
    const QColor foreground(QString::fromStdString(options.palette.foreground));
    const QColor background(QString::fromStdString(options.palette.background));
    painter.set_colors([&](listing::Style s) {
      const auto i = static_cast<std::size_t>(s);
      return i < colors.size() && colors[i].isValid() ? colors[i] : foreground;
    });
    const double line = painter.line_height();
    const double footer = line * 2;
    const double body = area.height() - footer;
    const auto begin_page = [&] {
      if (background.isValid()) p.fillRect(paper, background);
    };
    const auto end_page = [&] {
      QFont small = font;
      p.setFont(small);
      p.setPen(painter.color(listing::Style::CommentAuto));
      p.drawText(QRectF(area.left(), area.bottom() - line, area.width(), line), Qt::AlignRight | Qt::AlignVCenter,
                 tr("%1 — %2").arg(options.title).arg(page));
    };
    begin_page();
    double y = 0;
    const auto unit = [&](Address a) {
      std::optional<listing::Layout> laid = model.layout(a, model.is_gap(a));
      if (!laid) return;
      LaidRow row;
      row.layout = std::move(*laid);
      painter.place(row);
      painter.give_room(row, area.width());
      int first = 0;  // a layout taller than what's left of a page goes on to the next
      if (y > 0 && y + row.lines * line > body) {
        end_page();
        writer.newPage();
        ++page;
        begin_page();
        y = 0;
      }
      while (true) {
        const int fit = std::max(1, static_cast<int>((body - y) / line));
        const int shown = std::min(fit, row.lines - first);
        p.save();
        p.setClipRect(QRectF(area.left(), area.top() + y, area.width(), shown * line));
        p.setFont(painter.font());
        for (const RowField& f : row.placed) painter.paint_field(p, row, f, area.left(), area.top() + y - first * line, {});
        p.restore();
        first += shown;
        y += shown * line;
        if (first >= row.lines) break;
        end_page();
        writer.newPage();
        ++page;
        begin_page();
        y = 0;
      }
    };
    const std::uint64_t total = std::max<std::uint64_t>(model.index_size(), 1);
    std::uint64_t n = 0;
    const auto step = [&](Address a) {
      unit(a);
      if ((++n & 0xff) == 0 && progress) {
        const auto index = model.index_of(a);
        if (!progress(index ? static_cast<double>(*index) / static_cast<double>(total) : 0.0)) stopped = true;
      }
      return !stopped;
    };
    if (!within) {
      for (auto a = model.first(); a && step(*a); a = model.after(*a)) {
      }
    } else {
      std::optional<Address> last;
      for (const program::AddressSet::Range& range : within->ranges()) {
        for (auto a = model.containing(range.first); a && *a <= range.last && !stopped; a = model.after(*a)) {
          if (last && *a <= *last) continue;
          last = *a;
          step(*a);
        }
      }
    }
    end_page();
    p.end();
  }
  std::error_code ec;
  if (stopped) {
    std::filesystem::remove(part, ec);
    return tr("The export was stopped");
  }
  std::filesystem::rename(part, out, ec);
  if (ec) {
    std::filesystem::remove(part, ec);
    return tr("Can't put the export in place at %1").arg(path);
  }
  if (pages != nullptr) *pages = page;
  return {};
}

}  // namespace geryon::ui
