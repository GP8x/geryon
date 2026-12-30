#include "code_export.hh"

#include <QCoreApplication>
#include <QFontMetricsF>
#include <QPageLayout>
#include <QPageSize>
#include <QPainter>
#include <QPdfWriter>
#include <QSaveFile>

#include <algorithm>
#include <cmath>

#include "geryon/export/export.hh"
#include "geryon/ui/theme_manager.hh"

namespace geryon::ui {

namespace {

QString tr(const char* text) { return QCoreApplication::translate("geryon::ui::CodeExport", text); }

QString commit(QSaveFile& file, const QString& path) {
  if (!file.commit()) return tr("Couldn't write %1: %2").arg(path, file.errorString());
  return {};
}

QString line_text(const decomp::CLine& line) {
  QString s(line.indent, QLatin1Char(' '));
  for (const decomp::CToken& t : line.tokens) s += QString::fromStdString(t.text);
  return s;
}

}  // namespace

int syntax_color(const decomp::CToken& t) {
  if (t.color < 0 || t.color >= kStringColor) return decomp::syntax::kPlain;
  if (t.color != decomp::syntax::kConstant) return t.color;
  // "…", or a wide one's L"…", u"…", U"…", u8"…".
  const std::size_t quote = t.text.find('"');
  return quote != std::string::npos && t.text.substr(0, quote).find_first_not_of("LUu8") == std::string::npos ? kStringColor : t.color;
}

CodeColors CodeColors::theme(std::span<const std::string_view> tokens) {
  CodeColors c;
  const ThemeManager* themes = ThemeManager::instance();
  if (themes == nullptr) return print();
  c.background = themes->color("code.background");
  c.text = themes->color("code.text");
  for (const std::string_view t : tokens) c.by_color.push_back(themes->color(t));
  return c;
}

CodeColors CodeColors::print() {
  const exporting::Palette paper = exporting::Palette::print();
  CodeColors c;
  c.background = QColor(QString::fromStdString(paper.background));
  c.text = QColor(QString::fromStdString(paper.foreground));
  for (const std::string& hex : paper.code) c.by_color.emplace_back(QString::fromStdString(hex));
  return c;
}

int CodeColors::index_of(const decomp::CToken& t) const {
  int i = syntax_color(t);
  if (i >= static_cast<int>(by_color.size())) i = i == kStringColor ? decomp::syntax::kConstant : -1;  // colors with none for strings
  return i >= 0 && i < static_cast<int>(by_color.size()) && by_color[static_cast<std::size_t>(i)].isValid() && by_color[static_cast<std::size_t>(i)] != text ? i : -1;
}

QColor CodeColors::of(const decomp::CToken& t) const {
  const int i = index_of(t);
  return i >= 0 ? by_color[static_cast<std::size_t>(i)] : text;
}

QString write_code_c(const CodeExport& e, const QString& path) {
  QSaveFile file(path);
  if (!file.open(QIODevice::WriteOnly)) return tr("Couldn't write %1: %2").arg(path, file.errorString());
  file.write(QByteArray::fromStdString(decomp::c_text(e.lines)));
  return commit(file, path);
}

QString write_code_html(const CodeExport& e, const QString& path) {
  QSaveFile file(path);
  if (!file.open(QIODevice::WriteOnly)) return tr("Couldn't write %1: %2").arg(path, file.errorString());
  QString page = QStringLiteral("<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>%1</title>\n<style>\n").arg(e.title.toHtmlEscaped());
  page += QStringLiteral("body{margin:0;background:%1;color:%2}\n").arg(e.colors.background.name(), e.colors.text.name());
  page += QStringLiteral("pre{margin:16px;font-family:\"JetBrains Mono\",\"DejaVu Sans Mono\",monospace;font-size:13px;line-height:1.35}\n");  // lint:allow(raw-size): the exported page's own style
  for (std::size_t i = 0; i < e.colors.by_color.size(); ++i) {
    if (e.colors.by_color[i].isValid() && e.colors.by_color[i] != e.colors.text) page += QStringLiteral(".c%1{color:%2}\n").arg(i).arg(e.colors.by_color[i].name());
  }
  page += QStringLiteral("</style></head><body><pre>");
  for (const decomp::CLine& line : e.lines) {
    page += QString(line.indent, QLatin1Char(' '));
    for (const decomp::CToken& t : line.tokens) {
      const QString text = QString::fromStdString(t.text).toHtmlEscaped();
      const int color = e.colors.index_of(t);
      page += color >= 0 ? QStringLiteral("<span class=\"c%1\">%2</span>").arg(color).arg(text) : text;
    }
    page += QLatin1Char('\n');
  }
  page += QStringLiteral("</pre></body></html>\n");
  file.write(page.toUtf8());
  return commit(file, path);
}

QString write_code_pdf(const CodeExport& e, const QString& path) {
  QSaveFile file(path);
  if (!file.open(QIODevice::WriteOnly)) return tr("Couldn't write %1: %2").arg(path, file.errorString());
  {
    QPdfWriter writer(&file);
    writer.setCreator(QStringLiteral("Geryon"));
    writer.setTitle(e.title);
    const QPageSize::PageSizeId id = e.page == QLatin1String("Letter") ? QPageSize::Letter
                                     : e.page == QLatin1String("A3")   ? QPageSize::A3
                                     : e.page == QLatin1String("Legal") ? QPageSize::Legal
                                                                        : QPageSize::A4;
    QPageLayout layout(QPageSize(id), e.landscape ? QPageLayout::Landscape : QPageLayout::Portrait, QMarginsF(0, 0, 0, 0), QPageLayout::Millimeter);
    layout.setMode(QPageLayout::FullPageMode);
    writer.setPageLayout(layout);
    const int dpi = writer.resolution();
    const QRectF paper = writer.pageLayout().fullRectPixels(dpi);
    const double margin = 12.0 / 25.4 * dpi;
    const QRectF area = paper.adjusted(margin, margin, -margin, -margin);
    // The type: the longest line fits, between 5 and 10 points.
    int longest = 40;
    for (const decomp::CLine& line : e.lines) longest = std::max(longest, static_cast<int>(line_text(line).size()));
    QFont font = e.font;
    font.setPixelSize(100);  // lint:allow(raw-size): measured at 100 px, then scaled to the page
    const double digit = QFontMetricsF(font).horizontalAdvance(QLatin1Char('0'));
    const double points = std::clamp(100.0 * (area.width() / longest) / std::max(digit, 1.0) * 72.0 / dpi, 5.0, 10.0);
    font.setPixelSize(std::max(1, static_cast<int>(std::lround(points / 72.0 * dpi))));  // lint:allow(raw-size): the print size in points at the page's resolution
    const QFontMetricsF metrics(font);
    const double line_h = std::ceil(metrics.lineSpacing());
    const double char_w = metrics.horizontalAdvance(QLatin1Char('0'));
    const double body = area.height() - 2 * line_h;
    QPainter p;
    if (!p.begin(&writer)) return tr("Couldn't write %1").arg(path);
    p.setFont(font);
    int page = 1;
    const auto begin_page = [&] {
      if (e.colors.background.isValid()) p.fillRect(paper, e.colors.background);
    };
    const auto end_page = [&] {
      p.setPen(e.colors.by_color.size() > 3 ? e.colors.by_color[3] : e.colors.text);
      p.drawText(QRectF(area.left(), area.bottom() - line_h, area.width(), line_h), Qt::AlignRight | Qt::AlignVCenter, tr("%1 — %2").arg(e.title).arg(page));
    };
    begin_page();
    double y = 0;
    for (const decomp::CLine& line : e.lines) {
      if (y + line_h > body) {
        end_page();
        writer.newPage();
        ++page;
        begin_page();
        y = 0;
      }
      double x = area.left() + line.indent * char_w;
      for (const decomp::CToken& t : line.tokens) {
        const QString text = QString::fromStdString(t.text);
        p.setPen(e.colors.of(t));
        p.drawText(QPointF(x, area.top() + y + metrics.ascent()), text);
        x += metrics.horizontalAdvance(text);
      }
      y += line_h;
    }
    end_page();
    p.end();
  }
  return commit(file, path);
}

}  // namespace geryon::ui
