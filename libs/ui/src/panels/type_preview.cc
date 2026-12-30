#include "geryon/ui/type_preview.hh"

#include "geryon/program/data_types.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QString color_of(std::string_view token) {
  const ThemeManager* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(token).name() : QString();
}

}  // namespace

QString type_line_html(const program::TypeLine& line) {
  using program::TypeSpan;
  QString html;
  for (const TypeSpan& span : line) {
    const QString text = qs(span.text).toHtmlEscaped().replace(QLatin1Char(' '), QStringLiteral("&nbsp;"));
    switch (span.kind) {
      case TypeSpan::Kind::Type:
        html += QStringLiteral("<a href='type:%1' style='color:%2;text-decoration:none'>%3</a>").arg(span.type).arg(color_of("decompiler.type"), text);
        break;
      case TypeSpan::Kind::Keyword: html += QStringLiteral("<span style='color:%1'>%2</span>").arg(color_of("decompiler.keyword"), text); break;
      case TypeSpan::Kind::Name: html += QStringLiteral("<span style='color:%1'>%2</span>").arg(color_of("decompiler.variable"), text); break;
      case TypeSpan::Kind::Number: html += QStringLiteral("<span style='color:%1'>%2</span>").arg(color_of("decompiler.constant"), text); break;
      case TypeSpan::Kind::Comment: html += QStringLiteral("<span style='color:%1'>%2</span>").arg(color_of("decompiler.comment"), text); break;
      default: html += text;
    }
  }
  return html;
}

QString type_line_text(const program::TypeLine& line) {
  QString text;
  for (const program::TypeSpan& span : line) text += qs(span.text);
  return text;
}

QString type_preview_html(const program::DataTypeManager& types, std::int64_t id, const program::TypeTextOptions& options) {
  QString html;
  for (const program::TypeLine& line : program::type_as_c(types, id, options)) html += type_line_html(line) + QStringLiteral("<br>");
  return html;
}

}  // namespace geryon::ui
