#include "geryon/ui/plurals.hh"

#include <QCoreApplication>
#include <QTranslator>

#include <string_view>

#include "geryon/ui_core/plurals.hh"

namespace geryon::ui {

namespace {

/// What the docking library's menus call an act that an editor's tab has too: as that says it.
struct DockWord {
  std::string_view theirs;
  const char* ours;
};
constexpr DockWord kDockWords[] = {
    {"Detach", QT_TRANSLATE_NOOP("DockWords", "Move to New Window")},
    {"Detach Group", QT_TRANSLATE_NOOP("DockWords", "Move Group to New Window")},
    {"Close Others", QT_TRANSLATE_NOOP("DockWords", "Close Other Tabs")},
    {"Pin To...", QT_TRANSLATE_NOOP("DockWords", "Pin to…")},
    {"Pin Group To...", QT_TRANSLATE_NOOP("DockWords", "Pin Group to…")},
};

/// Settles "(s)" by the count of the messages that have one (`%n`), and has the count written as the
/// reader's language writes numbers ("1,234"); the rest are as written.
class EnglishPlurals final : public QTranslator {
 public:
  using QTranslator::QTranslator;
  [[nodiscard]] bool isEmpty() const override { return false; }
  [[nodiscard]] QString translate(const char* context, const char* source, const char* disambiguation, int n) const override {
    (void)disambiguation;
    const std::string_view in = context != nullptr ? context : "";
    if (n < 0 && source != nullptr && (in.starts_with("ads::") || in == "QObject")) {
      for (const DockWord& w : kDockWords) {
        if (w.theirs == source) return QString::fromUtf8(w.ours);
      }
    }
    if (n < 0 || source == nullptr) return {};
    const std::optional<std::string> settled = english_plurals(source, n);
    QString text = settled ? QString::fromStdString(*settled) : QString::fromUtf8(source);
    // Qt puts the number in once this is back: %Ln as the locale has it, %n in plain digits.
    if (!text.contains(QLatin1String("%n"))) return settled ? text : QString();
    return text.replace(QLatin1String("%n"), QLatin1String("%Ln"));
  }
};

}  // namespace

void install_plurals(QCoreApplication& app) {
  auto* plurals = new EnglishPlurals(&app);
  QCoreApplication::installTranslator(plurals);
}

}  // namespace geryon::ui
