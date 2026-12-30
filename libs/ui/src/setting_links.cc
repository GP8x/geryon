#include "setting_links.hh"

#include <QApplication>
#include <QDesktopServices>
#include <QWidget>

#include "geryon/ui/main_window.hh"

namespace geryon::ui {

namespace {

constexpr QLatin1String kScheme("geryon");
constexpr QLatin1String kHost("settings");

/// The main window a link opened from here belongs to: the one in front, else the first.
MainWindow* window_for_link() {
  for (QWidget* w = QApplication::activeWindow(); w != nullptr; w = w->parentWidget()) {
    if (auto* main = qobject_cast<MainWindow*>(w->window())) return main;
  }
  for (QWidget* w : QApplication::topLevelWidgets()) {
    if (auto* main = qobject_cast<MainWindow*>(w)) return main;
  }
  return nullptr;
}

}  // namespace

QString setting_link(std::string_view key) {
  return QStringLiteral("geryon://settings/") + QString::fromUtf8(key.data(), static_cast<qsizetype>(key.size()));
}

std::optional<QString> linked_setting(const QUrl& url) {
  if (url.scheme() != kScheme || url.host() != kHost) return std::nullopt;
  QString key = url.path();
  if (key.startsWith(QLatin1Char('/'))) key.remove(0, 1);
  if (key.isEmpty() || key.contains(QLatin1Char('/'))) return std::nullopt;
  return key;
}

bool open_setting_link(MainWindow& window, const QUrl& url) {
  const std::optional<QString> key = linked_setting(url);
  if (!key) return false;
  window.show_setting(*key);
  return true;
}

void SettingLinks::install() {
  static SettingLinks* links = nullptr;
  if (links != nullptr) return;
  links = new SettingLinks(qApp);
  QDesktopServices::setUrlHandler(kScheme, links, "open");
}

SettingLinks::~SettingLinks() { QDesktopServices::unsetUrlHandler(kScheme); }

void SettingLinks::open(const QUrl& url) {
  if (MainWindow* window = window_for_link()) (void)open_setting_link(*window, url);
}

}  // namespace geryon::ui
