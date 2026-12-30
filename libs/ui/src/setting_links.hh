// Links to a setting: geryon://settings/listing.hover.delay opens the Settings window at that
// row, lit. They work wherever the application opens a link: messages, toasts, the help, a
// label's or a browser's links (through QDesktopServices), the AI's answers.
#pragma once

#include <QObject>
#include <QString>
#include <QUrl>

#include <optional>
#include <string_view>

namespace geryon::ui {

class MainWindow;

/// The link to `key`.
[[nodiscard]] QString setting_link(std::string_view key);
/// The key a link names, if it's a link to a setting.
[[nodiscard]] std::optional<QString> linked_setting(const QUrl& url);
/// Opens the Settings window at a link's setting, `window`'s; false if it isn't such a link.
bool open_setting_link(MainWindow& window, const QUrl& url);

/// Takes the application's geryon:// links (QDesktopServices::openUrl) to the window in front.
/// One per application: install() makes it the first time.
class SettingLinks final : public QObject {
  Q_OBJECT

 public:
  static void install();
  ~SettingLinks() override;
  SettingLinks(const SettingLinks&) = delete;
  SettingLinks& operator=(const SettingLinks&) = delete;
  /// The handler QDesktopServices calls.
  Q_INVOKABLE void open(const QUrl& url);

 private:
  explicit SettingLinks(QObject* parent) : QObject(parent) {}
};

}  // namespace geryon::ui
