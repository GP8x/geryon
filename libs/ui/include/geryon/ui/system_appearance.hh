#pragma once

#include <QColor>
#include <QObject>
#include <QString>

#include <optional>

class QDBusVariant;

namespace geryon::ui {

/// The desktop's light/dark preference and accent color. Qt 6.5+ reports the
/// color scheme itself; the XDG desktop portal (org.freedesktop.appearance) fills in what
/// Qt doesn't, including the accent and Qt 6.4's missing color scheme. Portal replies arrive
/// asynchronously, so start-up never waits on D-Bus.
class SystemAppearance : public QObject {
  Q_OBJECT

 public:
  explicit SystemAppearance(QObject* parent = nullptr);

  /// Unknown when neither Qt nor the portal says.
  [[nodiscard]] std::optional<bool> prefers_dark() const;
  [[nodiscard]] std::optional<QColor> accent() const { return portal_accent_; }

 Q_SIGNALS:
  void changed();

 private Q_SLOTS:
  void on_portal_setting_changed(const QString& ns, const QString& key, const QDBusVariant& value);

 private:
  void read_portal(const QString& key);
  void take_portal_value(const QString& key, const QVariant& value);

  std::optional<bool> portal_dark_;
  std::optional<QColor> portal_accent_;
};

}  // namespace geryon::ui
