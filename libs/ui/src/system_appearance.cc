#include "geryon/ui/system_appearance.hh"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusVariant>
#include <QGuiApplication>
#include <QStyleHints>

namespace geryon::ui {

namespace {

constexpr const char* kService = "org.freedesktop.portal.Desktop";
constexpr const char* kPath = "/org/freedesktop/portal/desktop";
constexpr const char* kInterface = "org.freedesktop.portal.Settings";
constexpr const char* kNamespace = "org.freedesktop.appearance";

/// Settings.Read wraps the value in one more variant than ReadOne does.
QVariant unwrap(QVariant v) {
  while (v.canConvert<QDBusVariant>() && v.userType() == qMetaTypeId<QDBusVariant>()) v = v.value<QDBusVariant>().variant();
  return v;
}

}  // namespace

SystemAppearance::SystemAppearance(QObject* parent) : QObject(parent) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
  connect(QGuiApplication::styleHints(), &QStyleHints::colorSchemeChanged, this, &SystemAppearance::changed);
#endif
  QDBusConnection bus = QDBusConnection::sessionBus();
  if (!bus.isConnected()) return;
  bus.connect(kService, kPath, kInterface, "SettingChanged", this,
              SLOT(on_portal_setting_changed(QString, QString, QDBusVariant)));
  read_portal("color-scheme");
  read_portal("accent-color");
}

std::optional<bool> SystemAppearance::prefers_dark() const {
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
  switch (QGuiApplication::styleHints()->colorScheme()) {
    case Qt::ColorScheme::Dark: return true;
    case Qt::ColorScheme::Light: return false;
    default: break;
  }
#endif
  return portal_dark_;
}

void SystemAppearance::read_portal(const QString& key) {
  // ReadOne (portal version 2) first; older portals only have Read.
  for (const char* method : {"ReadOne", "Read"}) {
    QDBusMessage call = QDBusMessage::createMethodCall(kService, kPath, kInterface, method);
    call << QString::fromLatin1(kNamespace) << key;
    auto* watcher = new QDBusPendingCallWatcher(QDBusConnection::sessionBus().asyncCall(call, 2000), this);
    const bool read_one = std::string_view(method) == "ReadOne";
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, key, read_one](QDBusPendingCallWatcher* w) {
      w->deleteLater();
      QDBusPendingReply<QDBusVariant> reply = *w;
      if (reply.isError()) return;
      // Both replies may arrive; ReadOne's is preferred, Read's only fills a gap.
      if (!read_one && ((key == "color-scheme" && portal_dark_) || (key == "accent-color" && portal_accent_))) return;
      take_portal_value(key, reply.value().variant());
    });
  }
}

void SystemAppearance::on_portal_setting_changed(const QString& ns, const QString& key, const QDBusVariant& value) {
  if (ns == QLatin1String(kNamespace)) take_portal_value(key, value.variant());
}

void SystemAppearance::take_portal_value(const QString& key, const QVariant& raw) {
  const QVariant v = unwrap(raw);
  // Told only of a change: ReadOne and Read both answer, and a theme applied again restyles
  // every widget.
  if (key == "color-scheme") {
    // 0: no preference, 1: dark, 2: light.
    const uint scheme = v.toUInt();
    const std::optional<bool> dark = scheme == 1 ? std::optional(true) : scheme == 2 ? std::optional(false) : std::nullopt;
    if (dark == portal_dark_) return;
    portal_dark_ = dark;
  } else if (key == "accent-color") {
    // (ddd) in [0, 1]; anything out of range means "no accent".
    std::optional<QColor> accent;
    if (v.canConvert<QDBusArgument>()) {
      const QDBusArgument arg = v.value<QDBusArgument>();
      double r = -1, g = -1, b = -1;
      arg.beginStructure();
      arg >> r >> g >> b;
      arg.endStructure();
      if (r >= 0 && r <= 1 && g >= 0 && g <= 1 && b >= 0 && b <= 1) accent = QColor::fromRgbF(float(r), float(g), float(b));
    }
    if (accent == portal_accent_) return;
    portal_accent_ = accent;
  } else {
    return;
  }
  Q_EMIT changed();
}

}  // namespace geryon::ui
