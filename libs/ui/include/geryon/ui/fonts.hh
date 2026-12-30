#pragma once

#include <QFont>
#include <QObject>

#include "geryon/settings/store.hh"

namespace geryon::ui {

/// Registers the bundled fonts (JetBrains Mono) with Qt. Call once, after the
/// QGuiApplication exists. Returns false if they're missing from the build.
bool register_bundled_fonts();

/// The code views' font from appearance.code_font.*: the bundled JetBrains Mono, the
/// system's monospace font (fontconfig's monospace) or a custom family, with its size, weight
/// and ligature setting.
[[nodiscard]] QFont code_font(const settings::Store& store);
/// The same from the application's own settings, for a widget that has no store.
[[nodiscard]] QFont code_font();
/// The code font's face at `text`'s size, for code within a line of the interface's text.
[[nodiscard]] QFont code_face(const QFont& text);
/// `html` with its <code> in the code font: Qt takes the system's fixed one for it.
[[nodiscard]] QString with_code_font(QString html);

/// The interface font: the system's, at appearance.ui_font.size when that isn't 0.
[[nodiscard]] QFont ui_font(const settings::Store& store);

/// Words in the interface's font beside code whose rows are `row` pixels high (the AI's line over a
/// function, the header's chips): `base` as it is, or as much smaller as those rows are too low
/// for it, never larger.
[[nodiscard]] QFont beside_code(QFont base, double row);

/// The code views' zoom for this session (Ctrl+= / Ctrl+- / Ctrl+0, as Ghidra's FontAdjust):
/// points added to appearance.code_font.size, which code_font() includes.
class CodeZoom : public QObject {
  Q_OBJECT

 public:
  [[nodiscard]] static CodeZoom& instance();
  [[nodiscard]] int points() const { return points_; }
  void zoom_in();
  void zoom_out();
  void reset();

 Q_SIGNALS:
  void changed();

 private:
  void set(int points);
  int points_ = 0;
};

}  // namespace geryon::ui
