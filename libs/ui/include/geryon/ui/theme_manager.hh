#pragma once

#include <QColor>
#include <QObject>
#include <QPalette>

#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <utility>
#include <string_view>
#include <vector>

#include "geryon/settings/store.hh"
#include "geryon/ui_core/theme.hh"

namespace geryon::ui {

class SystemAppearance;

/// Loads the built-in themes (resources/themes, compiled in) and the user's, picks the active
/// one from appearance.* settings and the desktop's preference, and applies it to the whole
/// application as Fusion with a QPalette. Custom views paint from
/// color() directly. Lives on the GUI thread.
class ThemeManager : public QObject {
  Q_OBJECT

 public:
  /// `user_theme_dir` is searched before appearance.theme_dirs.
  ThemeManager(settings::Store& store, std::filesystem::path user_theme_dir, QObject* parent = nullptr);
  ~ThemeManager() override;

  /// The application's manager (the first one constructed), or null.
  [[nodiscard]] static ThemeManager* instance();
  /// The settings it reads (the fonts' too, for what draws without a window's store).
  [[nodiscard]] settings::Store& store() const { return store_; }

  /// Every loaded theme, built-in ones first, then by name.
  [[nodiscard]] std::vector<const Theme*> themes() const;
  [[nodiscard]] const Theme& active() const { return *active_; }
  /// A token's color in the active theme (with the effective accent). Unknown tokens are a
  /// programming error: they are logged and come out invalid (QColor()).
  [[nodiscard]] QColor color(std::string_view token) const;
  [[nodiscard]] const QPalette& palette() const { return palette_; }
  /// The tints a person picks a highlight from, in order: each one's token ("tint.amber").
  [[nodiscard]] static const std::vector<std::string_view>& tints();
  /// How strongly a tint is drawn behind code.
  static constexpr float kTintAlpha = 0.26F;
  /// A color stored behind code (a range's or a block's background) as this theme draws it: a
  /// tint as any theme had it is this theme's tint, faint enough to read text over; any other
  /// color as it was stored.
  [[nodiscard]] QColor drawn_background(QRgb stored) const;
  /// Bumped on every change, so caches (icons) know when to redraw.
  [[nodiscard]] std::uint64_t generation() const { return generation_; }
  /// Problems found loading or choosing themes.
  [[nodiscard]] const std::vector<std::string>& diagnostics() const { return diagnostics_; }

  /// Reads the theme files again and re-applies.
  void reload();

  /// The theme the settings named that isn't there (another is used for it); said once, then empty.
  [[nodiscard]] std::string take_missing() { return std::exchange(missing_, {}); }

 Q_SIGNALS:
  void changed();

 private:
  std::string missing_;
  void load();
  void apply();
  [[nodiscard]] QPalette build_palette() const;

  settings::Store& store_;
  std::filesystem::path user_theme_dir_;
  SystemAppearance* system_ = nullptr;
  settings::Store::Subscription subscription_;
  std::map<std::string, Theme, std::less<>> themes_;
  std::map<std::string, bool, std::less<>> builtin_;
  const Theme* active_ = nullptr;
  std::string applied_;   ///< the id of the theme last applied
  bool reloaded_ = true;  ///< the themes were read again since: applied whatever they are
  TokenColors colors_;
  mutable std::uint64_t tints_generation_ = 0;     ///< of the table below
  mutable std::map<QRgb, std::string_view> tinted_;  ///< a tint's color in any theme → its token
  QPalette palette_;
  std::uint64_t generation_ = 0;
  std::vector<std::string> diagnostics_;
};

}  // namespace geryon::ui
