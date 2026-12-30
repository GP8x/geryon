#include "geryon/ui/theme_manager.hh"

#include <QApplication>

#include <algorithm>
#include <functional>
#include <set>
#include <utility>

#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/system_appearance.hh"
#include "geryon/ui_core/looks.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "resource_files.hh"

namespace geryon::ui {

namespace {

/// How much of an accent of the user's own is in the color of what's selected.
constexpr double kSelectionTint = 0.24;

ThemeManager* g_instance = nullptr;

Rgba to_rgba(const QColor& c) {
  return {static_cast<std::uint8_t>(c.red()), static_cast<std::uint8_t>(c.green()), static_cast<std::uint8_t>(c.blue()),
          static_cast<std::uint8_t>(c.alpha())};
}

}  // namespace

ThemeManager::ThemeManager(settings::Store& store, std::filesystem::path user_theme_dir, QObject* parent)
    : QObject(parent), store_(store), user_theme_dir_(std::move(user_theme_dir)) {
  if (g_instance == nullptr) g_instance = this;
  QApplication::setStyle(make_style());  // Fusion, with Lucide's icons for the style's own
  system_ = new SystemAppearance(this);
  connect(system_, &SystemAppearance::changed, this, &ThemeManager::apply);
  // Store callbacks come from whichever thread changed a setting (the config watcher's
  // own, for hand edits), so the work is queued to this object's thread.
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    bool relevant = false, dirs = false;
    for (const std::string& k : changed) {
      if (k == keys::theme_dirs.name) dirs = true;
      if (k == keys::theme.name || k == keys::theme_dark.name || k == keys::theme_light.name || k == keys::accent.name) {
        relevant = true;
      }
    }
    if (dirs) {
      QMetaObject::invokeMethod(this, [this] { reload(); }, Qt::QueuedConnection);
    } else if (relevant) {
      QMetaObject::invokeMethod(this, [this] { apply(); }, Qt::QueuedConnection);
    }
  });
  load();
  apply();
}

ThemeManager::~ThemeManager() {
  if (g_instance == this) g_instance = nullptr;
}

ThemeManager* ThemeManager::instance() { return g_instance; }

std::vector<const Theme*> ThemeManager::themes() const {
  std::vector<const Theme*> out;
  for (const auto& [id, t] : themes_) out.push_back(&t);
  std::ranges::stable_sort(out, [this](const Theme* a, const Theme* b) {
    const bool ba = builtin_.at(a->id()), bb = builtin_.at(b->id());
    if (ba != bb) return ba;
    return a->name() < b->name();
  });
  return out;
}

QColor ThemeManager::color(std::string_view token) const {
  auto it = colors_.find(token);
  if (it == colors_.end()) it = colors_.find(current_token_name(token));  // a token renamed, by its former name
  if (it == colors_.end()) {
    log_warn("ui", "unknown theme token {}", token);
    return {};
  }
  const Rgba c = it->second;
  return QColor::fromRgb(c.r, c.g, c.b, c.a);
}

const std::vector<std::string_view>& ThemeManager::tints() {
  static const std::vector<std::string_view> names = {"tint.amber", "tint.orange", "tint.red", "tint.green",
                                                      "tint.cyan", "tint.blue", "tint.violet", "tint.gray"};
  return names;
}

QColor ThemeManager::drawn_background(QRgb stored) const {
  if (tints_generation_ != generation_ || tinted_.empty()) {
    // Each tint as every theme has it, so a color picked in one theme is known in another.
    tinted_.clear();
    for (const auto& [id, theme] : themes_) {
      const Result<TokenColors> colors = theme.resolve();
      if (!colors) continue;
      for (std::string_view tint : tints()) {
        if (auto it = colors->find(tint); it != colors->end()) tinted_.emplace(qRgb(it->second.r, it->second.g, it->second.b), tint);
      }
    }
    for (std::string_view tint : tints()) tinted_.emplace(color(tint).rgb(), tint);
    tints_generation_ = generation_;
  }
  if (auto it = tinted_.find(qRgb(qRed(stored), qGreen(stored), qBlue(stored))); it != tinted_.end()) {
    QColor drawn = color(it->second);
    drawn.setAlphaF(kTintAlpha);
    return drawn;
  }
  return QColor::fromRgba(stored);
}

void ThemeManager::reload() {
  load();
  reloaded_ = true;
  apply();
}

void ThemeManager::load() {
  themes_.clear();
  builtin_.clear();
  diagnostics_.clear();
  std::vector<std::filesystem::path> dirs = {user_theme_dir_};
  for (const std::string& d : store_.get(keys::theme_dirs)) dirs.push_back(paths::expand_user(d));
  const auto sources = detail::collect_sources(":/geryon/themes", dirs, "theme", diagnostics_);
  std::set<std::string, std::less<>> parsing, failed;
  std::function<const Theme*(std::string_view)> find = [&](std::string_view id) -> const Theme* {
    if (auto t = themes_.find(id); t != themes_.end()) return &t->second;
    auto s = sources.find(id);
    if (s == sources.end() || failed.contains(id) || !parsing.insert(std::string(id)).second) return nullptr;
    auto theme = Theme::parse(s->second.text, std::string(id), find);
    parsing.erase(parsing.find(id));
    if (!theme) {
      diagnostics_.push_back(s->second.origin + ": " + theme.error().message);
      failed.insert(std::string(id));
      return nullptr;
    }
    for (const std::string& w : theme->warnings()) diagnostics_.push_back(s->second.origin + ": " + w);
    builtin_[std::string(id)] = s->second.builtin;
    return &themes_.emplace(std::string(id), std::move(*theme)).first->second;
  };
  for (const auto& [id, source] : sources) find(id);
  for (const std::string& d : diagnostics_) log_warn("ui", "{}", d);
}

void ThemeManager::apply() {
  if (themes_.empty()) {
    log_error("ui", "no themes loaded; the built-in ones are missing from this build");
    return;
  }
  std::string want = store_.get(keys::theme);
  if (want == "system") {
    const bool dark = system_->prefers_dark().value_or(true);
    want = store_.get(dark ? keys::theme_dark : keys::theme_light);
  }
  auto it = themes_.find(want);
  if (it == themes_.end()) {
    // A theme that has gone (a file removed, or one of the themes earlier versions shipped):
    // the default of its kind, judged by its name.
    const std::string fallback(fallback_theme_id(want));
    log_warn("ui", "theme {} not found; using {}", want, fallback);
    missing_ = want;
    it = themes_.find(fallback);
    if (it == themes_.end()) it = themes_.begin();
  }
  active_ = &it->second;

  TokenColors overrides;
  const std::string accent = store_.get(keys::accent);
  if (accent == "system") {
    if (auto a = system_->accent()) overrides["ui.accent"] = to_rgba(*a);
  } else if (accent != "theme") {
    if (auto c = parse_rgba(accent)) {
      overrides["ui.accent"] = *c;
    } else {
      log_warn("ui", "appearance.accent {} is not system, theme or #RRGGBB; using the theme's", accent);
    }
  }
  auto colors = active_->resolve(overrides);
  // An accent of the desktop's or the user's: the text on it (the default button's) in the
  // theme's color where that reads on it, else black or white.
  // Its faint tint is that accent at the theme's tint's strength.
  if (colors && overrides.contains("ui.accent") && colors->contains("ui.accent_text")) {
    bool again = false;
    const Rgba text = readable_on(overrides.at("ui.accent"), colors->at("ui.accent_text"));
    if (text != colors->at("ui.accent_text")) {
      overrides["ui.accent_text"] = text;
      again = true;
    }
    if (const auto tint = colors->find("ui.accent_tint"); tint != colors->end() && tint->second.a < 255) {
      Rgba faint = overrides.at("ui.accent");
      faint.a = tint->second.a;
      overrides["ui.accent_tint"] = faint;
      again = true;
    }
    // Links and what's selected are in the accent in every theme: they go with it.
    if (colors->contains("ui.window") && colors->contains("ui.panel")) {
      overrides["ui.link"] = legible(overrides.at("ui.accent"), colors->at("ui.window"));
      overrides["ui.highlight"] = mixed(overrides.at("ui.accent"), colors->at("ui.panel"), kSelectionTint);
      again = true;
    }
    if (again) colors = active_->resolve(overrides);
  }
  TokenColors next = colors ? std::move(*colors) : TokenColors{};
  // The same theme in the same colors (the system said again what it had said, a setting set to
  // what it was): the palette stays and nothing is restyled, which takes every widget.
  const bool same = !std::exchange(reloaded_, false) && active_->id() == applied_ && next == colors_;
  applied_ = active_->id();
  if (same) return;
  colors_ = std::move(next);
  palette_ = build_palette();
  QApplication::setPalette(palette_);
  ++generation_;
  Q_EMIT changed();
}

QPalette ThemeManager::build_palette() const {
  QPalette p;
  const auto set = [&](QPalette::ColorRole role, std::string_view token, std::string_view disabled = {}) {
    const QColor c = color(token);
    p.setColor(QPalette::Active, role, c);
    p.setColor(QPalette::Inactive, role, c);
    p.setColor(QPalette::Disabled, role, disabled.empty() ? c : color(disabled));
  };
  set(QPalette::Window, "ui.window");
  set(QPalette::WindowText, "ui.window_text", "ui.disabled_text");
  set(QPalette::Base, "ui.base");
  set(QPalette::AlternateBase, "ui.alternate_base");
  set(QPalette::Text, "ui.text", "ui.disabled_text");
  set(QPalette::Button, "ui.button");
  set(QPalette::ButtonText, "ui.button_text", "ui.disabled_text");
  set(QPalette::BrightText, "ui.bright_text");
  set(QPalette::Highlight, "ui.highlight", "ui.mid");
  set(QPalette::HighlightedText, "ui.highlighted_text", "ui.disabled_text");
  set(QPalette::Link, "ui.link");
  set(QPalette::LinkVisited, "ui.link_visited");
  set(QPalette::ToolTipBase, "ui.tooltip_base");
  set(QPalette::ToolTipText, "ui.tooltip_text");
  set(QPalette::PlaceholderText, "ui.placeholder_text");
  set(QPalette::Light, "ui.light");
  set(QPalette::Midlight, "ui.midlight");
  set(QPalette::Mid, "ui.mid");
  set(QPalette::Dark, "ui.dark");
  set(QPalette::Shadow, "ui.shadow");
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
  set(QPalette::Accent, "ui.accent", "ui.mid");
#endif
  return p;
}

}  // namespace geryon::ui
