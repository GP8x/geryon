#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::ui {

/// A color as theme files write it: #RRGGBB or #RRGGBBAA.
struct Rgba {
  std::uint8_t r = 0, g = 0, b = 0, a = 255;
  friend bool operator==(const Rgba&, const Rgba&) = default;
};

/// Parses #RRGGBB or #RRGGBBAA.
[[nodiscard]] std::optional<Rgba> parse_rgba(std::string_view text);
/// #RRGGBB, or #RRGGBBAA when not opaque.
[[nodiscard]] std::string format_rgba(Rgba c);
/// The contrast of two opaque colors as WCAG measures it, 1 to 21 (text wants 4.5).
[[nodiscard]] double contrast(Rgba a, Rgba b);
/// `preferred` if text in it can be read on `background` (4.5), else black or white, whichever
/// reads better (one of them always does).
[[nodiscard]] Rgba readable_on(Rgba background, Rgba preferred);

/// One color token every theme defines, e.g. "ui.window".
struct TokenSpec {
  std::string_view name;
  std::string_view doc;
  /// What a theme without the token gets (another token, "@ui.border"), so a theme written
  /// before the token was added still loads; empty: the theme must define it.
  std::string_view fallback = {};
};

/// The built-in theme used in place of one that isn't there (a file removed, or a theme an
/// earlier version shipped): "paper" for a name with "light" in it, "graphite" otherwise.
[[nodiscard]] std::string_view fallback_theme_id(std::string_view missing);

/// The tokens a theme must define, in display order.
[[nodiscard]] std::span<const TokenSpec> token_specs();
/// The name a token has now, for one named by a name it had before it was renamed: a theme
/// file, a reference or a [styles] entry that uses the old name still sets or reads it. Any
/// other name is returned as it is.
[[nodiscard]] std::string_view current_token_name(std::string_view name);

using TokenColors = std::map<std::string, Rgba, std::less<>>;

/// A theme file: metadata, named palette colors and token definitions.
///
///   [theme]   name, kind ("dark" or "light"), high_contrast, inherits (another theme's id)
///   [palette] name = "#RRGGBB[AA]"
///   [ui] [code] [ai]  token = "#RRGGBB[AA]" | "@palette_name" | "@section.token"
///   [styles]  "section.token" = "plain" | "bold" | "italic" | "bold italic": how text drawn in
///             that token's color is set (Ghidra's element styles, the listing's tokens' in
///             the CodeBrowser's case). Inherited like the rest; unset is plain, and the listing's
///             and the C's comments are as code.comment is.
///
/// References resolve after overrides (such as the system accent for ui.accent), so tokens
/// defined in terms of others follow them.
class Theme {
 public:
  enum class Kind : std::uint8_t { Dark, Light };

  /// Parses a theme. `id` names it (the file name without .toml). `find` looks up the theme
  /// named by `inherits`, whose palette and tokens this one starts from.
  [[nodiscard]] static Result<Theme> parse(std::string_view toml_text, std::string id,
                                           const std::function<const Theme*(std::string_view)>& find = {});

  [[nodiscard]] const std::string& id() const { return id_; }
  [[nodiscard]] const std::string& name() const { return name_; }
  [[nodiscard]] Kind kind() const { return kind_; }
  [[nodiscard]] bool high_contrast() const { return high_contrast_; }
  [[nodiscard]] const std::string& inherits() const { return inherits_; }
  /// Problems that don't stop the theme loading, such as tokens this build doesn't know.
  [[nodiscard]] const std::vector<std::string>& warnings() const { return warnings_; }

  /// Every token's color. `overrides` replace token definitions before references resolve.
  [[nodiscard]] Result<TokenColors> resolve(const TokenColors& overrides = {}) const;

  /// A token's text style ([styles]).
  struct Style {
    bool bold = false, italic = false;
    friend bool operator==(const Style&, const Style&) = default;
  };
  [[nodiscard]] Style style(std::string_view token) const;
  [[nodiscard]] const std::map<std::string, Style, std::less<>>& styles() const { return styles_; }

 private:
  std::string id_, name_, inherits_;
  Kind kind_ = Kind::Dark;
  bool high_contrast_ = false;
  std::map<std::string, std::string, std::less<>> palette_;  ///< name -> raw value
  std::map<std::string, std::string, std::less<>> tokens_;   ///< token -> raw value
  std::map<std::string, Style, std::less<>> styles_;         ///< token -> its text style
  std::vector<std::string> warnings_;
};

}  // namespace geryon::ui
