#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::settings {

using StringList = std::vector<std::string>;

/// Stored representation of a setting value.
using Value = std::variant<bool, std::int64_t, double, std::string, StringList>;

/// Declared type of a setting. Several types share a storage representation:
/// Duration is stored as integer milliseconds; Enum/Path/Color/KeyBinding/Font as strings.
enum class Type : std::uint8_t {
  Bool,
  Int,
  Float,
  String,
  Enum,
  Path,
  List,  ///< list of strings
  Duration,
  Color,       ///< theme token name or #RRGGBB / #RRGGBBAA
  KeyBinding,  ///< key sequence text, e.g. "Ctrl+Shift+P"
  Font,        ///< font family (and optional size) text
};

[[nodiscard]] std::string_view type_name(Type type);

/// Layers, lowest precedence first.
enum class Scope : std::uint8_t { Default, System, User, Project, Program, Function, Window };

[[nodiscard]] std::string_view scope_name(Scope scope);
[[nodiscard]] std::optional<Scope> parse_scope(std::string_view name);

/// Bit set of the scopes a setting may be written at (Default is always implicit).
class ScopeMask {
 public:
  constexpr ScopeMask() = default;
  constexpr ScopeMask(std::initializer_list<Scope> scopes) {
    for (Scope s : scopes) bits_ |= bit(s);
  }
  [[nodiscard]] constexpr bool contains(Scope s) const { return (bits_ & bit(s)) != 0; }
  [[nodiscard]] constexpr bool empty() const { return bits_ == 0; }

 private:
  static constexpr std::uint8_t bit(Scope s) { return static_cast<std::uint8_t>(1u << static_cast<unsigned>(s)); }
  std::uint8_t bits_ = 0;
};

inline constexpr ScopeMask kSystemAndUser{Scope::System, Scope::User};
inline constexpr ScopeMask kUpToProject{Scope::System, Scope::User, Scope::Project};
inline constexpr ScopeMask kUpToProgram{Scope::System, Scope::User, Scope::Project, Scope::Program};
inline constexpr ScopeMask kUpToFunction{Scope::System, Scope::User, Scope::Project, Scope::Program, Scope::Function};

enum class Level : std::uint8_t { Basic, Advanced };
enum class Apply : std::uint8_t { Live, Restart };

/// Declaration of one setting. Every user-visible tunable has exactly one.
struct Spec {
  std::string key;  ///< dotted, lowercase: "<area>.<name>[.<name>…]", at least two segments
  Type type = Type::String;
  Value default_value;
  std::string category;  ///< where it appears in the settings UI, e.g. "Analysis/Decompiler"
  std::string doc;       ///< one sentence, required
  /// What the settings window's row says, in a few words ("Delay before a preview"). Empty: the
  /// settings map's, as the registry adds it; with none there, one made from the key.
  std::string title;

  /// An Enum's values; a list's items, where it takes only known ones; a color's words, beside
  /// #RRGGBB.
  std::vector<std::string> enum_values;
  /// Type::Enum: values renamed, {former, current}; a former one still reads, as its current one.
  std::vector<std::pair<std::string, std::string>> former_values;
  std::optional<double> min;             ///< Int, Float, Duration (milliseconds)
  std::optional<double> max;

  ScopeMask scopes = kUpToProject;
  Level level = Level::Basic;
  Apply apply = Apply::Live;
  bool security = false;          ///< security-sensitive; candidates for system locks
  /// A dialog's last choice, kept for it: no preference, so the settings window has no row for it
  /// (a search for its key finds it), and it's in no profile and no history of changes. The file
  /// and the command line have it as any other.
  bool remembered = false;
  std::string ghidra_option;      ///< matching Ghidra option name, if any
  /// A preference of Ghidra's that stands in, read only, while no layer sets this one: its name in
  /// Ghidra's preferences file. A list's items are what `ghidra_separator` separates, trimmed,
  /// blanks dropped; a blank value is no value.
  std::string ghidra_preference;
  char ghidra_separator = ';';
  std::vector<std::string> aliases;  ///< former keys that still work
};

/// Validates `value` against `spec` and normalizes it to the storage representation
/// (e.g. an integer for a Float setting becomes a double; "2s" for a Duration becomes 2000).
[[nodiscard]] Result<Value> validate(const Spec& spec, const Value& value);

/// Parses user-typed text (CLI, environment) into a value for `spec`, then validates it.
[[nodiscard]] Result<Value> parse_text(const Spec& spec, std::string_view text);

/// Human-readable rendering, e.g. `true`, `250ms`, `["a", "b"]`.
[[nodiscard]] std::string format_display(const Spec& spec, const Value& value);

/// Typed handle to a registered setting. `T` is the C++ type code reads it as.
template <class T>
struct Key {
  std::string_view name;
};

template <class T>
struct ValueTraits;  // defined in store.hh for the supported T

}  // namespace geryon::settings
