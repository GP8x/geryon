#pragma once

// Data type settings definitions: which settings each data type offers, as Ghidra 12.2's
// getSettingsDefinitions and getTypeDefSettingsDefinitions give them, and each definition's name,
// storage key, kind, choices, default and the way it stores a value (setChoice, setValue).

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::program {

class DataTypeManager;

struct SettingChoice {
  std::string name;
  std::int64_t value = 0;
};

struct SettingDefinition {
  /// Choice: an EnumSettingsDefinition stored as a long; Number: a NumberSettingsDefinition;
  /// Text: a StringSettingsDefinition; Charset: CharsetSettingsDefinition, a choice stored as its
  /// name.
  enum class Kind : std::uint8_t { Choice, Number, Text, Charset };
  std::string name;  ///< getName, as the dialogs show it
  std::string key;   ///< getStorageKey
  std::string description;
  Kind kind = Kind::Choice;
  std::vector<SettingChoice> choices;  ///< Choice and Charset (value: the index)
  std::int64_t default_value = 0;      ///< Choice, Number: the value with nothing stored
  std::string default_text;            ///< Text, Charset: the same
  /// A TypeDefSettingsDefinition: a typedef's default setting only (never an instance's or a
  /// component's), part of its equivalence and auto-name.
  bool typedef_setting = false;
  // Number.
  bool allow_negative = true;  ///< allowNegativeValue
  bool hex = false;            ///< isHexModePreferred
  std::optional<std::uint64_t> max;
  // What storing does.
  std::vector<std::int64_t> clears;  ///< values that clear the setting rather than store it
  bool clears_out_of_range = false;  ///< a choice outside the list clears it (else it's stored)
  bool blank_clears = false;         ///< Text: a blank value clears it

  /// The stored long or string as this definition reads it (getChoice, getValue): an
  /// out-of-range choice as the definition takes it.
  [[nodiscard]] std::int64_t read(std::optional<std::int64_t> stored) const;
  /// What setChoice or setValue does with `value`: none to clear the setting.
  [[nodiscard]] std::optional<std::int64_t> stored(std::int64_t value) const;
  /// getValueString of a value.
  [[nodiscard]] std::string value_text(std::int64_t value) const;
};

/// CharsetInfoManager.getCharsetNames as Geryon offers it: Ghidra's nine standard ones,
/// then the legacy ones Geryon decodes, named as Java names them.
[[nodiscard]] const std::vector<std::string>& charset_names();

/// The settings a type offers, in Ghidra's order (getSettingsDefinitions, then for a typedef and an
/// array its base's or element's getTypeDefSettingsDefinitions). `typedefs_only` keeps just the
/// TypeDef ones (an archive's Settings); `instance` drops them (a data instance's or a component's).
[[nodiscard]] std::vector<SettingDefinition> settings_definitions(const DataTypeManager& types, std::int64_t id);
[[nodiscard]] std::vector<SettingDefinition> instance_settings_definitions(const DataTypeManager& types, std::int64_t id);
[[nodiscard]] std::vector<SettingDefinition> typedef_settings_definitions(const DataTypeManager& types, std::int64_t id);
/// The definition with a storage key, of all Ghidra has.
[[nodiscard]] std::optional<SettingDefinition> setting_definition(std::string_view key);

}  // namespace geryon::program
