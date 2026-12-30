#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::db {
struct Changes;
}

namespace geryon::db {
class Database;
}

namespace geryon::program {

class DataTypeManager;
class Program;

/// A defined data item (Listing.getDefinedData), with its length as DataDB computes it: the
/// type's length, or the stored length of a dynamic type, cut short by the end of memory
/// and by the next defined code unit.
struct DefinedData {
  Address address;
  std::int64_t type = 0;
  int length = 1;
  /// A component's: where its instance settings are (getDataSettingsAddress: an array element's at
  /// the outermost array), none for its own address; and its default settings' (a structure or
  /// union member's record key, an array element's its parent's), 0 for its type's.
  std::optional<Address> settings_at{};
  std::int64_t component_key = 0;
};

/// DataDB.computeLength: `stored` is what the Lengths map holds for a dynamic type, and `next` the
/// start of the next defined code unit.
[[nodiscard]] int defined_data_length(const Program& program, const DataTypeManager& types, Address at, std::int64_t type,
                                      std::optional<int> stored, std::optional<Address> next);
/// Every defined data item, in address order.
[[nodiscard]] Result<std::vector<DefinedData>> read_defined_data(const Program& program, const DataTypeManager& types);
/// The same with where the instructions start, in order, for one that has them already.
[[nodiscard]] Result<std::vector<DefinedData>> read_defined_data(const Program& program, const DataTypeManager& types, std::vector<Address> instruction_starts);

/// Stored settings: per data instance ("Instance Settings", by address) and per data type
/// ("Default Settings", by type id).
class DataSettings {
 public:
  struct Value {
    std::optional<std::int64_t> number;
    std::optional<std::string> text;
    friend bool operator==(const Value&, const Value&) = default;
  };
  [[nodiscard]] static Result<DataSettings> load(const Program& program);
  /// The program's database changed by these records: the settings, their names and the strings'
  /// translations take them in, without the tables read again (a step's few among a program's
  /// many). False when it can't tell from the records (a table changed without them, a name
  /// renamed): then load() again.
  [[nodiscard]] bool apply(const Program& program, const db::Changes& changes);
  /// The same settings, names and translations (what apply() keeps, against load()).
  friend bool operator==(const DataSettings&, const DataSettings&) = default;
  /// The default settings only (types' and members'), of a manager's database: an archive's or a
  /// type editor's copy, which have no data.
  [[nodiscard]] static Result<DataSettings> load_defaults(const db::Database& database);

  /// DataDB's lookup: the instance's setting, else the component's default (ComponentDBSettings,
  /// by its record key), else the type's default, else (for a typedef) its base type's default.
  [[nodiscard]] const Value* find(const DataTypeManager& types, Address at, std::int64_t type, std::string_view name, std::int64_t component_key = 0) const;
  [[nodiscard]] const Value* find(const DataTypeManager& types, const DefinedData& data, std::string_view name) const {
    return find(types, data.settings_at.value_or(data.address), data.type, name, data.component_key);
  }
  /// Where a setting's value is found: on the data itself, its component's default, its
  /// type's default (an array's its element's), a typedef base's default, or nowhere (the
  /// built-in default applies).
  enum class Level : std::uint8_t { Instance, Component, Type, Base, None };
  struct Traced {
    const Value* value = nullptr;
    Level level = Level::None;
  };
  /// The lookup, with where it found the value; it starts at `from`: the instance at `at`, the
  /// component of `component_key`, or the type.
  [[nodiscard]] Traced trace(const DataTypeManager& types, Level from, Address at, std::int64_t component_key, std::int64_t type, std::string_view name) const;
  /// Data.getNames: the settings set on the data at `at` itself, sorted.
  [[nodiscard]] std::vector<std::string> instance_names(Address at) const;
  /// An archive's: its types' default settings as its records hold them (no instances there).
  [[nodiscard]] static DataSettings of_types(const DataTypeManager& types);
  /// A type's default only (DataTypeSettingsDB), following typedefs to their bases and arrays to
  /// their elements (ArrayDB's are its element's).
  [[nodiscard]] const Value* find_default(const DataTypeManager& types, std::int64_t type, std::string_view name) const;
  /// An instance setting at `at`, as Data Settings would store it there: what a Data Type Preview
  /// row's own settings are, at the address it reads.
  void set_instance(Address at, std::string name, Value value) { instance_[{at.space, at.offset}][std::move(name)] = std::move(value); }
  /// TranslationSettingsDefinition.getTranslatedValue: a string's translation at `at`, from the
  /// StringTranslations property map, else the deprecated "translation" setting on the data
  /// there; none if it has none.
  [[nodiscard]] const std::string* translation(Address at) const;

 private:
  std::map<std::pair<const AddressSpace*, std::uint64_t>, std::map<std::string, Value, std::less<>>> instance_;
  std::map<std::pair<const AddressSpace*, std::uint64_t>, std::string> translations_;  ///< StringTranslations
  std::map<std::int64_t, std::map<std::string, Value, std::less<>>> defaults_;
  std::map<std::int64_t, std::string> instance_names_, default_names_;  ///< the Names tables, by index
};

/// Names of well-known GUIDs (GuidUtil: the install's typeinfo/win32/msvcrt clsids, iids
/// and guids files), by their upper-case string.
class GuidNames {
 public:
  [[nodiscard]] static Result<GuidNames> load(const std::filesystem::path& ghidra_install);
  [[nodiscard]] const std::string* find(std::string_view guid) const;

 private:
  std::vector<std::map<std::string, std::string, std::less<>>> tables_;  ///< CLSID, IID, GUID
};

/// Data.hasStringValue, and what Ghidra makes labels from: the string's value
/// (StringDataInstance.getStringValue) from `byte_offset` bytes in, and its type's prefixes.
struct StringData {
  bool has_string_value = false;  ///< Data.hasStringValue: by its type and settings alone
  bool is_string = false;         ///< and labeled as one: an array's memory is initialized
  bool offcut_invalid = false;           ///< the offset is outside the string (NULL_INSTANCE)
  std::optional<std::u32string> value;  ///< none: Ghidra has no value (uninitialized memory)
  /// Its translation, and whether its "translated" setting shows it: the representation
  /// is then the translation in » «, and labels are made from it.
  std::optional<std::u32string> translated;
  bool show_translated = false;
  /// getStringRepresentation: the quoted text (with its charset's prefix), from the offset.
  std::optional<std::string> representation;
  std::string abbrev_prefix;  ///< "s_", "u_"
  std::string label_prefix;   ///< "STR", "UNI"
  std::string default_label;  ///< "STRING", "UNICODE"
  std::string charset;        ///< what its bytes are read as: "US-ASCII", "UTF-16" …
};
[[nodiscard]] StringData string_data(const Program& program, const DataTypeManager& types, const DataSettings& settings,
                                     const DefinedData& data, int byte_offset = 0);

/// A terminated string read from memory at `a`, not from defined data (a TerminatedStringDataType
/// or its Unicode twins by `char_size`): its value, unless it's longer than `max_bytes` or has
/// no end. What the decompiler is told for bytes it took for a string.
[[nodiscard]] std::optional<std::u32string> terminated_string(const Program& program, Address a, int char_size, int max_bytes);

/// The string at `a` as a pointer to `element` reads it (PcodeFunctionParser.findNullTerminatedString):
/// StringDataInstance.getStringDataInstance(element, memory at `a`, the type's default settings, -1)
/// probed for its length, then the value of an array element's string of that length. None where
/// Java has none: an element that's no string type and no char (typedefs aren't looked through),
/// a char in uninitialized memory, or no terminator within 16K.
[[nodiscard]] std::optional<std::u32string> probed_string(const Program& program, const DataTypeManager& types, const DataSettings& settings,
                                                          Address a, std::int64_t element);

/// Java's `new String(bytes, charset)` as UTF-8: each malformed run becomes U+FFFD. US-ASCII,
/// ISO-8859-1, UTF-8 and UTF-16/32 in either order; nothing for another charset.
[[nodiscard]] std::optional<std::string> java_string(std::span<const std::uint8_t> bytes, std::string_view charset);

/// Java's Float.toString (`single`) and Double.toString: the shortest digits that read back,
/// plain from 10^-3 to 10^7, else as d.dddE<n>, always with a fraction.
[[nodiscard]] std::string java_decimal(double v, bool single);
/// FloatFormat.round(decodeBigFloat(bits)).toString(): the float (`bytes` 4) or double (8) these
/// bits encode, its exact value rounded half-even to the format's display precision (8 or 16
/// significant digits), as BigDecimal prints it; none for an infinity or a NaN (Convert To Float
/// and Convert To Double).
[[nodiscard]] std::optional<std::string> float_round_text(std::uint64_t bits, int bytes);

/// AbstractFloatDataType.getRepresentation over bare bytes: a float the size of `bytes` (2, 4,
/// 8, 10 or 16), "??" for another size.
[[nodiscard]] Result<std::string> float_representation(std::span<const std::uint8_t> bytes, bool big_endian);

/// StringDataInstance over bare bytes (for checks against Java): the representation a
/// string type shows and the value, for a charset and a StringLayoutEnum name.
struct RenderedString {
  std::string representation;
  std::optional<std::u32string> value;
};
[[nodiscard]] Result<RenderedString> render_string_bytes(std::span<const std::uint8_t> bytes, std::string_view charset,
                                                         std::string_view layout, bool big_endian);

/// A component of a dynamic built-in (DynamicDataType.getAllComponents), laid out from the
/// bytes at the data.
struct DynamicComponent {
  int ordinal = 0;
  int offset = 0;
  int length = 0;
  std::string name;
  std::string type_name;  ///< DataType.getName ("byte", "ulong[0]" …)
  bool bitfield = false;
};
/// The components of a dynamic built-in Geryon knows (PEx64UnwindInfoDataType and the PE resource types);
/// none for other types, or when the bytes can't be read.
[[nodiscard]] std::optional<std::vector<DynamicComponent>> dynamic_components(const Program& program, const DataTypeManager& types,
                                                                             const DefinedData& data);

/// Whether a type is a pointer, behind typedefs (Data.isPointer).
[[nodiscard]] bool is_pointer(const DataTypeManager& types, std::int64_t type);
/// A pointer behind typedefs that counts from the image base (ImageBaseOffset32 and 64).
[[nodiscard]] bool is_image_base_offset(const DataTypeManager& types, std::int64_t type);
/// Undefined.isUndefined.
[[nodiscard]] bool is_undefined_type(const DataTypeManager& types, std::int64_t type);
/// The address a pointer holds (Data.getValue); none when it holds none (NaP).
[[nodiscard]] std::optional<Address> pointer_value(const Program& program, const DataTypeManager& types,
                                                   const DataSettings& settings, const DefinedData& data);

/// PointerDataType.getAddressValue, without settings: where `stored`, read at `at`, points.
[[nodiscard]] std::optional<Address> pointer_address(const Program& program, Address at, std::uint64_t stored, int size, bool image_base_relative = false);

/// The error a pointer without a value reports (PointerDataType.getAddressValue's), which the
/// listing shows in place of "NaP": so far an offset outside its address space.
[[nodiscard]] std::optional<std::string> pointer_error(const Program& program, const DataTypeManager& types,
                                                       const DataSettings& settings, const DefinedData& data);

/// Data.getDefaultValueRepresentation. Representations Geryon doesn't know yet are an error
/// naming the Java class, rather than a guess.
[[nodiscard]] Result<std::string> value_representation(const Program& program, const DataTypeManager& types,
                                                       const DataSettings& settings, const GuidNames* guids,
                                                       const DefinedData& data);

/// DataType.isEncodable behind typedefs (Edit Value): an integer (chars, booleans and
/// colors among them), a float of a size FloatFormat has, a wide char or a string.
[[nodiscard]] bool value_encodable(const DataTypeManager& types, std::int64_t type);
/// DataType.encodeRepresentation(text, data, data, data.length) for the data's type behind
/// typedefs (Patch Data): the bytes the text stands for, from the data's start; their length may
/// differ from the data's (a string, or an integer shown as chars). Errc::Parse when Ghidra
/// wouldn't take the text, with why; Errc::Unsupported when the type can't be encoded, or not by
/// Geryon yet (2-, 10- and 16-byte floats, a charset it lacks).
[[nodiscard]] Result<std::vector<std::uint8_t>> encode_value(const Program& program, const DataTypeManager& types, const DataSettings& settings,
                                                             const DefinedData& data, std::string_view text);
/// The same over bare bytes (for checks against Java): a built-in by name, `type_length` its
/// getLength and `length` the data's, the settings made on it, the memory from its start, and the
/// data organization's char size.
[[nodiscard]] Result<std::vector<std::uint8_t>> encode_value_bytes(std::string_view builtin_name, int type_length, int length,
                                                                   const std::map<std::string, DataSettings::Value, std::less<>>& settings,
                                                                   std::span<const std::uint8_t> bytes, bool big_endian, int char_size,
                                                                   std::string_view text);

}  // namespace geryon::program
