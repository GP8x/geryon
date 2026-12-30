#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/program/address.hh"

namespace geryon::decomp {

/// The decompiler's element and attribute ids (Ghidra's ElementId and AttributeId), which
/// change between releases, so they come from the compatibility profile by name.
class Ids {
 public:
  explicit Ids(const compat::Profile& profile);
  /// Id of a name; a name the profile lacks is a programming error, so it aborts.
  [[nodiscard]] int element(std::string_view name) const;
  [[nodiscard]] int attribute(std::string_view name) const;
  /// The names of ids, or empty for one the profile lacks.
  [[nodiscard]] std::string_view element_name(int id) const;
  [[nodiscard]] std::string_view attribute_name(int id) const;

 private:
  std::unordered_map<std::string_view, int> elements_, attributes_;
  std::unordered_map<int, std::string_view> element_names_, attribute_names_;
};

/// What's packed, as XmlEncode writes it: the debug export's form of the decompiler's answers.
/// `format` is XmlEncode's: each element on a line of its own, indented. With `root_id`, the
/// outer element is left out, and its "id" goes there.
[[nodiscard]] std::string packed_xml(const Ids& ids, const program::AddressFactory& spaces, std::string_view packed, bool format, std::uint64_t* root_id = nullptr);

/// PackedEncode: the byte-packed form the decompiler reads for queries' answers and commands.
class Encoder {
 public:
  explicit Encoder(const Ids& ids) : ids_(&ids) {}

  void open(std::string_view element);
  void close(std::string_view element);
  void boolean(std::string_view attribute, bool value);
  void signed_integer(std::string_view attribute, std::int64_t value);
  void unsigned_integer(std::string_view attribute, std::uint64_t value);
  void string(std::string_view attribute, std::string_view value);
  /// writeStringIndexed: a numbered attribute of a family (Ghidra's ATTRIB_REGISTER …).
  void string_indexed(std::string_view attribute, int index, std::string_view value);
  void space(std::string_view attribute, const program::AddressSpace& space);
  /// writeSpace by index, for a space the program's factory doesn't hold.
  void space_index(std::string_view attribute, int index);
  /// AddressXML.encode: an <addr> element, empty for an invalid address.
  void address(program::Address a);
  /// AddressXML.encodeAttributes: its space and offset on the open element.
  void address_attributes(program::Address a);

  [[nodiscard]] const std::string& bytes() const { return out_; }
  [[nodiscard]] bool empty() const { return out_.empty(); }
  void clear() { out_.clear(); }

 private:
  void header(int kind, int id);
  void integer(int type_byte, std::uint64_t value);

  const Ids* ids_;
  std::string out_;
};

/// PackedDecode: reads what the decompiler sends, queries and results alike.
class Decoder {
 public:
  Decoder(const Ids& ids, const program::AddressFactory* spaces, std::string_view bytes);

  /// The next element's id, or 0 at the end of its parent; peek leaves it there.
  [[nodiscard]] int peek();
  /// Enters the next element and gives its id, or 0 if there's none here.
  int open();
  /// Enters the next element, which must be `element`.
  [[nodiscard]] Result<void> open(std::string_view element);
  /// Leaves the open element, skipping whatever's left in it.
  void close();

  /// Attributes of the open element, by name; any order.
  [[nodiscard]] bool has(std::string_view attribute);
  [[nodiscard]] Result<std::string> read_string(std::string_view attribute);
  [[nodiscard]] Result<std::int64_t> read_signed(std::string_view attribute);
  [[nodiscard]] Result<std::uint64_t> read_unsigned(std::string_view attribute);
  [[nodiscard]] Result<bool> read_bool(std::string_view attribute);
  [[nodiscard]] Result<const program::AddressSpace*> read_space(std::string_view attribute);
  /// Attributes in order: the next one's id, or 0; read_* then take "" for it.
  int next_attribute();
  /// AddressXML.decode: an <addr> element, or any element with a space and offset.
  [[nodiscard]] Result<program::Address> read_address();
  /// AddressXML.decodeFromAttributes, on the open element.
  [[nodiscard]] Result<program::Address> read_address_attributes();

 private:
  struct Value {
    int type = 0;
    std::uint64_t number = 0;
    std::string_view text;
  };
  [[nodiscard]] std::uint8_t byte();
  void skip_to_body();
  [[nodiscard]] bool find(int id, std::size_t& at);
  [[nodiscard]] Value value(std::size_t at);
  [[nodiscard]] Result<Value> attribute(std::string_view name);
  std::size_t attribute_end(std::size_t at);
  std::uint64_t integer(std::size_t& at, int length) const;

  const Ids* ids_;
  const program::AddressFactory* spaces_;
  std::string_view in_;
  std::size_t at_ = 0;          ///< the next record
  std::size_t attributes_ = 0;  ///< the open element's first attribute
  std::size_t next_ = 0;        ///< next_attribute's place
  bool in_order_ = false;       ///< read_* take "" as the attribute next_attribute found
  std::size_t current_ = 0;
};

}  // namespace geryon::decomp
