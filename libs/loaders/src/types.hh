#pragma once

// The data types loaders make (StructConverter.toDataType and its like), as the fields of a
// type_define item: the program resolves them, and says what path the type ended up with.

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>

#include "geryon/changeset/value.hh"

namespace geryon::loaders::detail {

/// A StructureDataType, members appended as add() appends them.
class StructType {
 public:
  /// `path` from the root, as "/ELF/Elf64_Ehdr"; `length` undefined bytes come first.
  explicit StructType(std::string path, int length = 0) : path_(std::move(path)), length_(length) {}

  /// add(dt, name, comment), or add(dt, length, name, comment) for a dynamic type.
  StructType& add(std::string type, std::string name, std::string comment = {}, int length = 0) {
    changeset::Value::Object m{{"type", changeset::Value::text(std::move(type))}, {"name", changeset::Value::text(std::move(name))}};
    if (!comment.empty()) m.emplace_back("comment", changeset::Value::text(std::move(comment)));
    if (length > 0) m.emplace_back("length", changeset::Value::integer(length));
    members_.push_back(changeset::Value::object(std::move(m)));
    return *this;
  }

  /// addBitField(dt, bits, name, comment), on a packed structure.
  StructType& add_bitfield(std::string type, int bits, std::string name, std::string comment = {}) {
    changeset::Value::Object m{{"type", changeset::Value::text(std::move(type))}, {"name", changeset::Value::text(std::move(name))}};
    if (!comment.empty()) m.emplace_back("comment", changeset::Value::text(std::move(comment)));
    m.emplace_back("bits", changeset::Value::integer(bits));
    members_.push_back(changeset::Value::object(std::move(m)));
    return *this;
  }

  /// setPackingEnabled(true): the default packing.
  StructType& packed() {
    packing_ = 0;
    return *this;
  }

  /// A UnionDataType instead: every member at offset 0.
  StructType& as_union() {
    union_ = true;
    return *this;
  }

  [[nodiscard]] const std::string& path() const { return path_; }

  /// Its length unpacked: each member's (its own length where given, else what `length_of` says
  /// of its type) summed, or for a union the longest, after the undefined bytes it starts with.
  template <typename LengthOf>
  [[nodiscard]] std::int64_t unpacked_length(LengthOf length_of) const {
    std::int64_t total = 0;
    for (const changeset::Value& m : members_) {
      const changeset::Value::Object& o = *m.as_object();
      std::int64_t n = 0;
      for (const auto& [k, v] : o) {
        if (k == "length") n = v.as_int().value_or(0);
      }
      if (n == 0) {
        for (const auto& [k, v] : o) {
          if (k == "type") n = length_of(*v.as_text());
        }
      }
      total = union_ ? std::max(total, n) : total + n;
    }
    return length_ + total;
  }

  [[nodiscard]] changeset::Value::Object fields() const {
    changeset::Value::Object f{{"kind", changeset::Value::text(union_ ? "union" : "struct")}, {"path", changeset::Value::text(path_)}};
    if (length_ > 0) f.emplace_back("length", changeset::Value::integer(length_));
    if (packing_ >= 0) f.emplace_back("packing", changeset::Value::integer(packing_));
    f.emplace_back("members", changeset::Value::list(members_));
    return f;
  }

 private:
  std::string path_;
  int length_ = 0;
  int packing_ = -1;
  bool union_ = false;
  changeset::Value::List members_;
};

/// An EnumDataType.
class EnumType {
 public:
  EnumType(std::string path, int size) : path_(std::move(path)), size_(size) {}

  EnumType& add(std::string name, std::int64_t value, std::string comment = {}) {
    changeset::Value::Object v{{"name", changeset::Value::text(std::move(name))}, {"value", changeset::Value::integer(value)}};
    if (!comment.empty()) v.emplace_back("comment", changeset::Value::text(std::move(comment)));
    values_.push_back(changeset::Value::object(std::move(v)));
    return *this;
  }

  [[nodiscard]] changeset::Value::Object fields() const {
    return {{"kind", changeset::Value::text("enum")},
            {"path", changeset::Value::text(path_)},
            {"length", changeset::Value::integer(size_)},
            {"values", changeset::Value::list(values_)}};
  }

 private:
  std::string path_;
  int size_ = 0;
  changeset::Value::List values_;
};

}  // namespace geryon::loaders::detail
