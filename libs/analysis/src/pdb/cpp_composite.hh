#pragma once

// CppCompositeType as the default layout uses it (ObjectOrientedClassLayout.MEMBERS_ONLY): a
// class's, structure's or union's members laid out by their offsets, with what the PDB says of
// its bases, virtual-function-table pointers and virtual methods kept for the vxt tables.

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/edit/data_type.hh"
#include "pdb/paths.hh"

namespace geryon::analysis::pdb {

/// classtype.Access and Property, as ClassFieldAttributes.convert makes them.
enum class Access { Unknown, Blank, Public, Protected, Private };
enum class Property { Unknown, Blank, Virtual, Static, Friend };

class CppComposite {
 public:
  enum class Key { Unknown, Class, Struct, Union };

  CppComposite(SymbolPath symbol_path, edit::DataTypePtr type, std::optional<std::string> mangled_name)
      : path(std::move(symbol_path)), composite(std::move(type)), mangled(std::move(mangled_name)) {}

  SymbolPath path;
  edit::DataTypePtr composite;
  std::optional<std::string> mangled;
  Key key = Key::Unknown;
  std::string name;
  int size = 0;
  bool is_final = false;

  struct Member {
    std::string name;
    edit::DataTypePtr type;
    bool flexible = false;
    int offset = 0;
    std::optional<std::string> comment;
  };
  std::vector<Member> layout_members;
  std::map<std::int64_t, edit::DataTypePtr> vft_pointers;  ///< by offset

  enum class BaseKind { Direct, DirectVirtual, IndirectVirtual };
  struct Base {
    BaseKind kind = BaseKind::Direct;
    edit::DataTypePtr composite;
    CppComposite* type = nullptr;
    Access access = Access::Unknown;
    Property property = Property::Unknown;
    int offset = 0;  ///< a direct base's; a virtual one's pointer offset
    edit::DataTypePtr vbt_pointer;
    int offset_from_vbt = 0;
  };
  std::vector<Base> bases;

  struct VirtualFunction {
    int table_offset = 0, this_adjuster = 0;
    SymbolPath name;
    edit::DataTypePtr definition;
  };
  std::vector<VirtualFunction> virtual_functions;

  /// validate: a class needs a name unless it's final.
  [[nodiscard]] bool validate() const { return !(name.empty() && !is_final); }
  /// getDefaultAccess.
  [[nodiscard]] Access default_access() const { return key == Key::Class ? Access::Private : Access::Public; }
};

}  // namespace geryon::analysis::pdb
