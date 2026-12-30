#include "msvc/rtti.hh"

#include <algorithm>
#include <map>

#include "analyzers/byte_patterns.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/demangle/microsoft.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::msvc {

namespace {

constexpr std::string_view kConstPrefix = "const ";
constexpr std::string_view kDelimiter = "::";
constexpr int kMaxRtti1Count = 1000;

/// The structure under a typedef.
const DataTypePtr& structure_of(const DataTypePtr& t) { return edit::TypeMaker::typedef_base(t); }

/// The offset of a structure's component.
int component_offset(const DataTypePtr& type, int ordinal) {
  const DataTypePtr& s = structure_of(type);
  if (s != nullptr) {
    for (const edit::DataType::Component& c : s->components) {
      if (c.ordinal == ordinal) return c.offset;
    }
  }
  throw JavaError("java.lang.NullPointerException", "no component " + std::to_string(ordinal) + " of " + edit::TypeMaker::name_of(*type));
}

/// The type of a structure's component.
DataTypePtr component_type(const DataTypePtr& type, int ordinal) {
  const DataTypePtr& s = structure_of(type);
  if (s != nullptr) {
    for (const edit::DataType::Component& c : s->components) {
      if (c.ordinal == ordinal) return c.type;
    }
  }
  throw JavaError("java.lang.NullPointerException", "no component " + std::to_string(ordinal) + " of " + edit::TypeMaker::name_of(*type));
}

/// A model's failure as invalid(e) words it: the default message, then the exception's.
std::string what_of(const std::exception& e) { return e.what(); }

}  // namespace

// Without a program.

std::vector<std::uint8_t> direct_address_bytes(Address a, bool big_endian) {
  const int size = (a.space->bits + 7) / 8;
  std::vector<std::uint8_t> out(static_cast<std::size_t>(size));
  for (int i = 0; i < size; ++i) {
    const auto byte = static_cast<std::uint8_t>(a.offset >> (8 * i));
    out[static_cast<std::size_t>(big_endian ? size - 1 - i : i)] = byte;
  }
  return out;
}

std::vector<std::uint8_t> image_base_offset_bytes(Address a, Address image_base) {
  const std::uint64_t offset = a.offset - image_base.offset;
  return {static_cast<std::uint8_t>(offset), static_cast<std::uint8_t>(offset >> 8), static_cast<std::uint8_t>(offset >> 16), static_cast<std::uint8_t>(offset >> 24)};
}

std::optional<std::string> without_ticks(std::string_view name) {
  if (!name.starts_with('`')) return std::nullopt;
  std::string out;
  for (char c : name) {
    if (c != '`' && c != '\'') out.push_back(c);
  }
  return out;
}

// RttiUtil.

void create_type_info_vftable_symbol(Context& ctx, Address a) {
  std::optional<std::int64_t> ns = ctx.find_namespace(0, "type_info");
  if (!ns) {
    std::int64_t made = 0;
    auto r = ctx.attempt([&]() -> Result<void> {
      auto c = ctx.editor().create_class(0, "type_info", ctx.imported());
      if (!c) return std::unexpected(c.error());
      made = *c;
      return {};
    });
    if (!r) return;  // a duplicate or an invalid name, logged only
    ns = made;
  }
  // The PDB's names for it, and this one's.
  if (ctx.symbol(a, "type_info", *ns)) return;
  if (ctx.symbol(a, "`vftable'", *ns)) return;
  try {
    (void)ctx.create_label(a, "vftable", *ns, ctx.imported(), true);
  } catch (const InvalidInput&) {
    // "Couldn't create type_info vftable symbol", logged only
  }
}

std::string original_descriptor_type_namespace(TypeDescriptorModel& rtti0) {
  if (auto ns = rtti0.original_descriptor_type_namespace()) return *ns;
  // "Could not demangle TypeDescriptor namespace", logged only; a null name shows as "null".
  return rtti0.original_type_name().value_or("null");
}

namespace {

/// replaceSymbolWithNoTicks.
bool replace_symbol_with_no_ticks(Context& ctx, std::int64_t id, const std::string& name, int source) {
  const std::optional<std::string> plain = without_ticks(name);
  if (!plain) return false;
  auto r = ctx.attempt([&]() -> Result<void> {
    if (auto renamed = ctx.editor().rename_symbol(id, *plain, source); !renamed) return renamed;
    // The demangler only works on what's primary: this keeps it from putting the ticks back.
    if (auto primary = ctx.editor().set_primary(id); !primary) return std::unexpected(primary.error());
    return {};
  });
  return r.has_value();
}

struct SymbolSeen {
  std::int64_t id = 0;
  std::string name;
  std::int64_t parent = 0;
  int source = 0;
  Address address;
};

}  // namespace

bool create_symbol_from_demangled_type(Context& ctx, Address a, TypeDescriptorModel& rtti0, const std::string& suffix_text) {
  const std::string suffix = ctx.replace_invalid_chars(suffix_text);
  const std::optional<std::int64_t> ns = rtti0.descriptor_as_namespace();
  if (ctx.symbol(a, suffix, ns.value_or(0))) return false;
  // A similar symbol: one that demangles to a name with the suffix in it, or that has it.
  std::vector<SymbolSeen> here;
  for (const program::Symbol* s : ctx.symbols_at(a)) here.push_back({s->id, ctx.name(*s), ctx.parent(*s), s->source, s->address});
  demangle::NodePtr matching;
  for (const SymbolSeen& s : here) {
    demangle::MicrosoftOptions options;
    options.architecture_size = ctx.program().addresses().default_space()->bits;
    options.interpret_as_function = ctx.model().function_at(s.address) != nullptr;
    demangle::MicrosoftResult demangled;
    try {
      demangled = demangle::demangle_microsoft(s.name, options);
    } catch (const demangle::ParseError& e) {
      throw JavaError("java.lang.RuntimeException", e.what());
    }
    if (demangled.failed) continue;  // couldn't demangle
    if (demangled.node != nullptr && demangled.node->name().find(suffix) != std::string::npos) {
      matching = demangled.node;
      continue;
    }
    if (s.name.find(suffix) == std::string::npos) continue;
    // A PDB symbol in some other namespace is wrong, in the rare cases there are; it goes.
    if (!ns || s.parent != *ns) {
      ctx.edit([&]() -> Result<void> {
        if (auto r = ctx.editor().remove_symbol(s.id); !r) return std::unexpected(r.error());
        return {};
      });
      continue;
    }
    if (replace_symbol_with_no_ticks(ctx, s.id, s.name, s.source)) return true;
  }
  // The mangled symbol that hasn't been demangled yet: its demangled name, made here.
  if (matching != nullptr) {
    const std::string name = matching->name();
    if (name.find(suffix) != std::string::npos) {
      try {
        const std::int64_t id = ctx.create_label(a, name, ns.value_or(0), ctx.imported(), true);
        if (replace_symbol_with_no_ticks(ctx, id, name, ctx.imported())) return true;
      } catch (const InvalidInput&) {
        // the suffix's label instead, below
      }
    }
  }
  try {
    (void)ctx.create_label(a, suffix, ns.value_or(0), ctx.imported(), true);
    return true;
  } catch (const InvalidInput&) {
    return false;  // "Unable to create label", logged only
  }
}

namespace {

/// referenceIndicatesEndOfTable: a reference to the pointer that analysis didn't make, or that takes
/// its address rather than reading it.
bool reference_ends_table(Context& ctx, Address a) {
  const program::ReferenceTable& refs = ctx.model().references();
  const auto to = refs.to().find(a);
  if (to == refs.to().end() || to->second.empty()) return false;
  for (const program::ReferenceTable::Source& source : to->second) {
    int origin = -1;
    if (source.from.valid()) {
      if (const auto from = refs.from().find(source.from); from != refs.from().end()) {
        for (const program::Reference& r : from->second) {
          if (r.to == a && r.op == source.op) origin = r.source;
        }
      }
    }
    if (origin != ctx.analysis()) return true;
    // DataRefType without its read bit: DATA, WRITE, PARAM, THUNK, EXTERNAL and their indirect ones.
    const std::string type = ctx.model().ref_type_name(source.type);
    if (type == "DATA" || type == "WRITE" || type == "PARAM" || type == "THUNK" || type == "EXTERNAL" || type == "DATA_IND" || type == "WRITE_IND") return true;
  }
  return false;
}

}  // namespace

int vf_table_count(Context& ctx, Address table) {
  const program::MemoryBlock* text = ctx.block_named(".text");
  const program::MemoryBlock* nep = ctx.block_named(".nep");
  PseudoDisassembler pseudo(ctx.model());
  int size = 0;
  Address at = table;
  while (true) {
    const std::optional<Address> referenced = ctx.absolute_address(at);
    if (!referenced || referenced->offset == 0) break;
    if (!ctx.loaded_and_initialized(*referenced)) break;
    // Into .text or .nep, where either is there.
    if (text != nullptr || nep != nullptr) {
      const program::MemoryBlock* b = ctx.block(*referenced);
      if (!((text != nullptr && b == text) || (nep != nullptr && b == nep))) break;
    }
    if (size > 0 && reference_ends_table(ctx, at)) break;
    if (ctx.model().function_at(*referenced) == nullptr && !pseudo.is_valid_subroutine(*referenced, true, false)) break;
    ++size;
    at = Context::add(at, ctx.pointer_size());
  }
  return size;
}

// Rtti4Model.

Rtti4Model::Rtti4Model(Context& ctx, Address address, ValidationOptions options) : DataTypeModel(ctx, 1, address, options) {}

void Rtti4Model::validate_model_specific() {
  const bool referred = validation_options().validate_referred_to_data;
  const std::optional<Address> rtti0 = ctx_.referenced_address(Context::add(address(), kRtti0PointerOffset));
  // Java puts the null it found into the message.
  if (!rtti0) throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't refer to a valid location null for the Type Descriptor.");
  rtti0_ = std::make_shared<TypeDescriptorModel>(ctx_, *rtti0, validation_options());
  if (referred) {
    rtti0_->validate();
  } else if (!rtti0_->loaded_and_initialized_address()) {
    throw InvalidDataType("Data referencing " + rtti0_->name() + " data type isn't a loaded and initialized address " + Context::str(*rtti0) + ".");
  }
  const std::optional<Address> rtti3 = ctx_.referenced_address(Context::add(address(), kRtti3PointerOffset));
  if (!rtti3) throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't refer to a valid location for the Class Hierarchy Descriptor.");
  rtti3_ = std::make_shared<Rtti3Model>(ctx_, *rtti3, validation_options());
  if (referred) {
    rtti3_->validate();
  } else if (!rtti3_->loaded_and_initialized_address()) {
    throw InvalidDataType("Data referencing " + rtti3_->name() + " data type isn't a loaded and initialized address " + Context::str(*rtti3) + ".");
  }
}

DataTypePtr Rtti4Model::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] { return build_data_type(ctx); });
}

DataTypePtr Rtti4Model::build_data_type(Context& ctx) {
  const DataTypePtr s = ctx.packed_structure("_s__" + std::string(kDataTypeName), 4);
  const DataTypePtr dword = ctx.builtin("DWordDataType");
  ctx.add(s, dword, "signature", std::nullopt);
  ctx.add(s, dword, "offset", "offset of vbtable within class");
  ctx.add(s, dword, "cdOffset", "constructor displacement offset");
  // On 64 bits these are image base offsets, and what they'd point at isn't used.
  ctx.add(s, ctx.is_64bit() ? ctx.builtin("IBO32DataType") : ctx.reference_type(TypeDescriptorModel::data_type_of(ctx)), "pTypeDescriptor",
          "ref to TypeDescriptor (RTTI 0) for class");
  ctx.add(s, ctx.is_64bit() ? ctx.builtin("IBO32DataType") : ctx.reference_type(Rtti3Model::data_type_of(ctx)), "pClassDescriptor",
          "ref to ClassHierarchyDescriptor (RTTI 3)");
  return ctx.matching(ctx.typedef_of(std::string(kDataTypeName), s));
}

DataTypePtr Rtti4Model::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

int Rtti4Model::data_type_length() { return ctx_.length(data_type()); }

std::optional<Address> Rtti4Model::rtti0_address() {
  check_validity();
  return ctx_.referenced_address(Context::add(address(), kRtti0PointerOffset));
}

bool Rtti4Model::refers_to_rtti0(Address rtti0) {
  try {
    check_validity();
    const std::optional<Address> mine = rtti0_address();
    if (!mine || *mine != rtti0) return false;
    return rtti3_->refers_to_rtti0(rtti0);
  } catch (const InvalidDataType&) {
    return false;
  }
}

std::shared_ptr<TypeDescriptorModel> Rtti4Model::rtti0_model() {
  check_validity();
  return rtti0_;
}

std::shared_ptr<Rtti3Model> Rtti4Model::rtti3_model() {
  check_validity();
  return rtti3_;
}

// Rtti3Model.

Rtti3Model::Rtti3Model(Context& ctx, Address address, ValidationOptions options) : DataTypeModel(ctx, 1, address, options) {}

int Rtti3Model::rtti1_count(Context& ctx, Address rtti3) {
  const std::optional<std::int32_t> count = ctx.read_int(Context::add(rtti3, 8));
  return count.value_or(0);  // "Unexpected Exception", logged only
}

std::optional<Address> Rtti3Model::rtti2_address(Context& ctx, Address rtti3) {
  const std::optional<Address> to = ctx.referenced_address(Context::add(rtti3, 12));
  if (!to || !ctx.contains(*to)) return std::nullopt;
  return to;
}

void Rtti3Model::validate_model_specific() {
  // getRtti1Count and getRtti2Address check the model's validity first, which holds while it's
  // being validated.
  const int count = rtti1_count(ctx_, address());
  // More than a thousand base classes isn't expected.
  if (count < 1 || count > kMaxRtti1Count) {
    throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't have a valid " + std::string(Rtti1Model::kDataTypeName) + " count.");
  }
  const bool referred = validation_options().validate_referred_to_data;
  const std::optional<Address> rtti2 = rtti2_address(ctx_, address());
  if (!rtti2) {
    throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't refer to a valid location for the " + std::string(Rtti2Model::kDataTypeName) + ".");
  }
  rtti2_ = std::make_shared<Rtti2Model>(ctx_, count, *rtti2, validation_options());
  if (referred) {
    rtti2_->validate();
  } else if (!rtti2_->loaded_and_initialized_address()) {
    throw InvalidDataType("Data referencing " + rtti2_->name() + " data type isn't a loaded and initialized address " + Context::str(*rtti2) + ".");
  }
}

DataTypePtr Rtti3Model::simple_data_type(Context& ctx) {
  const DataTypePtr s = ctx.packed_structure("_s__" + std::string(kDataTypeName), 4);
  const DataTypePtr dword = ctx.builtin("DWordDataType");
  ctx.add(s, dword, "signature", std::nullopt);
  ctx.add(s, dword, "attributes", "bit flags");
  ctx.add(s, dword, "numBaseClasses", "number of base classes (i.e. rtti1Count)");
  // A pointer to a pointer, which setRtti1DataType replaces.
  const DataTypePtr entry = Rtti2Model::simple_entry_data_type(ctx);
  ctx.add(s, ctx.is_64bit() ? ctx.ibo32_pointer_typedef(entry) : ctx.pointer(entry), "pBaseClassArray", "ref to BaseClassArray (RTTI 2)");
  return ctx.typedef_of(std::string(kDataTypeName), s);
}

void Rtti3Model::set_rtti1_data_type(Context& ctx, const DataTypePtr& rtti3, const DataTypePtr& rtti1) {
  const DataTypePtr entry = Rtti2Model::entry_data_type(ctx, rtti1);
  const DataTypePtr reference = ctx.is_64bit() ? ctx.ibo32_pointer_typedef(entry) : ctx.pointer(entry);
  ctx.replace(structure_of(rtti3), 3, reference, "pBaseClassArray", "ref to BaseClassArray (RTTI 2)");
}

DataTypePtr Rtti3Model::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] {
    // The base class descriptor and the hierarchy descriptor point at each other.
    const DataTypePtr rtti3 = simple_data_type(ctx);
    const DataTypePtr rtti1 = Rtti1Model::simple_data_type(ctx);
    set_rtti1_data_type(ctx, rtti3, rtti1);
    Rtti1Model::set_rtti3_data_type(ctx, rtti1, rtti3);
    return ctx.matching(rtti3);
  });
}

DataTypePtr Rtti3Model::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

int Rtti3Model::data_type_length() { return ctx_.length(data_type()); }

bool Rtti3Model::refers_to_rtti0(Address rtti0) {
  try {
    check_validity();
    return rtti2_->refers_to_rtti0(rtti0);
  } catch (const InvalidDataType&) {
    return false;
  }
}

std::shared_ptr<TypeDescriptorModel> Rtti3Model::rtti0_model() {
  check_validity();
  return rtti2_->rtti0_model();
}

std::shared_ptr<Rtti2Model> Rtti3Model::rtti2_model() {
  check_validity();
  return rtti2_;
}

// Rtti2Model.

Rtti2Model::Rtti2Model(Context& ctx, int rtti1_count, Address address, ValidationOptions options)
    : DataTypeModel(ctx, rtti1_count, address, options), entry_size_(ctx.length(simple_entry_data_type(ctx))) {}

DataTypePtr Rtti2Model::entry_data_type(Context& ctx, const DataTypePtr& rtti1) { return ctx.is_64bit() ? ctx.ibo32_pointer_typedef(rtti1) : ctx.pointer(rtti1); }

DataTypePtr Rtti2Model::simple_entry_data_type(Context& ctx) { return ctx.is_64bit() ? ctx.builtin("IBO32DataType") : ctx.pointer(nullptr); }

bool Rtti2Model::valid_ref_data(Address entry) {
  // The entry's value as its simple type reads it: no value, or a zero one, isn't a reference.
  const std::optional<Address> to = is_64bit() ? ctx_.image_base_offset(entry) : ctx_.pointer_value(entry, ctx_.length(simple_entry_data_type(ctx_)));
  if (!to) return false;
  if (is_64bit() && *to == image_base_) return false;
  if (!is_64bit() && to->offset == 0) return false;
  return ctx_.loaded_and_initialized(*to);
}

void Rtti2Model::validate_model_specific() {
  long entries_wanted = count();
  if (entries_wanted == 0) entries_wanted = entries(address());
  if (entries_wanted == 0 || !valid_ref_data(address())) invalid();
  // Each entry until one isn't a reference.
  std::optional<Address> at = address();
  for (int ordinal = 0; ordinal < entries_wanted && at && valid_ref_data(*at); ++ordinal) {
    validate_rtti1_entry(*at);
    try {
      at = Context::add(*at, entry_size_);
    } catch (const AddressOutOfBounds&) {
      if (ordinal < entries_wanted - 1) invalid();
      break;
    }
  }
}

void Rtti2Model::validate_rtti1_entry(Address entry) {
  const std::optional<Address> rtti1 = ctx_.referenced_address(entry);
  if (!rtti1) invalid();
  auto model = std::make_shared<Rtti1Model>(ctx_, *rtti1, validation_options());
  rtti1_.push_back(model);
  if (validation_options().validate_referred_to_data) {
    model->validate();
  } else if (!model->loaded_and_initialized_address()) {
    rtti1_.clear();
    invalid("Data referencing " + std::string(Rtti1Model::kDataTypeName) + " data type isn't a loaded and initialized address " + Context::str(*rtti1) + ".");
  }
}

int Rtti2Model::entries(Address rtti2) {
  std::optional<Address> at = rtti2;
  const bool referred = validation_options().validate_referred_to_data;
  int ordinal = 0;
  for (; at && valid_ref_data(*at); ++ordinal) {
    const std::optional<Address> rtti1 = ctx_.referenced_address(*at);
    if (!rtti1) return ordinal;  // the end
    Rtti1Model model(ctx_, *rtti1, validation_options());
    if (referred) {
      try {
        model.validate();
      } catch (const InvalidDataType&) {
        return ordinal;
      }
    } else if (!model.loaded_and_initialized_address()) {
      return ordinal;
    }
    try {
      at = Context::add(*at, entry_size_);
    } catch (const AddressOutOfBounds&) {
      return ordinal + 1;
    }
  }
  return ordinal;
}

DataTypePtr Rtti2Model::data_type() {
  if (data_type_ != nullptr) return data_type_;
  const DataTypePtr rtti1 = Rtti1Model::data_type_of(ctx_);
  // The array has the count in it already.
  set_data_type_based_on_count(true);
  int elements = count();
  if (elements == 0) elements = entries(address());
  if (elements <= 0) return nullptr;
  data_type_ = ctx_.type_once(std::string(kDataTypeName) + "[" + std::to_string(elements) + "]",
                              [&] { return ctx_.matching(ctx_.array(entry_data_type(ctx_, rtti1), elements, ctx_.length(rtti1))); });
  return data_type_;
}

int Rtti2Model::data_type_length() {
  const DataTypePtr dt = data_type();
  return dt != nullptr ? ctx_.length(dt) : 0;
}

bool Rtti2Model::refers_to_rtti0(Address rtti0) {
  try {
    check_validity();
  } catch (const InvalidDataType&) {
    return false;
  }
  const long wanted = count() != 0 ? count() : entries(address());
  if (wanted == 0) return false;
  if (validation_options().validate_referred_to_data) {
    return std::ranges::any_of(rtti1_, [&](const std::shared_ptr<Rtti1Model>& m) { return m->refers_to_rtti0(rtti0); });
  }
  std::optional<Address> at = address();
  for (int ordinal = 0; ordinal < wanted && at && valid_ref_data(*at); ++ordinal) {
    const std::optional<Address> rtti1 = ctx_.referenced_address(*at);
    if (!rtti1) return false;
    Rtti1Model model(ctx_, *rtti1, validation_options());
    if (model.refers_to_rtti0(rtti0)) return true;
    at = Context::add(*at, 4);  // Java steps by 4 here whatever the entry's size
  }
  return false;
}

std::shared_ptr<TypeDescriptorModel> Rtti2Model::rtti0_model() {
  check_validity();
  // The first base class descriptor is the class's own.
  if (!rtti1_.empty()) return rtti1_.front()->rtti0_model();
  throw InvalidDataType(default_invalid_message() + " The array needs at least one entry.");
}

std::shared_ptr<Rtti1Model> Rtti2Model::rtti1_model(int index) {
  check_validity();
  if (index < 0 || static_cast<std::size_t>(index) >= rtti1_.size()) {
    throw JavaError("java.lang.IndexOutOfBoundsException", "Index " + std::to_string(index) + " out of bounds for length " + std::to_string(rtti1_.size()));
  }
  return rtti1_[static_cast<std::size_t>(index)];
}

// Rtti1Model.

Rtti1Model::Rtti1Model(Context& ctx, Address address, ValidationOptions options) : DataTypeModel(ctx, 1, address, options) {}

void Rtti1Model::validate_model_specific() {
  const DataTypePtr dt = data_type();
  ctx_.check_bytes(address(), ctx_.length(dt));
  const bool referred = validation_options().validate_referred_to_data;
  const std::optional<Address> rtti0 = ctx_.referenced_address(address());
  if (!rtti0) invalid("Invalid TypeDescriptor reference (pTypeDescriptor).");
  rtti0_ = std::make_shared<TypeDescriptorModel>(ctx_, *rtti0, validation_options());
  if (referred) {
    // Java catches every exception here, and gives its message.
    try {
      rtti0_->validate();
    } catch (const InvalidDataType& e) {
      invalid(what_of(e));
    } catch (const AddressOutOfBounds& e) {
      invalid(what_of(e));
    } catch (const UndefinedValue& e) {
      invalid(what_of(e));
    } catch (const JavaError& e) {
      invalid(what_of(e));
    }
  } else if (!rtti0_->loaded_and_initialized_address()) {
    invalid("Data referencing " + rtti0_->name() + " data type isn't a loaded and initialized address " + Context::str(*rtti0) + ".");
  }
  // The five numbers between the references.
  try {
    const std::optional<std::int32_t> bases = ctx_.read_int(Context::add(address(), 4));
    if (!bases || *bases < 0) invalid();
    const int pmd = component_offset(dt, 2);
    const DataTypePtr pmd_type = component_type(dt, 2);
    const std::optional<std::int32_t> m = ctx_.read_int(Context::add(address(), pmd + component_offset(pmd_type, 0)));
    if (!m || *m < 0) invalid();  // a member displacement
    const std::optional<std::int32_t> p = ctx_.read_int(Context::add(address(), pmd + component_offset(pmd_type, 1)));
    if (!p || *p < -1) invalid();  // a vbtable displacement
    const std::optional<std::int32_t> v = ctx_.read_int(Context::add(address(), pmd + component_offset(pmd_type, 2)));
    if (!v || *v < 0) invalid();  // a displacement within the vbtable
  } catch (const AddressOutOfBounds&) {
    invalid();
  }
  const std::optional<Address> rtti3 = ctx_.referenced_address(Context::add(address(), 24));
  if (!rtti3) invalid();
  // Not following what it points at keeps this from going round in circles.
  ValidationOptions dont_follow = validation_options();
  dont_follow.validate_referred_to_data = false;
  rtti3_ = std::make_shared<Rtti3Model>(ctx_, *rtti3, dont_follow);
  if (referred) {
    try {
      rtti3_->validate();
    } catch (const InvalidDataType& e) {
      invalid(what_of(e));
    } catch (const AddressOutOfBounds& e) {
      invalid(what_of(e));
    } catch (const JavaError& e) {
      invalid(what_of(e));
    }
  } else if (!rtti3_->loaded_and_initialized_address()) {
    invalid("Data referencing " + rtti3_->name() + " data type isn't a loaded and initialized address " + Context::str(*rtti3) + ".");
  }
}

DataTypePtr Rtti1Model::simple_data_type(Context& ctx) {
  // On 64 bits both references are image base offsets, and the descriptor isn't used.
  const DataTypePtr rtti0_reference = ctx.is_64bit() ? ctx.builtin("IBO32DataType") : ctx.pointer(TypeDescriptorModel::data_type_of(ctx));
  const DataTypePtr rtti3_reference = ctx.is_64bit() ? ctx.builtin("IBO32DataType") : ctx.pointer(nullptr);
  const DataTypePtr s = ctx.packed_structure("_s__" + std::string(kDataTypeName), 4);
  const DataTypePtr dword = ctx.builtin("DWordDataType");
  ctx.add(s, rtti0_reference, "pTypeDescriptor", "ref to TypeDescriptor (RTTI 0) for class");
  ctx.add(s, dword, "numContainedBases", "count of extended classes in BaseClassArray (RTTI 2)");
  ctx.add(s, ctx.pmd_type(), "where", "member displacement structure");
  ctx.add(s, dword, "attributes", "bit flags");
  ctx.add(s, rtti3_reference, "pClassHierarchyDescriptor", "ref to ClassHierarchyDescriptor (RTTI 3) for class");
  return ctx.typedef_of(std::string(kDataTypeName), s);
}

void Rtti1Model::set_rtti3_data_type(Context& ctx, const DataTypePtr& rtti1, const DataTypePtr& rtti3) {
  const DataTypePtr reference = ctx.is_64bit() ? ctx.builtin("IBO32DataType") : ctx.pointer(rtti3);
  ctx.replace(structure_of(rtti1), 4, reference, "pClassHierarchyDescriptor", "ref to ClassHierarchyDescriptor (RTTI 3) for class");
}

DataTypePtr Rtti1Model::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] {
    const DataTypePtr rtti1 = simple_data_type(ctx);
    const DataTypePtr rtti3 = Rtti3Model::simple_data_type(ctx);
    set_rtti3_data_type(ctx, rtti1, rtti3);
    Rtti3Model::set_rtti1_data_type(ctx, rtti3, rtti1);
    return ctx.matching(rtti1);
  });
}

DataTypePtr Rtti1Model::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

int Rtti1Model::data_type_length() { return ctx_.length(data_type()); }

std::optional<Address> Rtti1Model::rtti0_address() {
  check_validity();
  return ctx_.referenced_address(address());
}

int Rtti1Model::pmd_value(int ordinal) {
  check_validity();
  const DataTypePtr dt = data_type();
  const Address pmd = Context::add(address(), component_offset(dt, 2));
  return ctx_.component_int(component_type(dt, 2), ordinal, pmd);
}

int Rtti1Model::attributes() {
  check_validity();
  return ctx_.component_int(data_type(), 3, address());
}

bool Rtti1Model::refers_to_rtti0(Address rtti0) {
  std::optional<Address> mine;
  try {
    mine = rtti0_address();
  } catch (const InvalidDataType&) {
    return false;
  }
  return mine && *mine == rtti0;
}

std::shared_ptr<TypeDescriptorModel> Rtti1Model::rtti0_model() {
  try {
    check_validity();
  } catch (const InvalidDataType&) {
    return nullptr;
  }
  return rtti0_;
}

std::shared_ptr<Rtti3Model> Rtti1Model::rtti3_model() {
  try {
    check_validity();
  } catch (const InvalidDataType&) {
    return nullptr;
  }
  return rtti3_;
}

// VfTableModel.

VfTableModel::VfTableModel(Context& ctx, Address address, ValidationOptions options) : DataTypeModel(ctx, 1, address, options) {
  element_count_ = vf_table_count(ctx, address);
}

void VfTableModel::validate_model_specific() {
  // The locator's pointer is in front of the table.
  const Address meta = Context::subtract(address(), ctx_.pointer_size());
  const std::optional<Address> rtti4 = ctx_.absolute_address(meta);
  if (!rtti4) throw JavaError("java.lang.IllegalArgumentException", "Null isn't a valid address for creating a RTTICompleteObjectLocator exception handling model.");
  rtti4_ = std::make_shared<Rtti4Model>(ctx_, *rtti4, validation_options());
  const int entry_size = ctx_.pointer_size();
  if (element_count_ == 0) throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't have a valid vf table.");
  std::optional<Address> at = address();
  for (int ordinal = 0; ordinal < element_count_ && at; ++ordinal) {
    if (!ctx_.absolute_address(*at)) throw InvalidDataType(name() + " at " + Context::str(address()) + " doesn't refer to a valid function.");
    try {
      at = Context::add(*at, entry_size);
    } catch (const AddressOutOfBounds&) {
      if (ordinal < element_count_ - 1) throw InvalidDataType(name() + " at " + Context::str(address()) + " isn't valid.");
      break;
    }
  }
}

DataTypePtr VfTableModel::data_type() {
  if (data_type_made_) return data_type_;
  data_type_made_ = true;
  set_data_type_based_on_count(true);
  if (element_count_ > 0) {
    data_type_ = ctx_.type_once(std::string(kDataTypeName) + "[" + std::to_string(element_count_) + "]", [&] {
      const DataTypePtr pointer = ctx_.pointer(nullptr);
      return ctx_.matching(ctx_.array(pointer, element_count_, ctx_.length(pointer)));
    });
  }
  return data_type_;
}

int VfTableModel::data_type_length() {
  const DataTypePtr dt = data_type();
  return dt != nullptr ? ctx_.length(dt) : 0;
}

std::optional<Address> VfTableModel::virtual_function_pointer(int index) {
  return ctx_.absolute_address(Context::add(address(), static_cast<std::int64_t>(default_pointer_size()) * index));
}

std::shared_ptr<TypeDescriptorModel> VfTableModel::rtti0_model() {
  check_validity();
  return rtti4_->rtti0_model();
}

// CreateRtti1Command.

bool CreateRtti1Command::create_associated_data() {
  // Both, whatever the first does.
  ctx_.check_canceled();
  const std::shared_ptr<TypeDescriptorModel> rtti0 = model().rtti0_model();
  if (rtti0 == nullptr) throw JavaError("java.lang.NullPointerException", "no RTTI 0 model");
  const bool made0 = CreateTypeDescriptorCommand(ctx_, rtti0, apply_).apply();
  ctx_.check_canceled();
  const std::shared_ptr<Rtti3Model> rtti3 = model().rtti3_model();
  if (rtti3 == nullptr) throw JavaError("java.lang.NullPointerException", "no RTTI 3 model");
  const bool made3 = CreateRtti3Command(ctx_, rtti3, apply_).apply();
  return made0 || made3;
}

void CreateRtti1Command::create_markup() {
  ctx_.check_canceled();
  const std::shared_ptr<TypeDescriptorModel> rtti0 = model().rtti0_model();
  if (rtti0 == nullptr) return;
  ctx_.check_canceled();
  std::string suffix;
  try {
    const int m = model().mdisp(), p = model().pdisp(), v = model().vdisp(), attributes = model().attributes();
    suffix = " at (" + std::to_string(m) + "," + std::to_string(p) + "," + std::to_string(v) + "," + std::to_string(attributes) + ")";
  } catch (const InvalidDataType&) {
    // "Unable to get PMD and attributes", logged only: the suffix is left off.
  }
  const std::string label = "RTTI Base Class Descriptor";
  bool comment = true;
  if (apply_.create_label) comment = create_symbol_from_demangled_type(ctx_, data_address(), *rtti0, ctx_.replace_invalid_chars(label + suffix));
  if (comment) ctx_.plate_comment_if_needed(original_descriptor_type_namespace(*rtti0) + std::string(kDelimiter), label, suffix, data_address(), apply_);
}

// CreateRtti2Command.

bool CreateRtti2Command::create_associated_data() {
  const int items = model().count();
  for (int i = 0; i < items; ++i) {
    ctx_.check_canceled();
    try {
      if (!CreateRtti1Command(ctx_, model().rtti1_model(i), apply_).apply()) return false;
    } catch (const InvalidDataType&) {
      return false;
    }
  }
  return true;
}

void CreateRtti2Command::create_markup() {
  ctx_.check_canceled();
  const std::shared_ptr<TypeDescriptorModel> rtti0 = model().rtti0_model();
  if (rtti0 == nullptr) return;
  ctx_.check_canceled();
  const std::string label = "RTTI Base Class Array";
  bool comment = true;
  if (apply_.create_label) comment = create_symbol_from_demangled_type(ctx_, data_address(), *rtti0, label);
  if (comment) ctx_.plate_comment_if_needed(original_descriptor_type_namespace(*rtti0) + std::string(kDelimiter), label, "", data_address(), apply_);
}

// CreateRtti3Command.

bool CreateRtti3Command::create_associated_data() {
  try {
    ctx_.check_canceled();
    return CreateRtti2Command(ctx_, model().rtti2_model(), apply_).apply();
  } catch (const InvalidDataType& e) {
    error(model().address(), e.what());
    return false;
  }
}

void CreateRtti3Command::create_markup() {
  ctx_.check_canceled();
  const std::shared_ptr<TypeDescriptorModel> rtti0 = model().rtti0_model();
  if (rtti0 == nullptr) return;
  ctx_.check_canceled();
  const std::string label = "RTTI Class Hierarchy Descriptor";
  bool comment = true;
  if (apply_.create_label) comment = create_symbol_from_demangled_type(ctx_, data_address(), *rtti0, label);
  if (comment) ctx_.plate_comment_if_needed(original_descriptor_type_namespace(*rtti0) + std::string(kDelimiter), label, "", data_address(), apply_);
}

// CreateRtti4Command.

CreateRtti4Command::CreateRtti4Command(Context& ctx, std::vector<Address> addresses, program::AddressSet blocks, ValidationOptions validation, ApplyOptions apply)
    : CreateDataCommand(ctx, std::string(Rtti4Model::kDataTypeName), addresses.front(), 1, validation, apply), locations_(std::move(addresses)), blocks_(std::move(blocks)) {}

DataTypeModel& CreateRtti4Command::create_model() {
  if (model_ == nullptr || data_address() != model_->address()) model_ = std::make_shared<Rtti4Model>(ctx_, data_address(), validation_);
  return *model_;
}

bool CreateRtti4Command::do_apply() {
  // Each locator, then all their vftables at once. Every locator's table is looked for, laid down
  // or not.
  std::vector<Address> good;
  bool succeeded = false;
  for (const Address a : locations_) {
    set_data_address(a);
    succeeded |= CreateDataCommand::do_apply();
    good.push_back(a);
  }
  if (succeeded && apply_.follow_data) (void)create_vf_tables(good);
  return succeeded;
}

bool CreateRtti4Command::create_associated_data() {
  ctx_.check_canceled();
  bool made0 = false;
  try {
    ctx_.check_canceled();
    made0 = CreateTypeDescriptorCommand(ctx_, model().rtti0_model(), apply_).apply();
  } catch (const InvalidDataType& e) {
    error(model().address(), e.what());
  }
  bool made3 = false;
  try {
    ctx_.check_canceled();
    made3 = CreateRtti3Command(ctx_, model().rtti3_model(), apply_).apply();
  } catch (const InvalidDataType& e) {
    error(model().address(), e.what());
  }
  return made0 && made3;
}

void CreateRtti4Command::create_markup() {
  ctx_.check_canceled();
  const std::shared_ptr<TypeDescriptorModel> rtti0 = model().rtti0_model();
  if (rtti0 == nullptr) return;
  ctx_.check_canceled();
  const std::string label = "RTTI Complete Object Locator";
  bool comment = true;
  if (apply_.create_label) comment = create_symbol_from_demangled_type(ctx_, data_address(), *rtti0, label);
  if (comment) {
    ctx_.plate_comment_if_needed(std::string(kConstPrefix) + original_descriptor_type_namespace(*rtti0) + std::string(kDelimiter), label, "", data_address(), apply_);
  }
}

bool CreateRtti4Command::create_vf_tables(const std::vector<Address>& locators) {
  // A vftable's first pointer follows a pointer to its locator.
  std::vector<BytePattern> patterns;
  for (const Address a : locators) {
    BytePattern p;
    p.bits = direct_address_bytes(a, ctx_.program().big_endian());
    p.mask.assign(p.bits.size(), 0xff);
    patterns.push_back(std::move(p));
  }
  std::map<Address, std::shared_ptr<VfTableModel>> found;
  const PatternSearcher searcher(std::move(patterns));
  searcher.search(ctx_.program(), blocks_, [&](const BytePattern& pattern, Address at) {
    const Address locator = locators[static_cast<std::size_t>(pattern.index)];
    const Address table = Context::add(at, ctx_.program().pointer_size());
    try {
      auto model = std::make_shared<VfTableModel>(ctx_, table, validation_);
      model->validate();
      // The last one found is kept: there's no telling which is right.
      const bool existing = found.contains(locator);
      found[locator] = model;
      if (existing) error(locator, "More than one possible vfTable found for " + std::string(Rtti4Model::kDataTypeName) + " @ " + Context::str(locator));
    } catch (const InvalidDataType&) {
      // not a vftable
    }
    return true;
  });
  bool did_some = false;
  for (const Address a : locators) {
    ctx_.check_canceled();
    const auto it = found.find(a);
    if (it == found.end()) {
      error(a, "No vfTable found for " + std::string(Rtti4Model::kDataTypeName) + " @ " + Context::str(a));
      continue;
    }
    did_some |= CreateVfTableCommand(ctx_, it->second, apply_).apply();
  }
  return did_some;
}

// CreateVfTableCommand.

void CreateVfTableCommand::create_markup() {
  // Both, whatever the first does.
  const bool table = table_markup();
  const bool meta = meta_markup();
  (void)table;
  (void)meta;
}

bool CreateVfTableCommand::table_markup() {
  const Address table = data_address();
  ctx_.check_canceled();
  const std::shared_ptr<TypeDescriptorModel> rtti0 = model().rtti0_model();
  if (rtti0 == nullptr) return true;
  const std::string label = "vftable";
  bool comment = true;
  if (apply_.create_label) comment = create_symbol_from_demangled_type(ctx_, table, *rtti0, label);
  if (comment) ctx_.plate_comment_if_needed(std::string(kConstPrefix) + original_descriptor_type_namespace(*rtti0) + std::string(kDelimiter), label, "", table, apply_);
  // Functions where the table points.
  if (apply_.create_function) {
    for (int i = 0; i < model().element_count(); ++i) {
      ctx_.check_canceled();
      if (const std::optional<Address> function = model().virtual_function_pointer(i)) (void)ctx_.function_if_needed(*function);
    }
  }
  return true;
}

bool CreateVfTableCommand::meta_markup() {
  const Address meta = Context::subtract(data_address(), ctx_.pointer_size());
  ctx_.check_canceled();
  const std::shared_ptr<TypeDescriptorModel> rtti0 = model().rtti0_model();
  if (rtti0 == nullptr) return true;
  ctx_.check_canceled();
  bool comment = true;
  if (apply_.create_label) comment = create_symbol_from_demangled_type(ctx_, meta, *rtti0, "vftable_meta_ptr");
  if (comment) ctx_.plate_comment_if_needed("meta pointer for " + original_descriptor_type_namespace(*rtti0) + std::string(kDelimiter), "vftable", "", meta, apply_);
  return true;
}

bool CreateVfTableCommand::create_associated_data() {
  ctx_.check_canceled();
  bool terminator = false;
  try {
    terminator = table_terminator();
  } catch (const InvalidDataType& e) {
    error(model().address(), e.what());
  }
  const bool meta = meta_pointer();
  return terminator && meta;
}

bool CreateVfTableCommand::table_terminator() {
  // A zero pointer after the table.
  const DataTypePtr dt = data_type();
  if (dt == nullptr) return false;
  const Address terminator = Context::add(data_address(), ctx_.length(dt));
  const std::optional<Address> referenced = ctx_.absolute_address(terminator);
  if (!referenced || referenced->offset != 0) return false;
  try {
    ctx_.create_data(terminator, ctx_.resolve(ctx_.pointer(nullptr)), clear_all());
    const std::shared_ptr<TypeDescriptorModel> rtti0 = model().rtti0_model();
    if (rtti0 == nullptr) return false;
    ctx_.check_canceled();
    const std::optional<std::string> demangled = rtti0->demangled_type_descriptor();
    const std::string prefix = demangled.value_or(rtti0->original_type_name().value_or("null")) + std::string(kDelimiter);
    ctx_.set_comment(terminator, edit::CommentKind::Eol, "terminator for " + prefix + "vftable");
    return true;
  } catch (const CodeUnitInsertion&) {
    return false;  // "Couldn't create vf table's null terminator pointer", logged only
  }
}

bool CreateVfTableCommand::meta_pointer() {
  // A pointer to the locator in front of the table.
  const Address meta = Context::subtract(data_address(), ctx_.pointer_size());
  try {
    ctx_.create_data(meta, ctx_.resolve(ctx_.pointer(nullptr)), clear_all());
    return true;
  } catch (const CodeUnitInsertion&) {
    return false;  // "Couldn't create vf table's meta pointer", logged only
  }
}

}  // namespace geryon::analysis::msvc
