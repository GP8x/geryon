// Set Language's preview: what ProgramDB.setLanguage would do to a program, from what's
// stored and the two languages, before anything is written.

#include "geryon/program/language_change.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>
#include <tuple>
#include <memory>

#include "geryon/compat/compat.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"

namespace geryon::program {

namespace {

/// A language's spaces and registers, as a program under it has them.
struct LanguageView {
  std::unique_ptr<AddressFactory> factory;
  RegisterModel registers;
};

Result<LanguageView> view_of(const lang::LanguageDescription& language) {
  auto sleigh = lang::SleighDisassembler::open(language);
  if (!sleigh) return std::unexpected(sleigh.error());
  auto pspec = lang::read_processor_spec(language.processor_spec);
  if (!pspec) return std::unexpected(pspec.error());
  auto factory = AddressFactory::build((*sleigh)->spaces(), (*sleigh)->default_space(),
                                       pspec->segmented ? std::string_view(pspec->segmented->space) : std::string_view{}, language.truncated_spaces,
                                       pspec->segmented && pspec->segmented->type == "protected");
  if (!factory) return std::unexpected(factory.error());
  auto registers = RegisterModel::build((*sleigh)->registers(), *pspec, **factory);
  if (!registers) return std::unexpected(registers.error());
  return LanguageView{std::move(*factory), std::move(*registers)};
}

/// Language.getContextBaseRegister: the base register that holds the processor's context.
const Register* context_base(const RegisterModel& registers) {
  for (const Register& r : registers.all()) {
    if (r.context && registers.is_base(r)) return &r;
  }
  return nullptr;
}

/// LanguageTranslatorAdapter.isSameRegisterConstruction: the same bits in the base, and each
/// child register, by name, built the same way.
bool same_construction(const RegisterModel& from, const Register& a, const RegisterModel& to, const Register& b) {
  if (a.lsb_in_base != b.lsb_in_base || a.bit_length != b.bit_length) return false;
  const auto index = [](const RegisterModel& m, const Register& r) { return static_cast<int>(&r - m.all().data()); };
  const int ia = index(from, a);
  for (const Register& child : from.all()) {
    if (child.parent != ia || &child == &a) continue;
    const Register* other = to.find(child.name);
    if (other == nullptr || !same_construction(from, child, to, *other)) return false;
  }
  return true;
}

std::optional<std::string> refused_between(const LanguageView& from, const LanguageView& to) {
  // validateDefaultSpaceMap.
  const AddressSpace* old_default = from.factory->default_space();
  const AddressSpace* new_default = to.factory->default_space();
  if (old_default->bits > new_default->bits) {
    return "Old language has larger default address space (" + std::to_string(old_default->bits) + "-bit vs. " + std::to_string(new_default->bits) +
           "-bit) than the new language";
  }
  std::vector<std::string> unmapped;
  for (const auto& owned : from.factory->spaces()) {
    const AddressSpace* space = owned.get();
    if (space == old_default || space == from.factory->register_space() || space->is_overlay()) continue;
    if (!space->is_loaded() || space->type == SpaceType::Code) continue;
    const AddressSpace* same = to.factory->find(space->name);
    if (same == nullptr || same == new_default || same->is_overlay()) {
      unmapped.push_back(space->name);
      continue;
    }
    if (space->bits > same->bits) return "Old language space (" + space->name + ") has larger address space than the new language";
  }
  if (!unmapped.empty()) {
    std::string names;
    for (const std::string& n : unmapped) names += (names.empty() ? "" : ", ") + n;
    return "Failed to map one or more address spaces: [" + names + "]";
  }
  // The context register, built the same way.
  if (const Register* new_context = context_base(to.registers)) {
    const Register* old_context = context_base(from.registers);
    if (old_context == nullptr || !same_construction(from.registers, *old_context, to.registers, *new_context)) return std::string("Translator can not map context register");
  }
  return std::nullopt;
}

/// The register names a variable storage's serialization names ("RDI:8,RSI:8"; not the stack's,
/// memory's or the special storages).
std::vector<std::string> storage_registers(std::string_view text) {
  std::vector<std::string> out;
  if (text.starts_with("<")) return out;
  std::size_t start = 0;
  while (start <= text.size()) {
    std::size_t end = text.find(',', start);
    if (end == std::string_view::npos) end = text.size();
    std::string_view piece = text.substr(start, end - start);
    if (const std::size_t colon = piece.rfind(':'); colon != std::string_view::npos) piece = piece.substr(0, colon);
    if (!piece.empty() && !piece.starts_with("Stack[") && piece.find(':') == std::string_view::npos) out.emplace_back(piece);
    start = end + 1;
  }
  return out;
}

}  // namespace

struct LanguageTranslator::Views {
  LanguageView from, to;
  std::map<std::string, const AddressSpace*, std::less<>> spaces;  ///< old space name -> new space
  std::map<std::string, const Register*, std::less<>> upper;       ///< new names and aliases, upper-cased
  /// The old base registers' bytes in the register space, painted in order (buildRegisterRangeMap).
  std::vector<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>> old_ranges;
};

LanguageTranslator::~LanguageTranslator() = default;
LanguageTranslator::LanguageTranslator(LanguageTranslator&&) noexcept = default;
LanguageTranslator& LanguageTranslator::operator=(LanguageTranslator&&) noexcept = default;

namespace {

std::string upper_of(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return out;
}

int index_of(const RegisterModel& m, const Register& r) { return static_cast<int>(&r - m.all().data()); }

}  // namespace

Result<LanguageTranslator> LanguageTranslator::make(const lang::LanguageDescription& from, const lang::LanguageDescription& to) {
  auto a = view_of(from);
  if (!a) return std::unexpected(a.error());
  auto b = view_of(to);
  if (!b) return std::unexpected(b.error());
  if (auto why = refused_between(*a, *b)) return fail(Errc::Unsupported, *why);
  LanguageTranslator t;
  t.from_ = &from;
  t.to_ = &to;
  t.views_ = std::make_unique<Views>(Views{std::move(*a), std::move(*b), {}, {}, {}});
  Views& v = *t.views_;
  // validateDefaultSpaceMap: the default and register spaces, then each loaded space by name.
  const AddressSpace* new_default = v.to.factory->default_space();
  v.spaces[v.from.factory->default_space()->name] = new_default;
  v.spaces[v.from.factory->register_space()->name] = v.to.factory->register_space();
  for (const auto& owned : v.from.factory->spaces()) {
    const AddressSpace* space = owned.get();
    if (space == v.from.factory->default_space() || space->is_overlay() || !space->is_loaded() || space->type == SpaceType::Code) continue;
    const AddressSpace* same = v.to.factory->find(space->name);
    if (same != nullptr && same != new_default && !same->is_overlay()) v.spaces[space->name] = same;
  }
  // buildRegisterNameMap: later registers and aliases take a name over.
  for (const Register& r : v.to.registers.all()) {
    v.upper[upper_of(r.name)] = &r;
    for (const std::string& alias : r.aliases) v.upper[upper_of(alias)] = &r;
  }
  for (const Register& r : v.from.registers.all()) {
    if (!v.from.registers.is_base(r)) continue;
    v.old_ranges.emplace_back(r.offset, r.offset + static_cast<std::uint64_t>(r.min_bytes()) - 1, r.offset);
  }
  return t;
}

const AddressFactory& LanguageTranslator::old_addresses() const { return *views_->from.factory; }
const AddressFactory& LanguageTranslator::new_addresses() const { return *views_->to.factory; }
const RegisterModel& LanguageTranslator::old_registers() const { return views_->from.registers; }
const RegisterModel& LanguageTranslator::new_registers() const { return views_->to.registers; }

const AddressSpace* LanguageTranslator::new_space(std::string_view old_name) const {
  const auto it = views_->spaces.find(old_name);
  return it != views_->spaces.end() ? it->second : nullptr;
}

const Register* LanguageTranslator::new_register(const Register& old) const {
  const auto it = views_->upper.find(upper_of(old.name));
  return it != views_->upper.end() ? it->second : nullptr;
}

bool LanguageTranslator::value_translation_required(const Register& old) const {
  const Register* now = new_register(old);
  if (now == nullptr || !views_->from.registers.is_base(old)) return false;
  return !same_construction(views_->from.registers, old, views_->to.registers, *now);
}

namespace {

/// translateContextValue: an old context register's value as a new one's, field by field.
std::optional<RegisterValue> context_value(const RegisterModel& from, const RegisterModel& to, const std::map<std::string, const Register*, std::less<>>& upper,
                                           const Register& new_reg, const Register& old_reg, const RegisterValue& old_value) {
  const int old_index = index_of(from, old_reg);
  std::vector<const Register*> children;
  for (const Register& r : from.all()) {
    if (r.parent == old_index && &r != &old_reg) children.push_back(&r);
  }
  if (children.empty()) {
    if (!old_value.has_value()) return std::nullopt;
    // A whole value for the new register: the old one's bits, ignoring the mask.
    std::string hex = old_value.unsigned_hex();
    if (hex.size() % 2 != 0) hex.insert(hex.begin(), '0');
    std::vector<std::uint8_t> big(static_cast<std::size_t>(new_reg.min_bytes()), 0);
    for (std::size_t i = 0; i < hex.size() / 2 && i < big.size(); ++i) {
      big[big.size() - 1 - i] = static_cast<std::uint8_t>(std::stoul(hex.substr(hex.size() - 2 * (i + 1), 2), nullptr, 16));
    }
    return RegisterValue::of(new_reg, to.base(new_reg), big);
  }
  std::optional<RegisterValue> value;
  const int new_index = index_of(to, new_reg);
  for (const Register* child : children) {
    const RegisterValue child_value(*child, from.base(*child), old_value.bytes());
    const Register* new_child = to.find(child->name);
    if (new_child == nullptr || new_child->parent != new_index) {
      const auto it = upper.find(child->name);  // newRegisterNameMap.get, by the name as it is
      new_child = it != upper.end() ? it->second : nullptr;
      if (new_child != nullptr && new_child->parent != new_index) new_child = nullptr;
    }
    if (new_child == nullptr) continue;
    if (auto translated = context_value(from, to, upper, *new_child, *child, child_value)) value = value ? translated->combine(*value) : *translated;
  }
  return value;
}

}  // namespace

std::optional<RegisterValue> LanguageTranslator::new_value(const Register& old_base, std::span<const std::uint8_t> stored) const {
  const Register* now = new_register(old_base);
  if (now == nullptr) return std::nullopt;
  const RegisterValue old(old_base, old_base, stored);
  if (now->context) return context_value(views_->from.registers, views_->to.registers, views_->upper, *now, old_base, old);
  return RegisterValue(*now, views_->to.registers.base(*now), old.bytes());
}

LanguageTranslator::Storage LanguageTranslator::translate_storage(std::optional<std::string_view> serialization) const {
  if (!serialization || *serialization == "<UNASSIGNED>") return {};
  if (*serialization == "<VOID>" || *serialization == "<BAD>") return {false, std::string(*serialization)};
  const AddressSpace* old_registers_space = views_->from.factory->register_space();
  std::string out;
  std::string_view rest = *serialization;
  for (bool first = true;; first = false) {
    const std::size_t comma = rest.find(',');
    const std::string_view piece = rest.substr(0, comma);
    const std::size_t last_colon = piece.rfind(':');
    if (last_colon == std::string_view::npos || last_colon == 0) return {true, std::nullopt};
    if (!first) out += ',';
    const std::string_view address = piece.substr(0, last_colon), size_text = piece.substr(last_colon + 1);
    const std::size_t colon = address.find(':');
    const AddressSpace* space = colon != std::string_view::npos && colon > 0 ? new_space(address.substr(0, colon)) : nullptr;
    if (space == nullptr) {
      out += piece;  // the stack, an overlay or another special encoding: as it is
    } else {
      std::string offset_text(address.substr(colon + 1));
      if (space->type == SpaceType::Register) {
        // translateRegisterVarnodeOffset: the varnode at the same place in its new register.
        const std::uint64_t offset = std::stoull(offset_text, nullptr, 16);
        const int size = std::stoi(std::string(size_text));
        const RegisterModel& from = views_->from.registers;
        const Register* old_reg = from.at(old_registers_space, offset, size);
        if (old_reg == nullptr) {
          std::uint64_t value = 0;
          for (const auto& [lo, hi, v] : views_->old_ranges) {
            if (offset >= lo && offset <= hi) value = v;
          }
          old_reg = from.at(old_registers_space, value, 0);
          if (value == 0 && old_reg != nullptr && offset >= old_reg->offset + static_cast<std::uint64_t>(old_reg->min_bytes())) old_reg = nullptr;
        }
        if (const Register* new_reg = old_reg != nullptr ? new_register(*old_reg) : nullptr) {
          const auto shift = static_cast<std::int64_t>(offset) - static_cast<std::int64_t>(old_reg->offset);
          auto moved = static_cast<std::int64_t>(new_reg->offset) + shift;
          bool fits = true;
          if (new_reg->big_endian) {
            moved += new_reg->min_bytes() - old_reg->min_bytes();
            fits = moved >= static_cast<std::int64_t>(new_reg->offset);
          } else {
            fits = shift + size <= new_reg->min_bytes();
          }
          if (fits) {
            char hex[32];
            std::snprintf(hex, sizeof hex, "%llx", static_cast<unsigned long long>(moved));
            offset_text = hex;
          }
        }
      }
      out += space->name + ":" + offset_text + ":" + std::string(size_text);
    }
    if (comma == std::string_view::npos) break;
    rest = rest.substr(comma + 1);
  }
  return {false, out};
}

Result<std::optional<std::string>> translation_refused(const lang::LanguageDescription& from, const lang::LanguageDescription& to) {
  auto a = view_of(from);
  if (!a) return std::unexpected(a.error());
  auto b = view_of(to);
  if (!b) return std::unexpected(b.error());
  return refused_between(*a, *b);
}

Result<LanguageChange> preview_language_change(const Program& p, const lang::LanguageRegistry& languages, const std::string& language, const std::string& compiler) {
  const lang::LanguageDescription* target = languages.find(language);
  if (target == nullptr) return fail(Errc::NotFound, "no language " + language + " is installed");
  LanguageChange out;
  out.language = language;
  out.compiler_only = language == p.language_id();
  // LanguageTranslatorAdapter.getNewCompilerSpecID: the program's own where the new language has it.
  out.compiler = compiler;
  if (out.compiler.empty()) {
    const bool has_own = std::ranges::any_of(target->compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == p.compiler_spec_id(); });
    out.compiler = has_own || target->compiler_specs.empty() ? p.compiler_spec_id() : target->compiler_specs.front().id;
  }
  if (std::ranges::none_of(target->compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == out.compiler; })) {
    return fail(Errc::NotFound, "language " + language + " has no compiler spec " + out.compiler);
  }
  if (out.compiler_only && out.compiler == p.compiler_spec_id()) return out;
  // resetProgramOptions, which a compiler spec change and a language change both do.
  for (const StoredOption& o : p.options()) {
    if (o.list == "Decompiler" && (o.name == "Prototype Evaluation" || o.name == "Output Language")) out.options_reset.push_back(o.list + "." + o.name);
    if (o.list == "Specification Extensions") out.extensions_removed.push_back(o.name);
  }
  const compat::Profile& profile = p.profile();
  const auto organization = [&](const std::string& id, const std::string& cspec) -> std::optional<std::int64_t> {
    return compat::Profile::lookup(profile.compiler_organizations, id + "/" + cspec);
  };
  const auto before = organization(p.language_id(), p.compiler_spec_id());
  const auto after = organization(language, out.compiler);
  const auto entries = [&](std::int64_t i) {
    std::vector<std::pair<std::string_view, std::string_view>> e;
    for (const compat::NameEntry& n : profile.organizations[static_cast<std::size_t>(i)].stored) e.emplace_back(n.name, n.value);
    std::ranges::sort(e);
    return e;
  };
  out.organization_changes = !before || !after || (*before != *after && entries(*before) != entries(*after));
  if (out.compiler_only) return out;

  // A language change: Ghidra's default translator, the register values it can't carry, the
  // storage it can't translate, and every instruction disassembled again.
  const lang::LanguageDescription& current = p.language();
  auto from = view_of(current);
  if (!from) return std::unexpected(from.error());
  auto to = view_of(*target);
  if (!to) return std::unexpected(to.error());
  if (auto why = refused_between(*from, *to)) {
    out.refused = std::move(why);
    return out;
  }
  const db::Database& d = p.db();
  constexpr std::string_view kPrefix = "Range Map - Register_";
  for (const db::TableInfo& t : d.tables()) {
    if (!t.name.starts_with(kPrefix) || t.record_count == 0) continue;
    const std::string name = t.name.substr(kPrefix.size());
    if (to->registers.find(name) == nullptr && std::ranges::find(out.registers_dropped, name) == out.registers_dropped.end()) out.registers_dropped.push_back(name);
  }
  if (const db::TableInfo* storage = d.find_table("Variable Storage"); storage != nullptr) {
    (void)d.scan(*storage, [&](const db::Record& r) {
      if (r.values.size() < 2) return true;
      const std::vector<std::string> names = storage_registers(r.values[1].bytes);
      if (std::ranges::any_of(names, [&](const std::string& n) { return from->registers.find(n) != nullptr && to->registers.find(n) == nullptr; })) ++out.storage_lost;
      return true;
    });
  }
  if (const db::TableInfo* instructions = d.find_table("Instructions"); instructions != nullptr) out.instructions = static_cast<std::uint64_t>(instructions->record_count);
  return out;
}

}  // namespace geryon::program
