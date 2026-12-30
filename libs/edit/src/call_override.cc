#include <algorithm>
#include <chrono>
#include <random>

#include "geryon/edit/editor.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;

namespace {

constexpr std::string_view kDefinitions = "Function Definitions", kParameters = "Function Parameters", kCategories = "Categories";
constexpr std::string_view kAutoCategory = "auto_proto";  // HighFunctionDBUtil.AUTO_CAT, under the root
constexpr std::string_view kOverrideSpace = "override", kSymbolRoot = "prt";
constexpr int kVarArgsFlag = 0x1, kNoReturnFlag = 0x2;
constexpr int kParameterKind = 7;  // DataTypeManagerDB.PARAMETER
constexpr int kKindShift = 56;
constexpr std::size_t kCategoryName = 0, kCategoryParent = 1;

// DataTypeSymbol.generateHash, over FunctionDefinitionDataType.getPrototypeString(true), with
// SimpleCRC32's table.
std::uint32_t prototype_hash(std::string_view material) {
  std::uint32_t hash = 0x12cf91ab;
  for (const char c : material) {
    std::uint32_t entry = (hash ^ static_cast<unsigned char>(c)) & 0xff;
    for (int bit = 0; bit < 8; ++bit) entry = (entry & 1) != 0 ? 0xedb88320U ^ (entry >> 1) : entry >> 1;
    hash = entry ^ (hash >> 8);
  }
  return hash;
}

std::string hex_text(std::uint32_t value) {
  char text[16];
  std::snprintf(text, sizeof text, "%x", value);
  return text;
}

}  // namespace

// DataTypeSymbol.writeSymbol, with HighFunctionDBUtil.writeOverride's namespace and category.
Result<void> Editor::write_call_override(std::int64_t function, Address callsite, const FunctionEdit& signature) {
  // deleteSymbols, which as written leaves what's in the override space and takes the rest.
  auto space = find_namespace(function, kOverrideSpace);
  if (!space) return std::unexpected(space.error());
  if (!space->has_value()) {
    auto made = create_namespace(function, kOverrideSpace, user_source_);
    if (!made) return fail(Errc::InvalidArgument, "Could not create \"override\" namespace");
    space = std::optional<std::int64_t>{*made};
  }
  auto key = address_key(callsite);
  if (!key) return std::unexpected(key.error());
  auto here = symbols_at(*key);
  if (!here) return std::unexpected(here.error());
  for (const Record& s : *here) {
    if (!symbol_name(s).starts_with(kSymbolRoot) || s.values[kType].integer != label_type_ || s.values[kParent].integer == **space) continue;
    if (auto gone = remove_symbol(s.key.integer); !gone) return std::unexpected(gone.error());
  }
  // getPrototypeString(true), of a function called tmpname.
  std::string text;
  if (signature.noreturn) text += "noreturn ";
  text += type_text(signature.result.type) + " ";
  if (!signature.convention.empty() && signature.convention != "unknown") text += signature.convention + " ";
  text += "tmpname(";
  std::vector<const EditedVariable*> params;
  for (const EditedVariable& p : signature.params) {
    if (!p.automatic) params.push_back(&p);
  }
  for (std::size_t i = 0; i < params.size(); ++i) {
    text += type_text(params[i]->type) + " " + params[i]->name;
    if (i + 1 < params.size() || signature.varargs) text += ", ";
  }
  if (signature.varargs) {
    text += "...";
  } else if (params.empty()) {
    text += "void";
  }
  text += ")";
  // buildHashedDataType: the first free slot near the hash, or one with this already.
  std::optional<std::int64_t> category;
  auto scanned = writer_->scan(kCategories, [&](const Record& r) {
    if (r.values[kCategoryName].bytes == kAutoCategory && r.values[kCategoryParent].integer == 0) category = r.key.integer;
    return true;
  });
  if (!scanned) return scanned;
  if (!category) {
    auto id = writer_->next_key(kCategories);
    if (!id) return std::unexpected(id.error());
    Record r;
    r.key = long_value(*id);
    r.values = {string_value(kAutoCategory), long_value(0)};
    if (auto w = writer_->put(kCategories, r); !w) return w;
    category = *id;
  }
  const std::uint32_t hash = prototype_hash(text);
  std::string hash_text;
  std::vector<std::pair<std::string, std::int64_t>> known;
  auto definitions = writer_->scan(kDefinitions, [&](const Record& r) {
    if (r.values[2].integer == *category) known.emplace_back(r.values[0].bytes, r.key.integer);
    return true;
  });
  if (!definitions) return definitions;
  for (std::uint32_t i = 0; i < 256 && hash_text.empty(); ++i) {
    const std::string slot = hex_text(hash + i);
    const auto taken = std::ranges::find(known, "dt_" + slot, &std::pair<std::string, std::int64_t>::first);
    if (taken == known.end()) {
      auto next = writer_->next_key(kDefinitions);
      if (!next) return std::unexpected(next.error());
      auto convention = convention_id(signature.convention);
      if (!convention) return std::unexpected(convention.error());
      const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
      std::random_device random;
      const std::int64_t universal = static_cast<std::int64_t>((static_cast<std::uint64_t>(random()) << 31) ^ random());
      const std::int64_t id = (static_cast<std::int64_t>(program::TypeKind::FunctionDef) << kKindShift) | (*next & ((std::int64_t{1} << kKindShift) - 1));
      Record def;
      def.key = long_value(id);
      def.values = {string_value("dt_" + slot),
                    null_of(db::FieldKind::String),
                    long_value(*category),
                    long_value(0),
                    byte_value((signature.varargs ? kVarArgsFlag : 0) | (signature.noreturn ? kNoReturnFlag : 0)),
                    byte_value(*convention),
                    long_value(0),
                    long_value(universal),
                    long_value(now),
                    long_value(now)};
      if (auto w = writer_->put(kDefinitions, def); !w) return w;
      // doCheckedResolve: a pointer goes in as a pointer to undefined first, which stays behind.
      const auto checked = [&](const TypeSpec& type) -> Result<void> {
        if (!is_pointer(type)) return {};
        auto stand_in = parse_type("undefined *");
        if (!stand_in) return std::unexpected(stand_in.error());
        const int size = type_length(type);
        if (size != types().organization().pointer_size) stand_in->count = size;
        auto made = resolve_type(*stand_in);
        if (!made) return std::unexpected(made.error());
        return {};
      };
      for (const EditedVariable* p : params) {
        if (auto r = checked(p->type); !r) return r;
      }
      if (auto r = checked(signature.result.type); !r) return r;
      for (std::size_t ordinal = 0; ordinal < params.size(); ++ordinal) {
        auto type = resolve_type(params[ordinal]->type);
        if (!type) return std::unexpected(type.error());
        auto row = writer_->next_key(kParameters);
        if (!row) return std::unexpected(row.error());
        Record p;
        p.key = long_value((static_cast<std::int64_t>(kParameterKind) << kKindShift) | (*row & ((std::int64_t{1} << kKindShift) - 1)));
        p.values = {long_value(id),
                    long_value(*type),
                    params[ordinal]->name.empty() ? null_of(db::FieldKind::String) : string_value(params[ordinal]->name),
                    null_of(db::FieldKind::String),
                    int_value(static_cast<int>(ordinal)),
                    int_value(type_length(params[ordinal]->type))};
        if (auto w = writer_->put(kParameters, p); !w) return w;
      }
      auto result = resolve_type(signature.result.type);
      if (!result) return std::unexpected(result.error());
      def.values[3] = long_value(*result);
      if (auto w = writer_->put(kDefinitions, def); !w) return w;
      hash_text = slot;
      break;
    }
    // isEquivalent, by what the hash is of.
    auto same = same_definition(taken->second, text);
    if (!same) return std::unexpected(same.error());
    if (*same) hash_text = slot;
  }
  if (hash_text.empty()) return fail(Errc::InvalidArgument, "Unable to create datatype associated with symbol");
  char name[64];
  std::snprintf(name, sizeof name, "prt_%llx_%s", static_cast<unsigned long long>(callsite.offset), hash_text.c_str());
  auto label = create_label(callsite, name, **space, user_source_);
  if (!label) return std::unexpected(label.error());
  return {};
}

// DeletePrototypeOverrideAction: the symbols at the call, in the function's override space.
Result<bool> Editor::remove_call_override(std::int64_t function, Address callsite) {
  auto space = find_namespace(function, kOverrideSpace);
  if (!space) return std::unexpected(space.error());
  if (!space->has_value()) return false;
  auto key = address_key(callsite);
  if (!key) return std::unexpected(key.error());
  auto here = symbols_at(*key);
  if (!here) return std::unexpected(here.error());
  bool removed = false;
  for (const Record& s : *here) {
    if (!symbol_name(s).starts_with(kSymbolRoot) || s.values[kType].integer != label_type_ || s.values[kParent].integer != **space) continue;
    auto gone = remove_symbol(s.key.integer);
    if (!gone) return std::unexpected(gone.error());
    removed = true;
  }
  return removed;
}

// A stored definition's prototype, as the hash is taken (its calling convention with it): names
// don't count as Java's isEquivalent goes, but they're part of what was hashed, so text that
// matches is the same type.
Result<bool> Editor::same_definition(std::int64_t id, std::string_view prototype) {
  const auto key = long_value(id);
  auto def = writer_->get(kDefinitions, key);
  if (!def) return std::unexpected(def.error());
  if (!def->has_value()) return false;
  const Record& r = **def;
  std::vector<std::pair<int, Record>> params;
  auto rows = writer_->keys_where(kParameters, 0, key);
  if (!rows) return std::unexpected(rows.error());
  for (const db::Value& row : *rows) {
    auto p = writer_->get(kParameters, row);
    if (!p) return std::unexpected(p.error());
    if (p->has_value()) params.emplace_back(static_cast<int>((**p).values[4].integer), **p);
  }
  std::ranges::sort(params, {}, &std::pair<int, Record>::first);
  const int flags = static_cast<int>(r.values[4].integer);
  std::string text;
  if ((flags & kNoReturnFlag) != 0) text += "noreturn ";
  text += type_text(TypeSpec::stored(r.values[3].integer)) + " ";
  auto convention = convention_name(r);
  if (!convention) return std::unexpected(convention.error());
  if (*convention != "unknown") text += *convention + " ";
  text += "tmpname(";
  for (std::size_t i = 0; i < params.size(); ++i) {
    const Record& p = params[i].second;
    text += type_text(TypeSpec::stored(p.values[1].integer)) + " " + (p.values[2].null ? std::string() : p.values[2].bytes);
    if (i + 1 < params.size() || (flags & kVarArgsFlag) != 0) text += ", ";
  }
  if ((flags & kVarArgsFlag) != 0) {
    text += "...";
  } else if (params.empty()) {
    text += "void";
  }
  text += ")";
  return text == prototype;
}

}  // namespace geryon::edit
