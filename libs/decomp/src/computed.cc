#include "geryon/decomp/computed.hh"

#include <algorithm>
#include <cstdio>

#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "type_encoder.hh"

namespace geryon::decomp {

namespace {

constexpr std::uint64_t kNonDbHeader = 0x8000000000000000ULL;  // PcodeDataTypeManager.NONDB_ID_HEADER

}  // namespace

PoolType PoolType::core(std::string name) {
  PoolType t;
  t.kind = Kind::Core;
  t.name = std::move(name);
  return t;
}

PoolType PoolType::void_type() {
  PoolType t;
  t.kind = Kind::Void;
  return t;
}

PoolType PoolType::pointer_to(PoolType target) {
  PoolType t;
  t.kind = Kind::Pointer;
  t.target = std::make_shared<PoolType>(std::move(target));
  return t;
}

PoolType PoolType::stored_type(std::int64_t id) {
  PoolType t;
  t.kind = Kind::Stored;
  t.stored = id;
  return t;
}

bool ComputedPayloads::applies(const program::Program& program) { return is_jvm(program) || is_dalvik(program); }

std::uint64_t ComputedPayloads::unique_span(const program::Program& program) { return is_jvm(program) ? kJvmUniqueSpan : 0; }

Result<std::unique_ptr<ComputedPayloads>> ComputedPayloads::open(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh, std::uint64_t unique_base) {
  if (is_jvm(model.program())) return open_jvm(model, sleigh, unique_base);
  return open_dalvik(model, sleigh);
}

void ComputedPayloads::index_types() {
  for (const program::DataTypeRecord& t : model_.types().all()) {
    types_by_path_.emplace(model_.types().category_path(t.category) + "/" + t.name, t.id);
  }
}

std::optional<std::int64_t> ComputedPayloads::type_at(const std::string& path) const {
  auto it = types_by_path_.find(path);
  return it != types_by_path_.end() ? std::optional(it->second) : std::nullopt;
}

void ComputedPayloads::encode(const PoolType& type, const TypeEncoder& types, Encoder& e) {
  switch (type.kind) {
    case PoolType::Kind::Undefined:
      types.reference(e, std::int64_t{0}, 1);
      return;
    case PoolType::Kind::Void:
      e.open("void");
      e.close("void");
      return;
    case PoolType::Kind::Core:
      types.core(e, type.name);
      return;
    case PoolType::Kind::Stored:
      types.reference(e, type.stored, std::max(model_.types().length(type.stored), 1));
      return;
    case PoolType::Kind::Pointer:
      e.open("type");
      e.string("name", "");
      e.string("metatype", "ptr");
      e.signed_integer("size", type.pointer_size != 0 ? type.pointer_size : model_.types().organization().pointer_size);
      encode(*type.target, types, e);
      e.close("type");
      return;
    case PoolType::Kind::Function: {
      const int extrapop = model_.functions().match_convention(type.convention)->extrapop();
      e.open("type");
      e.string("name", type.name);
      e.unsigned_integer("id", kNonDbHeader | ++temporary_ids_);
      e.string("metatype", "code");
      e.signed_integer("size", 1);
      e.open("prototype");
      if (extrapop == program::PrototypeModel::kUnknownExtrapop) {
        e.string("extrapop", "unknown");
      } else {
        e.signed_integer("extrapop", extrapop);
      }
      e.string("model", type.convention);
      e.boolean("modellock", true);
      if (type.params.empty()) e.boolean("voidlock", true);
      e.open("returnsym");
      e.boolean("typelock", true);
      e.open("addr");
      e.close("addr");
      encode(*type.target, types, e);
      e.close("returnsym");
      e.open("internallist");
      for (const auto& [name, param] : type.params) {
        e.open("param");
        if (!name.empty()) e.string("name", name);
        e.boolean("typelock", true);
        e.boolean("namelock", !name.empty());
        e.open("addr");
        e.close("addr");
        encode(param, types, e);
        e.close("param");
      }
      e.close("internallist");
      e.close("prototype");
      e.close("type");
      return;
    }
  }
}

Result<void> ComputedPayloads::constant(const std::vector<std::uint64_t>& refs, const TypeEncoder& types, Encoder& result) {
  if (refs.size() < 2) return fail(Errc::Parse, "a constant pool reference without its operation");
  auto found = record(refs);
  if (!found) return std::unexpected(found.error());
  result.open("cpoolrec");
  result.unsigned_integer("ref", refs[0]);
  result.string("tag", found->tag);
  if (found->tag == "primitive") {
    result.open("value");
    result.unsigned_integer("XMLcontent", found->value.value_or(0));
    result.close("value");
  }
  if (found->bytes) {
    // As text, sixteen bytes a line.
    std::string text;
    int wrap = 0;
    for (const char c : *found->bytes) {
      char hex[4];
      std::snprintf(hex, sizeof hex, "%02x ", static_cast<unsigned>(static_cast<unsigned char>(c)));
      text += hex;
      if (++wrap > 15) {
        text += '\n';
        wrap = 0;
      }
    }
    result.open("data");
    result.signed_integer("length", static_cast<std::int64_t>(found->bytes->size()));
    result.string("XMLcontent", text);
    result.close("data");
  } else {
    result.open("token");
    result.string("XMLcontent", found->token);
    result.close("token");
  }
  encode(found->type, types, result);
  result.close("cpoolrec");
  return {};
}

}  // namespace geryon::decomp
