#include "geryon/listing/provenance.hh"

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/data.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"

namespace geryon::listing {

namespace {

constexpr std::string_view kVariable = "var:";
constexpr std::string_view kVariableType = "vartype:";
constexpr std::string_view kComment = "comment:";
constexpr std::string_view kName = "name:";

int comment_kind(std::string_view kind) {
  if (kind == "eol") return 0;
  if (kind == "pre") return 1;
  if (kind == "post") return 2;
  if (kind == "plate") return 3;
  if (kind == "repeatable") return 4;
  return -1;
}

const program::Variable* variable_at(const ListingModel& model, const program::Function& f, std::string_view storage) {
  const program::RegisterModel& registers = model.program().registers();
  for (const auto* list : {&f.params, &f.locals}) {
    for (const program::Variable& v : *list) {
      if (program::storage_string(v.storage, registers) == storage) return &v;
    }
  }
  return nullptr;
}

}  // namespace

std::string about_variable_type(std::string_view storage) { return std::string(kVariableType) + std::string(storage); }

std::optional<std::string> resolve_about(const ListingModel& model, program::Address at, std::string_view about) {
  for (const std::string_view kind : {kVariable, kVariableType}) {
    if (!about.starts_with(kind) || about.size() <= kind.size() || about[kind.size()] != '@') continue;
    const program::Function* f = model.function_at(at);
    if (f == nullptr) return std::nullopt;
    const std::string_view name = about.substr(kind.size() + 1);
    for (const auto* list : {&f->params, &f->locals}) {
      for (const program::Variable& v : *list) {
        if (v.name == name) return std::string(kind) + program::storage_string(v.storage, model.program().registers());
      }
    }
    return std::nullopt;
  }
  // A name not given yet when it was proposed (a label to come): the symbol that has it now.
  if (about.starts_with(kName) && about.size() > kName.size() && about[kName.size()] == '@') {
    const std::string_view name = about.substr(kName.size() + 1);
    for (const auto& s : model.symbols_at(at)) {
      if (s.name == name) return std::string(kName) + std::to_string(s.id);
    }
    return std::nullopt;
  }
  return std::string(about);
}

std::optional<std::string> provenance_content(const ListingModel& model, program::Address at, std::string_view about_given) {
  const std::optional<std::string> resolved = resolve_about(model, at, about_given);
  if (!resolved) return std::nullopt;
  const std::string_view about = *resolved;
  if (about.starts_with(kName)) {
    std::int64_t id = 0;
    for (const char c : about.substr(kName.size())) {
      if (c < '0' || c > '9') return std::nullopt;
      id = id * 10 + (c - '0');
    }
    const program::Symbol* s = model.symbols().find(id);
    if (s == nullptr) return std::nullopt;
    return s->stored_name;
  }
  if (about == "signature") {
    const program::Function* f = model.function_at(at);
    if (f == nullptr) return std::nullopt;
    return model.signature(*f);
  }
  if (about.starts_with(kVariable) || about.starts_with(kVariableType)) {
    const program::Function* f = model.function_at(at);
    if (f == nullptr) return std::nullopt;
    const bool type = about.starts_with(kVariableType);
    const program::Variable* v = variable_at(model, *f, about.substr(type ? kVariableType.size() : kVariable.size()));
    if (v == nullptr) return std::nullopt;
    return type ? program::var_type_name(model.types(), v->type) : v->name;
  }
  if (about.starts_with(kComment)) {
    const int kind = comment_kind(about.substr(kComment.size()));
    if (kind < 0) return std::nullopt;
    return model.comment_at(at, kind);
  }
  if (about == "data") return model.data_type_at(at);
  if (about == program::kAboutTranslation) {
    const std::string* t = model.data_settings().translation(at);
    if (t == nullptr) return std::nullopt;
    return *t;
  }
  if (about == program::kAboutPatch) {
    // A patch's bytes as they are now, as hex.
    const program::ProvenanceRecord* r = model.provenance_records().find(at, about);
    if (r == nullptr || r->length <= 0 || r->length > (std::int64_t{1} << 26)) return std::nullopt;
    std::vector<std::byte> now(static_cast<std::size_t>(r->length));
    if (!model.program().read(at, now)) return std::nullopt;
    return program::hex_bytes(now);
  }
  return std::nullopt;
}

std::optional<program::Provenance> recorded_provenance(const ListingModel& model, program::Address at, std::string_view about_given) {
  const std::optional<std::string> resolved = resolve_about(model, at, about_given);
  if (!resolved) return std::nullopt;
  const std::string& about = *resolved;
  const program::ProvenanceRecord* r = model.provenance_records().find(at, about);
  if (r == nullptr || !r->ai) return std::nullopt;
  const std::optional<std::string> now = provenance_content(model, at, about);
  if (!now || program::content_hash(*now) != r->hash) return std::nullopt;
  return r->reviewed ? program::Provenance::AiReviewed : program::Provenance::AiUnreviewed;
}

}  // namespace geryon::listing
