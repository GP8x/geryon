#include "geryon/loaders/language.hh"

#include <algorithm>

namespace geryon::loaders {

Result<std::unique_ptr<Language>> Language::open(const lang::LanguageDescription& description, std::string_view compiler_spec_id) {
  std::unique_ptr<Language> l(new Language());
  l->description_ = description;
  const auto cs = std::ranges::find(description.compiler_specs, compiler_spec_id, &lang::CompilerSpecRef::id);
  if (cs == description.compiler_specs.end()) {
    return fail(Errc::NotFound, description.id + " has no compiler spec " + std::string(compiler_spec_id));
  }
  l->compiler_spec_id_ = cs->id;
  auto sleigh = lang::SleighDisassembler::open(description);
  if (!sleigh) return std::unexpected(sleigh.error());
  l->sleigh_ = std::move(*sleigh);
  auto pspec = lang::read_processor_spec(description.processor_spec);
  if (!pspec) return std::unexpected(pspec.error());
  l->pspec_ = std::move(*pspec);
  auto factory = program::AddressFactory::build(l->sleigh_->spaces(), l->sleigh_->default_space(),
                                                l->pspec_.segmented ? std::string_view(l->pspec_.segmented->space) : std::string_view{},
                                                description.truncated_spaces, l->pspec_.segmented && l->pspec_.segmented->type == "protected");
  if (!factory) return std::unexpected(factory.error());
  l->addresses_ = std::move(*factory);
  auto registers = program::RegisterModel::build(l->sleigh_->registers(), l->pspec_, *l->addresses_);
  if (!registers) return std::unexpected(registers.error());
  l->registers_ = std::make_unique<program::RegisterModel>(std::move(*registers));
  auto cspec = lang::read_compiler_spec(cs->spec_file);
  if (!cspec) return std::unexpected(cspec.error());
  l->cspec_ = std::move(*cspec);
  return l;
}

std::string Language::property(std::string_view key, std::string_view fallback) const {
  const auto found = pspec_.properties.find(std::string(key));
  return found == pspec_.properties.end() ? std::string(fallback) : found->second;
}

}  // namespace geryon::loaders
