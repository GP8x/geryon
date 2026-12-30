#pragma once

#include <memory>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"
#include "geryon/lang/language.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"
#include "geryon/program/registers.hh"

namespace geryon::loaders {

/// What a loader knows of the language it loads for (Language and CompilerSpec): the address
/// spaces, registers and specs. Built from the install's files; it holds no program.
class Language {
 public:
  [[nodiscard]] static Result<std::unique_ptr<Language>> open(const lang::LanguageDescription& description,
                                                              std::string_view compiler_spec_id);

  [[nodiscard]] const lang::LanguageDescription& description() const { return description_; }
  [[nodiscard]] const std::string& id() const { return description_.id; }
  [[nodiscard]] const std::string& compiler_spec_id() const { return compiler_spec_id_; }
  [[nodiscard]] bool big_endian() const { return description_.endian == "big"; }
  [[nodiscard]] const program::AddressFactory& addresses() const { return *addresses_; }
  [[nodiscard]] const program::AddressSpace& default_space() const { return *addresses_->default_space(); }
  [[nodiscard]] const program::RegisterModel& registers() const { return *registers_; }
  [[nodiscard]] const lang::ProcessorSpecInfo& processor_spec() const { return pspec_; }
  [[nodiscard]] const lang::CompilerSpecInfo& compiler_spec() const { return cspec_; }
  [[nodiscard]] const lang::SleighDisassembler& sleigh() const { return *sleigh_; }
  /// Language.getProperty.
  [[nodiscard]] std::string property(std::string_view key, std::string_view fallback = {}) const;

 private:
  Language() = default;
  lang::LanguageDescription description_;
  std::string compiler_spec_id_;
  std::unique_ptr<lang::SleighDisassembler> sleigh_;
  std::unique_ptr<program::AddressFactory> addresses_;
  std::unique_ptr<program::RegisterModel> registers_;
  lang::ProcessorSpecInfo pspec_;
  lang::CompilerSpecInfo cspec_;
};

}  // namespace geryon::loaders
