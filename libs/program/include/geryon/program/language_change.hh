#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/language.hh"
#include "geryon/program/registers.hh"

namespace geryon::program {

class Program;

/// What Set Language would do to a program, worked out before anything is written, for
/// its preview: whether it can be done at all, how, and what's lost.
struct LanguageChange {
  std::string language, compiler;  ///< what it becomes
  /// The same language: another compiler spec only. Otherwise the program is translated to the
  /// other language by Ghidra's default translator (LanguageTranslator).
  bool compiler_only = false;
  /// IncompatibleLanguageException's reason, where Ghidra's default translator can't map the two
  /// languages: the address spaces, or the context register. Nothing else here holds then.
  std::optional<std::string> refused;
  /// The registers whose stored values have nowhere to go (no register of the name in the new
  /// language): Ghidra discards them ("Discarding all context for register …").
  std::vector<std::string> registers_dropped;
  /// Stored options put back to their defaults (resetProgramOptions): "Decompiler.Prototype
  /// Evaluation" and "Decompiler.Output Language", where stored.
  std::vector<std::string> options_reset;
  /// The Specification Extensions removed with them, by option name.
  std::vector<std::string> extensions_removed;
  /// Variable storage (parameters, locals, returns) on registers the new language lacks: it
  /// becomes BAD storage.
  int storage_lost = 0;
  /// The instructions disassembled again (a language change: every one).
  std::uint64_t instructions = 0;
  /// The data organization differs, so every composite is laid out again.
  bool organization_changes = false;
};

/// The preview of setting `p`'s language to `language` with `compiler` (empty: the one the
/// translator picks, the program's own where the new language has it, else its first).
[[nodiscard]] Result<LanguageChange> preview_language_change(const Program& p, const lang::LanguageRegistry& languages, const std::string& language,
                                                             const std::string& compiler);

/// LanguageTranslatorAdapter's default translator: whether `from` maps onto `to` (the default
/// space no larger, each loaded space matched by name and no smaller, the context register built
/// the same way), or why not.
[[nodiscard]] Result<std::optional<std::string>> translation_refused(const lang::LanguageDescription& from, const lang::LanguageDescription& to);

/// LanguageTranslatorAdapter's default translator between two installed languages:
/// each language's spaces and registers as a program under it has them, the old spaces mapped to
/// the new by name, the old registers to the new by name or alias, ignoring case.
class LanguageTranslator {
 public:
  ~LanguageTranslator();
  LanguageTranslator(LanguageTranslator&&) noexcept;
  LanguageTranslator& operator=(LanguageTranslator&&) noexcept;
  /// The translator, or why the default translator refuses the pair (IncompatibleLanguageException's
  /// reason, as Unsupported).
  [[nodiscard]] static Result<LanguageTranslator> make(const lang::LanguageDescription& from, const lang::LanguageDescription& to);

  [[nodiscard]] const lang::LanguageDescription& old_language() const { return *from_; }
  [[nodiscard]] const lang::LanguageDescription& new_language() const { return *to_; }
  [[nodiscard]] const AddressFactory& old_addresses() const;
  [[nodiscard]] const AddressFactory& new_addresses() const;
  [[nodiscard]] const RegisterModel& old_registers() const;
  [[nodiscard]] const RegisterModel& new_registers() const;

  /// getNewAddressSpace: the new space an old one maps to (the default to the default, the
  /// register space to the register space, a loaded space to the one of its name); none else.
  [[nodiscard]] const AddressSpace* new_space(std::string_view old_name) const;
  /// getNewRegister: the new register of an old one's name, or alias, ignoring case.
  [[nodiscard]] const Register* new_register(const Register& old) const;
  /// isValueTranslationRequired: an old base register whose new one is built otherwise.
  [[nodiscard]] bool value_translation_required(const Register& old) const;
  /// getNewRegisterValue: an old base register's value as its new register's (a context
  /// register's field by field); none where it has no new register or nothing of it carries over.
  [[nodiscard]] std::optional<RegisterValue> new_value(const Register& old_base, std::span<const std::uint8_t> stored) const;
  /// VariableStorage.translateSerialization: register varnodes moved to their new register's
  /// offset, spaces renamed; `invalid` where a piece doesn't parse (the record is left as it is),
  /// none for UNASSIGNED (the column is cleared).
  struct Storage {
    bool invalid = false;
    std::optional<std::string> text;
  };
  [[nodiscard]] Storage translate_storage(std::optional<std::string_view> serialization) const;

 private:
  struct Views;
  LanguageTranslator() = default;
  const lang::LanguageDescription* from_ = nullptr;
  const lang::LanguageDescription* to_ = nullptr;
  std::unique_ptr<Views> views_;
};

}  // namespace geryon::program
