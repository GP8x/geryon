#pragma once

// Set Language natively: ProgramDB.setLanguage on a closed program, as Ghidra's
// project tree does it, without Ghidra.

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/store.hh"
#include "geryon/db/writer.hh"
#include "geryon/lang/language.hh"

namespace geryon::importer {

struct SetLanguageRequest {
  std::filesystem::path item_dir;  ///< the program's item folder (its database)
  std::string name;                ///< the program's name
  /// The new language; the program's own for its installed version (a newer minor version's
  /// upgrade), or for `compiler` alone.
  std::string language;
  std::string compiler;  ///< empty: the translator's pick (the program's own where the new language has it, else its first)
  db::StoreOptions store;
  db::UnpackOptions unpack;
  db::SaveOptions save;
};

struct SetLanguageResult {
  std::string language, compiler;
  std::uint64_t instructions = 0;  ///< disassembled again
  std::vector<std::string> notes;  ///< what was dropped or couldn't be fixed up
};

/// ProgramDB.setLanguage(language, compiler) with the default translator, or the program's own
/// language at its installed version: the program read, translated under its old language
/// (Editor::begin_language_change), opened again under the new one, its code disassembled again
/// as reDisassembleAllInstructions does (each instruction's flags kept), its data organization
/// and pspec fixups written (finish_language_change), and saved once. The default translator's
/// refusal, or a compiler spec the language hasn't, is an error and nothing is written.
[[nodiscard]] Result<SetLanguageResult> set_language(const lang::LanguageRegistry& languages, const compat::Profile& profile, const SetLanguageRequest& request);

}  // namespace geryon::importer
