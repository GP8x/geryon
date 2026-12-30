#pragma once

// Translate with the AI: the strings' translations proposed by the model, each a
// string_translate item about the string's translation, applied at once and marked the AI's, or
// sent through review as ai.review.translations says.

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/actions.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::ai {

/// The translate action: its prompt ("translate") and its answer's shape. Not one of actions():
/// it's run on strings, not a function.
[[nodiscard]] const ActionSpec& translate_action();

/// A string to translate: where it is, what it says, its type and charset, and the translation
/// it has now, if any.
struct StringToTranslate {
  program::Address address;
  std::string id;  ///< as the context names it and the answer gives it back ("00102004")
  std::string text;
  std::string type;
  std::string charset;
  std::optional<std::string> translation;
};
/// The defined strings starting in `where` (Data.hasStringValue, with a value), in address
/// order, at most `most` of them; `more` says whether there were others.
[[nodiscard]] std::vector<StringToTranslate> strings_to_translate(const listing::ListingModel& model, const program::AddressSet& where, std::size_t most,
                                                                 bool* more = nullptr);
/// The template's context: `program`, `language` (what to translate into) and `strings`, each
/// {address, text, type, charset, translation}.
[[nodiscard]] nlohmann::json translate_context(const listing::ListingModel& model, const std::vector<StringToTranslate>& strings, std::string_view language);
/// The answer ({"translations": [{"address", "translation", "language", "confidence", "reason"}]})
/// read into proposals: a string_translate item each, about the string's translation. An empty
/// one, or one that changes nothing, is left out; one for a string that wasn't asked about, or a
/// second for the same string, is left out and said in `dropped`; one replacing a translation
/// that isn't the AI's (by `model`'s records; any, without one) arrives unticked, with a warning.
[[nodiscard]] ReadAnswer read_translations(const nlohmann::json& answer, const std::vector<StringToTranslate>& strings, const listing::ListingModel* model);

}  // namespace geryon::ai
