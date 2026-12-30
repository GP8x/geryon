// Translate with the AI.

#include "geryon/ai/translate_action.hh"

#include <algorithm>
#include <set>

#include "action_util.hh"
#include "geryon/ai/context.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;
using changeset::Value;
using detail::ai_item;
using detail::confidence_of;
using detail::object_schema;
using detail::text_of;

std::string utf8(const std::u32string& s) {
  std::string out;
  for (const char32_t cp : s) {
    if (cp < 0x80) {
      out += static_cast<char>(cp);
    } else if (cp < 0x800) {
      out += static_cast<char>(0xc0 | (cp >> 6));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out += static_cast<char>(0xe0 | (cp >> 12));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    } else {
      out += static_cast<char>(0xf0 | (cp >> 18));
      out += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    }
  }
  return out;
}

std::string trimmed(std::string_view s) {
  const auto first = s.find_first_not_of(" \t\r\n");
  if (first == std::string_view::npos) return {};
  const auto last = s.find_last_not_of(" \t\r\n");
  return std::string(s.substr(first, last - first + 1));
}

}  // namespace

const ActionSpec& translate_action() {
  static const ActionSpec spec = [] {
    const json& kText = detail::text_schema();
    const json one = object_schema({{"address", kText},
                                    {"translation", kText},
                                    {"language", kText},
                                    {"confidence", detail::confidence_schema()},
                                    {"reason", kText}},
                                   {"address", "translation"});
    json schema = object_schema({{"translations", {{"type", "array"}, {"items", one}}}}, {"translations"});
    return ActionSpec{"translate", "Translate", "translate", ActionSpec::Answer::Proposals, false, false, std::move(schema)};
  }();
  return spec;
}

std::vector<StringToTranslate> strings_to_translate(const listing::ListingModel& model, const program::AddressSet& where, std::size_t most, bool* more) {
  std::vector<StringToTranslate> out;
  if (more != nullptr) *more = false;
  for (const program::AddressSet::Range& r : where.ranges()) {
    const auto& all = model.defined_data();
    for (auto it = all.lower_bound(r.first); it != all.end() && it->first <= r.last; ++it) {
      const program::DefinedData& d = it->second;
      const program::StringData sd = program::string_data(model.program(), model.types(), model.data_settings(), d);
      if (!sd.has_string_value || !sd.value || sd.value->empty()) continue;
      if (out.size() >= most) {
        if (more != nullptr) *more = true;
        return out;
      }
      StringToTranslate s;
      s.address = d.address;
      s.id = program::ghidra_address_string(d.address);
      s.text = utf8(*sd.value);
      s.type = model.types().display_name(d.type);
      if (const program::DataSettings::Value* cs = model.data_settings().find(model.types(), d, "charset"); cs != nullptr && cs->text) s.charset = *cs->text;
      if (const std::string* t = model.data_settings().translation(d.address)) s.translation = *t;
      out.push_back(std::move(s));
    }
  }
  return out;
}

json translate_context(const listing::ListingModel& model, const std::vector<StringToTranslate>& strings, std::string_view language) {
  json list = json::array();
  for (const StringToTranslate& s : strings) {
    json one = {{"address", s.id}, {"text", s.text}, {"type", s.type}};
    if (!s.charset.empty()) one["charset"] = s.charset;
    if (s.translation) one["translation"] = *s.translation;
    list.push_back(std::move(one));
  }
  return {{"program", program_context(model)}, {"language", std::string(language)}, {"strings", std::move(list)}};
}

ReadAnswer read_translations(const json& answer, const std::vector<StringToTranslate>& strings, const listing::ListingModel* model) {
  ReadAnswer out;
  const auto list = answer.find("translations");
  if (list == answer.end() || !list->is_array()) {
    out.dropped.push_back("the answer has no translations");
    return out;
  }
  std::set<std::string> done;
  for (const json& t : *list) {
    if (!t.is_object()) continue;
    const std::string id = trimmed(text_of(t, "address"));
    const auto s = std::ranges::find(strings, id, &StringToTranslate::id);
    if (s == strings.end()) {
      out.dropped.push_back("a translation for " + (id.empty() ? std::string("no address") : id) + ", which wasn't asked about");
      continue;
    }
    const std::string translation = trimmed(text_of(t, "translation"));
    if (translation.empty() || translation == s->text || (s->translation && translation == *s->translation)) continue;  // nothing to change
    if (!done.insert(id).second) {
      out.dropped.push_back("a second translation for " + id);
      continue;
    }
    Proposal p;
    p.item = ai_item("string_translate", {{"address", Value::text(s->address.str())}, {"translation", Value::text(translation)}}, t);
    p.kind = "Translate string";
    p.at = s->address;
    p.about = std::string(program::kAboutTranslation);
    p.where = id;
    p.now = s->translation.value_or(s->text);
    p.proposed = translation;
    p.confidence = confidence_of(t);
    p.reason = text_of(t, "reason");
    if (const std::string language = trimmed(text_of(t, "language")); !language.empty() && p.reason.empty()) p.reason = language;
    // A translation someone wrote stays theirs unless it's ticked.
    if (s->translation) {
      const auto by = model != nullptr ? listing::recorded_provenance(*model, s->address, program::kAboutTranslation) : std::nullopt;
      const bool ai = by && (*by == program::Provenance::AiUnreviewed || *by == program::Provenance::AiReviewed);
      p.previous_source = ai ? "ai" : "user";
      if (!ai) {
        p.checked = false;
        p.warning = "replaces a translation you wrote";
      }
    }
    out.proposals.push_back(std::move(p));
  }
  return out;
}

}  // namespace geryon::ai
