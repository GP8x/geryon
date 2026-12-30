#include <cstdlib>
#include "geryon/lang/language.hh"

#include <algorithm>
#include <set>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <fstream>
#include <memory>
#include <regex>

#include "error.hh"
#include "libsla_init.hh"
#include "xml.hh"

namespace geryon::lang {

namespace fs = std::filesystem;

namespace {

/// Application.findFilesByExtensionInApplication over the modules' data/languages: the modules
/// by name (the layout's TreeMap), each one's files depth first in the order File.listFiles gives
/// them, the file system's own, unsorted; "._" resource forks left out.
std::vector<fs::path> module_files(std::vector<fs::path> modules, std::string_view extension) {
  std::ranges::sort(modules, {}, [](const fs::path& m) { return m.filename().string(); });
  std::vector<fs::path> out;
  std::error_code ec;
  for (const fs::path& module : modules) {
    const fs::path dir = module / "data" / "languages";
    if (!fs::is_directory(dir, ec)) continue;
    for (const auto& f : fs::recursive_directory_iterator(dir, ec)) {
      if (f.is_regular_file(ec) && f.path().extension() == extension && !f.path().filename().string().starts_with("._")) out.push_back(f.path());
    }
  }
  return out;
}

/// Attribute value, or "" when absent (libsla's accessor throws on a missing name).
std::string attr(const ghidra::Element& el, std::string_view name) {
  for (int i = 0; i < el.getNumAttributes(); ++i) {
    if (el.getAttributeName(i) == name) return el.getAttributeValue(i);
  }
  return {};
}

LanguageDescription parse_language(const ghidra::Element& el, const fs::path& ldefs) {
  const fs::path dir = ldefs.parent_path();
  LanguageDescription d;
  d.id = attr(el, "id");
  d.processor = attr(el, "processor");
  d.endian = attr(el, "endian");
  // instructionEndian: where instructions' byte order isn't the data's; the data's otherwise.
  d.instruction_endian = attr(el, "instructionEndian");
  if (d.instruction_endian.empty()) d.instruction_endian = d.endian;
  d.variant = attr(el, "variant");
  d.version = attr(el, "version");
  d.deprecated = attr(el, "deprecated") == "true";
  d.ldefs_file = ldefs;
  const std::string size = attr(el, "size");
  std::from_chars(size.data(), size.data() + size.size(), d.size);
  if (const std::string sla = attr(el, "slafile"); !sla.empty()) d.sla_file = dir / sla;
  if (const std::string ps = attr(el, "processorspec"); !ps.empty()) d.processor_spec = dir / ps;
  if (const std::string idx = attr(el, "manualindexfile"); !idx.empty()) d.manual_index = (dir / idx).lexically_normal();

  for (const ghidra::Element* child : el.getChildren()) {
    if (child->getName() == "description") {
      d.description = child->getContent();
    } else if (child->getName() == "compiler") {
      d.compiler_specs.push_back({attr(*child, "id"), attr(*child, "name"),
                                  dir / attr(*child, "spec")});
    } else if (child->getName() == "truncate_space") {
      d.truncated_spaces[attr(*child, "space")] = std::atoi(attr(*child, "size").c_str());
    } else if (child->getName() == "external_name") {
      d.external_names[attr(*child, "tool")].push_back(attr(*child, "name"));
    }
  }
  return d;
}

/// Integer.parseInt: an optional sign, then decimal digits, all of the text.
std::optional<int> java_int(std::string_view text) {
  const bool plus = text.starts_with('+');
  if (plus) text.remove_prefix(1);
  if (text.empty() || (plus && text.starts_with('-'))) return std::nullopt;
  int v = 0;
  const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), v);
  if (error != std::errc{} || end != text.data() + text.size()) return std::nullopt;
  return v;
}

/// OldLanguage's header: <language version=...> and its <description><id>.
std::optional<OldLanguage> read_old_language(const fs::path& file) {
  ghidra::DocumentStorage store;
  const ghidra::Document* doc = detail::open_document(store, file.string());
  const ghidra::Element* root = doc->getRoot();
  if (root == nullptr || root->getName() != "language") return std::nullopt;
  OldLanguage old;
  old.file = file;
  const std::optional<int> version = java_int(attr(*root, "version"));
  if (!version) return std::nullopt;
  old.version = *version;
  for (const ghidra::Element* child : root->getChildren()) {
    if (child->getName() != "description") continue;
    for (const ghidra::Element* field : child->getChildren()) {
      if (field->getName() == "id") old.id = field->getContent();
    }
  }
  if (old.id.empty()) return std::nullopt;
  return old;
}

/// SimpleLanguageTranslator's <from_language version=>ID</from_language> and <to_language>.
std::optional<LanguageTranslation> read_translation(const fs::path& file) {
  ghidra::DocumentStorage store;
  const ghidra::Document* doc = detail::open_document(store, file.string());
  const ghidra::Element* root = doc->getRoot();
  if (root == nullptr || root->getName() != "language_translation") return std::nullopt;
  LanguageTranslation t;
  t.file = file;
  bool from = false, to = false;
  for (const ghidra::Element* child : root->getChildren()) {
    const std::optional<int> version = java_int(attr(*child, "version"));
    if (child->getName() == "from_language" && version) {
      t.from_id = child->getContent();
      t.from_version = *version;
      from = true;
    } else if (child->getName() == "to_language" && version) {
      t.to_id = child->getContent();
      t.to_version = *version;
      to = true;
    }
  }
  if (!from || !to || t.from_id.empty() || t.to_id.empty()) return std::nullopt;
  return t;
}

}  // namespace

LanguageVersion stored_language_version(std::string_view text) {
  // languageVersionStr.split("\\."), each part parsed in turn until one fails.
  LanguageVersion v;
  const std::size_t dot = text.find('.');
  const std::optional<int> major = java_int(text.substr(0, dot));
  if (!major) return v;
  v.major = *major;
  if (dot == std::string_view::npos) return v;
  std::string_view rest = text.substr(dot + 1);
  rest = rest.substr(0, rest.find('.'));
  if (const std::optional<int> minor = java_int(rest)) v.minor = *minor;
  return v;
}

std::optional<LanguageVersion> language_version(std::string_view text) {
  LanguageVersion v;
  const std::size_t dot = text.find('.');
  const std::optional<int> major = java_int(text.substr(0, dot));
  if (!major) return std::nullopt;
  v.major = *major;
  if (dot == std::string_view::npos) return v;
  std::string_view rest = text.substr(dot + 1);
  rest = rest.substr(0, rest.find('.'));
  const std::optional<int> minor = java_int(rest);
  if (!minor) return std::nullopt;
  v.minor = *minor;
  return v;
}

Result<LanguageRegistry> LanguageRegistry::scan(const fs::path& processors_dir) {
  std::error_code ec;
  if (!fs::is_directory(processors_dir, ec)) {
    return fail(Errc::NotFound, "processors directory " + processors_dir.string() + " not found");
  }
  detail::ensure_libsla_initialized();

  // Like Ghidra's SleighLanguageProvider, search data/languages recursively: deprecated
  // definitions live in subdirectories such as data/languages/old/.
  std::vector<fs::path> modules;
  for (const auto& module : fs::directory_iterator(processors_dir, ec)) modules.push_back(module.path());
  const std::vector<fs::path> ldefs_files = module_files(modules, ".ldefs");

  LanguageRegistry reg;
  for (const fs::path& file : ldefs_files) {
    try {
      ghidra::DocumentStorage store;
      const ghidra::Document* doc = detail::open_document(store, file.string());
      const ghidra::Element* root = doc->getRoot();
      if (root == nullptr || root->getName() != "language_definitions") {
        reg.problems_.push_back({file, "root element is not <language_definitions>"});
        continue;
      }
      for (const ghidra::Element* el : root->getChildren()) {
        if (el->getName() != "language") continue;
        LanguageDescription d = parse_language(*el, file);
        if (d.id.empty()) {
          reg.problems_.push_back({file, "<language> without an id"});
          continue;
        }
        d.load_order = reg.languages_.size();
        reg.languages_.push_back(std::move(d));
      }
    } catch (const ghidra::DecoderError& e) {
      reg.problems_.push_back({file, e.explain});
    } catch (const ghidra::LowlevelError& e) {
      reg.problems_.push_back({file, e.explain});
    }
  }
  std::ranges::sort(reg.languages_, {}, &LanguageDescription::id);

  // OldLanguageFactory and LanguageTranslatorFactory: every .lang and .trans file; a file that
  // doesn't parse is counted and left out, as theirs are.
  for (const fs::path& file : module_files(modules, ".lang")) {
    try {
      std::optional<OldLanguage> old = read_old_language(file);
      if (!old) {
        reg.problems_.push_back({file, "not an old language description"});
        continue;
      }
      // An old version the language has reached already is ignored.
      if (const LanguageDescription* now = reg.find(old->id)) {
        if (const auto version = language_version(now->version); version && version->major <= old->version) continue;
      }
      reg.old_.push_back(std::move(*old));
    } catch (const ghidra::DecoderError& e) {
      reg.problems_.push_back({file, e.explain});
    } catch (const ghidra::LowlevelError& e) {
      reg.problems_.push_back({file, e.explain});
    }
  }
  for (const fs::path& file : module_files(modules, ".trans")) {
    try {
      std::optional<LanguageTranslation> t = read_translation(file);
      if (!t) {
        reg.problems_.push_back({file, "not a language translation"});
        continue;
      }
      reg.translations_.push_back(std::move(*t));
    } catch (const ghidra::DecoderError& e) {
      reg.problems_.push_back({file, e.explain});
    } catch (const ghidra::LowlevelError& e) {
      reg.problems_.push_back({file, e.explain});
    }
  }
  return reg;
}

LanguageVersionCheck check_language_version(const LanguageRegistry& languages, std::string_view id, std::string_view stored_text,
                                            std::string_view release) {
  using Verdict = LanguageVersionCheck::Verdict;
  const std::string name(id);
  const std::string rel(release);
  const LanguageVersion stored = stored_language_version(stored_text);
  const auto text = [](LanguageVersion v) { return std::to_string(v.major) + "." + std::to_string(v.minor); };
  // translatorVersionMap: does this language have any translation between its own versions?
  // Ghidra fills the gaps between them with its default translator, and checks that as it runs.
  const auto versions_translate = [&](std::string_view language) {
    return std::ranges::any_of(languages.translations(), [&](const LanguageTranslation& t) { return t.from_id == language && t.to_id == language; });
  };
  const LanguageDescription* now = languages.find(id);
  if (now == nullptr) {
    // checkForLanguageChange: a translation from this language, at or after the stored version, to
    // one that's installed (LanguageTranslatorFactory.getLanguageTranslator(LanguageID, int)).
    for (const LanguageTranslation& t : languages.translations()) {
      if (t.from_id != id || t.to_id == t.from_id || t.from_version < stored.major) continue;
      const LanguageDescription* to = languages.find(t.to_id);
      if (to == nullptr) continue;
      if (t.from_version != stored.major && !versions_translate(t.from_id)) continue;
      const auto to_version = language_version(to->version);
      if (to_version && t.to_version != to_version->major && !versions_translate(t.to_id)) continue;
      return {Verdict::Upgrade, "its language " + name + " is " + t.to_id + " in " + rel + ", which changes it as it upgrades the program", t.to_id};
    }
    return {Verdict::Refused, "its language " + name + " isn't in " + rel, {}};
  }
  const std::optional<LanguageVersion> installed = language_version(now->version);
  if (!installed) return {Verdict::Refused, rel + "'s " + name + " has no version Geryon can read (\"" + now->version + "\")", {}};
  const std::string saved = "it was saved with version " + text(stored) + " of " + name;
  if (installed->major > stored.major) {
    // LanguageVersionException.check: the old language's description, then a translator from it.
    const bool described = std::ranges::any_of(languages.old_languages(), [&](const OldLanguage& o) { return o.id == id && o.version == stored.major; });
    if (!described) return {Verdict::Refused, saved + ", and " + rel + " has no description of that version to translate it from", {}};
    if (!versions_translate(id)) return {Verdict::Refused, saved + ", and " + rel + " has no translation from it to " + text(*installed), {}};
    return {Verdict::Upgrade, saved + ", and " + rel + " has " + text(*installed) + ": Ghidra translates it as it upgrades it", {}};
  }
  if (installed->major == stored.major && stored.minor < 0) return {};
  if (installed->major == stored.major && installed->minor > stored.minor) {
    return {Verdict::Upgrade, saved + ", and " + rel + " has " + text(*installed) + ": Ghidra disassembles it again as it upgrades it", {}};
  }
  if (*installed != stored) return {Verdict::Refused, saved + ", newer than " + rel + "'s " + text(*installed), {}};
  return {};
}

std::vector<const LanguageDescription*> LanguageRegistry::in_load_order() const {
  std::vector<const LanguageDescription*> out;
  out.reserve(languages_.size());
  for (const LanguageDescription& d : languages_) out.push_back(&d);
  std::ranges::sort(out, {}, &LanguageDescription::load_order);
  return out;
}

const LanguageDescription* LanguageRegistry::find(std::string_view id) const {
  auto it = std::ranges::lower_bound(languages_, id, {}, &LanguageDescription::id);
  return (it != languages_.end() && it->id == id) ? &*it : nullptr;
}

Result<std::vector<Opinion>> read_opinions(const fs::path& ghidra_dir) {
  // Application.findFilesByExtensionInApplication(".opinion"): every module's files.
  std::error_code ec;
  std::vector<fs::path> modules;
  for (const auto& group : fs::directory_iterator(ghidra_dir, ec)) {
    if (!group.is_directory(ec)) continue;
    for (const auto& module : fs::directory_iterator(group.path(), ec)) modules.push_back(module.path());
  }
  const std::vector<fs::path> files = module_files(std::move(modules), ".opinion");
  detail::ensure_libsla_initialized();
  std::vector<Opinion> out;
  for (const fs::path& file : files) {
    try {
      ghidra::DocumentStorage store;
      const ghidra::Element* root = detail::open_document(store, file.string())->getRoot();
      if (root == nullptr || root->getName() != "opinions") continue;
      // Each constraint adds an opinion; unset attributes come from the enclosing ones.
      const auto walk = [&](auto&& self, const ghidra::Element& el, const Opinion& outer) -> void {
        Opinion o = outer;
        const auto set = [&](std::optional<std::string>& field, std::string_view name) {
          for (int i = 0; i < el.getNumAttributes(); ++i) {
            if (el.getAttributeName(i) == name) field = el.getAttributeValue(i);
          }
        };
        set(o.loader, "loader");
        set(o.primary, "primary");
        set(o.secondary, "secondary");
        set(o.processor, "processor");
        set(o.endian, "endian");
        set(o.variant, "variant");
        set(o.compiler_spec, "compilerSpecID");
        std::optional<std::string> size;
        set(size, "size");
        if (size) o.size = std::atoi(size->c_str());
        out.push_back(o);
        for (const ghidra::Element* c : el.getChildren()) {
          if (c->getName() == "constraint") self(self, *c, o);
        }
      };
      for (const ghidra::Element* c : root->getChildren()) {
        if (c->getName() == "constraint") walk(walk, *c, Opinion{});
      }
    } catch (const ghidra::DecoderError& e) {
      return fail(Errc::Parse, file.string() + ": " + e.explain);
    } catch (const ghidra::LowlevelError& e) {
      return fail(Errc::Parse, file.string() + ": " + e.explain);
    }
  }
  return out;
}

namespace {

/// String.hashCode, over the ASCII ids and keys are written in.
std::uint32_t java_hash(std::string_view s) {
  std::uint32_t h = 0;
  for (const char c : s) h = 31U * h + static_cast<unsigned char>(c);
  return h;
}

/// A HashMap key's hash: a null key's is 0.
std::uint32_t key_hash(const OpinionService::Key& key) { return key ? java_hash(*key) : 0; }

/// QueryResult.hashCode: its LanguageCompilerSpecPair's, from the compiler spec's and language's IDs.
std::uint32_t result_hash(const OpinionResult& r) {
  const std::uint32_t pair = 31U * (31U + (31U + java_hash(r.compiler_spec))) + (31U + java_hash(r.language));
  return 31U + pair;
}

/// The order a HashMap or HashSet of these iterates in: by bucket of the table it grew to, then
/// as they came. Its bins never grow big enough to be trees.
template <typename T, typename Hash>
std::vector<const T*> java_order(const std::vector<T>& items, Hash hash) {
  std::size_t capacity = 16;
  while (items.size() > capacity * 3 / 4) capacity *= 2;
  std::vector<const T*> out;
  out.reserve(items.size());
  for (const T& item : items) out.push_back(&item);
  std::ranges::stable_sort(out, {}, [&](const T* item) {
    const std::uint32_t h = hash(*item);
    return (h ^ (h >> 16)) & (capacity - 1);
  });
  return out;
}

template <typename V>
const V* lookup(const OpinionService::Keyed<V>& map, const OpinionService::Key& key) {
  const auto it = std::ranges::find(map, key, &std::pair<OpinionService::Key, V>::first);
  return it == map.end() ? nullptr : &it->second;
}

/// HashMap.get, or a new entry put for the key.
template <typename V>
V& entry(OpinionService::Keyed<V>& map, const OpinionService::Key& key) {
  const auto it = std::ranges::find(map, key, &std::pair<OpinionService::Key, V>::first);
  return it != map.end() ? it->second : map.emplace_back(key, V{}).second;
}

bool same_pair(const OpinionResult& a, const OpinionResult& b) { return a.language == b.language && a.compiler_spec == b.compiler_spec; }

}  // namespace

OpinionService OpinionService::build(const std::vector<Opinion>& opinions, const LanguageRegistry& languages) {
  OpinionService s;
  const auto lower = [](std::string v) {
    std::ranges::transform(v, v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return v;
  };
  const std::vector<const LanguageDescription*> loaded = languages.in_load_order();
  for (const Opinion& o : opinions) {
    // QueryOpinionService.addQuery: every compiler spec of the non-deprecated languages the
    // opinion's processor, endian, size and variant select.
    Results& results = entry(entry(s.db_[o.loader], o.primary), o.secondary);
    std::optional<std::string> endian;
    if (o.endian) {
      const std::string e = lower(*o.endian);
      endian = e == "le" ? "little" : e == "be" ? "big" : e;
    }
    for (const LanguageDescription* d : loaded) {
      if (d->deprecated) continue;
      if (o.processor && *o.processor != d->processor) continue;
      if (endian && *endian != d->endian) continue;
      if (o.size && *o.size != d->size) continue;
      if (o.variant && *o.variant != d->variant) continue;
      for (const CompilerSpecRef& cs : d->compiler_specs) {
        // QueryResult equals by its pair only: the first opinion to name a pair decides
        // whether it is preferred.
        const OpinionResult r{d->id, cs.id, o.compiler_spec && *o.compiler_spec == cs.id};
        if (std::ranges::none_of(results, [&](const OpinionResult& k) { return same_pair(k, r); })) results.push_back(r);
      }
    }
  }
  return s;
}

namespace {

/// QueryOpinionService.secondaryAttributeMatches: a hex value, or a binary pattern with '.'
/// wildcards, against a decimal secondary key.
bool secondary_matches(std::string_view key, const std::string& constraint) {
  int value = 0;
  auto [p, ec] = std::from_chars(key.data(), key.data() + key.size(), value);
  if (ec != std::errc() || p != key.data() + key.size()) return false;
  std::string c;
  for (char ch : constraint) {
    if (ch != '_' && std::isspace(static_cast<unsigned char>(ch)) == 0) c += static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  if (c.starts_with("0x")) {
    std::uint32_t hex = 0;
    auto [q, e2] = std::from_chars(c.data() + 2, c.data() + c.size(), hex, 16);
    return e2 == std::errc() && q == c.data() + c.size() && static_cast<std::uint32_t>(value) == hex;
  }
  if (c.starts_with("0b")) {
    std::string bits;
    for (int i = 31; i >= 0; --i) bits += ((static_cast<std::uint32_t>(value) >> i) & 1u) != 0 ? '1' : '0';
    std::string pattern = c.substr(2);
    if (pattern.size() < 32) pattern.insert(0, 32 - pattern.size(), '0');
    for (std::size_t i = 0; i < 32; ++i) {
      if (pattern[i] != '.' && pattern[i] != bits[i]) return false;
    }
    return true;
  }
  return false;
}

}  // namespace

std::vector<OpinionResult> OpinionService::query(std::string_view loader, std::string_view primary,
                                                 std::string_view secondary) const {
  std::vector<OpinionResult> out;
  auto by_loader = db_.find(std::string(loader));
  if (by_loader == db_.end()) return out;
  const Keyed<Keyed<Results>>& primaries = by_loader->second;
  const auto by_key = [](const auto& e) { return key_hash(e.first); };
  const Keyed<Results>* by_primary = lookup(primaries, std::string(primary));
  if (by_primary == nullptr) {
    // getPrimaryLoaders: a primary key may list several values separated by commas; the first
    // key the map gives that lists it.
    for (const auto* e : java_order(primaries, by_key)) {
      if (!e->first) continue;
      std::string cleaned;
      for (char ch : *e->first) {
        if (std::isspace(static_cast<unsigned char>(ch)) == 0) cleaned += ch;
      }
      std::string_view rest = cleaned;
      while (!rest.empty() && by_primary == nullptr) {
        const std::size_t comma = rest.find(',');
        if (rest.substr(0, comma) == primary) by_primary = &e->second;
        rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
      }
      if (by_primary != nullptr) break;
    }
  }
  if (by_primary == nullptr) return out;
  Results found;
  if (const Results* exact = lookup(*by_primary, std::string(secondary))) {
    found = *exact;
  } else {
    // getQueryResultWithSecondaryMasking: a new HashSet of every matching key's results, in
    // the order the map and its sets give them.
    for (const auto* e : java_order(*by_primary, by_key)) {
      if (!e->first || !secondary_matches(secondary, *e->first)) continue;
      for (const OpinionResult* r : java_order(e->second, result_hash)) {
        if (std::ranges::none_of(found, [&](const OpinionResult& k) { return same_pair(k, *r); })) found.push_back(*r);
      }
    }
    if (found.empty()) {
      if (const Results* none = lookup(*by_primary, std::nullopt)) found = *none;
    }
  }
  for (const OpinionResult* r : java_order(found, result_hash)) out.push_back(*r);
  return out;
}

namespace {

void read_manual_index(const std::filesystem::path& index, std::map<std::string, ManualPage>& out, std::optional<ManualPage>& first, int depth) {
  std::ifstream in(index);
  if (!in || depth > 8) return;
  const std::filesystem::path dir = index.parent_path();
  static const std::regex comment(R"(^\s*#)"), include(R"(^\s*<(.*))"), with_description(R"(^\s*@(.*)\[(.*)\])"), file_switch(R"(^\s*@(.*))"),
      instruction(R"(\s*([^,]+)\s*,\s*(.+))");
  const auto trim = [](std::string s) {
    s.erase(0, s.find_first_not_of(" \t\r"));
    s.erase(s.find_last_not_of(" \t\r") + 1);
    return s;
  };
  std::optional<ManualPage> current;
  std::string line;
  std::smatch m;
  while (std::getline(in, line)) {
    if (std::regex_search(line, comment)) continue;
    if (std::regex_search(line, m, include)) {
      read_manual_index(dir / trim(m[1]), out, first, depth + 1);
    } else if (std::regex_search(line, m, with_description)) {
      current = ManualPage{dir / trim(m[1]), trim(m[2]), {}};
      if (!first) first = current;
    } else if (std::regex_search(line, m, file_switch)) {
      current = ManualPage{dir / trim(m[1]), "(no information available)", {}};
      if (!first) first = current;
    } else if (std::regex_search(line, m, instruction) && current) {
      std::string mnemonic = trim(m[1]);
      std::ranges::transform(mnemonic, mnemonic.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
      ManualPage page = *current;
      page.page = trim(m[2]);
      out[mnemonic] = std::move(page);
    }
  }
}

}  // namespace

std::optional<ManualPage> manual_page(const std::filesystem::path& index, std::string_view mnemonic) {
  std::map<std::string, ManualPage> entries;
  std::optional<ManualPage> first;
  read_manual_index(index, entries, first, 0);
  if (!first) return std::nullopt;
  std::string wanted(mnemonic);
  std::ranges::transform(wanted, wanted.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  // The longest key the mnemonic starts with, among those of its first letter.
  const ManualPage* best = nullptr;
  std::size_t longest = 0;
  if (!wanted.empty()) {
    for (auto it = entries.lower_bound(wanted.substr(0, 1)); it != entries.end() && it->first[0] == wanted[0]; ++it) {
      if (wanted.starts_with(it->first) && (best == nullptr || it->first.size() > longest)) {
        best = &it->second;
        longest = it->first.size();
      }
    }
  }
  if (best != nullptr) return *best;
  ManualPage start = *first;
  start.page.clear();
  return start;
}

}  // namespace geryon::lang
