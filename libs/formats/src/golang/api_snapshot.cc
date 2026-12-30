#include "geryon/formats/golang/api_snapshot.hh"

#include <algorithm>
#include <cmath>
#include <optional>
#include <set>

#include <nlohmann/json.hpp>

#include "geryon/base/file.hh"

namespace geryon::formats::golang {

namespace {

using Json = nlohmann::json;

/// A JSON value Gson can't bind to the field's type: its JsonSyntaxException.
struct BadJson {
  std::string message;
};

std::optional<std::string> optional_string(const Json& obj, const char* key) {
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return std::nullopt;
  if (!it->is_string()) throw BadJson{std::string("Expected a string for ") + key};
  return it->get<std::string>();
}

int int_field(const Json& obj, const char* key) {
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return 0;
  if (!it->is_number_integer() && !it->is_number_unsigned()) throw BadJson{std::string("Expected an int for ") + key};
  return static_cast<int>(it->get<std::int64_t>());
}

std::vector<NameTypePair> pairs(const Json& obj, const char* key) {
  std::vector<NameTypePair> out;
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return out;  // fixupAfterDeserialization: List.of()
  if (!it->is_array()) throw BadJson{std::string("Expected an array for ") + key};
  for (const Json& p : *it) {
    if (!p.is_object()) throw BadJson{"Expected a name and type"};
    out.push_back({optional_string(p, "Name"), optional_string(p, "DataType")});
  }
  return out;
}

std::vector<std::string> strings(const Json& obj, const char* key) {
  std::vector<std::string> out;
  const auto it = obj.find(key);
  if (it == obj.end() || it->is_null()) return out;
  if (!it->is_array()) throw BadJson{std::string("Expected an array for ") + key};
  for (const Json& s : *it) {
    if (!s.is_string()) throw BadJson{std::string("Expected a string in ") + key};
    out.push_back(s.get<std::string>());
  }
  return out;
}

/// GoTypeDefDeserializer: by "Kind"; none for a kind it doesn't know.
std::optional<TypeDef> type_def(const Json& obj) {
  if (!obj.is_object()) throw BadJson{"Expected a type definition"};
  const auto kind = obj.find("Kind");
  if (kind == obj.end() || !kind->is_string()) throw BadJson{"Missing Kind"};
  const std::string k = kind->get<std::string>();
  TypeDef t;
  if (k == "struct") {
    t.kind = TypeDef::Kind::Struct;
    t.fields = pairs(obj, "Fields");
    t.type_params = strings(obj, "TypeParams");
  } else if (k == "iface") {
    t.kind = TypeDef::Kind::Interface;
  } else if (k == "basic") {
    t.kind = TypeDef::Kind::Basic;
    t.data_type = optional_string(obj, "DataType");
  } else if (k == "alias") {
    t.kind = TypeDef::Kind::Alias;
    t.target = optional_string(obj, "Target");
  } else if (k == "funcdef") {
    t.kind = TypeDef::Kind::FuncType;
    t.params = pairs(obj, "Params");
    t.results = pairs(obj, "Results");
    t.type_params = strings(obj, "TypeParams");
    t.flags = int_field(obj, "Flags");
  } else {
    return std::nullopt;
  }
  return t;
}

ApiArch arch(const Json& obj) {
  if (!obj.is_object()) throw BadJson{"Expected an arch"};
  ApiArch a;
  if (const auto funcs = obj.find("Funcs"); funcs != obj.end() && funcs->is_object()) {
    for (const auto& [name, f] : funcs->items()) {
      if (!f.is_object()) throw BadJson{"Expected a function definition"};
      FuncDef d;
      d.params = pairs(f, "Params");
      d.results = pairs(f, "Results");
      d.type_params = strings(f, "TypeParams");
      d.flags = int_field(f, "Flags");
      a.funcs.insert_or_assign(name, std::move(d));
    }
  }
  if (const auto types = obj.find("Types"); types != obj.end() && types->is_object()) {
    for (const auto& [name, t] : types->items()) {
      if (auto d = type_def(t)) a.types.insert_or_assign(name, std::move(*d));
    }
  }
  return a;
}

const std::set<std::string_view>& unix_like() {
  static const std::set<std::string_view> kUnix = {"aix", "android", "darwin", "dragonfly", "freebsd", "hurd",
                                                   "illumos", "ios", "linux", "netbsd", "openbsd", "solaris"};
  return kUnix;
}

/// JsonPatch's line ops.
struct PatchLine {
  bool add = false;
  Json value;
};
struct PatchSection {
  Json path;
  std::vector<PatchLine> lines;
};

/// FileUtilities.getLines: lines split on "\n", "\r\n" or "\r".
std::vector<std::string> lines_of(std::string_view text) {
  std::vector<std::string> out;
  std::string line;
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '\n' || c == '\r') {
      out.push_back(std::move(line));
      line.clear();
      if (c == '\r' && i + 1 < text.size() && text[i + 1] == '\n') ++i;
    } else {
      line += c;
    }
  }
  if (!line.empty()) out.push_back(std::move(line));
  return out;
}

Result<std::vector<PatchSection>> read_patch(std::string_view diff) {
  const std::vector<std::string> lines = lines_of(diff);
  std::vector<PatchSection> sections;
  std::size_t i = 0;
  while (i < lines.size()) {
    const std::string& head = lines[i++];
    if (!head.starts_with("@ ")) return fail(Errc::Parse, "bad start of patch section: " + head);
    PatchSection section;
    try {
      section.path = Json::parse(head.substr(2));
    } catch (const Json::exception& e) {
      return fail(Errc::Parse, e.what());
    }
    if (!section.path.is_array()) return fail(Errc::Parse, "Not a JSON Array: " + head.substr(2));
    while (i < lines.size()) {
      const std::string& line = lines[i];
      if (line.size() < 3) {  // probably a context line
        ++i;
        continue;
      }
      if (line[0] == '@') break;
      ++i;
      if (line[0] == '+') {
        try {
          section.lines.push_back({true, Json::parse(line.substr(2))});
        } catch (const Json::exception& e) {
          return fail(Errc::Parse, e.what());
        }
      } else if (line[0] == '-') {
        section.lines.push_back({false, Json()});
      }
    }
    sections.push_back(std::move(section));
  }
  return sections;
}

/// A path's index as Gson's getAsInt gives it: a long's low 32 bits. (Past a long, Java takes the
/// low 32 bits of the number as written, which the parsed double no longer has: refused here.)
std::optional<std::int32_t> java_int(const Json& n) {
  if (n.is_number_integer()) return static_cast<std::int32_t>(n.get<std::int64_t>());
  if (n.is_number_unsigned()) return static_cast<std::int32_t>(n.get<std::uint64_t>());
  const double d = n.get<double>();
  if (!std::isfinite(d) || d >= 0x1p63 || d < -0x1p63) return std::nullopt;
  return static_cast<std::int32_t>(static_cast<std::int64_t>(d));
}

/// JsonPatchApplier.applySection, over a root holding the document as "rootElement".
Result<void> apply_section(Json& root, const PatchSection& section) {
  const Json& path = section.path;
  // findParent.
  Json* parent = &root;
  Json target = "rootElement";
  if (!path.empty()) {
    Json* current = &root["rootElement"];
    for (std::size_t i = 0; i + 1 < path.size(); ++i) {
      const Json& step = path[i];
      Json* next = nullptr;
      if (step.is_string()) {
        if (!current->is_object()) return fail(Errc::Parse, "invalid json diff data");
        const auto it = current->find(step.get<std::string>());
        if (it != current->end() && !it->is_null()) next = &*it;
      } else if (step.is_number()) {
        if (!current->is_array()) return fail(Errc::Parse, "invalid json diff data");
        const std::optional<std::int32_t> index = java_int(step);
        if (!index) return fail(Errc::Parse, "invalid json diff data");
        if (*index < 0 || static_cast<std::size_t>(*index) >= current->size()) return fail(Errc::Parse, "IndexOutOfBoundsException: " + std::to_string(*index));
        next = &(*current)[static_cast<std::size_t>(*index)];
      }
      if (next == nullptr) return fail(Errc::Parse, "Could not find next element in path: " + path.dump() + ", " + std::to_string(i));
      current = next;
    }
    parent = current;
    target = path.back();
  }
  const auto& lines = section.lines;
  if (target.is_string() && parent->is_object()) {
    if (lines.empty()) return fail(Errc::Parse, "IndexOutOfBoundsException: Index 0 out of bounds for length 0");
    const std::string name = target.get<std::string>();
    std::size_t i = 0;
    if (!lines[i].add) {
      parent->erase(name);
      ++i;
    }
    if (i < lines.size() && lines[i].add) (*parent)[name] = lines[i].value;
    return {};
  }
  if (target.is_number() && parent->is_array()) {
    const std::optional<std::int32_t> given = java_int(target);
    if (!given || *given < 0) return fail(Errc::Parse, "IndexOutOfBoundsException: " + std::to_string(given.value_or(0)));
    auto index = static_cast<std::size_t>(*given);
    std::size_t i = 0;
    for (; i < lines.size() && !lines[i].add; ++i) {
      if (index >= parent->size()) return fail(Errc::Parse, "IndexOutOfBoundsException: " + std::to_string(index));
      parent->erase(index);
    }
    for (; i < lines.size() && lines[i].add; ++i) {
      if (index > parent->size()) return fail(Errc::Parse, "IndexOutOfBoundsException: " + std::to_string(index));
      parent->insert(parent->begin() + static_cast<std::ptrdiff_t>(index), lines[i].value);
      ++index;
    }
    return {};
  }
  return fail(Errc::Parse, "unsupported section");
}

}  // namespace

std::string NameTypePair::pair_string() const {
  std::string s = name.value_or("");
  if (data_type && !data_type->empty()) {
    if (!s.empty()) s += " ";
    s += *data_type;
  }
  return s;
}

std::string pair_list_string(const std::vector<NameTypePair>& list) {
  std::string out;
  for (std::size_t i = 0; i < list.size(); ++i) {
    if (i != 0) out += ", ";
    out += list[i].pair_string();
  }
  return out;
}

std::string FuncDef::definition_string(const SymbolName& symbol) const {
  std::string results_text;
  if (results.size() == 1 && (!results[0].name || results[0].name->empty())) {
    results_text = " " + results[0].data_type.value_or("null");
  } else if (!results.empty()) {
    results_text = " (" + pair_list_string(results) + ")";
  }
  std::vector<NameTypePair> shown = params;
  if (symbol.has_receiver() && !params.empty()) shown.erase(shown.begin());
  return "func " + symbol.str() + "(" + pair_list_string(shown) + ")" + results_text;
}

const FuncDef* ApiSnapshot::funcdef(const std::string& name) const {
  for (const auto& [unused, a] : arches_) {
    if (const auto it = a.funcs.find(name); it != a.funcs.end()) return &it->second;
  }
  return nullptr;
}

const TypeDef* ApiSnapshot::type_def(const std::string& name) const {
  for (const auto& [unused, a] : arches_) {
    if (const auto it = a.types.find(name); it != a.types.end()) return &it->second;
  }
  return nullptr;
}

std::vector<std::string> arch_search_order(std::string_view goarch, std::string_view goos) {
  return {std::string(goos) + "-" + std::string(goarch), std::string(goos), unix_like().contains(goos) ? "unix" : "", std::string(goarch), "all"};
}

Result<ApiSnapshot> read_api_snapshot(std::string_view json, const std::vector<std::string>& arch_names, GoVer ver) {
  const std::set<std::string> keep(arch_names.begin(), arch_names.end());
  std::map<std::string, ApiArch> arches;
  try {
    // Only the arches asked for are kept: the others' values are skipped as they're read.
    const Json doc = Json::parse(json, [&](int depth, Json::parse_event_t event, Json& parsed) {
      if (depth == 1 && event == Json::parse_event_t::key) return keep.contains(parsed.get<std::string>());
      return true;
    });
    if (!doc.is_object()) return fail(Errc::Parse, "Expected BEGIN_OBJECT");
    for (const auto& [name, value] : doc.items()) arches.insert_or_assign(name, arch(value));
  } catch (const Json::exception& e) {
    return fail(Errc::Parse, e.what());
  } catch (const BadJson& e) {
    return fail(Errc::Parse, e.message);
  }
  std::vector<std::pair<std::string, ApiArch>> ordered;
  for (const std::string& name : arch_names) {
    if (name.empty()) continue;
    if (const auto it = arches.find(name); it != arches.end() && std::ranges::none_of(ordered, [&](const auto& p) { return p.first == name; })) {
      ordered.emplace_back(name, std::move(it->second));
    }
  }
  return ApiSnapshot(ver, std::move(ordered));
}

Result<std::string> apply_json_patch(std::string_view json, std::string_view diff) {
  auto sections = read_patch(diff);
  if (!sections) return std::unexpected(sections.error());
  Json root = Json::object();
  try {
    root["rootElement"] = Json::parse(json);
  } catch (const Json::exception& e) {
    return fail(Errc::Parse, e.what());
  }
  for (const PatchSection& section : *sections) {
    if (auto r = apply_section(root, section); !r) return std::unexpected(r.error());
  }
  return root["rootElement"].dump();
}

Result<ApiSnapshot> load_api_snapshot(const std::filesystem::path& dir, const GoVer& ver, std::string_view goarch, std::string_view goos,
                                      const SnapshotLog& log) {
  const auto file_of = [&](const GoVer& v, std::string_view subdir, std::string_view suffix) -> std::optional<std::filesystem::path> {
    // getApiSnapshotFile: Application.getModuleDataFile, a file that's there.
    const std::filesystem::path f = dir / subdir / ("go" + v.str() + ".json" + std::string(suffix));
    std::error_code ec;
    return std::filesystem::is_regular_file(f, ec) ? std::optional(f) : std::nullopt;
  };
  const GoVer base = ver.with_patch(0);
  const auto base_file = file_of(base, "", "");
  if (!base_file) return ApiSnapshot();
  // getPatchVerDiffFile: the closest patch diff at or below the version's patch.
  GoVer patch = ver;
  std::optional<std::filesystem::path> diff_file;
  while (patch.patch > 0 && !(diff_file = file_of(patch, "patchverdiffs", ".diff"))) patch = patch.prev_patch();
  if (log) {
    if (patch.patch != ver.patch) {
      log(true, "Falling back from " + ver.str() + " to " + patch.str() + " for Go API snapshot");
    } else {
      log(false, "Using Go API snapshot for " + ver.str());
    }
  }
  auto text = read_text_file(*base_file);
  if (!text) return std::unexpected(text.error());
  std::string json = std::move(*text);
  if (diff_file) {
    auto diff = read_text_file(*diff_file);
    if (!diff) return std::unexpected(diff.error());
    auto patched = apply_json_patch(json, *diff);
    if (!patched) return std::unexpected(patched.error());
    json = std::move(*patched);
  }
  return read_api_snapshot(json, arch_search_order(goarch, goos), ver);
}

}  // namespace geryon::formats::golang
