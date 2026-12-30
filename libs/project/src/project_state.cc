#include "geryon/project/project_state.hh"

#include <expat.h>

#include <cstring>
#include <fstream>
#include <memory>
#include <sstream>
#include <system_error>

namespace geryon::project {

namespace {

namespace fs = std::filesystem;

/// An entry of the SaveState, where its element lies in the text.
struct Entry {
  std::string name;
  SavedValue value;
  std::size_t start = 0, end = 0;
};

/// What a walk of <PROJECT><PROJECT_DATA_XML_NAME NAME=key><SAVE_STATE> finds: the last SaveState
/// of the key (each replaces the one before, as DefaultProject.restore reads them), its entries,
/// and where it, its data element and the root's end tag lie.
struct Walk {
  std::string key;
  XML_Parser parser = nullptr;
  struct Open {
    std::string tag;
    std::size_t start = 0, start_end = 0;
  };
  std::vector<Open> stack;
  int data_depth = 0, state_depth = 0, array_depth = 0;
  bool found = false;
  std::vector<Entry> entries;
  std::optional<std::pair<std::size_t, std::size_t>> state, data;
  std::size_t data_end_tag = 0;  ///< where the data element's end tag starts
  std::optional<std::size_t> root_end_tag;
  Entry* array = nullptr;
};

const char* attribute(const XML_Char** atts, const char* wanted) {
  for (int i = 0; atts[i] != nullptr; i += 2) {
    if (std::strcmp(atts[i], wanted) == 0) return atts[i + 1];
  }
  return nullptr;
}

void on_start(void* data, const XML_Char* element, const XML_Char** atts) {
  auto& w = *static_cast<Walk*>(data);
  const auto at = static_cast<std::size_t>(XML_GetCurrentByteIndex(w.parser));
  w.stack.push_back({element, at, at + static_cast<std::size_t>(XML_GetCurrentByteCount(w.parser))});
  const int depth = static_cast<int>(w.stack.size());
  const std::string_view tag = element;
  if (depth == 2 && tag == "PROJECT_DATA_XML_NAME") {
    const char* n = attribute(atts, "NAME");
    if (n != nullptr && w.key == n) w.data_depth = depth;
  } else if (w.data_depth != 0 && depth == w.data_depth + 1 && tag == "SAVE_STATE") {
    w.state_depth = depth;
    w.found = true;
    w.entries.clear();
  } else if (w.state_depth != 0 && depth == w.state_depth + 1) {
    Entry e;
    const char* n = attribute(atts, "NAME");
    const char* type = attribute(atts, "TYPE");
    e.name = n != nullptr ? n : "";
    e.value.type = type != nullptr ? type : "";
    e.start = at;
    if (tag == "STATE") {
      if (const char* v = attribute(atts, "VALUE")) e.value.value = v;
    } else if (tag == "ARRAY") {
      e.value.values.emplace();
    }
    w.entries.push_back(std::move(e));
    if (tag == "ARRAY") {
      w.array_depth = depth;
      w.array = &w.entries.back();
    }
  } else if (w.array_depth != 0 && depth == w.array_depth + 1 && tag == "A") {
    if (const char* v = attribute(atts, "VALUE")) w.array->value.values->emplace_back(v);
  }
}

void on_end(void* data, const XML_Char*) {
  auto& w = *static_cast<Walk*>(data);
  const auto at = static_cast<std::size_t>(XML_GetCurrentByteIndex(w.parser));
  const auto count = static_cast<std::size_t>(XML_GetCurrentByteCount(w.parser));
  const Walk::Open open = w.stack.back();
  // An empty-element tag's end has no bytes of its own: it ends where its start tag does.
  const std::size_t end = count == 0 ? open.start_end : at + count;
  const int depth = static_cast<int>(w.stack.size());
  if (depth == 1) w.root_end_tag = count == 0 ? std::nullopt : std::optional<std::size_t>(at);
  if (w.state_depth != 0 && depth == w.state_depth + 1 && !w.entries.empty()) w.entries.back().end = end;
  if (depth == w.array_depth) {
    w.array_depth = 0;
    w.array = nullptr;
  }
  if (depth == w.state_depth) {
    w.state_depth = 0;
    w.state = std::pair{open.start, end};
  }
  if (depth == w.data_depth) {
    w.data_depth = 0;
    w.data = std::pair{open.start, end};
    w.data_end_tag = count == 0 ? end : at;
  }
  w.stack.pop_back();
}

Result<std::string> slurp(const fs::path& file) {
  std::ifstream in(file, std::ios::binary);
  if (!in) return fail(Errc::Io, "can't read " + file.string());
  std::ostringstream text;
  text << in.rdbuf();
  return text.str();
}

Result<Walk> walk(const std::string& xml, std::string_view key, const fs::path& file) {
  std::unique_ptr<std::remove_pointer_t<XML_Parser>, decltype(&XML_ParserFree)> parser(XML_ParserCreate("UTF-8"), &XML_ParserFree);
  if (!parser) return fail(Errc::Internal, "XML parser allocation failed");
  Walk w;
  w.key = std::string(key);
  w.parser = parser.get();
  XML_SetUserData(parser.get(), &w);
  XML_SetElementHandler(parser.get(), on_start, on_end);
  // External entities are never fetched; expat's amplification limits stay at their defaults.
  if (XML_Parse(parser.get(), xml.data(), static_cast<int>(xml.size()), 1) == XML_STATUS_ERROR) {
    return fail(Errc::Parse, file.string() + ": XML error: " + XML_ErrorString(XML_GetErrorCode(parser.get())));
  }
  w.parser = nullptr;
  w.array = nullptr;
  return w;
}

/// The projectState Ghidra keeps, or Geryon's copy beside the project.
fs::path ghidra_state(const Locator& project) { return project.rep() / "projectState"; }
fs::path sidecar_state(const Locator& project) { return project.sidecar() / "projectState"; }

/// JDOM's attribute escaping.
std::string escape(std::string_view s) {
  std::string out;
  for (const char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\t': out += "&#x9;"; break;
      case '\n': out += "&#xA;"; break;
      case '\r': out += "&#xD;"; break;
      default: out.push_back(c);
    }
  }
  return out;
}

/// An entry as GProperties.createElement writes it, at an indent.
std::string element(const std::string& name, const SavedValue& v, const std::string& indent) {
  if (!v.values) {
    return indent + "<STATE NAME=\"" + escape(name) + "\" TYPE=\"" + escape(v.type) + "\" VALUE=\"" + escape(v.value.value_or("")) + "\" />\n";
  }
  if (v.values->empty()) return indent + "<ARRAY NAME=\"" + escape(name) + "\" TYPE=\"" + escape(v.type) + "\" />\n";
  std::string out = indent + "<ARRAY NAME=\"" + escape(name) + "\" TYPE=\"" + escape(v.type) + "\">\n";
  for (const std::string& a : *v.values) out += indent + "    <A VALUE=\"" + escape(a) + "\" />\n";
  return out + indent + "</ARRAY>\n";
}

/// The SaveState with `entries` put in: the others as they were, in their order, new ones after.
std::string merged_state(const std::string& xml, const std::vector<Entry>& existing, const std::map<std::string, SavedValue>& entries) {
  std::string out = "<SAVE_STATE>\n";
  std::map<std::string, SavedValue> left = entries;
  for (const Entry& e : existing) {
    if (const auto it = left.find(e.name); it != left.end()) {
      out += element(e.name, it->second, "            ");
      left.erase(it);
    } else {
      out += "            " + xml.substr(e.start, e.end - e.start) + "\n";
    }
  }
  for (const auto& [name, v] : left) out += element(name, v, "            ");
  return out + "        </SAVE_STATE>";
}

Result<void> write_atomically(const fs::path& file, const std::string& text) {
  std::error_code ec;
  fs::create_directories(file.parent_path(), ec);
  const fs::path temp = file.parent_path() / (file.filename().string() + ".geryon-tmp");
  {
    std::ofstream out(temp, std::ios::binary | std::ios::trunc);
    if (!out) return fail(Errc::Io, "can't write " + temp.string());
    out << text;
    if (!out) return fail(Errc::Io, "can't write " + temp.string());
  }
  fs::rename(temp, file, ec);
  if (ec) return fail(Errc::Io, "can't replace " + file.string() + ": " + ec.message());
  return {};
}

/// The text with the key's SaveState holding `entries`.
Result<std::string> updated(const std::string& xml, std::string_view key, const std::map<std::string, SavedValue>& entries, const fs::path& file) {
  auto w = walk(xml, key, file);
  if (!w) return std::unexpected(w.error());
  if (w->found && w->state) {
    return xml.substr(0, w->state->first) + merged_state(xml, w->entries, entries) + xml.substr(w->state->second);
  }
  const std::string state = "        " + merged_state(xml, {}, entries) + "\n";
  if (w->data) {
    // The data element is there with no SaveState: one goes before its end tag.
    return xml.substr(0, w->data_end_tag) + state + "    " + xml.substr(w->data_end_tag);
  }
  if (!w->root_end_tag) return fail(Errc::Parse, file.string() + " has no PROJECT element to add to");
  const std::string data = "    <PROJECT_DATA_XML_NAME NAME=\"" + escape(key) + "\">\n" + state + "    </PROJECT_DATA_XML_NAME>\n";
  return xml.substr(0, *w->root_end_tag) + data + xml.substr(*w->root_end_tag);
}

}  // namespace

Result<std::optional<std::vector<std::string>>> saved_strings(const Locator& project, std::string_view key, std::string_view name) {
  auto state = saved_state(project, key);
  if (!state) return std::unexpected(state.error());
  const auto it = state->find(std::string(name));
  if (it == state->end() || !it->second.values || it->second.type != "string") return std::optional<std::vector<std::string>>{};
  return std::optional<std::vector<std::string>>{*it->second.values};
}

Result<std::map<std::string, SavedValue>> saved_state(const Locator& project, std::string_view key) {
  std::error_code ec;
  for (const fs::path& file : {ghidra_state(project), sidecar_state(project)}) {
    if (!fs::is_regular_file(file, ec)) continue;
    auto xml = slurp(file);
    if (!xml) return std::unexpected(xml.error());
    auto w = walk(*xml, key, file);
    if (!w) return std::unexpected(w.error());
    std::map<std::string, SavedValue> out;
    // A later entry of a name replaces an earlier one, as GProperties' map does.
    if (w->found) {
      for (const Entry& e : w->entries) out[e.name] = e.value;
    }
    return out;
  }
  return std::map<std::string, SavedValue>{};
}

Result<void> save_state(const Locator& project, std::string_view key, const std::map<std::string, SavedValue>& entries) {
  std::error_code ec;
  if (const fs::path ghidra = ghidra_state(project); fs::is_regular_file(ghidra, ec)) {
    auto xml = slurp(ghidra);
    if (!xml) return std::unexpected(xml.error());
    auto text = updated(*xml, key, entries, ghidra);
    if (!text) return std::unexpected(text.error());
    if (auto r = write_atomically(ghidra, *text); !r) return r;
  }
  const fs::path copy = sidecar_state(project);
  std::string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<PROJECT>\n</PROJECT>\n";
  if (fs::is_regular_file(copy, ec)) {
    auto existing = slurp(copy);
    if (!existing) return std::unexpected(existing.error());
    xml = std::move(*existing);
  }
  auto text = updated(xml, key, entries, copy);
  if (!text) return std::unexpected(text.error());
  return write_atomically(copy, *text);
}

}  // namespace geryon::project
