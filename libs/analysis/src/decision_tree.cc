#include "geryon/analysis/decision_tree.hh"

#include <algorithm>
#include <map>
#include <optional>
#include <sstream>

#include "geryon/lang/sleigh.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis {

namespace {

std::vector<std::string> tokens(std::string_view text) {
  std::vector<std::string> out;
  std::string item;
  std::istringstream in{std::string(text)};
  while (std::getline(in, item, ':')) {
    if (!item.empty()) out.push_back(item);
  }
  return out;
}

/// A constraint element's meaning; two read alike are one.
struct Constraint {
  std::string kind;
  std::map<std::string, std::string> attributes;
  friend bool operator==(const Constraint&, const Constraint&) = default;

  [[nodiscard]] bool satisfied(const program::Program& p) const {
    const auto attribute = [&](const char* name) -> const std::string* {
      const auto it = attributes.find(name);
      return it != attributes.end() ? &it->second : nullptr;
    };
    if (kind == "compiler") {
      const std::string* id = attribute("id");
      const std::string* name = attribute("name");
      if (id == nullptr && name == nullptr) return false;
      bool ok = true;
      if (id != nullptr) ok = ok && *id == p.compiler_spec_id();
      if (name != nullptr) ok = ok && name->find(p.option("Program Information", "Compiler").value_or("unknown")) != std::string::npos;
      return ok;
    }
    if (kind == "executable_format") return *attribute("name") == p.option("Program Information", "Executable Format").value_or("");
    if (kind == "language") {
      const std::vector<std::string> a = tokens(*attribute("id")), b = tokens(p.language_id());
      if (a.size() != b.size()) return false;
      for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i] != "*" && a[i] != b[i]) return false;
      }
      return true;
    }
    if (kind == "property") return p.option("Program Information", *attribute("name")) == *attribute("value");
    return false;
  }
};

constexpr std::array<std::string_view, 4> kConstraints = {"compiler", "executable_format", "language", "property"};

}  // namespace

struct DecisionTree::Node {
  std::optional<Constraint> constraint;
  std::vector<std::unique_ptr<Node>> children;
  std::map<std::string, std::string, std::less<>> properties;

  void read(const lang::XmlNode& element, const std::set<std::string, std::less<>>& names) {
    for (const lang::XmlNode& child : element.children) {
      if (std::ranges::find(kConstraints, child.name) != kConstraints.end()) {
        Constraint c{child.name, {}};
        for (const auto& [key, value] : child.attributes) c.attributes[key] = value;
        auto found = std::ranges::find_if(children, [&](const auto& n) { return n->constraint == c; });
        if (found == children.end()) {
          children.push_back(std::make_unique<Node>());
          children.back()->constraint = std::move(c);
          found = std::prev(children.end());
        }
        (*found)->read(child, names);
      } else if (names.contains(child.name)) {
        properties[child.name] = child.text;
      }
    }
  }

  bool populate(const program::Program& p, std::string_view name, std::vector<std::string>& out) const {
    if (constraint && !constraint->satisfied(p)) return false;
    bool found = false;
    for (const auto& child : children) found = child->populate(p, name, out) || found;
    if (const auto it = properties.find(name); !found && it != properties.end()) {
      out.push_back(it->second);
      found = true;
    }
    return found;
  }
};

DecisionTree::DecisionTree() : root_(std::make_unique<Node>()) {}
DecisionTree::~DecisionTree() = default;
DecisionTree::DecisionTree(DecisionTree&&) noexcept = default;
DecisionTree& DecisionTree::operator=(DecisionTree&&) noexcept = default;

Result<void> DecisionTree::load(const std::filesystem::path& file, const std::set<std::string, std::less<>>& properties) {
  auto xml = lang::read_xml(file);
  if (!xml) return std::unexpected(xml.error());
  root_->read(*xml, properties);
  return {};
}

std::vector<std::string> DecisionTree::decisions(const program::Program& program, std::string_view property) const {
  std::vector<std::string> out;
  root_->populate(program, property, out);
  return out;
}

std::vector<std::filesystem::path> module_data_dirs(const std::filesystem::path& install) {
  std::vector<std::filesystem::path> out;
  std::error_code ec;
  for (const char* group : {"Framework", "Features", "Processors", "Debug"}) {
    for (const auto& module : std::filesystem::directory_iterator(install / "Ghidra" / group, ec)) {
      if (std::filesystem::is_directory(module.path() / "data", ec)) out.push_back(module.path() / "data");
    }
  }
  std::ranges::sort(out);
  return out;
}

std::filesystem::path find_data_file(const std::vector<std::filesystem::path>& dirs, const std::filesystem::path& file) {
  std::error_code ec;
  for (const std::filesystem::path& dir : dirs) {
    if (std::filesystem::exists(dir / file, ec)) return dir / file;
  }
  return {};
}

}  // namespace geryon::analysis
