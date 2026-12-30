// SARIF results in a program: see sarif.hh.

#include "geryon/analysis/sarif.hh"

#include <algorithm>
#include <map>
#include <string_view>

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::sarif {

namespace {

namespace fs = formats::sarif;
using program::Address;

/// The most lines a region may span before it's taken as its first line alone.
constexpr std::int64_t kMostLines = 2000;

std::string_view file_name(std::string_view path) {
  const std::size_t slash = path.find_last_of("/\\");
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

/// What a place needs of the program, worked out once.
class Context {
 public:
  Context(const listing::ListingModel& model, Options options) : model_(model), options_(options) {}

  Place place(const fs::Run& run, const fs::Location& loc) {
    Place out;
    std::vector<std::string> why;
    if (loc.address) {
      if (by_address(run, *loc.address, loc.artifact.has_value(), out, why)) return out;
    }
    if (options_.source_lines && loc.region && loc.region->start_line) {
      if (by_source(run, loc, out, why)) return out;
    }
    for (const fs::LogicalLocation& given : loc.logical) {
      const fs::LogicalLocation* l = &given;
      if (!l->kind && l->index && *l->index >= 0 && static_cast<std::size_t>(*l->index) < run.logical_locations.size()) {
        l = &run.logical_locations[static_cast<std::size_t>(*l->index)];
      }
      if (by_logical(*l, out, why)) return out;
    }
    if (why.empty()) why.emplace_back("it has no address, source line or logical location");
    std::string problem;
    for (const std::string& w : why) problem += (problem.empty() ? "" : "; ") + w;
    out.problem = problem;
    return out;
  }

  [[nodiscard]] std::pair<std::optional<Address>, std::string> function_of(Address a) const {
    const program::Function* f = model_.function_containing(a);
    if (f == nullptr) return {std::nullopt, {}};
    return {f->entry, f->symbol != nullptr ? model_.symbols().name(*f->symbol) : std::string()};
  }

 private:
  /// One instruction there, else a byte.
  program::AddressSet at(Address a, std::optional<std::int64_t> length) const {
    program::AddressSet set;
    std::uint64_t last = a.offset;
    if (length && *length > 0) {
      const auto n = static_cast<std::uint64_t>(*length);
      last = n - 1 > a.space->max_offset() - a.offset ? a.space->max_offset() : a.offset + n - 1;
    } else if (const int size = model_.instruction_length(a); size > 0) {
      last = a.offset + static_cast<std::uint64_t>(size) - 1;
    }
    set.add(a, Address{a.space, last});
    return set;
  }

  /// SarifUtils.locationToAddress's physical address.
  bool by_address(const fs::Run& run, fs::Address a, bool overlay_form, Place& out, std::vector<std::string>& why) {
    // An address of the run's, by index; one relative to another of them.
    if (a.index && *a.index >= 0 && static_cast<std::size_t>(*a.index) < run.addresses.size()) {
      const fs::Address& base = run.addresses[static_cast<std::size_t>(*a.index)];
      if (!a.absolute) a.absolute = base.absolute;
      if (!a.fully_qualified_name) a.fully_qualified_name = base.fully_qualified_name;
      if (!a.length) a.length = base.length;
      if (!a.parent_index) a.parent_index = base.parent_index;
      if (!a.offset_from_parent) a.offset_from_parent = base.offset_from_parent;
    }
    if (!a.absolute && a.parent_index && a.offset_from_parent && *a.parent_index >= 0 && static_cast<std::size_t>(*a.parent_index) < run.addresses.size()) {
      const fs::Address& parent = run.addresses[static_cast<std::size_t>(*a.parent_index)];
      if (parent.absolute) {
        a.absolute = *parent.absolute + *a.offset_from_parent;
        if (!a.fully_qualified_name) a.fully_qualified_name = parent.fully_qualified_name;
      }
    }
    if (!a.absolute || *a.absolute < 0) return false;
    const program::AddressFactory& spaces = model_.program().addresses();
    const program::AddressSpace* space = spaces.default_space();
    if (a.fully_qualified_name) {
      if (*a.fully_qualified_name == "NO ADDRESS") {
        why.emplace_back("its address is NO ADDRESS");
        return false;
      }
      space = spaces.find(*a.fully_qualified_name);
      if (space == nullptr) {
        // Ghidra makes an overlay space of that name; nothing's made here.
        why.push_back("the program has no space " + *a.fully_qualified_name + (overlay_form ? " (an overlay Ghidra would make)" : ""));
        return false;
      }
    }
    if (space == nullptr || static_cast<std::uint64_t>(*a.absolute) > space->max_offset()) {
      why.emplace_back("its address is past its space's end");
      return false;
    }
    out.addresses = at(Address{space, static_cast<std::uint64_t>(*a.absolute)}, a.length);
    out.by = "address";
    return true;
  }

  /// Beyond Ghidra: a source file's lines, through the program's source map.
  bool by_source(const fs::Run& run, const fs::Location& loc, Place& out, std::vector<std::string>& why) {
    std::optional<std::string> uri;
    if (loc.artifact) {
      uri = loc.artifact->uri;
      if (!uri && loc.artifact->index && *loc.artifact->index >= 0 && static_cast<std::size_t>(*loc.artifact->index) < run.artifacts.size()) {
        uri = run.artifacts[static_cast<std::size_t>(*loc.artifact->index)].uri;
      }
    }
    if (!uri) return false;
    load_sources();
    const std::vector<std::int64_t> files = files_for(*uri);
    if (files.empty()) {
      why.push_back("the program's source map has no file " + *uri);
      return false;
    }
    const std::int64_t first = *loc.region->start_line;
    std::int64_t last = loc.region->end_line.value_or(first);
    if (last < first || last - first > kMostLines) last = first;
    for (const std::int64_t f : files) {
      const auto it = lines_.find(f);
      if (it == lines_.end()) continue;
      for (const program::SourceMapEntry* e : it->second) {
        if (e->line < first || e->line > last) continue;
        if (e->length == 0) {
          out.addresses.add(e->base, e->base);
        } else {
          const std::uint64_t end = e->length - 1 > e->base.space->max_offset() - e->base.offset ? e->base.space->max_offset() : e->base.offset + e->length - 1;
          out.addresses.add(e->base, Address{e->base.space, end});
        }
      }
    }
    if (out.addresses.empty()) {
      why.push_back("no code came from " + *uri + " line " + std::to_string(first) + (last != first ? "–" + std::to_string(last) : ""));
      return false;
    }
    out.by = "source";
    return true;
  }

  /// SarifUtils.locationToAddress's logical locations.
  bool by_logical(const fs::LogicalLocation& l, Place& out, std::vector<std::string>& why) {
    const std::string kind = l.kind.value_or("");
    std::optional<Address> found;
    if (kind == "function") {
      if (!l.name) return false;
      load_functions();
      if (const auto it = functions_.find(*l.name); it != functions_.end()) found = it->second;
      if (!found) why.push_back("the program has no function " + *l.name);
    } else if (kind == "member" || kind == "variable") {
      // Ghidra's own forms: "name@address[:address]" (a member's first address), "name@address!…"
      // (a variable's function's entry).
      if (!l.fully_qualified_name) return false;
      std::string fq = *l.fully_qualified_name;
      if (kind == "variable" && fq.find('!') != std::string::npos && fq.find("!=") == std::string::npos) fq = fq.substr(0, fq.find('!'));
      const std::size_t at_sign = fq.find('@');
      if (at_sign != std::string::npos) {
        std::string rest = fq.substr(at_sign + 1);
        if (kind == "member") {
          if (const std::size_t colon = rest.find(':'); colon != std::string::npos) {
            rest = rest.substr(0, colon);
          } else if (const std::size_t bang = rest.find('!'); bang != std::string::npos) {
            rest = rest.substr(0, bang);
          }
          found = model_.program().addresses().parse(rest);
        } else if (rest.starts_with("EXTERNAL:")) {
          found = model_.program().addresses().parse(rest);
        } else {
          found = model_.program().addresses().parse(rest.substr(0, rest.find(':')));
        }
      }
      if (!found) why.push_back("no address in " + *l.fully_qualified_name);
    } else {
      return false;
    }
    if (!found) return false;
    out.addresses = at(*found, std::nullopt);
    out.by = "logical";
    return true;
  }

  void load_functions() {
    if (functions_loaded_) return;
    functions_loaded_ = true;
    // getFunctions(true): the first by entry of each name.
    for (const auto& [entry, f] : model_.functions().entries()) {
      if (f->symbol != nullptr) functions_.try_emplace(model_.symbols().name(*f->symbol), entry);
    }
  }

  void load_sources() {
    if (sources_loaded_) return;
    sources_loaded_ = true;
    if (auto files = model_.program().source_files()) files_ = std::move(*files);
    if (auto map = model_.program().source_map()) entries_ = std::move(*map);
    for (const program::SourceMapEntry& e : entries_) lines_[e.file_id].push_back(&e);
  }

  /// The program's files a URI names: the same path, else one it ends with, else the one file of
  /// its name.
  std::vector<std::int64_t> files_for(std::string uri) const {
    if (uri.starts_with("file://")) uri = uri.substr(7);
    while (uri.starts_with("./")) uri = uri.substr(2);
    std::vector<std::int64_t> exact, suffix, named;
    for (const program::SourceFile& f : files_) {
      if (f.path == uri) exact.push_back(f.id);
      if (f.path.size() > uri.size() && f.path.ends_with(uri) && f.path[f.path.size() - uri.size() - 1] == '/') suffix.push_back(f.id);
      if (file_name(f.path) == file_name(uri)) named.push_back(f.id);
    }
    if (!exact.empty()) return exact;
    if (!suffix.empty()) return suffix;
    if (named.size() == 1) return named;
    return {};
  }

  const listing::ListingModel& model_;
  Options options_;
  bool functions_loaded_ = false, sources_loaded_ = false;
  std::map<std::string, Address> functions_;
  std::vector<program::SourceFile> files_;
  std::vector<program::SourceMapEntry> entries_;
  std::map<std::int64_t, std::vector<const program::SourceMapEntry*>> lines_;
};

}  // namespace

Place place_location(const fs::Run& run, const fs::Location& location, const listing::ListingModel& model, const Options& options) {
  Context c(model, options);
  return c.place(run, location);
}

Placement place(const fs::Log& log, const listing::ListingModel& model, const Options& options) {
  Placement out;
  Context c(model, options);
  for (std::size_t r = 0; r < log.runs.size(); ++r) {
    const fs::Run& run = log.runs[r];
    for (std::size_t i = 0; i < run.results.size(); ++i) {
      const fs::Result& result = run.results[i];
      Placed p;
      p.run = r;
      p.index = i;
      for (const fs::Location& loc : result.locations) {
        Place place = c.place(run, loc);
        p.addresses.add(place.addresses);
        if (!p.address && !place.addresses.empty()) p.address = place.addresses.first();
        if (p.problem.empty() && place.addresses.empty()) p.problem = place.problem;
        p.locations.push_back(std::move(place));
      }
      if (result.locations.empty()) p.problem = "the result has no location";
      if (p.address) {
        p.problem.clear();
        auto [entry, name] = c.function_of(*p.address);
        p.function = entry;
        p.function_name = std::move(name);
      }
      for (const fs::CodeFlow& flow : result.code_flows) {
        for (const auto& thread : flow.threads) {
          std::vector<Step> steps;
          for (const fs::FlowStep& s : thread) {
            Step step;
            step.place = c.place(run, s.location);
            step.message = s.location.message.value_or("");
            step.nesting = static_cast<int>(s.nesting_level.value_or(0));
            steps.push_back(std::move(step));
          }
          p.flows.push_back(std::move(steps));
        }
      }
      (p.address ? out.placed : out.unplaced) += 1;
      out.results.push_back(std::move(p));
    }
  }
  return out;
}

}  // namespace geryon::analysis::sarif
