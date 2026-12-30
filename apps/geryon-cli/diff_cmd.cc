#include "diff_cmd.hh"

#include <cstdio>

#include "compare_cmd.hh"
#include "geryon/diff/program_diff.hh"
#include "geryon/ghidra_env/ghidra_env.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 2;
}

std::string json_string(std::string_view text) {
  std::string out = "\"";
  for (const char c : text) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(c);
        }
    }
  }
  return out + "\"";
}

/// A set as JSON: [["ram:1000","ram:1003"], …].
std::string json_ranges(const program::AddressSet& set) {
  std::string out = "[";
  for (const program::AddressSet::Range& r : set.ranges()) {
    if (out.size() > 1) out += ",";
    out += "[" + json_string(r.first.str()) + "," + json_string(r.last.str()) + "]";
  }
  return out + "]";
}

void text_ranges(std::FILE* out, const program::AddressSet& set) {
  for (const program::AddressSet::Range& r : set.ranges()) {
    if (r.first == r.last) {
      std::fprintf(out, "  %s\n", r.first.str().c_str());
    } else {
      std::fprintf(out, "  %s..%s\n", r.first.str().c_str(), r.last.str().c_str());
    }
  }
}

}  // namespace

int run_diff(const settings::Store& store, const DiffArgs& args) {
  diff::ProgramDiffOptions options;
  options.geryon_maps = args.geryon_maps;
  if (args.align == "same") {
    options.align = diff::DiffAlign::Same;
  } else if (args.align == "image-base") {
    options.align = diff::DiffAlign::ImageBase;
  } else if (args.align == "blocks") {
    options.align = diff::DiffAlign::Blocks;
  } else {
    return report(Error{Errc::InvalidArgument, "--align takes same, image-base or blocks"});
  }
  for (const std::string& k : args.kinds) {
    const auto kind = diff::diff_kind_named(k);
    if (!kind) {
      std::string all;
      for (int i = 0; i < diff::kDiffKinds; ++i) all += std::string(i == 0 ? "" : ", ") + std::string(diff::diff_kind_id(static_cast<diff::DiffKind>(i)));
      return report(Error{Errc::InvalidArgument, "no difference kind " + k + ": " + all});
    }
    options.kinds.push_back(*kind);
  }
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto a = open_compared(store, args.target, args.a, *languages, *install.selected->profile, *guids);
  if (!a) return report(a.error());
  // b empty with a version or a backup: a's own.
  const std::string b_path = args.b.empty() && (args.b_version >= 0 || args.b_backup >= 0) ? args.a : args.b;
  auto b = open_compared(store, args.b_target.empty() ? args.target : args.b_target, b_path, *languages, *install.selected->profile, *guids,
                         ProgramState{args.b_version, args.b_backup});
  if (!b) return report(b.error());
  for (const std::string& w : args.within) {
    const std::size_t dots = w.find("..");
    const auto first = a->program->addresses().parse(dots == std::string::npos ? w : w.substr(0, dots));
    const auto last = a->program->addresses().parse(dots == std::string::npos ? w : w.substr(dots + 2));
    if (!first || !last || *last < *first) return report(Error{Errc::Parse, "not an address or a range of them: " + w});
    if (!options.within) options.within.emplace();
    options.within->add(*first, *last);
  }
  auto diff = diff::diff_programs(*a->model, *b->model, options);
  if (!diff) return report(diff.error());
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  bool differs = false;
  if (args.json) {
    std::string kinds;
    for (int i = 0; i < diff::kDiffKinds; ++i) {
      if (!diff->found[static_cast<std::size_t>(i)]) continue;
      const auto kind = static_cast<diff::DiffKind>(i);
      differs = differs || !diff->of(kind).empty();
      kinds += std::string(kinds.empty() ? "" : ",") + json_string(diff::diff_kind_id(kind)) + ":" + json_ranges(diff->of(kind));
    }
    std::fprintf(out, "{\"align\":%s,\"in_common\":%s,\"only_a\":%s,\"only_b\":%s,\"warning\":%s,\"kinds\":{%s}}\n", json_string(args.align).c_str(),
                 json_ranges(diff->in_common).c_str(), json_ranges(diff->only_a).c_str(), json_ranges(diff->only_b).c_str(), json_string(diff->warning).c_str(),
                 kinds.c_str());
  } else {
    if (!diff->warning.empty()) std::fprintf(out, "warning: %s\n", diff->warning.c_str());
    if (!diff->only_a.empty()) {
      std::fprintf(out, "memory only in %s:\n", args.a.empty() ? args.target.c_str() : args.a.c_str());
      text_ranges(out, diff->only_a);
    }
    if (!diff->only_b.empty()) {
      std::fprintf(out, "memory only in %s (as the first's addresses):\n", args.b.empty() ? args.b_target.c_str() : args.b.c_str());
      text_ranges(out, diff->only_b);
    }
    for (int i = 0; i < diff::kDiffKinds; ++i) {
      if (!diff->found[static_cast<std::size_t>(i)]) continue;
      const auto kind = static_cast<diff::DiffKind>(i);
      const program::AddressSet& set = diff->of(kind);
      if (set.empty()) continue;
      differs = true;
      const std::vector<program::AddressSet::Range> ranges = set.ranges();
      std::fprintf(out, "%s: %zu range%s, %llu address%s\n", std::string(diff::diff_kind_ghidra_name(kind)).c_str(), ranges.size(), ranges.size() == 1 ? "" : "s",
                   static_cast<unsigned long long>(set.count()), set.count() == 1 ? "" : "es");
      text_ranges(out, set);
    }
    if (!differs) std::fprintf(out, "no differences\n");
  }
  if (out != stdout) std::fclose(out);
  return differs ? 1 : 0;
}

}  // namespace geryon::cli
