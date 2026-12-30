#include "geryon/project/project_settings.hh"

#include "geryon/project/archive.hh"

namespace geryon::project {

std::vector<std::string> archive_parts(const settings::Store& store, const settings::Context& context) {
  if (!store.get(keys::archive_sidecar, context)) return {};
  return store.get(keys::archive_sidecar_parts, context);
}

Result<void> register_settings(settings::Registry& registry) {
  using settings::Spec;
  using settings::Type;
  {
    Spec s;
    s.key = std::string(keys::program_data.name);
    s.type = Type::Enum;
    s.enum_values = {"program", "sidecar"};
    s.default_value = std::string("program");
    s.category = "Projects";
    s.doc = "Where what Geryon knows about a program is kept: in the program, its Ghidra database, where it goes wherever the program "
            "goes (AI provenance, notes on names typed with a ?), or in the project's .geryon folder, for programs that are to hold "
            "nothing of Geryon's. What a sidecar holds for a program moves into it the next time it's saved.";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::locked_open.name);
    s.type = Type::Enum;
    s.enum_values = {"offer", "read_only", "refuse"};
    s.default_value = std::string("offer");
    s.category = "Projects";
    s.doc = "When Ghidra has a project open: offer a read-only snapshot, open read-only without "
            "asking, or refuse. Non-interactive tools treat offer as read_only.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::show_ghidra_recent.name);
    s.type = Type::Bool;
    s.default_value = true;
    s.category = "Projects";
    s.doc = "Also list the projects Ghidra opened recently, read from its preferences and marked "
            "as Ghidra's.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::recent_limit.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{20};
    s.min = 1;
    s.max = 200;
    s.category = "Projects";
    s.doc = "How many recently opened projects Geryon remembers.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::max_archive_size.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{65536};
    s.min = 1;
    s.category = "Projects";
    s.doc = "Largest content, in MiB, Geryon restores or browses from a project archive (.gar); "
            "a guard against decompression bombs.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    s.security = true;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::archive_sidecar.name);
    s.type = Type::Bool;
    s.default_value = true;
    s.category = "Projects";
    s.doc = "Archive Project also carries what the project's .geryon folder knows of its programs, under the archive's save/ folder, "
            "which Ghidra's restore skips; Geryon's restore puts it back. Which parts: project.archive.sidecar_parts.";
    s.scopes = settings::kUpToProject;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::archive_sidecar_parts.name);
    s.type = Type::List;
    settings::StringList def;
    std::string doc = "The parts of the .geryon folder an archive carries, and a restore puts back. The parts: ";
    bool first = true;
    for (const SidecarPart& p : sidecar_parts()) {
      if (p.by_default) def.emplace_back(p.name);
      s.enum_values.emplace_back(p.name);
      doc += std::string(first ? "" : "; ") + std::string(p.name) + " (" + std::string(p.what) + ")";
      first = false;
    }
    s.default_value = std::move(def);
    s.doc = doc + ". By default the program data, not code, AI records or backups.";
    s.category = "Projects";
    s.scopes = settings::kUpToProject;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

}  // namespace geryon::project
