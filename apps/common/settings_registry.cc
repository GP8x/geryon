#include "geryon/ai/ai_settings.hh"
#include "geryon/app/settings_registry.hh"

#include "geryon/analysis/settings.hh"
#include "geryon/compare/compare_settings.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/fallback/fallback.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/project/project_settings.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::app {

Result<void> register_all_settings(settings::Registry& registry) {
  if (auto r = settings::register_builtin_settings(registry); !r) return r;
  if (auto r = ghidra_env::register_settings(registry); !r) return r;
  if (auto r = db::register_settings(registry); !r) return r;
  if (auto r = decomp::register_settings(registry); !r) return r;
  if (auto r = analysis::register_settings(registry); !r) return r;
  if (auto r = compare::register_settings(registry); !r) return r;
  if (auto r = project::register_settings(registry); !r) return r;
  if (auto r = importer::register_settings(registry); !r) return r;
  if (auto r = fallback::register_settings(registry); !r) return r;
  if (auto r = ui::register_settings(registry); !r) return r;
  if (auto r = ai::register_settings(registry); !r) return r;
  return {};
}

}  // namespace geryon::app
