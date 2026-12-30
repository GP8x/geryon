#include "geryon/settings/builtin.hh"

namespace geryon::settings {

Result<void> register_builtin_settings(Registry& registry) {
  {
    Spec s;
    s.key = std::string(keys::log_level.name);
    s.type = Type::Enum;
    s.enum_values = {"trace", "debug", "info", "warn", "error", "off"};
    s.default_value = std::string("warn");
    s.category = "Logging";
    s.doc = "Minimum severity of messages written to the log.";
    s.scopes = kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::log_kept_lines.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{2000};
    s.min = 0;
    s.max = 1'000'000;
    s.category = "Logging";
    s.doc = "How many of the log's last lines Help > Log can show; 0 keeps none. log.level decides which are written.";
    s.scopes = kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::reload_debounce.name);
    s.type = Type::Duration;
    s.default_value = std::int64_t{200};
    s.min = 0;
    s.max = 10'000;
    s.category = "Settings";
    s.doc = "How long settings files must be quiet after a change before they are reloaded.";
    s.scopes = kSystemAndUser;
    s.level = Level::Advanced;
    s.apply = Apply::Restart;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

}  // namespace geryon::settings
