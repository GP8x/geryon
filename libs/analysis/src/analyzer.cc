#include "geryon/analysis/analyzer.hh"

namespace geryon::analysis {

void Monitor::set_message(std::string_view message) {
  message_ = message;
  if (listener_) listener_({message_, 0, 0});
}

void Monitor::set_progress(std::uint64_t value, std::uint64_t maximum) {
  if (listener_) listener_({message_, value, maximum});
}

void Analyzer::add_option(OptionSpec spec) {
  values_.insert_or_assign(spec.name, spec.default_value);
  options_.push_back(std::move(spec));
}

const OptionSpec::Value& Analyzer::value_of(std::string_view name) const { return values_.find(name)->second; }

bool Analyzer::option_bool(std::string_view name) const { return std::get<bool>(value_of(name)); }

std::int64_t Analyzer::option_int(std::string_view name) const { return std::get<std::int64_t>(value_of(name)); }

const std::string& Analyzer::option_text(std::string_view name) const { return std::get<std::string>(value_of(name)); }

}  // namespace geryon::analysis
