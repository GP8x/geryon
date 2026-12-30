#include "geryon/analysis/manager.hh"

#include <new>
#include <stdexcept>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>

#include "archives.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

struct Manager::Scheduler {
  Analyzer* analyzer = nullptr;
  std::shared_ptr<Analyzer> held;
  AddressSet add_set, remove_set;
  bool default_enabled = false, enabled = false, scheduled = false;
};

/// AnalysisTask: an analyzer's turn at what's piled up for it.
class Manager::Task final : public Command {
 public:
  explicit Task(Scheduler& scheduler) : scheduler_(scheduler) {}
  [[nodiscard]] std::string_view name() const override { return scheduler_.analyzer->name(); }
  [[nodiscard]] Result<void> apply(Manager& manager) override {
    AddressSet added = std::move(scheduler_.add_set), removed = std::move(scheduler_.remove_set);
    scheduler_.add_set.clear();
    scheduler_.remove_set.clear();
    scheduler_.scheduled = false;
    manager.monitor().set_message(scheduler_.analyzer->name());
    auto row = manager.use_row(scheduler_.analyzer);
    Result<void> done;
    if (!added.empty()) {
      if (auto r = scheduler_.analyzer->added(manager, added); !r) done = std::unexpected(r.error());
    }
    if (done && !removed.empty()) {
      if (auto r = scheduler_.analyzer->removed(manager, removed); !r) done = std::unexpected(r.error());
    }
    manager.restore_row(std::move(row));
    return done;
  }

 private:
  Scheduler& scheduler_;
};

/// OneShotAnalysisCommand.
class Manager::OneShot final : public Command {
 public:
  OneShot(std::shared_ptr<Analyzer> analyzer, AddressSet set) : analyzer_(std::move(analyzer)), set_(std::move(set)) {}
  [[nodiscard]] std::string_view name() const override { return analyzer_->name(); }
  [[nodiscard]] Result<void> apply(Manager& manager) override {
    auto row = manager.use_row(analyzer_.get());
    auto r = analyzer_->added(manager, set_);
    manager.restore_row(std::move(row));
    if (!r) return std::unexpected(r.error());
    analyzer_->analysis_ended(manager);
    return {};
  }

 private:
  std::shared_ptr<Analyzer> analyzer_;
  AddressSet set_;
};

Manager::Manager(edit::Editor& editor, listing::ListingModel& model, std::filesystem::path install) : editor_(&editor), model_(model), install_(std::move(install)) {}

Manager::Manager(listing::ListingModel& model, std::filesystem::path install) : model_(model), install_(std::move(install)) {}

Manager::~Manager() = default;

Result<const OpenArchive*> Manager::archive(const std::filesystem::path& file) {
  if (const auto it = archives_.find(file); it != archives_.end()) return it->second.get();
  auto opened = open_archive_file(file, program().profile());
  if (!opened) return std::unexpected(opened.error());
  return archives_.emplace(file, std::make_unique<OpenArchive>(std::move(*opened))).first->second.get();
}

void Manager::add(std::unique_ptr<Analyzer> analyzer) {
  const program::Program& p = program();
  if (!analyzer->can_analyze(p)) return;
  analyzer->prepare(*this);
  auto scheduler = std::make_unique<Scheduler>();
  scheduler->analyzer = analyzer.get();
  // getDefaultEnablement, with the processor spec's say over it.
  bool on = analyzer->default_enabled(p);
  const auto& properties = p.language_properties();
  if (const auto value = properties.find("Analyzers." + analyzer->name()); value != properties.end()) {
    on = value->second == "true";
  } else if (properties.contains("DisableAllAnalyzers")) {
    on = false;
  }
  scheduler->default_enabled = on;
  scheduler->enabled = on;
  scheduler->held = std::shared_ptr<Analyzer>(std::move(analyzer));
  Scheduler* s = scheduler.get();
  schedulers_.push_back(std::move(scheduler));
  std::vector<Scheduler*>* list = nullptr;
  switch (s->analyzer->type()) {
    case AnalyzerType::Byte: list = &byte_; break;
    case AnalyzerType::Instruction: list = &instruction_; break;
    case AnalyzerType::Function: list = &function_; break;
    case AnalyzerType::FunctionModifiers: list = &modifier_; break;
    case AnalyzerType::FunctionSignatures: list = &signature_; break;
    case AnalyzerType::Data: list = &data_; break;
  }
  const auto order = [](const Scheduler* a, const Scheduler* b) {
    return std::pair(a->analyzer->priority(), std::string_view(a->analyzer->name())) < std::pair(b->analyzer->priority(), std::string_view(b->analyzer->name()));
  };
  list->insert(std::ranges::upper_bound(*list, s, order), s);
}

std::vector<const Analyzer*> Manager::analyzers() const {
  std::vector<const Analyzer*> out;
  for (const auto& s : schedulers_) out.push_back(s->analyzer);
  std::ranges::stable_sort(out, {}, [](const Analyzer* a) { return std::pair(a->priority(), std::string_view(a->name())); });
  return out;
}

Analyzer* Manager::analyzer(std::string_view name) {
  for (const auto& s : schedulers_) {
    if (s->analyzer->name() == name) return s->analyzer;
  }
  return nullptr;
}

bool Manager::enabled(const Analyzer& analyzer) const {
  for (const auto& s : schedulers_) {
    if (s->analyzer == &analyzer) return s->enabled;
  }
  return false;
}

void Manager::set_enabled(std::string_view name, bool on) {
  for (const auto& s : schedulers_) {
    if (s->analyzer->name() == name) s->enabled = on;
  }
}

void Manager::read_options() {
  const program::Program& p = program();
  for (const auto& s : schedulers_) {
    Analyzer& a = *s->analyzer;
    if (const auto value = p.option("Analyzers", a.name())) {
      s->enabled = *value == "true";
    } else {
      // Geryon's own defaults over Ghidra's, where the program stores nothing.
      s->enabled = s->default_enabled && std::ranges::find(default_off_, a.name()) == default_off_.end();
    }
    for (const OptionSpec& spec : a.options()) {
      const auto value = p.option("Analyzers", a.name() + "." + spec.name);
      if (!value) continue;
      if (std::holds_alternative<bool>(spec.default_value)) {
        a.set_option(spec.name, *value == "true");
      } else if (std::holds_alternative<std::int64_t>(spec.default_value)) {
        a.set_option(spec.name, static_cast<std::int64_t>(std::strtoll(value->c_str(), nullptr, 10)));
      } else if (std::holds_alternative<double>(spec.default_value)) {
        a.set_option(spec.name, std::strtod(value->c_str(), nullptr));
      } else if (const std::size_t at = value->find("VALUE=\""); !spec.enum_class.empty() && at != std::string::npos) {
        // An enum's stored as a SaveState.
        const std::size_t from = at + 7;
        a.set_option(spec.name, value->substr(from, value->find('"', from) - from));
      } else {
        a.set_option(spec.name, *value);
      }
    }
    a.options_changed(p);
  }
}

void Manager::notify_added(std::vector<Scheduler*>& list, const AddressSet& set) {
  for (Scheduler* s : list) {
    if (!s->enabled) continue;
    s->add_set.add(set);
    schedule(*s);
  }
}

void Manager::notify_removed(std::vector<Scheduler*>& list, const AddressSet& set) {
  for (Scheduler* s : list) {
    if (!s->enabled) continue;
    s->remove_set.add(set);
    schedule(*s);
  }
}

void Manager::schedule(Scheduler& s) {
  if (s.scheduled || (s.add_set.empty() && s.remove_set.empty())) return;
  schedule(std::make_unique<Task>(s), s.analyzer->priority());
  s.scheduled = true;
}

void Manager::schedule(std::unique_ptr<Command> command, int priority) { queue_[priority].push_back(std::move(command)); }

void Manager::schedule_one_time(const Analyzer* analyzer, const AddressSet& set) {
  const auto scheduler = std::ranges::find_if(schedulers_, [&](const auto& s) { return s->analyzer == analyzer; });
  if (scheduler != schedulers_.end()) schedule_one_time((*scheduler)->held, set);
}

const decomp::InjectLibrary* Manager::inject() {
  if (!inject_ && !inject_failed_) {
    auto library = decomp::InjectLibrary::load(program(), model_.sleigh());
    if (library) {
      inject_ = std::move(*library);
    } else {
      inject_failed_ = true;
      log("Analysis", library.error().message);
    }
  }
  return inject_ ? &*inject_ : nullptr;
}

const decomp::ComputedPayloads* Manager::computed() {
  if (computed_ == nullptr && !computed_failed_) {
    const decomp::InjectLibrary* library = inject();
    if (library == nullptr || !decomp::ComputedPayloads::applies(program())) {
      computed_failed_ = true;
      return nullptr;
    }
    auto opened = decomp::ComputedPayloads::open(model_, model_.sleigh(), library->computed_unique_base());
    if (opened) {
      computed_ = std::move(*opened);
    } else {
      computed_failed_ = true;
      log("Analysis", opened.error().message);
    }
  }
  return computed_.get();
}

bool Manager::relocatable() const {
  const std::optional<std::string> value = program().option("Program Information", "Relocatable");
  if (value) return *value == "true";
  return !relocations().empty();
}

const std::set<program::Address>& Manager::relocations() const {
  if (!relocations_) {
    relocations_.emplace();
    if (auto list = program().relocations()) {
      for (const program::Relocation& r : *list) relocations_->insert(r.address);
    }
  }
  return *relocations_;
}

void Manager::schedule_one_time(std::shared_ptr<Analyzer> analyzer, const AddressSet& set) {
  const int priority = analyzer->priority();
  schedule(std::make_unique<OneShot>(std::move(analyzer), set), priority);
}

int Manager::disassembly_priority() const {
  // One less than the running task, or disassembly's own if nothing's running.
  return active_priority_ ? *active_priority_ - 2 : priority::kDisassembly;
}

bool Manager::set_ignore_changes(bool ignore) {
  if (ignore_changes_ == ignore) return ignore;
  flush_events();
  ignore_changes_ = ignore;
  return !ignore;
}

void Manager::external_added() {
  if (ignore_changes_) return;
  if (const program::AddressSpace* external = program().addresses().external_space()) {
    AddressSet set;
    set.add({external, 0}, {external, external->max_offset()});
    notify_added(byte_, set);
  }
}

void Manager::block_added(const AddressSet& set) {
  if (!ignore_changes_ && !set.empty()) notify_added(byte_, set);
}

void Manager::code_defined(const AddressSet& set) {
  if (!ignore_changes_ && !set.empty()) notify_added(instruction_, set);
}

void Manager::data_defined(const AddressSet& set) {
  if (!ignore_changes_ && !set.empty()) notify_added(data_, set);
}

void Manager::function_defined(const AddressSet& set) {
  if (!ignore_changes_ && !set.empty()) notify_added(function_, set);
}

void Manager::function_modifier_changed(const AddressSet& set) {
  if (!ignore_changes_ && !set.empty()) notify_added(modifier_, set);
}

void Manager::function_signature_changed(const AddressSet& set) {
  if (!ignore_changes_ && !set.empty()) notify_added(signature_, set);
}

void Manager::re_analyze_all(const AddressSet* restrict) {
  AddressSet whole;
  if (restrict == nullptr || restrict->empty()) {
    external_added();
    whole = model_.memory();
    restrict = &whole;
  }
  block_added(*restrict);
  if (!model_.instruction_reader().all().empty()) code_defined(*restrict);
  if (!model_.defined_data().empty()) data_defined(*restrict);
  if (!model_.functions().all().empty()) {
    function_defined(*restrict);
    function_signature_changed(*restrict);
  }
}

Result<void> Manager::step(const std::string& name, const std::function<Result<void>()>& body) {
  if (callers_step_) return body();
  if (stepper_) return stepper_(name, body);
  if (checkpoint_) checkpoint_();
  if (editor_ == nullptr) return fail(Errc::InvalidArgument, "this analysis only reads");
  // Only for the step: a person can edit between them (set_checkpoint).
  if (unpoliced_) {
    editor_->set_writer(nullptr, row_name_);
  } else {
    editor_->set_writer(row_ != nullptr ? row_ : &policy_.analysis, row_ != nullptr ? row_name_ : "Analysis");
  }
  std::vector<edit::Editor::FunctionChange> function_changes;
  editor_->collect_function_changes(&function_changes);
  // The run's step of undo is the first that writes something: one that writes nothing makes
  // none, and the next mustn't join the edit before the run.
  const std::uint64_t commits = editor_->commits();
  Result<void> stepped;
  try {
    stepped = editor_->step(name, body, merge_steps_);
  } catch (...) {
    // What the step did before the exception was committed: kept up with, then the exception goes on.
    editor_->collect_function_changes(nullptr);
    editor_->set_writer(nullptr, {});
    if (editor_->commits() != commits) merge_steps_ = true;
    after_step(function_changes);
    throw;
  }
  editor_->collect_function_changes(nullptr);
  editor_->set_writer(nullptr, {});
  if (!stepped) return stepped;
  if (editor_->commits() != commits) merge_steps_ = true;
  after_step(function_changes);
  return {};
}

void Manager::after_step(const std::vector<edit::Editor::FunctionChange>& function_changes) {
  const db::Changes& changes = editor_->changes();
  model_.apply(changes);
  if (!ignore_changes_) {
    // Only what flush_events looks at: a big run's changes run to gigabytes before they're flushed.
    db::Changes kept;
    for (const db::RecordChange& change : changes.records) {
      const bool wanted = change.table == "Function Data" || change.table == "Range Map - SCOPE ADDRESSES" ||
                          (change.table == "Data" && change.after && !change.before) || (change.table == "Instructions" && change.before && change.after) ||
                          (change.table == "Symbols" && change.before);
      if (wanted) kept.records.push_back(change);
    }
    if (!kept.records.empty()) events_.push_back(std::move(kept));
    function_events_.insert(function_events_.end(), function_changes.begin(), function_changes.end());
  }
  if (published_) published_(changes);
}

std::pair<const edit::OverwriteRow*, std::string> Manager::use_row(const Analyzer* analyzer) {
  auto was = std::pair{row_, row_name_};
  row_ = &policy_.row(analyzer->writer(), analyzer->name());
  row_name_ = analyzer->name();
  return was;
}

std::pair<const edit::OverwriteRow*, std::string> Manager::use_row(edit::OverwriteWriter writer, const std::string& name) {
  auto was = std::pair{row_, row_name_};
  row_ = &policy_.row(writer, name);
  row_name_ = name;
  return was;
}

void Manager::restore_row(std::pair<const edit::OverwriteRow*, std::string> row) {
  row_ = row.first;
  row_name_ = std::move(row.second);
}

std::vector<edit::Overwritten> Manager::take_overwritten() {
  if (editor_ == nullptr) return {};
  return editor_->take_overwritten();
}

void Manager::changed_outside(const db::Changes& changes) {
  model_.apply(changes);
  events_.push_back(changes);
  merge_steps_ = false;
}

void Manager::flush_events() {
  const program::Program& p = program();
  // FUNCTION_ADDED and FUNCTION_BODY_CHANGED are for functions in memory; FUNCTION_CHANGED is for
  // external ones too (an archive's signature making one non-returning).
  const auto entry_of = [&](std::int64_t id, bool external) -> std::optional<Address> {
    const program::Function* f = model_.functions().find(id);
    if (f == nullptr || (f->external && !external)) return std::nullopt;
    return f->entry;
  };
  const auto at = [](Address a) {
    AddressSet set;
    set.add(a);
    return set;
  };
  for (const db::Changes& changes : std::exchange(events_, {})) {
    const auto removed_entry = [&](std::int64_t id) -> std::optional<Address> {
      for (const db::RecordChange& change : changes.records) {
        if (change.table == "Symbols" && change.key.integer == id && change.before) return p.decode(change.before->values.at(1).integer);
      }
      return std::nullopt;
    };
    for (const db::RecordChange& change : changes.records) {
      if (change.table == "Data") {
        // CODE_ADDED, of Data.
        if (change.before || !change.after) continue;
        const Address a = p.decode(change.key.integer);
        const auto unit = model_.defined_unit(a);
        AddressSet set;
        set.add(a, unit ? unit->last : a);
        data_defined(set);
      } else if (change.table == "Function Data") {
        if (change.after && !change.before) {
          if (const auto entry = entry_of(change.key.integer, false)) function_defined(at(*entry));
        } else if (!change.after && change.before) {
          // FUNCTION_REMOVED.
          if (const auto entry = removed_entry(change.key.integer); entry && !ignore_changes_) notify_removed(function_, at(*entry));
        }
      } else if (change.table == "Range Map - SCOPE ADDRESSES") {
        // FUNCTION_BODY_CHANGED.
        const auto& record = change.after ? change.after : change.before;
        if (const auto entry = entry_of(record->values.at(1).integer, false)) function_defined(at(*entry));
      } else if (change.table == "Instructions" && change.before && change.after && change.before->values.at(1).integer != change.after->values.at(1).integer) {
        // FALLTHROUGH_CHANGED, FLOW_OVERRIDE_CHANGED, LENGTH_OVERRIDE_CHANGED.
        code_defined(at(p.decode(change.key.integer)));
      }
    }
  }
  // FUNCTION_CHANGED.
  for (const edit::Editor::FunctionChange& change : std::exchange(function_events_, {})) {
    const auto entry = entry_of(change.id, true);
    if (!entry) continue;
    if (change.signature) {
      function_signature_changed(at(*entry));
    } else {
      function_modifier_changed(at(*entry));
    }
  }
}

void Manager::cancel_queued() {
  for (auto& [priority, list] : queue_) list.clear();
  queue_.clear();
  for (const auto& s : schedulers_) {
    s->add_set.clear();
    s->remove_set.clear();
    s->scheduled = false;
  }
}

Result<void> Manager::run_tasks(std::optional<int> limit) {
  static const bool trace = std::getenv("GERYON_TRACE_ANALYSIS") != nullptr;
  const std::optional<int> outer = active_priority_;
  while (true) {
    if (monitor_->canceled()) cancel_queued();
    if (queue_.empty() || (limit && queue_.begin()->first >= *limit)) break;
    const auto first = queue_.begin();
    const int priority = first->first;
    std::unique_ptr<Command> command = std::move(first->second.front());
    first->second.pop_front();
    if (first->second.empty()) queue_.erase(first);
    active_priority_ = priority;
    if (trace) std::fprintf(stderr, "task %d %s\n", priority, std::string(command->name()).c_str());
    const auto started = std::chrono::steady_clock::now();
    Result<void> r;
    try {
      r = command->apply(*this);
    } catch (const std::bad_alloc&) {
      throw;
    } catch (const std::exception& e) {
      // AnalysisTaskWrapper.run: a RuntimeException out of a task is reported, and analysis goes on.
      log("Analyzer Error: Analysis Task: " + std::string(command->name()) + " - " + e.what());
    }
    times_[std::string(command->name())] += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
    if (!r) log(command->name(), r.error().message);
    flush_events();
  }
  active_priority_ = outer;
  return {};
}

Result<void> Manager::run(Monitor& monitor, bool joined) {
  if (running_) return {};
  running_ = true;
  monitor_ = &monitor;
  merge_steps_ = joined && (merge_steps_ || !events_.empty());
  flush_events();
  auto r = run_tasks(std::nullopt);
  for (const auto& s : schedulers_) s->analyzer->analysis_ended(*this);
  protected_.clear();
  monitor_ = &idle_monitor_;
  running_ = false;
  return r;
}

Result<void> Manager::yield() {
  flush_events();
  return run_tasks(active_priority_);
}

Result<void> Manager::run_waiting() {
  flush_events();
  return run_tasks(std::nullopt);
}

void Manager::log(std::string_view analyzer, std::string message) { messages_.push_back(std::string(analyzer) + ": " + std::move(message)); }

void Manager::log(std::string message) { messages_.push_back(std::move(message)); }

}  // namespace geryon::analysis
