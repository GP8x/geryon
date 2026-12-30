#include "host.hh"

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <algorithm>
#include <utility>

#include "embedded_sources.hh"
#include "geryon/script/runtime.hh"
#include "view.hh"

namespace geryon::script {

std::string_view api_version() { return "0.1.0"; }

}  // namespace geryon::script

namespace geryon::script::detail {

namespace {
std::function<void(std::string_view, bool)> g_output;
UiHandler g_ui;
}  // namespace

void write_output(const char* text, std::size_t size, bool error) {
  if (const RunContext* context = Host::current().context; context != nullptr && context->output) {
    context->output(std::string_view(text, size), error);
    return;
  }
  if (g_output) g_output(std::string_view(text, size), error);
}

bool has_ui() {
  const RunContext* context = Host::current().context;
  return context != nullptr && context->ui ? true : static_cast<bool>(g_ui);
}

std::optional<std::string> show_ui(std::string_view kind, std::string_view payload) {
  if (const RunContext* context = Host::current().context; context != nullptr && context->ui) return context->ui(kind, payload);
  if (g_ui) return g_ui(kind, payload);
  return std::nullopt;
}

void set_ui(UiHandler ui) { g_ui = std::move(ui); }

bool has_output() { return static_cast<bool>(g_output); }

void set_output(std::function<void(std::string_view, bool)> output) { g_output = std::move(output); }

Host& Host::get() {
  // Never destroyed: the runtime may stop, on its own thread, after the process's statics have gone.
  static Host* const host = new Host;
  return *host;
}

void Host::set_store(const settings::Store* store) {
  std::lock_guard lock(mutex_);
  store_ = store;
  opinions_.reset();
  ghidra_.reset();
  ghidra_error_.reset();
}

Result<const settings::Store*> Host::store() const {
  std::lock_guard lock(mutex_);
  if (store_ == nullptr) return fail(Errc::Unsupported, "the application gave the Python runtime no settings, which opening projects and programs needs");
  return store_;
}

Result<const Host::Ghidra*> Host::ghidra() {
  std::lock_guard lock(mutex_);
  if (ghidra_) return &*ghidra_;
  if (ghidra_error_) return std::unexpected(*ghidra_error_);
  auto found = [&]() -> Result<Ghidra> {
    if (store_ == nullptr) return fail(Errc::Unsupported, "the application gave the Python runtime no settings, which finding the Ghidra install needs");
    ghidra_env::Discovery discovery = ghidra_env::discover(*store_);
    if (!discovery.selected) return std::unexpected(discovery.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
    if (discovery.selected->profile == nullptr) return fail(Errc::Unsupported, "no compatibility profile for Ghidra " + discovery.selected->version);
    auto languages = lang::LanguageRegistry::scan(discovery.selected->root / "Ghidra" / "Processors");
    if (!languages) return std::unexpected(languages.error());
    auto guids = program::GuidNames::load(discovery.selected->root);
    if (!guids) return std::unexpected(guids.error());
    const compat::Profile* profile = discovery.selected->profile;
    std::filesystem::path decompiler;
    for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
      if (tool.name == "decompile") decompiler = ghidra_env::find_native(*discovery.selected, tool).path.value_or(std::filesystem::path());
    }
    return Ghidra{std::move(*discovery.selected), std::move(*languages), std::move(*guids), profile, std::move(decompiler)};
  }();
  if (!found) {
    ghidra_error_ = found.error();
    return std::unexpected(found.error());
  }
  ghidra_ = std::move(*found);
  return &*ghidra_;
}

Result<const lang::OpinionService*> Host::opinions() {
  auto found = ghidra();
  if (!found) return std::unexpected(found.error());
  std::lock_guard lock(mutex_);
  if (!opinions_) {
    auto files = lang::read_opinions((*found)->install.root / "Ghidra");
    if (!files) return std::unexpected(files.error());
    opinions_ = lang::OpinionService::build(*files, (*found)->languages);
  }
  return &*opinions_;
}

void Host::track(const std::shared_ptr<ProjectHandle>& project) {
  std::lock_guard lock(mutex_);
  std::erase_if(projects_, [](const std::weak_ptr<ProjectHandle>& p) { return p.expired(); });
  projects_.push_back(project);
}

void Host::close_projects() {
  std::vector<std::weak_ptr<ProjectHandle>> projects;
  {
    std::lock_guard lock(mutex_);
    projects.swap(projects_);
  }
  for (const std::weak_ptr<ProjectHandle>& weak : projects) {
    if (auto project = weak.lock(); project != nullptr && !project->closed()) project->close();
  }
}

void Host::track_view(const std::shared_ptr<ProgramView>& view) {
  std::lock_guard lock(mutex_);
  std::erase_if(views_, [](const std::weak_ptr<ProgramView>& v) { return v.expired(); });
  views_.push_back(view);
}

listing::ListingModel* Host::model_of(std::string_view name) {
  // "<.gpr>::<path>" names a program of that project; a bare path, the first open one of that path.
  const std::size_t split = name.find("::");
  const std::string_view path = split == std::string_view::npos ? name : name.substr(split + 2);
  const std::string_view marker = split == std::string_view::npos ? std::string_view() : name.substr(0, split);
  std::lock_guard lock(mutex_);
  for (const std::weak_ptr<ProgramView>& weak : views_) {
    const std::shared_ptr<ProgramView> view = weak.lock();
    if (view == nullptr || view->path != path || view->closed()) continue;
    if (!marker.empty() && (view->project == nullptr || view->project->marker.string() != marker)) continue;
    return view->model.get();
  }
  return nullptr;
}

void Host::sync_views() {
  if (NoSync::depth() > 0) return;  // an API call holds what it read: the next step will do
  std::vector<std::shared_ptr<ProgramView>> views;
  {
    std::lock_guard lock(mutex_);
    for (const std::weak_ptr<ProgramView>& weak : views_) {
      if (auto view = weak.lock()) views.push_back(std::move(view));
    }
  }
  for (const std::shared_ptr<ProgramView>& view : views) view->follow();
}

void Host::schedule_sync() {
  std::lock_guard lock(mutex_);
  if (!running_ || sync_scheduled_.exchange(true)) return;
  // Python calls this between two steps of whatever it's running, on its own thread.
  const int queued = Py_AddPendingCall(
      [](void*) -> int {
        Host& host = Host::get();
        host.sync_scheduled_.store(false);
        host.sync_views();
        return 0;
      },
      nullptr);
  if (queued != 0) sync_scheduled_.store(false);  // its queue is full: the next change asks again
}

void Host::set_running(bool running) {
  std::lock_guard lock(mutex_);
  running_ = running;
  if (!running) views_.clear();
}

}  // namespace geryon::script::detail
