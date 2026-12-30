#include "geryon/ui/run_follow.hh"

#include <QTimer>

#include <algorithm>

#include <nlohmann/json.hpp>

#include "geryon/listing/model.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"

namespace geryon::ui {

namespace {

QString text_of(const nlohmann::json& j, const char* key) {
  const auto it = j.find(key);
  return it != j.end() && it->is_string() ? QString::fromStdString(it->get<std::string>()) : QString();
}

}  // namespace

std::optional<RunFinding> finding_of(const AiChatEntry& entry) {
  if (entry.kind != AiChatEntry::Kind::Tool || entry.text != QLatin1String("report_finding")) return std::nullopt;
  const nlohmann::json a = nlohmann::json::parse(entry.arguments.toStdString(), nullptr, false);
  if (!a.is_object()) return std::nullopt;
  RunFinding f;
  f.title = text_of(a, "title");
  f.text = text_of(a, "finding");
  f.function = text_of(a, "function");
  if (const auto at = a.find("addresses"); at != a.end()) {
    if (at->is_array()) {
      for (const nlohmann::json& one : *at) {
        if (one.is_string()) f.addresses << QString::fromStdString(one.get<std::string>());
      }
    } else if (at->is_string()) {
      f.addresses = QString::fromStdString(at->get<std::string>()).split(QLatin1Char(','), Qt::SkipEmptyParts);
    }
  }
  for (QString& s : f.addresses) s = s.trimmed();
  if (f.text.trimmed().isEmpty()) return std::nullopt;
  return f;
}

QString subject_of(const AiChatEntry& entry) {
  if (entry.kind != AiChatEntry::Kind::Tool) return {};
  // What it gave names its function ("entry"), where it read one.
  const nlohmann::json r = nlohmann::json::parse(entry.result.toStdString(), nullptr, false);
  if (r.is_object()) {
    const auto in = r.find("result");
    const nlohmann::json& result = in != r.end() ? *in : r;
    if (result.is_object()) {
      if (const QString e = text_of(result, "entry"); !e.isEmpty()) return e;
    }
  }
  const nlohmann::json a = nlohmann::json::parse(entry.arguments.toStdString(), nullptr, false);
  if (!a.is_object()) return {};
  for (const char* key : {"function", "target", "address"}) {
    if (const QString v = text_of(a, key); !v.isEmpty()) return v;
  }
  return {};
}

RunFollower::RunFollower(AiWork& work, MainWindow& window) : QObject(&window), work_(work), window_(window) {
  // The run's events come thick: looked at once they settle.
  later_ = new QTimer(this);
  later_->setSingleShot(true);
  later_->setInterval(100);
  connect(later_, &QTimer::timeout, this, &RunFollower::update);
  connect(&work_, &AiWork::chat_changed, later_, qOverload<>(&QTimer::start));
  connect(&work_, &AiWork::runs_changed, later_, qOverload<>(&QTimer::start));
  connect(&window_.editor(), &EditorArea::current_changed, this, [this] {
    watch();
    later_->start();
  });
}

void RunFollower::set_active(bool on) {
  active_ = on;
  following_ = true;
  update();
}

RunFollow RunFollower::state() const {
  if (!active_ || run_.isEmpty()) return RunFollow::None;
  return following_ ? RunFollow::Following : RunFollow::Paused;
}

void RunFollower::toggle() {
  if (run_.isEmpty()) return;
  following_ = !following_;
  update();
}

void RunFollower::update() {
  watch();
  const AiChat& chat = work_.chat();
  std::optional<AiWork::AgentTurn> turn;
  if (active_) {
    for (const AiWork::AgentTurn& t : work_.agent_turns()) {
      if (t.chat == chat.id) turn = t;
    }
  }
  if (!turn) {
    run_.clear();
    function_.reset();
    cited_.clear();
    following_ = true;  // the next run is followed
    return show_state();
  }
  if (turn->run != run_) {
    run_ = turn->run;
    following_ = true;
    function_.reset();
  }
  program_ = chat.program;
  // The run's program's listing, in this window.
  ProgramTab* tab = nullptr;
  for (ProgramTab* t : window_.editor().tabs()) {
    if (t->path() == program_ && t->view() != nullptr && t->document() != nullptr && t->document()->loaded()) tab = t;
  }
  if (tab == nullptr) return show_state();
  const listing::ListingModel& model = tab->document()->listing();
  // What it works on: the latest call that names a function; its latest finding.
  std::optional<program::Address> at;
  std::optional<RunFinding> finding;
  for (std::size_t i = chat.entries.size(); i-- > turn->from && (!at || !finding);) {
    const AiChatEntry& e = chat.entries[i];
    if (e.kind != AiChatEntry::Kind::Tool) continue;
    const std::optional<RunFinding> found = finding_of(e);
    if (!finding) finding = found;
    if (at) continue;
    const QString subject = found ? found->function : subject_of(e);
    if (subject.isEmpty()) continue;
    if (const auto a = model.find(subject.toStdString())) {
      if (const program::Function* f = model.function_containing(*a)) at = f->entry;
    }
  }
  cited_.clear();
  if (finding) {
    for (const QString& s : finding->addresses) {
      if (const auto a = model.find(s.toStdString())) cited_.push_back(*a);
    }
  }
  if (at) function_ = at;
  if (following_ && function_) {
    const program::Function* here = model.function_containing(tab->view()->cursor_address());
    if (here == nullptr || here->entry != *function_) {
      moving_ = true;
      tab->view()->go_to(*function_);
      moving_ = false;
    }
  }
  show_state();
}

void RunFollower::show_state() {
  const RunFollow s = state();
  for (EditorTab* t : window_.editor().all_tabs()) {
    if (auto* d = qobject_cast<DecompilerTab*>(t)) {
      d->set_run_follow(s);
      if (d->view() != nullptr) d->view()->set_cited(s == RunFollow::Following ? cited_ : std::vector<program::Address>{});
    }
    if (auto* p = qobject_cast<ProgramTab*>(t); p != nullptr && p->view() != nullptr) p->view()->set_run_follow(s);
  }
}

void RunFollower::watch() {
  ListingView* view = active_ ? window_.current_view() : nullptr;
  if (view == watched_) return;
  disconnect(cursor_);
  watched_ = view;
  if (view == nullptr) return;
  cursor_ = connect(view, &ListingView::cursor_moved, this, [this](program::Address a) {
    if (moving_ || !following_ || run_.isEmpty() || !function_ || watched_ == nullptr) return;
    const program::Function* f = watched_->model().function_containing(a);
    if (f != nullptr && f->entry == *function_) return;
    following_ = false;  // gone elsewhere yourself
    show_state();
  });
}

}  // namespace geryon::ui
