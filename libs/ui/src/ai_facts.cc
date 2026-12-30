#include "geryon/ui/ai_facts.hh"

#include <QAction>
#include <QWidget>

#include <vector>

#include "geryon/ai/actions.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/main_window.hh"
#include "change_text.hh"

namespace geryon::ui {

namespace {

AiFactsSource& source() {
  static AiFactsSource held;
  return held;
}

}  // namespace

void set_ai_facts_source(AiFactsSource s) { source() = std::move(s); }

std::optional<FunctionAiFacts> ai_facts(const listing::ListingModel& model, program::Address entry) {
  if (!source() || !entry.valid()) return std::nullopt;
  return source()(model, entry);
}

std::vector<FunctionStrip::Chip> ai_chips(const FunctionAiFacts& facts) {
  using Gives = FunctionStrip::Gives;
  std::vector<FunctionStrip::Chip> out;
  if (!facts.summary.isEmpty()) {
    const QString shown = facts.summary.size() > 64 ? facts.summary.left(63) + QChar(0x2026) : facts.summary;
    out.push_back({shown, facts.summary + (facts.summary_model.isEmpty() ? QString() : QStringLiteral("\n— ") + facts.summary_model), -1, true, "sparkles", Gives::Sentence});
  }
  if (facts.unreviewed > 0) {
    out.push_back({facts.unreviewed == 1 ? QObject::tr("1 unreviewed") : QObject::tr("%1 unreviewed").arg(facts.unreviewed),
                   QObject::tr("AI changes in it no one has reviewed: a click goes to the next"), 1, true, {}, Gives::Count});
  }
  if (facts.waiting > 0) {
    out.push_back({QObject::tr("%1 waiting").arg(facts.waiting), QObject::tr("Proposals waiting in it: a click opens Review"), kWaitingChip, true, {}, Gives::Count});
  }
  if (facts.threads > 0) {
    out.push_back({QObject::tr("%n thread(s)", nullptr, static_cast<int>(facts.threads)),
                   QObject::tr("Assistant threads about it: a click opens the newest"), 3, true, {}, Gives::Count});
  }
  return out;
}

ChangeWords change_words(const ai::Proposal& p) {
  const auto q = [](const std::string& text) { return QString::fromStdString(text); };
  const auto field = [&p](const char* name) {
    const changeset::Value* v = p.item.get(name);
    return v != nullptr && v->as_text() != nullptr ? *v->as_text() : std::string();
  };
  if (p.kind == "Retype variable" || p.kind == "Define structure") {
    const QString name = q(field("name"));
    if (!name.isEmpty()) return {typed_name(q(p.now), name), typed_name(q(field("type")), name)};
  }
  if (p.kind == "Set return type") {
    // "int classify(Record * r, int flags)": without what it takes.
    const auto returns = [&](const std::string& signature) {
      const QString text = q(signature);
      return text.contains(QLatin1Char('(')) ? text.left(text.indexOf(QLatin1Char('('))) + QStringLiteral("()") : text;
    };
    return {returns(p.now), returns(p.proposed)};
  }
  return {q(p.now), q(p.proposed)};
}

void open_ai_chip(QWidget* from, int id) {
  auto* window = from != nullptr ? qobject_cast<MainWindow*>(from->window()) : nullptr;
  if (window == nullptr) return;
  const char* command = id == 1   ? "ai.next_unreviewed"
                        : id == 2 ? "assistant.review"
                        : id == 3 ? "assistant.function_threads"
                        : id == 5 ? "assistant.follow_run"
                                  : nullptr;
  if (command == nullptr) return;
  if (QAction* a = window->commands().action(QLatin1String(command))) a->trigger();
}

std::optional<FunctionStrip::Chip> run_chip(RunFollow follow) {
  switch (follow) {
    case RunFollow::None: break;
    case RunFollow::Following: return FunctionStrip::Chip{QObject::tr("Following the run"), QObject::tr("The code follows the run: a click stops it"), 5, true, "sparkles"};
    case RunFollow::Paused: return FunctionStrip::Chip{QObject::tr("Follow the run"), QObject::tr("Go back to the function the run works on, and follow it"), 5, false, "sparkles"};
  }
  return std::nullopt;
}

}  // namespace geryon::ui
