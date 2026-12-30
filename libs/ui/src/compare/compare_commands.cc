#include "compare/compare_commands.hh"

#include <QAction>
#include <QApplication>
#include <QWidget>

#include "geryon/ui/commands.hh"
#include "geryon/ui/compare_tab.hh"
#include "geryon/ui/matches_tab.hh"

namespace geryon::ui {

namespace {

/// The tab of a kind the focus is in.
template <typename Tab>
Tab* focused(const QWidget* window) {
  QWidget* w = QApplication::focusWidget() != nullptr ? QApplication::focusWidget() : window->focusWidget();
  for (; w != nullptr; w = w->parentWidget()) {
    if (auto* tab = qobject_cast<Tab*>(w)) return tab;
  }
  return nullptr;
}

void give(CommandRegistry& commands, QWidget* tab, std::initializer_list<const char*> ids) {
  for (const char* id : ids) commands.extend_scope(QString::fromLatin1(id), tab);
}

}  // namespace

void add_compare_commands(CommandRegistry& commands, QWidget* window) {
  // Their keys work in the tabs alone, each given them as it opens; this widget holds them till then.
  auto* scope = new QWidget(window);
  scope->hide();
  // The comparison the focus is in, or the one under the pairs it's in.
  const auto change = [window](bool forward) {
    return [window, forward] {
      if (CompareTab* tab = focused<CompareTab>(window)) return tab->next_change(forward);
      if (MatchesTab* tab = focused<MatchesTab>(window)) tab->compare()->next_change(forward);
    };
  };
  const auto pair = [window](void (MatchesTab::*run)()) {
    return [window, run] {
      if (MatchesTab* tab = focused<MatchesTab>(window)) (tab->*run)();
    };
  };
  const QString category = QObject::tr("Compare");
  commands.add(QStringLiteral("compare.next_change"), QObject::tr("Next Change"), category, change(true), "arrow-down", scope);
  commands.add(QStringLiteral("compare.previous_change"), QObject::tr("Previous Change"), category, change(false), "arrow-up", scope);
  commands.add(QStringLiteral("compare.matches.accept"), QObject::tr("Accept Pair"), category, pair(&MatchesTab::accept), "check", scope);
  commands.add(QStringLiteral("compare.matches.reject"), QObject::tr("Reject Pair"), category, pair(&MatchesTab::reject), "x", scope);
  commands.add(QStringLiteral("compare.matches.pair"), QObject::tr("Pair by Hand"), category, pair(&MatchesTab::pair_by_hand), "link", scope);
}

void watch_compare(CommandRegistry& commands, CompareTab* tab) {
  give(commands, tab, {"compare.next_change", "compare.previous_change"});
  tab->set_change_actions(commands.action(QStringLiteral("compare.previous_change")), commands.action(QStringLiteral("compare.next_change")));
  tab->add_tool_action(commands.action(QStringLiteral("compare.ai.explain")));
}

void watch_matches(CommandRegistry& commands, MatchesTab* tab) {
  give(commands, tab, {"compare.next_change", "compare.previous_change", "compare.matches.accept", "compare.matches.reject", "compare.matches.pair"});
  tab->set_pair_actions(commands.action(QStringLiteral("compare.matches.accept")), commands.action(QStringLiteral("compare.matches.reject")),
                        commands.action(QStringLiteral("compare.matches.pair")));
  watch_compare(commands, tab->compare());
}

}  // namespace geryon::ui
