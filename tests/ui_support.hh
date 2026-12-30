// What the GUI's offscreen tests share: a window over a fresh settings store, and helpers for
// answering what it asks.
#pragma once

#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QApplication>
#include <QElapsedTimer>
#include <QInputDialog>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QSpinBox>
#include <QMenu>
#include <QMessageBox>
#include <QPointer>
#include <QTest>

#include <utility>
#include <QTimer>
#include <QTreeView>

#include <algorithm>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "geryon/app/settings_registry.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "test_support.hh"

namespace geryon::test {

/// The project paths a Project panel's tree shows, depth first.
inline std::vector<std::string> shown(QTreeView* tree) {
  std::vector<std::string> out;
  std::function<void(const QModelIndex&)> visit = [&](const QModelIndex& parent) {
    for (int r = 0; r < tree->model()->rowCount(parent); ++r) {
      const QModelIndex i = tree->model()->index(r, 0, parent);
      out.push_back(i.data(Qt::UserRole + 2).toString().toStdString());
      visit(i);
    }
  };
  visit({});
  return out;
}

inline bool contains(const std::vector<std::string>& v, const std::string& s) { return std::ranges::find(v, s) != v.end(); }

/// Answers the message box that the next thing done puts up.
inline void answer_later(QMessageBox::StandardButton button) {
  QTimer::singleShot(0, qApp, [button] {
    auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
    CHECK(box != nullptr);
    if (box != nullptr) box->button(button)->click();
  });
}

/// What answer_modals() met: each box's or dialog's title, and each message box's default
/// button's text ("" without one) or the button a card's Enter takes, in order; `stuck` counts those a step didn't close, and
/// `extra` those beyond the steps (both closed by it, so a test can't hang on them).
struct Met {
  QStringList titles, defaults;
  int stuck = 0, extra = 0;
};
/// One answer: done to the modal box, dialog or open menu on top.
using Answer = std::function<void(QWidget*)>;

/// Answers what the next things done put up, in turn: a message box, an input or other dialog,
/// or a menu opened with exec(). Polls for `ms` at most, while the test keeps what it returns
/// and until another run starts. An answer runs inside the event loop:
/// it checks, never requires (an exception can't pass through Qt).
inline std::shared_ptr<Met> answer_modals(std::vector<Answer> answers, int ms = 30000) {
  struct State {
    std::shared_ptr<Met> met = std::make_shared<Met>();
    std::vector<Answer> answers;
    std::size_t next = 0;
    QPointer<QWidget> last, coming;
    int waited = 0;
    QElapsedTimer age;
  };
  // Only the newest answers: an older run's steps left over never take a later box.
  static int newest = 0;
  const int mine = ++newest;
  auto state = std::make_shared<State>();
  state->answers = std::move(answers);
  state->age.start();
  auto* timer = new QTimer(qApp);
  timer->setInterval(10);
  QObject::connect(timer, &QTimer::timeout, qApp, [state, timer, ms, mine] {
    // Done when its time is up, a newer run starts, or the test has let go of what it met.
    if (state->age.elapsed() > ms || mine != newest || state->met.use_count() == 1) return timer->deleteLater();
    QWidget* top = QApplication::activePopupWidget();
    if (top == nullptr) top = QApplication::activeModalWidget();
    if (top == nullptr || !top->isVisible()) {
      state->last = state->coming = nullptr;
      return;
    }
    if (top == state->last) {
      // A step that didn't close it: counted, and closed so the test goes on.
      if (++state->waited < 30) return;
      ++state->met->stuck;
      if (auto* d = qobject_cast<QDialog*>(top)) d->done(QDialog::Rejected);
      else top->close();
      return;
    }
    // There at two polls: a form whose question was just answered may be about to close itself.
    if (top != state->coming) {
      state->coming = top;
      return;
    }
    state->last = top;
    state->coming = nullptr;
    state->waited = 0;
    state->met->titles << top->windowTitle();
    // What Enter takes, one entry a modal (empty where it says none), so it lines up with titles.
    if (auto* box = qobject_cast<QMessageBox*>(top)) {
      state->met->defaults << (box->defaultButton() != nullptr ? box->defaultButton()->text().remove(QLatin1Char('&')) : QString());
    } else {
      state->met->defaults << top->property("enter").toString();  // a card's, a picker's, a prompt's
    }
    if (state->next >= state->answers.size()) {
      ++state->met->extra;
      if (auto* d = qobject_cast<QDialog*>(top)) d->done(QDialog::Rejected);
      else top->close();
      return;
    }
    // Done once this poll has returned, so an answer that opens another box can be answered too.
    Answer answer = state->answers[state->next++];
    QTimer::singleShot(0, top, [answer, target = QPointer<QWidget>(top)] {
      if (target != nullptr) answer(target);
    });
  });
  timer->start();
  return state->met;
}

/// Presses a key on it: Enter takes the default, Escape the way out.
inline Answer press(Qt::Key key) {
  return [key](QWidget* w) { QTest::keyClick(w, key); };
}
/// Clicks its button with this text (a menu: triggers its action with this text).
inline Answer click(const QString& text) {
  return [text](QWidget* w) {
    if (auto* menu = qobject_cast<QMenu*>(w)) {
      for (QAction* a : menu->actions()) {
        if (a->text().remove(QLatin1Char('&')) == text) {
          menu->setActiveAction(a);
          QTest::keyClick(menu, Qt::Key_Return);
          return;
        }
      }
    }
    for (QAbstractButton* b : w->findChildren<QAbstractButton*>()) {
      if (b->isVisible() && b->text().remove(QLatin1Char('&')) == text) return b->click();
    }
    FAIL_CHECK("no button " << text.toStdString() << " in " << w->windowTitle().toStdString());
  };
}
/// Clicks the button with this text on the card or box that the next thing done puts up.
inline void click_later(const QString& text) {
  QTimer::singleShot(0, qApp, [text] {
    QWidget* top = QApplication::activeModalWidget();
    CHECK(top != nullptr);
    if (top != nullptr) click(text)(top);
  });
}
/// Types a value into a prompt (or an input dialog) and answers with Enter; into a quick pick,
/// filters its list by it and takes the first row.
inline Answer type_in(const QString& text) {
  return [text](QWidget* w) {
    if (auto* input = qobject_cast<QInputDialog*>(w)) {
      if (input->inputMode() == QInputDialog::IntInput) input->setIntValue(text.toInt());
      else input->setTextValue(text);
      input->accept();
      return;
    }
    QWidget* field = w->findChild<QWidget*>(QStringLiteral("PromptField"));
    if (field == nullptr) field = w->findChild<QWidget*>(QStringLiteral("PickField"));
    if (auto* line = qobject_cast<QLineEdit*>(field)) {
      line->setText(text);
    } else if (auto* lines = qobject_cast<QPlainTextEdit*>(field)) {
      lines->setPlainText(text);
    } else if (auto* spin = qobject_cast<QSpinBox*>(field)) {
      spin->setValue(text.toInt());
    } else {
      FAIL_CHECK("no field to type in: " << w->windowTitle().toStdString());
      return;
    }
    QTest::keyClick(w, Qt::Key_Return);
  };
}
/// Spins the event loop until `done` or `ms` pass.
inline bool wait_until(const std::function<bool()>& done, int ms = 120000) {
  QElapsedTimer t;
  t.start();
  while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
  return done();
}

/// The toast up in `window` now (one at a time), or null.
inline ui::Toast* toast_in(QWidget* window) {
  ui::Toast* up = nullptr;
  for (ui::Toast* t : window->findChildren<ui::Toast*>()) {
    if (t->isVisible()) up = t;
  }
  return up;
}

/// What the toast up in `window` says, shown or not (a window never shown has its toasts too);
/// empty without one.
inline QString said(QWidget& window) {
  QString text;
  for (ui::Toast* t : window.findChildren<ui::Toast*>()) {
    if (!t->isHidden()) text = t->text();
  }
  return text;
}

/// Presses the action on the toast up in `window` ("Undo", "Show summary"); false without one.
inline bool press_toast(QWidget* window, const QString& action) {
  ui::Toast* t = toast_in(window);
  if (t == nullptr || t->action_button() == nullptr || t->action_button()->text() != action) return false;
  t->action_button()->click();
  return true;
}

/// A main window over a fresh store of every setting, with its theme manager.
struct Gui {
  settings::Registry registry;
  std::unique_ptr<settings::Store> store;
  std::unique_ptr<ui::ThemeManager> themes;
  std::unique_ptr<ui::MainWindow> window;
  TempDir config;
  QFont font = QApplication::font();

  /// `recent`: the recent projects the window remembers to; none by default.
  explicit Gui(ui::RecentProjectsService recent = {}) {
    REQUIRE(app::register_all_settings(registry));
    store = std::make_unique<settings::Store>(registry);
    REQUIRE(store->set(ui::keys::analysis_ask_on_open.name, false, settings::Scope::User));  // a test can't answer
    themes = std::make_unique<ui::ThemeManager>(*store, config.path() / "themes");
    window = std::make_unique<ui::MainWindow>(*store, config.path(), std::move(recent));
  }
  /// The next case starts in the font this one did, whatever size it set.
  ~Gui() {
    window.reset();
    if (QApplication::font() != font) QApplication::setFont(font);
  }
};

}  // namespace geryon::test
