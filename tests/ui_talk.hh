// A window with a program open, a mock model and the Assistant's Chat in front: what the
// Assistant's tests start from.
#pragma once

#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QApplication>
#include <QElapsedTimer>
#include <QFontDatabase>
#include <QImage>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QTest>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "ai_mock.hh"
#include "ghidra_fixture.hh"
#include "geryon/ai/actions.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/keys.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/chat_transcript.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/workspace.hh"
#include "ui_support.hh"

namespace geryon::test {

using json = nlohmann::json;

inline bool wait_for(const std::function<bool()>& done, int ms = 60000) {
  QElapsedTimer t;
  t.start();
  while (!done() && t.elapsed() < ms) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
  return done();
}

/// The first line drawn differently once the lines are three times as far apart, in the left
/// `width` pixels of two pictures of a view, `line` its lines' height in the first; -1: none is.
/// Each is to be what it was, with a line's room over it and one under it. Its top pixels don't
/// count: the text cursor of the line over it ends there.
inline int first_line_drawn_differently(const QImage& before, const QImage& apart, int line, int width) {
  for (int n = 0; (3 * n + 3) * line <= apart.height(); ++n) {
    if (before.copy(0, n * line + 1, width, line - 1) != apart.copy(0, (3 * n + 1) * line + 1, width, line - 1)) return n;
  }
  return -1;
}

/// Where the corpus's sample project is; empty without it (or without Ghidra): nothing to test on.
inline const std::string kStem = "programs-x86_64-linux-gnu-96217183";
inline std::filesystem::path sample_projects() {
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path projects = corpus / "projects/ghidra-12.2-8ca90770";
  return std::filesystem::exists(projects / (kStem + ".gpr")) && test::real_ghidra() ? projects : std::filesystem::path();
}

/// Another program beside the sample's hello, its copy: "hello2", in a project copied to `dir`.
inline void add_second_program(const std::filesystem::path& dir) {
  const std::filesystem::path data = dir / (kStem + ".rep") / "idata";
  std::filesystem::copy(data / "00" / "~00000001.db", data / "00" / "~00000002.db", std::filesystem::copy_options::recursive);
  const auto read = [](const std::filesystem::path& file) {
    std::ifstream in(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
  };
  const auto swap = [](std::string text, const std::string& from, const std::string& to) {
    const std::size_t at = text.find(from);
    REQUIRE(at != std::string::npos);
    return text.replace(at, from.size(), to);
  };
  const std::string id = "7f011aa1b452789041281048", other = "7f011aa1b452789041281049";
  std::ofstream(data / "00" / "00000002.prp", std::ios::binary) << swap(swap(read(data / "00" / "00000001.prp"), id, other), "VALUE=\"hello\"", "VALUE=\"hello2\"");
  const std::string row = "  00000001:hello:" + id + "\n";
  const std::string index = swap(swap(read(data / "~index.dat"), row, row + "  00000002:hello2:" + other + "\n"), "NEXT-ID:2", "NEXT-ID:3");
  std::ofstream(data / "~index.dat", std::ios::binary) << index;
}

/// A window with the sample's hello open at corpus_main, a mock model, and the Assistant's Chat
/// in front.
struct Talk {
  TempDir config, cache, state, d;
  ScopedEnv config_home{"XDG_CONFIG_HOME", config.path().string()};
  ScopedEnv cache_home{"XDG_CACHE_HOME", cache.path().string()};
  ScopedEnv state_home{"XDG_STATE_HOME", state.path().string()};
  ScopedEnv not_off{"GERYON_DISABLE_AI", std::nullopt};
  test::AiMock mock;
  std::unique_ptr<Gui> gui;
  ui::MainWindow* window = nullptr;
  ui::AiHost* ai = nullptr;
  ui::ProgramTab* tab = nullptr;
  ui::AiPanel* panel = nullptr;
  ui::AiWork* work = nullptr;
  ui::ChatTranscript* transcript = nullptr;

  /// `second`: with hello2 beside it in the project.
  explicit Talk(const std::filesystem::path& projects, bool second = false) {
    std::filesystem::copy(projects / (kStem + ".gpr"), d.path() / (kStem + ".gpr"));
    std::filesystem::copy(projects / (kStem + ".rep"), d.path() / (kStem + ".rep"), std::filesystem::copy_options::recursive);
    if (second) add_second_program(d.path());
    gui = std::make_unique<Gui>();
    window = gui->window.get();
    ai = &window->workspace().ai();
    ai->use_keys(ai::memory_store());
    ai::Profiles profiles;
    ai::Profile profile;
    profile.name = "mock";
    profile.base_url = mock.base_url();
    profile.model = "mock-model";
    profiles.profiles.push_back(std::move(profile));
    profiles.roles["chat"] = "mock";
    REQUIRE(ai->save_profiles(profiles));
    REQUIRE(window->open_project(d.path() / (kStem + ".gpr")));
    window->resize(1500, 900);
    window->show();
    const QString path = QString::fromStdString("/" + kStem + "/O2g/hello");
    window->open_program(path);
    REQUIRE(wait_for([&] { return window->has_program(path); }));
    tab = window->editor().tabs()[0];
    REQUIRE(wait_for([&] { return tab->view() != nullptr; }));
    window->editor().show_tab(tab);
    tab->view()->go_to(*tab->view()->model().find("corpus_main"));
    window->commands().action(QStringLiteral("assistant.chat"))->trigger();
    panel = window->ai_commands().panel();
    work = &ai->work();
    transcript = panel->findChild<ui::ChatTranscript*>(QStringLiteral("AiChat"));
    REQUIRE(transcript != nullptr);
  }

  void say(const QString& text) {
    panel->prompt()->setPlainText(text);
    panel->send();
  }
  bool settled(int ms = 60000) {
    return wait_for([&] { return !work->chat().running; }, ms);
  }
  /// The transcript's widgets of a name that show, in the order they're drawn.
  template <typename W = QWidget>
  std::vector<W*> shown(const char* name) const {
    std::vector<W*> out;
    for (W* w : transcript->findChildren<W*>(QLatin1String(name))) {
      if (w->isVisibleTo(transcript)) out.push_back(w);
    }
    std::ranges::stable_sort(out, {}, [this](const W* w) { return w->mapTo(transcript->widget(), QPoint(0, 0)).y(); });
    return out;
  }
  /// A widget of the panel by name that shows, if one does.
  template <typename W = QWidget>
  W* in_panel(const char* name) const {
    for (W* w : panel->findChildren<W*>(QLatin1String(name))) {
      if (w->isVisibleTo(panel)) return w;
    }
    return nullptr;
  }
  template <typename T>
  void set(const settings::Key<T>& key, T value) const {
    REQUIRE(gui->store->set(key.name, value, settings::Scope::User));
  }
  void picture(const char* name) const {
    if (const char* shots = std::getenv("GERYON_SCREENSHOTS")) {
      wait_for([] { return false; }, 200);
      panel->grab().save(QString::fromLocal8Bit(shots) + "/" + QLatin1String(name) + ".png");
    }
  }
};

}  // namespace geryon::test
