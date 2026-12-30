// Go to anything: what's typed in full comes first, and nothing is done that wasn't asked for.
#include <doctest/doctest.h>

#include <QAction>
#include <QApplication>
#include <QFontMetrics>
#include <QLineEdit>
#include <QTest>

#include "geryon/program/data_types.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/finder_rows.hh"
#include "geryon/ui/go_to.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/settings_window.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

TEST_CASE("Go to anything: a name typed in full is the first row, by itself and after each sign" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  ui::GoToPopup& finder = t.window->go_to_anything();
  QLineEdit* box = t.window->omnibox();
  const auto first = [&](const QString& typed) {
    finder.open(typed);
    const QStringList rows = finder.rows();
    return rows.isEmpty() ? QString() : rows.front();
  };
  const listing::ListingModel& model = t.tab->view()->model();
  using Place = listing::ListingModel::Place;
  QString main_at, text;
  for (const Place& place : model.places()) {
    if (place.kind == Place::Kind::Function && place.name == "corpus_main") main_at = QString::fromStdString(program::ghidra_address_string(place.address));
    if (text.isEmpty() && place.kind == Place::Kind::String && place.name.starts_with("Hello")) text = QString::fromStdString(place.name).left(12);
  }
  REQUIRE_FALSE(main_at.isEmpty());
  REQUIRE_FALSE(text.isEmpty());
  CHECK(first(QStringLiteral("corpus_main")) == QStringLiteral("Function\tcorpus_main\t") + main_at);
  CHECK(first(QStringLiteral("main")).startsWith(QStringLiteral("Function\tmain\t")));
  CHECK(first(QStringLiteral("@main")).startsWith(QStringLiteral("Function\tmain\t")));
  CHECK(first(QStringLiteral("\"") + text).startsWith(QStringLiteral("String\t") + text));
  CHECK(first(QStringLiteral(":") + main_at).startsWith(QStringLiteral("Address\t") + main_at));
  // It can't run, with nothing to undo, and is first all the same.
  CHECK(first(QStringLiteral(">undo")).startsWith(QStringLiteral("Command\tUndo\t")));
  const auto types = model.types().listed();
  const auto named = std::ranges::find_if(types, [](const program::DataTypeRecord* type) { return type->name.size() > 3; });
  REQUIRE(named != types.end());
  const QString type = QString::fromStdString((*named)->name);
  CHECK(first(QStringLiteral("#") + type).startsWith(QStringLiteral("Type\t%1\t").arg(type)));
  // Its commands by their key, and one Escape gives the keyboard back.
  t.window->commands().action(QStringLiteral("app.command_palette"))->trigger();
  CHECK(box->text() == QStringLiteral(">"));
  CHECK(finder.isVisible());
  QTest::keyClick(box, Qt::Key_Escape);
  CHECK_FALSE(finder.isVisible());
  CHECK(box->text().isEmpty());
}

TEST_CASE("Go to anything: Enter on a name that isn't there changes no setting that only sounds like it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  settings::StandardDirs dirs;
  dirs.user = t.gui->config.path();
  ui::SettingsWindow::add_commands(t.window->commands(), *t.gui->store, dirs);
  ui::GoToPopup& finder = t.window->go_to_anything();
  QLineEdit* box = t.window->omnibox();
  QAction* toggle = t.window->commands().action(QStringLiteral("settings.toggle.listing.hover.enabled"));
  REQUIRE(toggle != nullptr);
  int ran = 0;
  QObject::connect(toggle, &QAction::triggered, box, [&] { ++ran; });
  finder.open(QStringLiteral("previews on hover"));
  QStringList rows = finder.rows();
  REQUIRE_FALSE(rows.isEmpty());
  CHECK(rows.front() == QStringLiteral("\tNothing is named “previews on hover”\t"));
  CHECK_FALSE(rows.join(QLatin1Char('\n')).contains(QStringLiteral("Toggle:")));
  QTest::keyClick(box, Qt::Key_Return);
  CHECK(ran == 0);
  CHECK(finder.isVisible());
  // Asked for by its sign, it's there.
  finder.open(QStringLiteral(">previews on hover"));
  rows = finder.rows();
  CHECK(rows.join(QLatin1Char('\n')).contains(QStringLiteral("Toggle: Previews on hover")));
  QTest::keyClick(box, Qt::Key_Escape);
}

TEST_CASE("A name too long for its row gives up its middle: the function's own part stays") {
  const QFontMetrics fm(QApplication::font());
  ui::FinderRow row;
  row.title = QStringLiteral("std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>>::_M_construct");
  row.tail = ui::name_tail(row.title);
  REQUIRE(row.tail > 0);
  CHECK(row.title.mid(row.tail) == QStringLiteral("::_M_construct"));
  const int whole = fm.horizontalAdvance(row.title);
  CHECK(ui::cut_title(fm, row, whole).shown(row.title) == row.title);
  for (const int room : {whole * 3 / 4, whole / 2, whole / 3}) {
    CAPTURE(room);
    const QString shown = ui::cut_title(fm, row, room).shown(row.title);
    CHECK(shown.contains(QChar(0x2026)));
    CHECK(shown.endsWith(QStringLiteral("::_M_construct")));
    CHECK(fm.horizontalAdvance(shown) <= room + 2);  // its parts are rounded apart
  }
}
