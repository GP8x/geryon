// Hover cards and tooltips: one of each in the whole app, what makes them go, and what their
// keys and clicks act on.
#include <doctest/doctest.h>

#include <QAction>
#include <QApplication>
#include <QHeaderView>
#include <QHelpEvent>
#include <QLabel>
#include <QMenu>
#include <QTabBar>
#include <QTest>
#include <QToolBar>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <cstddef>
#include <vector>

#include "fuzz/trial_program.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/listing_view.hh"
#include "minimal_elf.hh"
#include "theme/tips.hh"
#include "ui_support.hh"

using namespace geryon;
using test::Gui;

namespace {

/// What `w` shows for the pointer resting at `at`; nothing drawn by the toolkit.
QString tip_at(QWidget* w, QPoint at) {
  ui::Tips::hide();
  QHelpEvent help(QEvent::ToolTip, at, w->mapToGlobal(at));
  QApplication::sendEvent(w, &help);
  for (const QWidget* top : QApplication::topLevelWidgets()) CHECK_FALSE((top->isVisible() && top->inherits("QTipLabel")));
  return ui::Tips::instance()->text();
}
QString tip_of(QWidget* w) { return tip_at(w, w->rect().center()); }

/// The shown tooltip's card on the screen, without its shadow.
QRect tip_rect() {
  const QWidget* tip = ui::Tips::instance()->shown();
  const auto* card = tip != nullptr ? tip->findChild<ui::TipCard*>() : nullptr;
  return card != nullptr ? QRect(card->mapToGlobal(QPoint(0, 0)), card->size()) : QRect();
}

}  // namespace

TEST_CASE("every tooltip is the same card: a widget's, a tab's, a header's, a row's and a menu's") {
  Gui gui;
  QWidget host;
  auto* column = new QVBoxLayout(&host);
  auto* tabs = new QTabBar(&host);
  tabs->addTab(QStringLiteral("One"));
  tabs->addTab(QStringLiteral("Two"));
  tabs->setTabToolTip(1, QStringLiteral("The second tab"));
  auto* tree = new QTreeWidget(&host);
  tree->setHeaderLabels({QStringLiteral("Name"), QStringLiteral("Size")});
  tree->headerItem()->setToolTip(1, QStringLiteral("In bytes"));
  auto* row = new QTreeWidgetItem(tree, {QStringLiteral("main"), QStringLiteral("6")});
  row->setToolTip(0, QStringLiteral("<b>main</b> <img src=x>"));
  row->setToolTip(1, QStringLiteral("6"));  // what the cell says already
  auto* label = new QLabel(QStringLiteral("Words"), &host);
  label->setToolTip(QStringLiteral("Stop (Esc)"));
  for (QWidget* w : {static_cast<QWidget*>(tabs), static_cast<QWidget*>(tree), static_cast<QWidget*>(label)}) column->addWidget(w);
  host.resize(400, 300);
  host.show();
  REQUIRE(QTest::qWaitForWindowExposed(&host));

  CHECK(tip_at(tabs, tabs->tabRect(1).center()) == QStringLiteral("The second tab"));
  CHECK(tip_at(tabs, tabs->tabRect(0).center()).isEmpty());
  QHeaderView* header = tree->header();
  CHECK(tip_at(header->viewport(), QPoint(header->sectionViewportPosition(1) + 5, header->height() / 2)) == QStringLiteral("In bytes"));
  // A row's words are words, whatever they hold.
  CHECK(tip_at(tree->viewport(), QPoint(header->sectionViewportPosition(0) + 30, tree->visualItemRect(row).center().y())) == QStringLiteral("<b>main</b> <img src=x>"));
  CHECK(tip_at(tree->viewport(), QPoint(header->sectionViewportPosition(1) + 5, tree->visualItemRect(row).center().y())).isEmpty());
  // Keys named in the words are drawn as keys.
  CHECK(tip_of(label) == QStringLiteral("Stop"));
  CHECK(ui::Tips::instance()->keys() == QKeySequence(Qt::Key_Escape));
  QMenu menu;
  menu.setToolTipsVisible(true);
  QAction* a = menu.addAction(QStringLiteral("Run"));
  a->setToolTip(QStringLiteral("Runs it again"));
  menu.popup(host.mapToGlobal(QPoint(20, 20)));
  CHECK(tip_at(&menu, menu.actionGeometry(a).center()) == QStringLiteral("Runs it again"));
  menu.close();
  ui::Tips::hide();
}

TEST_CASE("a tooltip leaves what it's about in view, beside an upright bar's button, and wraps long words") {
  Gui gui;
  QWidget host;
  auto* column = new QVBoxLayout(&host);
  auto* button = new QToolButton(&host);
  button->setToolTip(QStringLiteral("Split Right"));
  auto* rail = new QToolBar(&host);
  rail->setOrientation(Qt::Vertical);
  QAction* find = rail->addAction(QStringLiteral("Find"));
  auto* wordy = new QToolButton(&host);
  wordy->setToolTip(QStringLiteral("The threads, the conversation, the code following the run and its changes, and what each of them is for, at some length: %1").arg(QString(80, QLatin1Char('x'))));
  for (QWidget* w : {static_cast<QWidget*>(button), static_cast<QWidget*>(rail), static_cast<QWidget*>(wordy)}) column->addWidget(w);
  host.show();
  REQUIRE(QTest::qWaitForWindowExposed(&host));
  const auto on_screen = [](const QWidget* w) { return QRect(w->mapToGlobal(QPoint(0, 0)), w->size()); };

  REQUIRE(tip_of(button) == QStringLiteral("Split Right"));
  CHECK_FALSE(tip_rect().intersects(on_screen(button)));
  QWidget* on_rail = rail->widgetForAction(find);
  REQUIRE(tip_of(on_rail) == QStringLiteral("Find"));
  CHECK(tip_rect().left() > on_screen(on_rail).right());
  CHECK(on_screen(on_rail).top() <= tip_rect().center().y());
  CHECK(tip_rect().center().y() <= on_screen(on_rail).bottom());
  REQUIRE_FALSE(tip_of(wordy).isEmpty());
  CHECK(tip_rect().width() <= 400);
  CHECK(tip_rect().height() > 3 * wordy->fontMetrics().height());
  // It goes with the pointer.
  QEvent leave(QEvent::Leave);
  QApplication::sendEvent(wordy, &leave);
  CHECK(ui::Tips::instance()->shown() == nullptr);
}

TEST_CASE("the listing's margin, overview and cut-off fields say what's there, as text") {
  // Sixty-four bytes of data at the entry, which one row can't show.
  auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x400000, 0x200), "cards-tips", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  const program::Address entry = *model.first();
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (auto r = e.set_bookmark(entry, "Note", "to do", "check <b>this</b>"); !r) return std::unexpected(r.error());
    return e.set_comment(entry, edit::CommentKind::Eol, std::string("a <i>comment</i>"));
  }));
  ui::ListingView view(*gui.store, model);
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.go_to(entry);
  view.viewport()->repaint();
  // Down the margin until the row's marks answer.
  QString margin;
  for (int y = 4; y < view.viewport()->height() && margin.isEmpty(); y += 4) margin = tip_at(view.viewport(), QPoint(4, y));
  CAPTURE(margin.toStdString());
  CHECK(margin.contains(QStringLiteral("Note · to do\ncheck <b>this</b>")));
  CHECK(margin.contains(QStringLiteral("End of line\na <i>comment</i>")));
  const QString overview = tip_at(view.viewport(), QPoint(view.viewport()->width() - 3, 2));
  CAPTURE(overview.toStdString());
  CHECK_FALSE(overview.isEmpty());
  CHECK_FALSE(overview.contains(QStringLiteral("<br>")));
  ui::Tips::hide();
}

TEST_CASE("a tooltip's bytes stand in rows of sixteen, and it says how many more there are") {
  std::vector<std::uint8_t> bytes(128);
  for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<std::uint8_t>(i);
  const QStringList few = ui::bytes_text({0x48, 0xb8}, 2).split(QLatin1Char('\n'));
  CHECK(few == QStringList{QStringLiteral("48 b8")});
  const QStringList many = ui::bytes_text(bytes, 560).split(QLatin1Char('\n'));
  REQUIRE(many.size() == 9);
  CHECK(many[0] == QStringLiteral("0000  00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f"));
  CHECK(many[7].startsWith(QStringLiteral("0070  70 71")));
  CHECK(many[8] == QStringLiteral("… 560 bytes in all"));
}

TEST_CASE("the references button over the listing names each caller on a line, as text") {
  auto trial = test::TrialProgram::load(test::minimal_elf_x86_64(0x400000, 0x200), "cards-callers", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  const program::Address first = *model.first();
  const auto at = [&](std::uint64_t offset) { return program::Address{first.space, first.offset + offset}; };
  // Two functions that call a third.
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    const auto bytes = [&](std::uint64_t offset, std::initializer_list<int> values) -> Result<void> {
      std::vector<std::byte> out;
      for (const int v : values) out.push_back(static_cast<std::byte>(v));
      return e.write_bytes(at(offset), out, model, true);
    };
    if (auto r = bytes(0x00, {0xe8, 0x0b, 0, 0, 0, 0xc3}); !r) return r;
    if (auto r = bytes(0x08, {0xe8, 0x03, 0, 0, 0, 0xc3}); !r) return r;
    return bytes(0x10, {0xc3});
  }));
  for (const std::uint64_t offset : {0x10, 0x00, 0x08}) {
    REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
      if (auto r = e.disassemble(at(offset), model); !r) return std::unexpected(r.error());
      if (offset == 0) return {};  // the entry point has its function
      if (auto r = e.create_function_at(at(offset), model); !r) return std::unexpected(r.error());
      return {};
    }));
  }
  ui::ListingView view(*gui.store, model);
  view.resize(900, 500);
  view.show();
  REQUIRE(QTest::qWaitForWindowExposed(&view));
  view.go_to(at(0x10));
  view.viewport()->repaint();
  REQUIRE(view.strip() != nullptr);
  const QString said = tip_at(view.strip(), view.strip()->chip_rect(0).center());
  CAPTURE(said.toStdString());
  CHECK(said.split(QLatin1Char('\n')).size() == 2);
  CHECK_FALSE(said.contains(QLatin1Char('<')));
  ui::Tips::hide();
}
