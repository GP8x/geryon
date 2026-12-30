// The cards that open where the pointer rests: what they say, how large they are, what makes them
// go, and what their keys and buttons act on.

#include <doctest/doctest.h>

#include <QAction>
#include <QClipboard>
#include <QCursor>
#include <QElapsedTimer>
#include <QGuiApplication>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QScrollBar>
#include <QSignalSpy>
#include <QTest>
#include <QToolButton>
#include <QWheelEvent>

#include <DockWidget.h>

#include "fuzz/trial_program.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/ui/assistant_pill.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/hover_popup.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/program_document.hh"
#include "minimal_elf.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

/// Longer than a card waits for the pointer once that has left.
constexpr int kGoneMs = 450;

/// The pointer comes to `at` in `w`.
void point(QWidget* w, QPoint at) {
  const QPointF global = w->mapToGlobal(QPointF(at));
  QCursor::setPos(global.toPoint());
  QMouseEvent move(QEvent::MouseMove, at, global, Qt::NoButton, Qt::NoButton, Qt::NoModifier);
  QCoreApplication::sendEvent(w, &move);
}
void leave(QWidget* w) {
  QEvent event(QEvent::Leave);
  QCoreApplication::sendEvent(w, &event);
}
void turn_wheel(QWidget* w) {
  const QPointF at = QRectF(w->rect()).center();
  QWheelEvent event(at, w->mapToGlobal(at), {}, QPoint(0, -120), Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
  QCoreApplication::sendEvent(w, &event);
}

/// A program of three functions, `caller` calling `one` and `two`, and its listing in a window.
struct Rows {
  std::unique_ptr<TrialProgram> trial;
  Gui gui;
  program::Address caller, one, two;
  QPushButton* button = nullptr;
  QLineEdit* field = nullptr;
  std::unique_ptr<ui::ListingView> view;

  static std::unique_ptr<Rows> open() {
    // At 0x30, CALL one, CALL two, RET; one and two each MOV EAX,0x4e595247, RET.
    std::vector<std::byte> elf = minimal_elf_x86_64(0x400000, 0x200);
    const std::pair<unsigned, std::vector<unsigned>> code[] = {{0x1030, {0xe8, 0xdb, 0xff, 0xff, 0xff, 0xe8, 0xe6, 0xff, 0xff, 0xff, 0xc3}},
                                                               {0x1010, {0xb8, 0x47, 0x52, 0x59, 0x4e, 0xc3}},
                                                               {0x1020, {0xb8, 0x47, 0x52, 0x59, 0x4e, 0xc3}}};
    for (const auto& [at, bytes] : code) {
      for (std::size_t i = 0; i < bytes.size(); ++i) elf[at + i] = static_cast<std::byte>(bytes[i]);
    }
    auto trial = TrialProgram::load(std::move(elf), "hover-rows", "Executable and Linking Format (ELF)");
    if (trial == nullptr) return nullptr;
    auto out = std::make_unique<Rows>();
    out->trial = std::move(trial);
    out->start();
    return out;
  }

  void start() {
    listing::ListingModel& model = trial->model();
    const program::Address entry = *model.first();
    one = {entry.space, entry.offset + 0x10};
    two = {entry.space, entry.offset + 0x20};
    caller = {entry.space, entry.offset + 0x30};
    REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
      for (const program::Address& a : {caller, one, two}) {
        if (model.is_instruction(a)) continue;
        if (auto r = e.disassemble(a, model); !r) return std::unexpected(r.error());
      }
      return {};
    }));
    REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
      for (const program::Address& a : {caller, one, two}) {
        if (model.function_at(a) != nullptr) continue;
        if (auto r = e.create_function_at(a, model); !r) return std::unexpected(r.error());
      }
      return {};
    }));
    REQUIRE(gui.store->set("listing.hover.delay", std::int64_t{0}, settings::Scope::User));
    QWidget* window = gui.window.get();
    window->resize(900, 640);
    view = std::make_unique<ui::ListingView>(*gui.store, model, window);
    view->setGeometry(0, 80, 900, 420);
    button = new QPushButton(QStringLiteral("Beside it"), window);
    button->setGeometry(10, 520, 160, 30);
    field = new QLineEdit(window);
    field->setGeometry(200, 520, 160, 30);
    window->show();
    window->activateWindow();
    REQUIRE(QTest::qWaitForWindowActive(window));
    for (QWidget* w : {static_cast<QWidget*>(view.get()), static_cast<QWidget*>(button), static_cast<QWidget*>(field)}) {
      w->show();
      w->raise();
    }
    view->reload();
    view->setFocus();
    aside();
    view->go_to(caller);
    QCoreApplication::processEvents();
  }

  /// The pointer where no card comes under it.
  void aside() const { QCursor::setPos(gui.window->mapToGlobal(QPoint(gui.window->width() - 2, gui.window->height() - 2))); }
  [[nodiscard]] QPoint middle() const { return view->viewport()->mapToGlobal(QPoint(60, 60)); }
  [[nodiscard]] static QString name(program::Address a) { return QStringLiteral("FUN_") + QString::fromStdString(program::ghidra_address_string(a)); }
  [[nodiscard]] const ui::HoverPopup* card() const {
    const ui::HoverPopup* h = view->hover_popup();
    return h != nullptr && h->isVisible() ? h : nullptr;
  }
  /// The pointer along the rows, top to bottom, until a card says `words`.
  bool rest_on(const QString& words) {
    QWidget* rows = view->viewport();
    for (int y = 2; y < rows->height(); y += 5) {
      for (int x = 2; x < rows->width(); x += 7) {
        QMouseEvent move(QEvent::MouseMove, QPointF(x, y), rows->mapToGlobal(QPointF(x, y)), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
        QCoreApplication::sendEvent(rows, &move);
        QCoreApplication::processEvents();
        if (card() != nullptr && card()->text().contains(words)) return true;
      }
    }
    return false;
  }
  /// The function card of `one`, as a call's hover opens it.
  ui::HoverPopup& show_one() {
    if (view->hover_popup() == nullptr) REQUIRE(rest_on(name(one) + QLatin1Char('(')));
    ui::HoverPopup* h = view->hover_popup();
    h->dismiss();
    REQUIRE(h->show_function(one, middle()));
    REQUIRE(h->isVisible());
    return *h;
  }
};

/// A window at corpus_main, and its C.
struct Code : Talk {
  ui::DecompilerTab* c_tab = nullptr;
  ui::DecompilerView* c = nullptr;

  explicit Code(const std::filesystem::path& projects) : Talk(projects) {
    for (ui::EditorTab* there : window->editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(there)) c_tab = found;
    }
    REQUIRE(c_tab != nullptr);
    c = c_tab->view();
    REQUIRE(wait_for([&] { return c->text().contains(QStringLiteral("corpus_main")); }));
    REQUIRE(gui->store->set("listing.hover.delay", std::int64_t{0}, settings::Scope::User));
    window->activateWindow();
    (void)QTest::qWaitForWindowActive(window);
  }
  void press(const char* id) const {
    QAction* a = window->commands().action(QString::fromLatin1(id));
    REQUIRE(a != nullptr);
    a->trigger();
    QCoreApplication::processEvents();
  }
  /// Where `word` is on the first row of the C that has `row`: its middle, or `after` px past its end.
  [[nodiscard]] std::optional<QPoint> spot(const QString& row, const QString& word, int after = 0) const {
    for (int i = 0; i < c->row_count(); ++i) {
      const QString text = c->row_text(i);
      const qsizetype at = text.contains(row) ? text.indexOf(word) : -1;
      if (at < 0) continue;
      const QRectF cells = c->cells(i, static_cast<int>(at), static_cast<int>(at + word.size()));
      return after > 0 ? QPointF(cells.right() + after, cells.center().y()).toPoint() : cells.center().toPoint();
    }
    return std::nullopt;
  }
  [[nodiscard]] const ui::HoverPopup* card() const {
    for (const auto* h : c_tab->findChildren<ui::HoverPopup*>()) {
      if (h->isVisible()) return h;
    }
    return nullptr;
  }
  /// The pointer on `at` in the C, from beside it, till a card shows there.
  const ui::HoverPopup* rest_on(std::optional<QPoint> at) {
    REQUIRE(at);
    if (card() != nullptr) const_cast<ui::HoverPopup*>(card())->dismiss();
    leave(c->viewport());
    point(c->viewport(), *at);
    wait_for([&] { return card() != nullptr; }, 2000);
    return card();
  }
};

}  // namespace

TEST_CASE("a hover card is as large as what it says, whatever the card before it said") {
  const auto t = Rows::open();
  if (t == nullptr) return;
  const auto size_of = [&](ui::HoverPopup& h) {
    REQUIRE(h.show_function(t->one, t->middle()));
    return h.card_rect().size();
  };
  ui::HoverPopup alone(*t->gui.store, t->trial->model(), t->view.get());
  const QSize own = size_of(alone);
  alone.dismiss();
  ui::HoverPopup used(*t->gui.store, t->trial->model(), t->view.get());
  used.show_listing(t->two, t->middle());
  CHECK(used.card_rect().width() > own.width());
  CHECK(used.card_rect().height() > own.height());
  CHECK(size_of(used) == own);
  used.show_address(t->one, {}, t->middle());
  CHECK(size_of(used) == own);
  CHECK(used.card()->size() == own - QSize(2, 2));  // and what's on it fills it
  // Near the window's edges it's clear of the pointer, its shadow too: that would leave the view.
  const QRect window = t->gui.window->geometry();
  for (const QPoint& at : {window.topLeft(), window.topRight(), window.bottomLeft(), window.bottomRight(), window.center()}) {
    REQUIRE(used.show_function(t->one, at));
    CHECK_FALSE(used.geometry().contains(at));
    used.show_listing(t->two, at);
    CHECK_FALSE(used.geometry().contains(at));
  }
}

TEST_CASE("a preview of the listing has as many lines however far apart they are") {
  const auto t = Rows::open();
  if (t == nullptr) return;
  const auto lines = [&] {
    ui::HoverPopup h(*t->gui.store, t->trial->model(), t->view.get());
    h.show_listing(t->two, t->middle());
    const auto* shown = h.findChild<ui::ListingView*>();
    REQUIRE(shown != nullptr);
    return static_cast<int>(shown->viewport()->height() / shown->row_height());
  };
  const int before = lines();
  REQUIRE(before > 1);
  REQUIRE(t->gui.store->set("appearance.code_font.line_spacing", 1.5, settings::Scope::User));
  CHECK(lines() == before);
}

TEST_CASE("a card's keys do what they say to what it shows, wherever the cursor is, and only while its view has the keyboard") {
  const auto t = Rows::open();
  if (t == nullptr) return;
  QSignalSpy references(t->view.get(), &ui::ListingView::references_wanted);
  const QKeySequence keys = t->gui.window->commands().action(QStringLiteral("nav.show_references"))->shortcut();
  REQUIRE(keys.count() == 1);
  REQUIRE(t->view->cursor_address() == t->caller);
  CHECK(t->show_one().text().contains(QStringLiteral("references [")));
  QTest::keyClick(t->view.get(), keys[0].key(), keys[0].keyboardModifiers());
  REQUIRE(references.size() == 1);
  CHECK(references[0][0].value<program::Address>() == t->one);
  CHECK(t->card() == nullptr);
  CHECK(t->view->cursor_address() == t->caller);
  CHECK(t->show_one().text().contains(QStringLiteral("go [Enter]")));
  QTest::keyClick(t->view.get(), Qt::Key_Return);
  CHECK(t->view->cursor_address() == t->one);
  CHECK(t->card() == nullptr);
  // Someone typing elsewhere: no keys on it, and Enter is the field's.
  t->view->go_to(t->caller);
  t->field->setFocus();
  QSignalSpy entered(t->field, &QLineEdit::returnPressed);
  const QString said = t->show_one().text();
  CAPTURE(said.toStdString());
  CHECK_FALSE(said.contains(QLatin1Char('[')));
  QTest::keyClick(t->field, Qt::Key_Return);
  CHECK(entered.size() == 1);
  CHECK(t->view->cursor_address() == t->caller);
}

TEST_CASE("a card that isn't pinned goes at a scroll, a key, a box or a press elsewhere, and what was pressed answers at once") {
  const auto t = Rows::open();
  if (t == nullptr) return;
  t->show_one();
  turn_wheel(t->view->viewport());
  CHECK(t->card() == nullptr);
  t->view->go_to(t->caller);
  t->show_one();
  QTest::keyClick(t->view.get(), Qt::Key_Down);
  CHECK(t->card() == nullptr);
  CHECK(t->view->cursor_address() != t->caller);  // and the key does what it does
  t->show_one();
  QWidget box(t->gui.window.get(), Qt::Dialog);
  box.show();
  CHECK(t->card() == nullptr);
  box.hide();
  t->gui.window->activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(t->gui.window.get()));
  t->view->setFocus();
  QSignalSpy pressed(t->button, &QPushButton::clicked);
  t->show_one();
  QTest::mouseClick(t->button, Qt::LeftButton);
  CHECK(pressed.size() == 1);
  CHECK(t->card() == nullptr);
  // Left, it waits for the pointer a moment.
  t->view->setFocus();
  t->show_one();
  leave(t->view->viewport());
  CHECK(t->card() != nullptr);
  QTest::qWait(kGoneMs);
  CHECK(t->card() == nullptr);
  // And where only the moves over something else say so.
  t->show_one();
  for (int i = 0; i < 12; ++i) {
    point(t->button, QPoint(20 + i, 10));
    QTest::qWait(kGoneMs / 10);
  }
  CHECK(t->card() == nullptr);
  // Pinned with Ctrl it stays, until a press elsewhere or Escape.
  t->show_one();
  QTest::keyPress(t->view.get(), Qt::Key_Control, Qt::ControlModifier);
  QTest::keyRelease(t->view.get(), Qt::Key_Control);
  REQUIRE(t->card() != nullptr);
  CHECK(t->card()->pinned());
  turn_wheel(t->view->viewport());
  leave(t->view->viewport());
  QTest::qWait(kGoneMs);
  CHECK(t->card() != nullptr);
  QTest::mouseClick(t->button, Qt::LeftButton);
  CHECK(pressed.size() == 2);
  CHECK(t->card() == nullptr);
  t->view->setFocus();
  t->show_one().pin();
  QTest::keyClick(t->view.get(), Qt::Key_Escape);
  CHECK(t->card() == nullptr);
  // Ctrl that starts a shortcut keeps nothing open.
  t->show_one();
  QTest::keyPress(t->view.get(), Qt::Key_Control, Qt::ControlModifier);
  QTest::keyClick(t->view.get(), Qt::Key_C, Qt::ControlModifier);
  CHECK(t->card() == nullptr);
}

TEST_CASE("an address and a type have rows, a click on one copying it as it is") {
  const auto t = Rows::open();
  if (t == nullptr) return;
  ui::HoverPopup& h = t->show_one();
  h.show_address(program::Address{t->one.space, t->one.offset + 5}, {QStringLiteral("Mine <b>")}, t->middle());
  const QString said = h.text();
  CAPTURE(said.toStdString());
  const QString place = QStringLiteral("%1 + 0x5").arg(Rows::name(t->one));
  CHECK(said.contains(QStringLiteral("In: ") + place));
  CHECK(said.contains(QStringLiteral("Image base: + 0x")));
  CHECK(said.contains(QStringLiteral("Layers: Mine <b>")));  // words, whatever is in them
  const QRectF row = h.card()->hit_rect(QStringLiteral("copy:") + place);
  REQUIRE_FALSE(row.isEmpty());
  QTest::mouseClick(h.card(), Qt::LeftButton, {}, row.center().toPoint());
  CHECK(QGuiApplication::clipboard()->text() == place);
  CHECK(h.isVisible());
  const program::DataTypeManager& types = t->trial->model().types();
  const program::DataTypeRecord* header = types.listed_named("/ELF/Elf64_Ehdr");
  REQUIRE(header != nullptr);
  QSignalSpy wanted(&h, &ui::HoverPopup::type_wanted);
  h.show_type(header->id, t->middle());
  const QString type = h.text();
  CAPTURE(type.toStdString());
  CHECK(type.startsWith(QStringLiteral("Elf64_Ehdr\n")));
  CHECK(type.contains(QStringLiteral("Size: 64 bytes")));
  CHECK(type.contains(QStringLiteral("From: /ELF")));
  QTest::keyClick(t->view.get(), Qt::Key_Return);
  REQUIRE(wanted.size() == 1);
  CHECK(wanted[0][0].toLongLong() == header->id);
}

TEST_CASE("a card over the C goes when the pointer leaves it, for its minimap too, and when it shows another function" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  // The card of the function's own name, wherever the name is by then: the code may still be laid out again.
  const auto rest_on_name = [&]() -> const ui::HoverPopup* {
    QElapsedTimer since;
    since.start();
    while (since.elapsed() < 20000) {
      const auto at = t.spot(QStringLiteral("corpus_main("), QStringLiteral("corpus_main"));
      if (const ui::HoverPopup* up = at ? t.rest_on(at) : nullptr; up != nullptr) return up;
      QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    }
    return nullptr;
  };
  // A function's own name has the card a called one's has.
  const ui::HoverPopup* card = rest_on_name();
  REQUIRE(card != nullptr);
  CHECK(card->text().contains(QStringLiteral("corpus_main(")));
  CHECK(card->text().contains(QStringLiteral("At: ")));
  QCursor::setPos(t.window->mapToGlobal(QPoint(2, 2)));
  leave(t.c->viewport());
  QTest::qWait(kGoneMs);
  CHECK(t.card() == nullptr);
  // Its minimap, there where the code is taller than the view: larger letters in a lower window, and room beside the map.
  t.window->ai_commands().assistant_dock()->toggleView(false);
  t.window->resize(t.window->width(), 600);
  REQUIRE(t.gui->store->set("appearance.code_font.size", 24.0, settings::Scope::User));
  CAPTURE(t.c->viewport()->width());
  CAPTURE(t.c->viewport()->height());
  CAPTURE(t.c->row_count());
  REQUIRE(wait_for([&] { return !t.c->minimap().isEmpty(); }, 5000));
  card = rest_on_name();
  REQUIRE(card != nullptr);
  const QPoint map(t.c->minimap().center().x(), t.c->minimap().top() + 4);  // over the card, which may lie on the map's middle
  REQUIRE_FALSE(card->card_rect().contains(t.c->viewport()->mapToGlobal(map)));
  point(t.c->viewport(), map);
  QTest::qWait(kGoneMs);
  CHECK(t.card() == nullptr);
  REQUIRE(rest_on_name() != nullptr);
  const auto other = t.tab->view()->model().find("_start");
  REQUIRE(other);
  t.tab->view()->go_to(*other);
  REQUIRE(wait_for([&] { return t.c_tab->function_entry() == other; }));
  CHECK(t.card() == nullptr);
}

TEST_CASE("no card comes up over a name that's being typed, nor stays there" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  const auto name = t.spot(QStringLiteral("corpus_main("), QStringLiteral("corpus_main"));
  REQUIRE(name);
  QTest::mouseClick(t.c->viewport(), Qt::LeftButton, {}, *name);
  t.c->setFocus();
  REQUIRE(t.rest_on(name) != nullptr);
  t.press("edit.label");
  REQUIRE(wait_for([&] { return t.window->findChild<ui::InPlaceEdit*>() != nullptr; }, 3000));
  CHECK(t.card() == nullptr);
  leave(t.c->viewport());
  point(t.c->viewport(), *name);
  QTest::qWait(150);
  CHECK(t.card() == nullptr);
}

TEST_CASE("a variable's card in the C has its declaration, where all of it is and how large that is, on its declaration too" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  const auto said = [&](const QString& row, const QString& word) {
    const ui::HoverPopup* card = t.rest_on(t.spot(row, word));
    return card != nullptr ? card->text() : QString();
  };
  const QString parameter = said(QStringLiteral("corpus_main("), QStringLiteral(" n)"));
  CAPTURE(parameter.toStdString());
  CHECK(parameter.startsWith(QStringLiteral("int n\n")));
  CHECK(parameter.contains(QStringLiteral("Storage: EDI:4")));
  CHECK(parameter.contains(QStringLiteral("Size: 4 bytes")));
  const QString declared = said(QStringLiteral("*pcVar1;"), QStringLiteral("pcVar1"));
  CAPTURE(declared.toStdString());
  CHECK(declared.startsWith(QStringLiteral("char *pcVar1\n")));
  CHECK(declared.contains(QStringLiteral("Size: 8 bytes")));
  CHECK_FALSE(declared.contains(QStringLiteral("register")));
  const QString used = said(QStringLiteral("pcVar1 = "), QStringLiteral("pcVar1"));
  CAPTURE(used.toStdString());
  CHECK(used == declared);
}

TEST_CASE("who made an AI's name is over what it names, on the name and its mark, and the buttons are for that change alone" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  t.mock.answer(json::array({{{"content", R"({"function": {"name": "report_size", "confidence": 0.8}, "variables": [{"old": "pcVar1", "new": "size_word", "confidence": 0.85, "reason": "big or small"}]})"}}}));
  t.press("ai.action.name");
  REQUIRE(wait_for([&] { return t.work->pending() == 2; }));
  REQUIRE(t.work->accept(t.work->review().front().id, {0, 1}));
  REQUIRE(wait_for([&] { return t.c->text().contains(QStringLiteral("report_size")) && t.c->text().contains(QStringLiteral("size_word")); }, 20000));
  listing::ListingModel& model = t.tab->view()->model();
  const program::Address entry = *t.c_tab->function_entry();
  const QString row = QStringLiteral("report_size"), name = QStringLiteral("report_size");
  const auto of_both = [](const ui::HoverPopup* card) {
    REQUIRE(card != nullptr);
    const QString said = card->text();
    CAPTURE(said.toStdString());
    CHECK(said.startsWith(QStringLiteral("AI · reviewed · Name")));
    CHECK(said.contains(QStringLiteral("corpus_main → report_size")));
    CHECK(said.contains(QStringLiteral("Revert")));
    CHECK(said.contains(QStringLiteral("Open transcript")));
    CHECK(said.contains(QStringLiteral("At: ")));  // the function's, under it
    return said;
  };
  const QString on_name = of_both(t.rest_on(t.spot(row, name)));
  CHECK(of_both(t.rest_on(t.spot(row, name, 4))) == on_name);
  // A press on the mark keeps it open.
  const QPoint mark = *t.spot(row, name, 4);
  QTest::mouseClick(t.c->viewport(), Qt::LeftButton, {}, mark);
  REQUIRE(t.card() != nullptr);
  CHECK(t.card()->pinned());
  // In the listing the same.
  auto* listing = t.tab->view();
  listing->go_to(entry);
  QCursor::setPos(t.window->mapToGlobal(QPoint(2, 2)));
  bool there = false;
  for (int y = 2; y < listing->viewport()->height() && !there; y += 5) {
    for (int x = 2; x < listing->viewport()->width() && !there; x += 7) {
      QMouseEvent move(QEvent::MouseMove, QPointF(x, y), listing->viewport()->mapToGlobal(QPointF(x, y)), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
      QCoreApplication::sendEvent(listing->viewport(), &move);
      QCoreApplication::processEvents();
      const ui::HoverPopup* card = listing->hover_popup();
      there = card != nullptr && card->isVisible() && card->text() == on_name;
    }
  }
  CHECK(there);
  // Its button: this name alone, the cursor where it was.
  const auto state = [&](const std::string& about) { return listing::recorded_provenance(model, entry, about); };
  const program::Address elsewhere = *model.find("_start");
  REQUIRE(state("var:@size_word") == program::Provenance::AiReviewed);
  listing->go_to(elsewhere);
  Q_EMIT listing->hover_popup()->card()->clicked(QStringLiteral("ai.mark_mine"));
  CHECK_FALSE(state(program::about_name(model.function_at(entry)->symbol->id)).has_value());
  CHECK(state("var:@size_word") == program::Provenance::AiReviewed);
  CHECK(listing->cursor_address() == elsewhere);
}

TEST_CASE("the Assistant's card opens where the pointer rests, goes when that leaves, and takes no click meant for something else" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  ui::AssistantPill* pill = t.window->assistant_pill();
  REQUIRE(pill->isVisible());
  QCursor::setPos(t.window->mapToGlobal(QPoint(2, 2)));
  CHECK(pill->card() == nullptr);
  point(pill, pill->rect().center());
  REQUIRE(wait_for([&] { return pill->card() != nullptr; }, 5000));
  CHECK_FALSE(pill->card()->pinned());
  // As large as what it holds: nothing of that ends outside it.
  for (const QWidget* w : pill->card()->findChildren<QWidget*>()) {
    if (!w->isVisible()) continue;
    CAPTURE(w->objectName().toStdString());
    CHECK(pill->card()->card_rect().contains(QRect(w->mapToGlobal(QPoint(0, 0)), w->size())));
  }
  QCursor::setPos(t.window->mapToGlobal(QPoint(2, 2)));
  leave(pill);
  QTest::qWait(kGoneMs);
  CHECK(pill->card() == nullptr);
  // A press elsewhere is for what's there.
  pill->open_card(false);
  REQUIRE(pill->card() != nullptr);
  t.tab->view()->go_to(*t.tab->view()->model().find("_start"));
  const program::Address before = t.tab->view()->cursor_address();
  REQUIRE(pill->card() != nullptr);
  QTest::mouseClick(t.tab->view()->viewport(), Qt::LeftButton, {}, QPoint(200, t.tab->view()->viewport()->height() / 2));
  CHECK(pill->card() == nullptr);
  CHECK(t.tab->view()->cursor_address() != before);
  // And one on the pill still shows or hides the Assistant.
  auto* dock = t.window->ai_commands().assistant_dock();
  if (!dock->isClosed()) dock->toggleView(false);
  pill->open_card(false);
  QTest::mouseClick(pill, Qt::LeftButton);
  CHECK(pill->card() == nullptr);
  CHECK_FALSE(dock->isClosed());
  // To stay: until Escape.
  QTest::mouseClick(pill, Qt::RightButton);
  REQUIRE(pill->card() != nullptr);
  CHECK(pill->card()->pinned());
  leave(pill);
  QTest::qWait(kGoneMs);
  CHECK(pill->card() != nullptr);
  // Switch: the profiles in a menu over it, which Escape closes first.
  auto* change = pill->card()->findChild<QToolButton*>(QStringLiteral("AssistantSwitchProfile"));
  REQUIRE(change != nullptr);
  QTest::mouseClick(change, Qt::LeftButton);
  auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
  REQUIRE(menu != nullptr);
  CHECK(menu->actions().front()->text().startsWith(QStringLiteral("mock\t")));
  CHECK(pill->card() != nullptr);
  QTest::keyClick(menu, Qt::Key_Escape);
  CHECK(QApplication::activePopupWidget() == nullptr);
  REQUIRE(pill->card() != nullptr);
  QTest::keyClick(t.window, Qt::Key_Escape);
  CHECK(pill->card() == nullptr);
}
