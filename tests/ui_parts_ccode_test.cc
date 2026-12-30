// What the C shows and offers, and what the AI shows in the code views.

#include <doctest/doctest.h>

#include <QAction>
#include <QImage>
#include <QLabel>
#include <QMenu>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollBar>
#include <QTableView>
#include <QToolButton>
#include <QTreeView>

#include <cmath>

#include "geryon/ai/actions.hh"
#include "geryon/ai/brief.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/code_units.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/brief_tab.hh"
#include "geryon/ui/code_ai.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/notes_tab.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/proposed_edit.hh"
#include "geryon/ui/review_bar.hh"
#include "geryon/ui/row_painter.hh"
#include "geryon/ui/table_panel.hh"
#include "ui_talk.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

using Kind = decomp::CToken::Kind;

/// C from its words: each line how far it's indented, then its tokens.
struct Word {
  std::string text;
  Kind kind = Kind::Syntax;
};
struct Line {
  int indent = 0;
  std::vector<Word> words;
};

std::shared_ptr<const decomp::DecodedFunction> c_of(const std::vector<Line>& lines) {
  auto f = std::make_shared<decomp::DecodedFunction>();
  for (const Line& line : lines) {
    decomp::CLine made;
    made.indent = line.indent;
    for (const Word& w : line.words) {
      decomp::CToken t;
      t.text = w.text;
      t.kind = w.kind;
      made.tokens.push_back(t);
    }
    f->lines.push_back(std::move(made));
  }
  return f;
}

/// int zoo::classify(Record *r,int flags), with three variables and two statements.
std::shared_ptr<const decomp::DecodedFunction> classify() {
  return c_of({{},
               {0, {{"int", Kind::Type}, {" "}, {"zoo"}, {"::"}, {""}, {"classify", Kind::FunctionName}, {"("}, {"Record", Kind::Type}, {" "}, {"*"}, {"r", Kind::Variable}, {","},
                    {"int", Kind::Type}, {" "}, {"flags", Kind::Variable}, {")"}}},
               {},
               {0, {{"{"}}},
               {2, {{"Packed", Kind::Type}, {" "}, {"PVar1", Kind::Variable}, {";"}}},
               {2, {{"uint", Kind::Type}, {" "}, {"uVar2", Kind::Variable}, {";"}}},
               {2, {{"uint", Kind::Type}, {" "}, {"uVar3", Kind::Variable}, {";"}}},
               {},
               {2, {{"uVar3", Kind::Variable}, {" "}, {"="}, {" "}, {"uVar2", Kind::Variable}, {" "}, {"+"}, {" "}, {"flags", Kind::Variable}, {";"}}},
               {2, {{"return", Kind::Syntax}, {" "}, {"uVar3", Kind::Variable}, {";"}}},
               {0, {{"}"}}}});
}

using Proposal = ui::DecompilerView::InlineProposal;

Proposal proposed(int index, std::string kind, std::string now, std::string then, std::string name = {}, std::string type = {}) {
  Proposal p;
  p.run = QStringLiteral("run");
  p.index = index;
  p.kind = std::move(kind);
  p.now = std::move(now);
  p.proposed = std::move(then);
  p.name = std::move(name);
  p.type = std::move(type);
  return p;
}

/// Four changes to the signature, two to uVar3's declaration.
std::vector<Proposal> six_changes() {
  return {proposed(0, "Rename function", "classify", "score_record"),
          proposed(1, "Rename variable", "flags", "options"),
          proposed(2, "Set return type", "int classify(Record * r, int flags)", "uint classify(Record * r, int flags)"),
          proposed(3, "Retype variable", "int", "uint", "flags", "uint"),
          proposed(4, "Rename variable", "uVar3", "bonus"),
          proposed(5, "Retype variable", "uint", "NoSuchType *", "uVar3", "NoSuchType *")};
}

std::vector<int> rows_of(const ui::DecompilerView& view, const QString& diff) {
  std::vector<int> out;
  for (int i = 0; i < view.row_count(); ++i) {
    if (view.diff_of(i) == diff) out.push_back(i);
  }
  return out;
}

QColor themed(const char* token) { return ui::ThemeManager::instance()->color(token); }

/// How many pixels of a part of a picture are `color`.
int inked(const QImage& image, const QRectF& part, const QColor& color) {
  const QRect in = part.toAlignedRect().intersected(image.rect());
  int n = 0;
  for (int y = in.top(); y <= in.bottom(); ++y) {
    for (int x = in.left(); x <= in.right(); ++x) n += image.pixelColor(x, y).rgb() == color.rgb() ? 1 : 0;
  }
  return n;
}

/// The view's page, `width` by `height`, in sight.
struct Page : Gui {
  ui::DecompilerView view{*store};
  explicit Page(int width = 900, int height = 600) {
    view.resize(width, height);
    view.show();
    REQUIRE(QTest::qWaitForWindowExposed(&view));
  }
  /// Where `word` is on a row.
  [[nodiscard]] QRectF word(int row, const QString& word) const {
    const int at = static_cast<int>(view.row_text(row).indexOf(word));
    REQUIRE(at >= 0);
    return view.cells(row, at, at + static_cast<int>(word.size()));
  }
  void click(const QRectF& at) {
    QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, at.center().toPoint());
    view.viewport()->repaint();
  }
};

/// A window at corpus_main, and its C.
struct Code : Talk {
  ui::DecompilerTab* c_tab = nullptr;
  ui::DecompilerView* c = nullptr;
  program::Address corpus_main;

  explicit Code(const std::filesystem::path& projects) : Talk(projects) {
    corpus_main = *model().find("corpus_main");
    for (ui::EditorTab* there : window->editor().all_tabs()) {
      if (auto* found = qobject_cast<ui::DecompilerTab*>(there)) c_tab = found;
    }
    REQUIRE(c_tab != nullptr);
    c = c_tab->view();
    REQUIRE(wait_for([&] { return c->text().contains(QStringLiteral("corpus_main")); }));
  }
  [[nodiscard]] listing::ListingModel& model() const { return tab->view()->model(); }
  void press(const char* id) const {
    QAction* a = window->commands().action(QString::fromLatin1(id));
    REQUIRE(a != nullptr);
    a->trigger();
    QCoreApplication::processEvents();
  }
  /// Two names proposed for corpus_main, waiting.
  void propose_names() {
    mock.answer(json::array({{{"content", R"({"function": {"name": "report_size", "confidence": 0.8}, "variables": [{"old": "pcVar1", "new": "size_word", "confidence": 0.85, "reason": "big or small"}]})"}}}));
    press("ai.action.name");
    REQUIRE(wait_for([&] { return work->pending() == 2; }));
  }
};

/// The first data the program defines, of its own memory.
std::optional<program::Address> some_data(const listing::ListingModel& model) {
  for (const auto& [at, unit] : model.code_units()) {
    if (unit.is_instruction() || model.function_containing(at) != nullptr) continue;
    if (const auto here = model.defined_unit(at); here && !here->instruction && here->first == at) return at;
  }
  return std::nullopt;
}

}  // namespace

TEST_CASE("over data the C offers nothing that can't work, and disassembling there changes nothing and says why" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  const std::shared_ptr<ui::ProgramDocument> document = t.tab->document();
  const std::optional<program::Address> data = some_data(t.model());
  REQUIRE(data);
  t.tab->view()->go_to(*data);
  REQUIRE(wait_for([&] { return t.c->function() == nullptr && t.c->empty_state()->isVisible(); }));
  CHECK(t.c->empty_state()->buttons().isEmpty());
  const std::size_t bookmarks = document->program().bookmarks()->size();
  REQUIRE_FALSE(document->unsaved());
  t.press("edit.disassemble");
  CHECK(document->program().bookmarks()->size() == bookmarks);
  CHECK_FALSE(document->unsaved());
  CHECK_FALSE(document->can_undo());
  const QString message = said(*t.window);
  CAPTURE(message.toStdString());
  CHECK(message.contains(QStringLiteral("there is data here")));
  // Over bytes nothing defines, both can work.
  t.press("edit.clear");
  REQUIRE(wait_for([&] { return t.c->empty_state()->buttons().size() == 2; }, 5000));
}

TEST_CASE("what the AI knows of a function shows in the listing and in Functions, as it does over the C" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  t.propose_names();
  const auto facts = ui::ai_facts(t.model(), t.corpus_main);
  REQUIRE(facts);
  CHECK(facts->waiting == 2);
  CHECK(facts->threads == ui::ai_facts(t.tab->document()->listing(), t.corpus_main)->threads);
  t.tab->view()->go_to(t.corpus_main);
  CHECK(wait_for([&] { return t.tab->view()->strip()->text().contains(QStringLiteral("2 waiting")); }, 5000));
  // Its row in Functions, in the panel's AI column.
  t.press("view.panel.functions");
  REQUIRE(t.gui->store->set(ui::panel_columns_key("functions"), settings::StringList{"name", "ai_state"}, settings::Scope::User));
  const auto row_of = [&](const QString& name) {
    for (const auto* panel : t.window->findChildren<ui::TablePanel*>()) {
      if (panel->id() != "functions") continue;
      const QAbstractItemModel* rows = panel->view()->model();
      for (int r = 0; r < rows->rowCount(); ++r) {
        if (rows->index(r, 0).data().toString() == name) return rows->index(r, 1).data().toString();
      }
    }
    return QStringLiteral("no row");
  };
  CHECK(wait_for([&] { return row_of(QStringLiteral("corpus_main")) == QStringLiteral("2 waiting"); }, 5000));
  // Accepted: the name has its mark right after it, in the listing's title and over both.
  REQUIRE(t.work->accept(t.work->review().front().id, {0, 1}));
  const program::Symbol* symbol = t.model().function_at(t.corpus_main)->symbol;
  REQUIRE(symbol != nullptr);
  const QString named = QString::fromStdString(t.model().symbols().name(*symbol)) + ui::Indicators(*t.gui->store).of(program::Provenance::AiReviewed)->symbol;
  CAPTURE(named.toStdString());
  CHECK(wait_for([&] { return t.tab->view()->title_text(t.corpus_main).startsWith(named); }, 5000));
  CHECK(wait_for([&] { return t.tab->view()->strip()->text().startsWith(named); }, 5000));
  CHECK(wait_for([&] { return t.c->strip()->text().startsWith(named); }, 20000));
  CHECK(wait_for([&] { return row_of(QStringLiteral("report_size")) == QStringLiteral("reviewed"); }, 5000));
}

TEST_CASE("a function's names and its return type, taken together from its line in the C, are one step and all kept" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  t.propose_names();
  t.mock.answer(json::array({{{"content", R"({"return_type": {"type": "long", "confidence": 0.9}, "variables": [{"name": "n", "type": "uint", "confidence": 0.9}]})"}}}));
  t.press("ai.action.retype");
  REQUIRE(wait_for([&] { return t.work->pending() == 4; }));
  const auto signature = [&] { return t.model().signature(*t.model().function_at(t.corpus_main)); };
  const std::string was = signature();
  REQUIRE(was == "int corpus_main(int n)");
  REQUIRE(wait_for([&] { return rows_of(*t.c, QStringLiteral("+")).size() == 2; }, 5000));
  const int row = rows_of(*t.c, QStringLiteral("+")).front();
  CHECK(t.c->row_text(row) == QStringLiteral("long report_size(uint n)"));
  t.c->viewport()->repaint();
  REQUIRE(t.c->glyph_rect(row, true));
  QTest::mouseClick(t.c->viewport(), Qt::LeftButton, {}, t.c->glyph_rect(row, true)->center().toPoint());
  CHECK(signature() == "long report_size(uint n)");
  CHECK(t.work->pending() == 1);  // the other line's
  t.press("edit.undo");
  CHECK(signature() == was);
}

TEST_CASE("several proposals on one line of the C are one new line under it, with every new word and none of the old") {
  Page p;
  ui::DecompilerView& view = p.view;
  view.show_function(classify(), false);
  const int lines = view.row_count();
  view.set_review(six_changes());
  // The signature and uVar3's declaration: each its old line, then its new one.
  const std::vector<int> added = rows_of(view, QStringLiteral("+")), removed = rows_of(view, QStringLiteral("-"));
  REQUIRE(added.size() == 2);
  REQUIRE(removed.size() == 2);
  CHECK(view.row_count() == lines + 2);
  CHECK(added[0] == removed[0] + 1);
  CHECK(added[1] == removed[1] + 1);
  CHECK(view.row_text(removed[0]) == QStringLiteral("int zoo::classify(Record *r,int flags)"));
  CHECK(view.row_text(added[0]) == QStringLiteral("uint zoo::score_record(Record *r,uint options)"));
  CHECK(view.row_text(removed[1]) == QStringLiteral("  uint uVar3;"));
  CHECK(view.row_text(added[1]) == QStringLiteral("  NoSuchType *bonus;"));
  // Red words on the old lines only, green ones on the new.
  view.viewport()->repaint();
  const QImage image = view.viewport()->grab().toImage();
  const auto words = [&](int row) { return view.cells(row, 0, static_cast<int>(view.row_text(row).size())); };
  for (const int row : added) {
    CAPTURE(row);
    CHECK(inked(image, words(row), themed("ai.diff_removed_word")) == 0);
    CHECK(inked(image, words(row), themed("ai.diff_added_word")) > 100);
  }
  for (const int row : removed) CHECK(inked(image, words(row), themed("ai.diff_removed_word")) > 100);
  // The C's lines keep their numbers; what's added has none.
  CHECK(view.line_number(removed[0]) == 2);
  CHECK(view.line_number(added[0]) == 0);
  CHECK(view.line_number(added[0] + 1) == 3);
  CHECK(view.line_number(removed[1]) == 7);
  CHECK(view.line_number(view.row_count() - 1) == lines);
  // Decided, the C is as it was, the cursor on the line it was on.
  view.set_review({});
  CHECK(view.row_count() == lines);
  CHECK(view.line_number(lines - 1) == lines);
}

TEST_CASE("a new line's tick takes all its changes; a word at the cursor or pointed at offers its own alone") {
  Page p;
  ui::DecompilerView& view = p.view;
  using Proposals = ui::DecompilerView::Proposals;
  view.show_function(classify(), false);
  view.set_ghosts({{QStringLiteral("uVar2"), QStringLiteral("total")}});
  view.set_review(six_changes());
  view.viewport()->repaint();
  std::vector<std::pair<Proposals, bool>> asked;
  QObject::connect(&view, &ui::DecompilerView::review_requested, &view, [&](const Proposals& proposals, bool accept) { asked.emplace_back(proposals, accept); });
  const auto one = [](int index) { return Proposals{{QStringLiteral("run"), index}}; };
  const int row = rows_of(view, QStringLiteral("+")).front();
  REQUIRE(view.glyph_rect(row, true));
  p.click(*view.glyph_rect(row, true));
  REQUIRE(asked.size() == 1);
  CHECK(asked[0].second);
  CHECK(asked[0].first.size() == 4);
  // The cursor on a word: its card, there still once the button's up and the suggested name's key,
  // which the cursor was at before, has gone.
  p.click(p.word(row + 4, QStringLiteral("uVar2")));  // its declaration
  REQUIRE(view.ghost_at_cursor());
  CHECK_FALSE(view.word_card());
  p.click(p.word(row, QStringLiteral("options")));
  REQUIRE(view.word_card());
  CHECK(view.proposals_at_cursor() == one(1));
  REQUIRE(view.word_glyph_rect(true));
  p.click(*view.word_glyph_rect(true));
  REQUIRE(asked.size() == 2);
  CHECK(asked[1] == std::pair{one(1), true});
  // Esc takes it away, and the rest of the line is all of it again.
  QTest::keyClick(&view, Qt::Key_Escape);
  CHECK_FALSE(view.word_card());
  p.click(p.word(row, QStringLiteral("Record")));
  CHECK_FALSE(view.word_card());
  CHECK(view.proposals_at_cursor().size() == 4);
  // Pointed at: the same, till the mouse leaves the word and its card.
  const auto point = [&](const QRectF& at) { QTest::mouseMove(view.viewport(), at.center().toPoint()); };
  point(p.word(row, QStringLiteral("score_record")));
  CHECK(QTest::qWaitFor([&] { return view.word_card().has_value(); }, 3000));
  REQUIRE(view.word_glyph_rect(false));
  p.click(*view.word_glyph_rect(false));
  REQUIRE(asked.size() == 3);
  CHECK(asked[2] == std::pair{one(0), false});
  point(view.cells(view.row_count() - 1, 60, 61));
  CHECK_FALSE(view.word_card());
}

TEST_CASE("a comment in the C has one mark, after its last word, and another's at the same place none") {
  Page p;
  ui::DecompilerView& view = p.view;
  const auto comment = [](const std::string& text) {
    std::vector<Word> words{{"/*", Kind::Comment}};
    for (const QString& word : QString::fromStdString(text).split(QLatin1Char(' '))) {
      words.push_back({" ", Kind::Comment});
      words.push_back({word.toStdString(), Kind::Comment});
    }
    words.push_back({" ", Kind::Comment});
    words.push_back({"*/", Kind::Comment});
    return words;
  };
  ui::Indicators indicators(*p.store);
  view.set_indicators(&indicators, [](const decomp::CToken& t) {
    return t.kind == Kind::Comment && t.text == "Reads one record" ? program::Provenance::AiReviewed : program::Provenance::Default;
  });
  view.show_function(c_of({{0, {{"int", Kind::Type}, {" "}, {"f", Kind::FunctionName}, {"(void)"}}},
                           {0, {{"{"}}},
                           {4, comment("Reads one record")},
                           {4, comment("Written by hand")},
                           {2, {{"return", Kind::Syntax}, {" "}, {"0"}, {";"}}},
                           {0, {{"}"}}}}),
                     false);
  // The mark's cell is a blank in the text.
  CHECK(view.row_text(2) == QStringLiteral("    /* Reads one record  */"));
  CHECK(view.row_text(3) == QStringLiteral("    /* Written by hand */"));
}

TEST_CASE("where the listing was is lit in the C until its own cursor moves") {
  Page p;
  ui::DecompilerView& view = p.view;
  const program::AddressSpace ram{.name = "ram"};
  auto c = std::make_shared<decomp::DecodedFunction>(*classify());
  for (std::size_t i = 0; i < c->lines.size(); ++i) {
    for (decomp::CToken& t : c->lines[i].tokens) t.address = program::Address{&ram, 0x1000 + i};
  }
  view.show_function(c, false);
  view.setFocus();
  REQUIRE(QTest::qWaitFor([&] { return view.hasFocus(); }));
  const auto lit = [&](int row) {
    view.viewport()->repaint();
    const QImage image = view.viewport()->grab().toImage();
    return image.pixelColor(view.cells(row, 60, 61).center().toPoint()) != themed("code.background");
  };
  view.mark_address(program::Address{&ram, 0x1005}, false);
  CHECK(lit(5));
  CHECK_FALSE(lit(9));
  p.click(p.word(8, QStringLiteral("uVar2")));
  CHECK_FALSE(lit(5));
  CHECK(lit(8));
}

TEST_CASE("with no function to show nothing of the last one stays: no line between its rows, nothing to scroll") {
  Page p(600, 200);
  ui::DecompilerView& view = p.view;
  view.show_function(classify(), false);
  QPointer<QWidget> between = new QWidget;
  const int zone = view.add_zone(-1, ui::Zone{1, between, {}});
  REQUIRE(between->isVisible());
  view.verticalScrollBar()->setValue(view.verticalScrollBar()->maximum());
  REQUIRE(view.verticalScrollBar()->value() > 0);
  SUBCASE("a message") { view.show_message(QStringLiteral("No function here")); }
  SUBCASE("its C on the way") { view.show_skeleton(); }
  CHECK(view.view_rows().empty());
  CHECK(view.verticalScrollBar()->maximum() == 0);
  CHECK((between.isNull() || !between->isVisible()));
  CHECK_FALSE(view.zone_rect(zone));
}

TEST_CASE("the C folds and has guides by its braces: a comment or a statement in two lines opens nothing, a folded loop keeps its condition") {
  Page p;
  ui::DecompilerView& view = p.view;
  const auto text = [](const char* words) { return std::vector<Word>{{words}}; };
  view.show_function(c_of({{0, text("int f(void)")},
                           {0, text("{")},
                           {10, {{"/* A comment, at", Kind::Comment}}},
                           {13, {{"its column */", Kind::Comment}}},
                           {2, text("a = first +")},
                           {6, text("second;")},
                           {2, text("do {")},
                           {4, text("a = a + 1;")},
                           {2, text("} while (a != 0);")},
                           {0, text("}")}}),
                     false);
  CHECK(view.guides().levels == std::vector<int>{0, 0, 1, 1, 1, 1, 1, 2, 1, 0});
  for (int line = 0; line < view.row_count(); ++line) {
    CAPTURE(line);
    view.toggle_fold(line);
    CHECK(view.folded(line) == (line == 1 || line == 6));
    if (view.folded(line)) view.toggle_fold(line);
  }
  // Folded, the loop's line goes on with what closes it.
  const auto past = [&] {
    view.viewport()->repaint();
    const QImage image = view.viewport()->grab().toImage();
    const QRectF end = view.cells(6, 10, 30);
    return end.width() * end.height() - inked(image, end, themed("code.background"));
  };
  REQUIRE(past() < 1);
  view.toggle_fold(6);
  CHECK(past() > 40);
}

TEST_CASE("lines further apart in the C are drawn as they were, with room between them: nothing on them grows") {
  Page p(900, 1000);
  ui::DecompilerView& view = p.view;
  REQUIRE(p.store->set(ui::keys::decompiler_minimap.name, false, settings::Scope::User));
  const auto text = [](const char* words) { return std::vector<Word>{{words}}; };
  SUBCASE("a block folded, and the uses of the name at the cursor") {
    view.show_function(c_of({{0, text("int f(int a)")},
                             {0, text("{")},
                             {2, {{"/* Counts down */", Kind::Comment}}},
                             {2, text("do {")},
                             {4, text("a = a - 1;")},
                             {2, text("} while (a != 0);")},
                             {2, {{"a", Kind::Variable}, {" = "}, {"count", Kind::Variable}, {";"}}},
                             {2, {{"return", Kind::Syntax}, {" "}, {"count", Kind::Variable}, {";"}}},
                             {0, text("}")}}),
                       false);
    view.toggle_fold(3);
    REQUIRE(view.folded(3));
    p.click(p.word(6, QStringLiteral("count")));
    const QPointF over = p.word(7, QStringLiteral("count")).center() - QPointF(0, view.row_height() / 2 - 2);
    REQUIRE(view.viewport()->grab().toImage().pixelColor(over.toPoint()) != themed("code.background"));  // lit
  }
  SUBCASE("proposals, with their ticks and crosses") {
    view.show_function(classify(), false);
    view.set_review(six_changes());
  }
  QCoreApplication::processEvents();
  const QImage before = view.viewport()->grab().toImage();
  const double line = view.row_height();
  REQUIRE(p.store->set("appearance.code_font.line_spacing", 3.0, settings::Scope::User));
  REQUIRE(QTest::qWaitFor([&] { return view.row_height() == 3 * line; }, 2000));
  REQUIRE(view.verticalScrollBar()->value() == 0);
  const QImage apart = view.viewport()->grab().toImage();
  CHECK(first_line_drawn_differently(before, apart, static_cast<int>(line), view.viewport()->width()) == -1);
}

TEST_CASE("the C's current line stays in view when the lines get taller, and a folded one stays folded") {
  Page p(700, 400);
  ui::DecompilerView& view = p.view;
  std::vector<Line> lines{{0, {{"{"}}}};
  for (int i = 0; i < 60; ++i) lines.push_back({2, {{"a = a + 1;"}}});
  lines.push_back({0, {{"}"}}});
  view.show_function(c_of(lines), false);
  const double line = view.row_height();
  const int last = static_cast<int>(view.viewport()->height() / line) - 1;  // the last that's whole
  p.click(view.cells(last, 3, 4));
  REQUIRE(view.cursor_line() == last);
  const auto spaced = [&](double by) {
    REQUIRE(p.store->set("appearance.code_font.line_spacing", by, settings::Scope::User));
    REQUIRE(QTest::qWaitFor([&] { return view.row_height() == std::round(by * line); }, 2000));
  };
  spaced(2.0);
  CHECK(view.cursor_line() == last);
  CHECK(view.cells(last, 0, 1).bottom() <= view.viewport()->height());
  view.toggle_fold(0);
  REQUIRE(view.folded(0));
  spaced(1.0);
  CHECK(view.folded(0));
}

TEST_CASE("what's between the C's rows ends before the minimap, as soon as the view is narrower") {
  Page p(700, 300);
  ui::DecompilerView& view = p.view;
  std::vector<Line> tall{{0, {{"int f(void)"}}}, {0, {{"{"}}}};
  for (int i = 0; i < 80; ++i) tall.push_back({2, {{"a = a + " + std::to_string(i) + ";"}}});
  tall.push_back({0, {{"}"}}});
  view.show_function(c_of(tall), false);
  const int zone = view.add_zone(1, ui::Zone{2, new QWidget, {}});
  for (const int width : {700, 480, 360}) {
    CAPTURE(width);
    view.resize(width, 300);
    QCoreApplication::processEvents();
    REQUIRE_FALSE(view.minimap().isNull());
    REQUIRE(view.zone_rect(zone));
    CHECK(view.zone_rect(zone)->right() < view.minimap().left());
    CHECK(view.zone_rect(zone)->width() > 100);
  }
}

TEST_CASE("the AI's line over the code is no higher than a row of it, however small the code") {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Code t(projects);
  t.tab->view()->go_to(t.corpus_main);
  const auto lines = [&] { return t.window->findChildren<ui::LensLine*>(QStringLiteral("AiLensLine")); };
  REQUIRE(wait_for([&] { return lines().size() >= 2; }, 5000));
  struct Reset {
    ~Reset() { ui::CodeZoom::instance().reset(); }
  } reset;
  for (int step = 0; step <= 4; ++step) {
    CAPTURE(step);
    if (step > 0) ui::CodeZoom::instance().zoom_out();
    QCoreApplication::processEvents();
    int seen = 0;
    for (ui::LensLine* line : lines()) {
      if (!line->isVisible()) continue;
      ++seen;
      for (const QToolButton* button : line->findChildren<QToolButton*>()) {
        if (!button->isVisible()) continue;
        CAPTURE(button->text().toStdString());
        CHECK(QFontMetricsF(button->font()).height() <= line->height() + 1);
        CHECK(button->height() <= line->height());
      }
    }
    CHECK(seen >= 1);
    CHECK(std::ranges::any_of(lines(), [&](const ui::LensLine* line) { return line->parentWidget() == t.c->viewport() && std::abs(line->height() - t.c->row_height()) < 1; }));
  }
}

TEST_CASE("the AI's line has a dot between all it offers, and what has no room is under its ···, a word like the others") {
  const Page page;
  QWidget host;
  host.resize(1000, 40);
  ui::LensLine line(&host);
  line.setGeometry(0, 0, 1000, 18);
  line.set_suggestions(3);
  host.show();
  REQUIRE(QTest::qWaitForWindowExposed(&host));
  // What shows, from the left: the words, "·" for a dot.
  const auto shown = [&] {
    std::vector<std::pair<int, QString>> at;
    for (const QLabel* l : line.findChildren<QLabel*>()) {
      if (l->isVisibleTo(&line) && !l->text().isEmpty()) at.emplace_back(l->mapTo(&line, QPoint(0, 0)).x(), l->text());
    }
    for (const QToolButton* b : line.findChildren<QToolButton*>()) {
      if (b->isVisibleTo(&line)) at.emplace_back(b->mapTo(&line, QPoint(0, 0)).x(), b->text());
    }
    std::ranges::sort(at);
    QStringList out;
    for (const auto& [x, words] : at) out << words;
    return out.join(QLatin1Char(' '));
  };
  QCoreApplication::processEvents();
  CHECK(shown().startsWith(QStringLiteral("3 suggestions · Take all · Explain · Name · Retype · ")));
  auto* more = line.findChild<QToolButton*>(QStringLiteral("AiLensMore"));
  REQUIRE(more != nullptr);
  CHECK_FALSE(more->isVisibleTo(&line));
  line.set_suggestions(0);
  line.resize(180, 18);
  QCoreApplication::processEvents();
  CHECK(shown().startsWith(QStringLiteral("Explain · ")));
  REQUIRE(more->isVisibleTo(&line));
  CHECK(shown().endsWith(QStringLiteral(" ···")));
  CHECK(more->height() <= line.height());
  CHECK(more->font() == line.findChild<QToolButton*>(QStringLiteral("AiLensAction"))->font());
  // Its menu has the rest, and one of them does what its word does.
  Q_EMIT more->menu()->aboutToShow();
  const QList<QAction*> rest = more->menu()->actions();
  REQUIRE_FALSE(rest.isEmpty());
  CHECK(rest.back()->text() == QStringLiteral("Ask…"));
  QString asked;
  QObject::connect(&line, &ui::LensLine::command, &line, [&](const QString& id) { asked = id; });
  rest.back()->trigger();
  CHECK(asked == QStringLiteral("ai.ask_here"));
}

TEST_CASE("the toolbar on a selection says what it offers, with two keys, and stands over the first line of it") {
  const Page page;
  QWidget view(page.window.get());
  view.resize(1000, 400);
  view.show();
  ui::SelectionToolbar bar(&view);
  int shown = 0;
  QObject::connect(&bar, &ui::SelectionToolbar::shown, &bar, [&] { ++shown; });
  const auto offer = [&](QRect lines) {
    bar.offer(lines, 0);
    REQUIRE(wait_for([&] { return bar.isVisibleTo(&view); }));
    return bar.geometry();
  };
  const auto words = [&] {
    QStringList out;
    for (const QToolButton* b : bar.findChildren<QToolButton*>()) out << (b->toolButtonStyle() == Qt::ToolButtonIconOnly ? QString() : b->text());
    return out;
  };
  const auto keys = [&] { return std::ranges::count_if(bar.findChildren<ui::KeyCaps*>(), [&](const ui::KeyCaps* k) { return k->isVisibleTo(&bar); }); };
  const QStringList all{QStringLiteral("Explain"), QStringLiteral("Name"), QStringLiteral("Comment"), QStringLiteral("Add to chat"), QStringLiteral("Ask here")};
  const QRect lines(80, 200, 500, 60);
  const QRect over = offer(lines);
  CHECK(words() == all);
  CHECK(keys() == 2);
  CHECK(over.left() == lines.left());
  CHECK(over.bottom() < lines.top());
  CHECK(shown == 1);  // a hover card there gives way
  // No room above: under the last line. In a narrower view the keys go, then the words.
  CHECK(offer(QRect(80, 4, 500, 60)).top() > 64);
  view.resize(over.width() - 1, 400);
  CHECK(view.rect().contains(offer(lines)));
  CHECK(words() == all);
  CHECK(keys() == 0);
  view.resize(240, 400);
  CHECK(view.rect().contains(offer(lines)));
  CHECK(words() == QStringList(all.size()));
}

TEST_CASE("a wrapped comment shows its lines whole, and an AI's plate comment has its mark after its last word") {
  Gui gui;
  ui::RowPainter painter;
  const QFont font = ui::code_font(*gui.store);
  const QFontMetricsF metrics(font);
  // A field's width in characters.
  painter.set_font(font, metrics.horizontalAdvance(QLatin1Char('0')), 0, std::ceil(metrics.height()));
  const auto draw = [&](listing::Element element, int columns, const ui::Indicators* indicators) {
    ui::LaidRow laid;
    listing::Field& field = laid.layout.fields.emplace_back();
    field.name = "Comment";
    field.flow = listing::Field::Flow::Wrapped;
    field.width = columns;
    field.elements.push_back(std::move(element));
    painter.place(laid);
    QImage image(static_cast<int>(std::ceil((columns + 2) * metrics.horizontalAdvance(QLatin1Char('0')))), static_cast<int>(painter.line_height()), QImage::Format_RGB32);
    image.fill(themed("code.background"));
    QPainter p(&image);
    ui::RowPainter::Marks marks;
    marks.indicators = indicators;
    painter.paint_field(p, laid, laid.placed.front(), 0, 0, marks);
    return image;
  };
  using listing::Style;
  // "abcd fghij" fills the ten: the space after it needs no room.
  CHECK(draw(listing::Element("abcd fghij klm", Style::CommentEol), 10, nullptr) == draw(listing::Element("abcd fghij", Style::CommentEol), 10, nullptr));
  // "* words *": the mark where the frame leaves a blank after them.
  const ui::Indicators indicators(*gui.store);
  const auto plate = [&](bool marked) {
    listing::Element row("Adds", Style::CommentPlate);
    row.role = listing::Element::Role::PlateRow;
    if (marked) {
      const ui::Indicator* mark = indicators.of(program::Provenance::AiReviewed);
      REQUIRE(mark != nullptr);
      listing::Run& symbol = row.runs.emplace_back(mark->symbol.toStdString(), Style::Default);
      symbol.mark = program::Provenance::AiReviewed;
      symbol.symbol = true;
    }
    return draw(std::move(row), 16, &indicators);
  };
  const QImage with = plate(true), without = plate(false);
  int first = with.width(), last = -1;
  for (int x = 0; x < with.width(); ++x) {
    for (int y = 0; y < with.height(); ++y) {
      if (with.pixel(x, y) == without.pixel(x, y)) continue;
      first = std::min(first, x);
      last = std::max(last, x);
    }
  }
  const double cell = metrics.horizontalAdvance(QLatin1Char('0'));
  CHECK(first >= std::floor(6 * cell) - 1);  // "* Adds" is six
  CHECK(last <= std::ceil(7 * cell) + 1);
}

namespace {

/// The names in what's drawn under `in` that go somewhere in the program.
QStringList names_linked(const QWidget* in) {
  QStringList out;
  for (const ui::AnswerView* view : in->findChildren<ui::AnswerView*>()) {
    for (const ui::answer::Block& b : view->blocks()) {
      for (const ui::answer::Run& r : b.runs) {
        if (r.entity != ui::answer::Entity::None && r.link.startsWith(QStringLiteral("geryon:"))) out << r.text;
      }
    }
  }
  return out;
}

/// What the labels of a name say, from the top.
QStringList said(const QWidget* in, const char* name) {
  QStringList out;
  for (const QLabel* l : in->findChildren<QLabel*>(QLatin1String(name))) out << l->text();
  return out;
}

}  // namespace

TEST_CASE("a brief stays one page when it's edited: its names go to the program, and what was changed says who wrote it" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  const QString path = t.tab->document()->path();
  const project::Project* project = t.window->workspace().session().project();
  REQUIRE(project != nullptr);
  ai::Brief brief;
  brief.program = path.toStdString();
  brief.written = "2026-12-20T10:00:00Z";
  brief.profile = "mock";
  brief.model = "mock-model";
  brief.answer = json::parse(R"({"summary": "A small program: `main` starts it.", "traits": [{"label": "prints a greeting", "kind": "other"}, {"label": "reads its arguments", "kind": "risk"}],
      "where_to_start": [{"function": "main", "role": "calls `corpus_main`"}, {"function": "corpus_main", "role": "greets"}],
      "talks_to": {"imports": ["puts"], "strings": ["Hello from the Geryon corpus"]}, "open_questions": ["Is n ever large?"]})");
  brief.sources = {{"functions", 2}, {"strings", 1}, {"imports", 1}};
  REQUIRE(ai::keep_brief(project->locator().sidecar(), brief));
  ui::BriefTab* tab = t.window->open_brief(path);
  REQUIRE(tab != nullptr);
  // With room for what it was written from and its outline beside the page.
  const auto widen = [&] {
    tab->resize(1000, 700);
    QResizeEvent wide(tab->size(), QSize());
    QCoreApplication::sendEvent(tab, &wide);
  };
  const auto page = [&] { return tab->findChild<QWidget*>(QStringLiteral("BriefPage")); };
  const auto kept = [&] { return *t.work->brief(path); };
  // What the page has, whoever wrote what's on it.
  const auto whole = [&] {
    widen();
    CHECK(said(page(), "BriefTitle") == QStringList{QStringLiteral("What hello does")});
    CHECK(page()->findChildren<QWidget*>(QStringLiteral("BriefTrait")).size() == 2);
    CHECK(page()->findChildren<QWidget*>(QStringLiteral("BriefStartState")).size() == 2);
    CHECK(said(tab, "BriefSource").size() == 3);
    CHECK(said(tab, "BriefStale").size() == 1);
    CHECK(tab->findChild<QPushButton*>(QStringLiteral("BriefRefresh")) != nullptr);
    CHECK(said(page(), "BriefMeta").value(0).startsWith(QStringLiteral("hello · written ")));
    const QStringList names = names_linked(page());
    CHECK(names.count(QStringLiteral("main")) == 2);  // in the first lines, and where to start
    CHECK(names.count(QStringLiteral("corpus_main")) == 2);
    CHECK(names.contains(QStringLiteral("puts")));
  };
  whole();
  const QString as_written = said(page(), "BriefMeta").value(0);
  CHECK_FALSE(as_written.contains(QStringLiteral("edited")));
  const auto outline = [&] {
    QStringList out;
    for (const auto* entry : tab->findChildren<QPushButton*>(QStringLiteral("BriefOutline"))) out << entry->text();
    return out;
  };
  CHECK(outline().size() == 4);
  CHECK(outline().value(0) == QStringLiteral("What it does"));  // what the page says first, under its title
  CHECK(said(page(), "BriefAuthor").isEmpty());
  // You answer a question and add a section.
  tab->set_editing(true);
  auto* editor = tab->findChild<QPlainTextEdit*>(QStringLiteral("BriefEditor"));
  REQUIRE(editor != nullptr);
  editor->setPlainText(editor->toPlainText().replace(QStringLiteral("Is n ever large?"), QStringLiteral("n is never large")) + QStringLiteral("\n\n## To do\n\n- `flags`: name it"));
  tab->set_editing(false);
  whole();
  CHECK(said(page(), "BriefMeta").value(0).contains(QStringLiteral("you edited 2 sections")));
  CHECK(outline().size() == 5);
  REQUIRE(said(page(), "BriefAuthor").size() == 2);
  CHECK(said(page(), "BriefAuthor")[0].startsWith(QStringLiteral("You · ")));
  // The AI is asked for a change: what it would change is marked, the old before the new.
  const QString before = QString::fromStdString(ai::brief_text(kept()));
  QString after = before;
  after.replace(QStringLiteral("A small program: `main` starts it."), QStringLiteral("It greets, from `main`."));
  t.mock.answer(json::array({{{"content", ("```markdown\n" + after + "\n```").toStdString()}}}));
  tab->ask_for_changes(QStringLiteral("Shorter"));
  REQUIRE(wait_for([&] { return tab->has_proposal(); }));
  const auto* changes = tab->findChild<ui::DocumentChanges*>(QStringLiteral("BriefProposed"));
  REQUIRE(changes != nullptr);
  CHECK(changes->isVisibleTo(tab));
  const auto marked = [&](const char* name) {
    QStringList out;
    for (const QFrame* f : changes->findChildren<QFrame*>(QLatin1String(name))) out << f->findChild<ui::AnswerView*>()->markdown();
    return out;
  };
  // Its thread has your words alone; the model got the brief and how to answer with them.
  const std::string asked = t.mock.requests().back()["body"]["messages"].back()["content"].get<std::string>();
  CHECK(asked.find("Answer with the whole of the new brief") != std::string::npos);
  CHECK(asked.find("n is never large") != std::string::npos);
  CHECK(asked.ends_with("---\n\nShorter"));
  const std::vector<ai::ChatSummary> threads = t.work->threads();
  const auto thread = std::ranges::find(threads, std::string("Shorter"), &ai::ChatSummary::first);
  REQUIRE(thread != threads.end());
  const ui::AiChat* chat = t.work->find_thread(QString::fromStdString(thread->chat));
  REQUIRE(chat != nullptr);
  CHECK(chat->entries.front().text == QStringLiteral("Shorter"));
  CHECK(chat->entries.front().with == QStringList{QStringLiteral("Brief: hello")});
  CHECK(marked("DocumentGone") == QStringList{QStringLiteral("A small program: `main` starts it.")});
  CHECK(marked("DocumentNew") == QStringList{QStringLiteral("It greets, from `main`.")});
  CHECK(QString::fromStdString(ai::brief_text(kept())) == before);  // nothing yet
  // Accepted: the section is the model's, yours stay yours.
  tab->accept_proposal();
  CHECK(QString::fromStdString(ai::brief_text(kept())) == after);
  whole();
  CHECK(said(page(), "BriefMeta").value(0).contains(QStringLiteral("you edited 2 sections")));
  const QStringList authors = said(page(), "BriefAuthor");
  REQUIRE(authors.size() == 3);
  CHECK(authors[0].startsWith(QStringLiteral("AI · mock-model · ")));
  CHECK(authors[1].startsWith(QStringLiteral("You · ")));
  CHECK(authors[2].startsWith(QStringLiteral("You · ")));
  // Back to how it was written.
  tab->revert_edits();
  whole();
  CHECK(said(page(), "BriefMeta").value(0) == as_written);
  CHECK(said(page(), "BriefAuthor").isEmpty());
  // In the notes a name goes to the program too.
  const QString at = QString::fromStdString(program::ghidra_address_string(*t.tab->view()->model().find("corpus_main")));
  REQUIRE(t.work->add_to_notes(path, QStringLiteral("Start"), QStringLiteral("See `corpus_main`, at `%1`; not `corpus`.").arg(at), QStringLiteral("mock-model")));
  CHECK(names_linked(t.window->open_notes(path)) == QStringList{QStringLiteral("corpus_main"), at});
}

TEST_CASE("what the app tells the model with a message goes with that message alone, and with none once it's refused" * doctest::timeout(300)) {
  const std::filesystem::path projects = sample_projects();
  if (projects.empty()) return;
  Talk t(projects);
  const std::string along = "The whole of it";
  const auto send = [&](const char* words) { return t.work->send(t.tab->document(), nullptr, {}, QString::fromUtf8(words), false).has_value(); };
  // What the model got with the last thing said.
  const auto got = [&](const char* words) {
    t.mock.answer(json::array({{{"content", "Yes."}}}));
    REQUIRE(send(words));
    REQUIRE(wait_for([&] { return !t.work->chat().running; }));
    return t.mock.requests().back()["body"]["messages"].back()["content"].get<std::string>();
  };
  const auto chips = [&] {
    QStringList out;
    for (const ui::AiChatEntry& e : t.work->chat().entries) {
      if (e.kind == ui::AiChatEntry::Kind::User) out << e.with.join(QLatin1Char(','));
    }
    return out;
  };
  // Refused in a new thread: what's said there next goes by itself.
  t.work->new_chat();
  t.work->set_chat_profile(QStringLiteral("nobody"));
  t.work->attach_text(QStringLiteral("Brief: hello"), QString::fromStdString(along));
  REQUIRE_FALSE(send("Shorter"));
  t.work->set_chat_profile({});
  CHECK(got("Hello").find(along) == std::string::npos);
  CHECK(chips() == QStringList{QString()});
  // Sent, it's with that one and not the next.
  t.work->new_chat();
  t.work->attach_text(QStringLiteral("Brief: hello"), QString::fromStdString(along));
  CHECK(got("Shorter").find(along) != std::string::npos);
  CHECK(got("Thanks").find(along) == std::string::npos);
  CHECK(chips() == QStringList{QStringLiteral("Brief: hello"), QString()});
  // Asked again and refused: not with the next either.
  t.work->new_chat();
  t.work->attach_text(QStringLiteral("Brief: hello"), QString::fromStdString(along));
  CHECK(got("Shorter").find(along) != std::string::npos);
  REQUIRE_FALSE(t.work->retry(QStringLiteral("nobody")).has_value());
  t.work->set_chat_profile({});
  CHECK(got("Thanks").find(along) == std::string::npos);
}

TEST_CASE("a document's changes are told a paragraph or a list's item at a time, what goes before what's new") {
  using Piece = ui::DocumentChanges::Piece;
  const auto pieces = [](const char* before, const char* after) { return ui::DocumentChanges::pieces(QString::fromUtf8(before), QString::fromUtf8(after)); };
  CHECK(pieces("# A\n\nOne.\n\nTwo.", "# A\n\nOne.\n\nTwo.") == std::vector<Piece>{{Piece::Kind::Same, QStringLiteral("# A\n\nOne.\n\nTwo.")}});
  // An item changed and one added: the list's others stay together.
  CHECK(pieces("## L\n- a\n- b\n- c", "## L\n- a\n- bee\n- c\n- d") == std::vector<Piece>{{Piece::Kind::Same, QStringLiteral("## L\n\n- a")},
                                                                                        {Piece::Kind::Gone, QStringLiteral("- b")},
                                                                                        {Piece::Kind::New, QStringLiteral("- bee")},
                                                                                        {Piece::Kind::Same, QStringLiteral("- c")},
                                                                                        {Piece::Kind::New, QStringLiteral("- d")}});
  // A fence is one, whatever is in it.
  CHECK(pieces("```\n# x\n\ny\n```", "```\n# x\n\nz\n```") ==
        std::vector<Piece>{{Piece::Kind::Gone, QStringLiteral("```\n# x\n\ny\n```")}, {Piece::Kind::New, QStringLiteral("```\n# x\n\nz\n```")}});
}
