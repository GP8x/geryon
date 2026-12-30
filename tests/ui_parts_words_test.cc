// The words the window writes: counts, sizes, times and refusals, a function's signature, the
// commands' names.

#include <doctest/doctest.h>

#include <QAction>
#include <QCoreApplication>
#include <QFontMetricsF>
#include <QLocale>
#include <QTest>

#include "fuzz/trial_program.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/function_strip.hh"
#include "geryon/ui/hover_cards.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/signature.hh"
#include "geryon/ui/task_views.hh"
#include "geryon/ui/words.hh"
#include "minimal_elf.hh"
#include "ui_support.hh"

using namespace geryon;
using geryon::test::Gui;

namespace {

QString pieces_text(const std::vector<ui::FunctionStrip::Piece>& pieces) {
  QString out;
  for (const ui::FunctionStrip::Piece& p : pieces) out += p.text;
  return out;
}

/// The C of `char ** MSABI zoo::Dog::speak(char **names,int count)`, wrapped after its first
/// parameter, with what the decompiler says of its prototype.
std::shared_ptr<const decomp::DecodedFunction> speak_c() {
  using Kind = decomp::CToken::Kind;
  auto f = std::make_shared<decomp::DecodedFunction>();
  const auto line = [&](const std::vector<std::pair<std::string, Kind>>& tokens) {
    decomp::CLine l;
    for (const auto& [text, kind] : tokens) {
      decomp::CToken t;
      t.text = text;
      t.kind = kind;
      l.tokens.push_back(t);
    }
    f->lines.push_back(std::move(l));
  };
  line({{"char", Kind::Type}, {" **", Kind::Syntax}, {"MSABI", Kind::Syntax}, {" ", Kind::Syntax}, {"zoo", Kind::Syntax}, {"::", Kind::Syntax},
        {"Dog", Kind::Syntax}, {"::", Kind::Syntax}, {"speak", Kind::FunctionName}, {"(", Kind::Syntax}, {"char", Kind::Type}, {" **", Kind::Syntax},
        {"names", Kind::Variable}, {",", Kind::Syntax}});
  line({{"int", Kind::Type}, {" ", Kind::Syntax}, {"count", Kind::Variable}, {")", Kind::Syntax}});
  const auto pointer = [](decomp::HighType to) {
    decomp::HighType t;
    t.kind = decomp::HighType::Kind::Pointer;
    t.target = std::make_shared<const decomp::HighType>(std::move(to));
    return t;
  };
  decomp::HighType letter, number;
  letter.name = "char";
  number.name = "int";
  f->locals.convention = "MSABI";
  f->locals.return_type = pointer(pointer(letter));
  decomp::HighSymbol names, count;
  names.name = "names";
  names.type = pointer(pointer(letter));
  count.name = "count";
  count.type = number;
  f->locals.symbols = {names, count};
  f->locals.params = {0, 1};
  return f;
}

}  // namespace

TEST_CASE("one way to write a count, a size, a share and a time") {
  QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedStates));
  CHECK(ui::count_text(1, "match(es)") == QStringLiteral("1 match"));
  CHECK(ui::count_text(0, "match(es)") == QStringLiteral("0 matches"));
  CHECK(ui::count_text(1234, "match(es)") == QStringLiteral("1,234 matches"));
  CHECK(ui::count_text(5'000'000'000, "entry(ies)") == QStringLiteral("5,000,000,000 entries"));
  // The same within a sentence.
  CHECK(QObject::tr("%n match(es) in %1", nullptr, 1234).arg(QStringLiteral("main")) == QStringLiteral("1,234 matches in main"));
  CHECK(QObject::tr("%n match(es) in %1", nullptr, 1).arg(QStringLiteral("main")) == QStringLiteral("1 match in main"));
  CHECK(QObject::tr("%n selected", nullptr, 1234) == QStringLiteral("1,234 selected"));
  CHECK(ui::size_text(1) == QStringLiteral("1 byte"));
  CHECK(ui::size_text(614) == QStringLiteral("614 bytes"));
  CHECK(ui::size_text(11'942'686) == QStringLiteral("11.4 MB"));
  CHECK(ui::percent_text(0.125) == QStringLiteral("12%"));
  CHECK(ui::percent_text(0.29) == QStringLiteral("29%"));
  CHECK(ui::percent_text(0.999) == QStringLiteral("99%"));
  CHECK(ui::percent_text(1) == QStringLiteral("100%"));
  // A stored time is in UTC, and shown in the reader's own.
  const QDateTime when = QDateTime::fromMSecsSinceEpoch(1797884589762);
  CHECK(ui::date_text(when) == QLocale().toString(when.toLocalTime(), QLocale::ShortFormat));
  CHECK(ui::date_text(std::string("2026-12-21T20:23:09Z")) == ui::date_text(QDateTime::fromString(QStringLiteral("2026-12-21T20:23:09Z"), Qt::ISODate)));
  CHECK(ui::date_text(std::string("long ago")) == QStringLiteral("long ago"));
  CHECK(ui::date_text(QDateTime()).isEmpty());
}

TEST_CASE("a refusal says what couldn't be done and why, in one sentence") {
  CHECK(ui::refusal_text(QStringLiteral("rename main"), Error{Errc::InvalidArgument, "/zoo/main already exists"}) == QStringLiteral("Couldn't rename main: that name is taken"));
  CHECK(ui::refusal_text(QStringLiteral("save zoo"), Error{Errc::Io, "write: No space left on device"}) == QStringLiteral("Couldn't save zoo: the disk is full"));
  CHECK(ui::refusal_text(QStringLiteral("open zoo"), QStringLiteral("locked by ann@box")) == QStringLiteral("Couldn't open zoo: Ghidra has it open (ann on box)"));
  CHECK(ui::refusal_text(QStringLiteral("clear main"), QString()) == QStringLiteral("Couldn't clear main"));
}

TEST_CASE("a function's signature reads the same in the headers over the listing and the C, the hover card and a table") {
  // At the entry: MOV EAX,1; RET.
  std::vector<std::byte> elf = test::minimal_elf_x86_64(0x400000, 0x200);
  const unsigned code[] = {0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3};
  for (std::size_t i = 0; i < std::size(code); ++i) elf[0x1000 + i] = static_cast<std::byte>(code[i]);
  auto trial = test::TrialProgram::load(std::move(elf), "one-signature", "Executable and Linking Format (ELF)");
  if (trial == nullptr) return;
  Gui gui;
  listing::ListingModel& model = trial->model();
  const program::Address entry = *model.first();
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    if (model.is_instruction(entry)) return {};
    if (auto r = e.disassemble(entry, model); !r) return std::unexpected(r.error());
    return {};
  }));
  REQUIRE(model.function_at(entry) != nullptr);
  const std::int64_t id = model.function_at(entry)->id;
  REQUIRE(trial->edit([&](edit::Editor& e) -> Result<void> {
    const auto zoo = e.create_namespace(0, "zoo", 1);
    if (!zoo) return std::unexpected(zoo.error());
    const auto dog = e.create_class(*zoo, "Dog", 1);
    if (!dog) return std::unexpected(dog.error());
    auto edited = e.function_edit(id);
    if (!edited) return std::unexpected(edited.error());
    if (auto r = e.parse_signature(*edited, "char ** speak(char **names, int count)"); !r) return r;
    edited->convention = "MSABI";
    if (auto r = e.apply_function_edit(id, *edited); !r) return r;
    return e.rename_and_move_symbol(id, "speak", *dog, 1);
  }));
  const QString header = QStringLiteral("zoo::Dog::speak (char **names, int count) → char ** MSABI");
  const program::Function& f = *model.function_at(entry);
  CHECK(ui::signature_text(ui::signature_of(model, f), ui::SignatureForm::NameFirst) == header);
  CHECK(ui::signature_text(ui::signature_of(model, f), ui::SignatureForm::AsC) == QStringLiteral("char ** MSABI zoo::Dog::speak(char **names, int count)"));
  // The hover card, as C has it.
  const auto facts = ui::function_facts(model, entry);
  REQUIRE(facts);
  CHECK(pieces_text(facts->signature) == QStringLiteral("char ** MSABI zoo::Dog::speak(char **names, int count)"));
  // Over the listing, and its title row.
  ui::ListingView listing(*gui.store, model);
  listing.resize(1100, 400);
  listing.show();
  REQUIRE(QTest::qWaitForWindowExposed(&listing));
  listing.reload();
  listing.go_to(entry);
  QCoreApplication::processEvents();
  REQUIRE(listing.strip() != nullptr);
  CAPTURE(listing.strip()->text().toStdString());
  CHECK(listing.strip()->text().startsWith(header + QStringLiteral(" [")));
  CAPTURE(listing.laid_text(entry).toStdString());
  // The row itself spaces its pointers as Ghidra's listing does.
  CHECK(listing.laid_text(entry).contains(QStringLiteral("char * * MSABI speak(char * * names, int count)")));
  // Over the C, which wraps its own.
  ui::DecompilerView c(*gui.store);
  c.resize(900, 400);
  c.show();
  REQUIRE(QTest::qWaitForWindowExposed(&c));
  c.show_function(speak_c(), false);
  CHECK(c.strip()->text() == header);
}

TEST_CASE("a signature's scope leaves out a template's arguments, and an editor's prototype is spaced as C") {
  Gui gui;
  ui::Signature s;
  s.scope = QStringLiteral("std::vector<std::pair<int,char>,std::allocator<int>>::<lambda_1>::");
  s.name = QStringLiteral("push_back");
  s.returns = QStringLiteral("void");
  s.takes_none = true;
  CHECK(ui::signature_text(s, ui::SignatureForm::NameFirst) == QStringLiteral("std::vector<…>::<lambda_1>::push_back (void) → void"));
  CHECK(ui::signature_text("char * * main (int argc, char * * argv, ...)") == QStringLiteral("char **main(int argc, char **argv, ...)"));
}

TEST_CASE("a command's name has its small words in lower case, unless they're first or last") {
  Gui gui;
  const QStringList small{QStringLiteral("To"), QStringLiteral("With"), QStringLiteral("In"), QStringLiteral("From"), QStringLiteral("By"), QStringLiteral("Into"),
                          QStringLiteral("Of"), QStringLiteral("At"),   QStringLiteral("On"), QStringLiteral("And"),  QStringLiteral("As"), QStringLiteral("For"),
                          QStringLiteral("The"), QStringLiteral("A"),   QStringLiteral("An"), QStringLiteral("Or"),   QStringLiteral("w/")};
  QStringList wrong;
  for (const QAction* a : gui.window->commands().actions()) {
    if (ui::CommandRegistry::category_of(a) == QStringLiteral("Settings")) continue;  // a setting's title is a sentence
    QString name = a->text();
    const QStringList words = name.remove(QLatin1Char('&')).split(QLatin1Char(' '), Qt::SkipEmptyParts);
    for (qsizetype i = 1; i + 1 < words.size(); ++i) {
      const bool begins = words[i - 1].endsWith(QLatin1Char(':')), ends = words[i + 1].startsWith(QLatin1Char('('));
      if (!begins && !ends && small.contains(words[i])) wrong << name;
    }
  }
  CAPTURE(wrong.join(QStringLiteral(" | ")).toStdString());
  CHECK(wrong.isEmpty());
}

TEST_CASE("a paused task's clock stands still, and its step's; what is stopped isn't said to be done") {
  ui::TaskRegistry tasks;
  ui::TaskClock::time_point now{std::chrono::hours(1)};
  tasks.set_clock([&now] { return now; });
  using std::chrono::seconds;
  ui::Task task;
  task.title = "Analyzing zoo";
  task.state = ui::TaskState::Running;
  const ui::TaskRegistry::Id id = tasks.add(std::move(task), {});
  tasks.step(id, "Source Language Support");
  now += seconds(2);
  tasks.paused(id);
  now += seconds(17);
  CHECK(tasks.find(id)->time(now) == seconds(2));
  CHECK(tasks.find(id)->steps.back().time(now) == seconds(2));
  ui::TasksChip chip(tasks);
  CHECK(chip.label() == QStringLiteral("Paused: Analyzing zoo"));
  tasks.run(id);
  now += seconds(1);
  tasks.step(id, "Stack");
  now += seconds(4);
  tasks.finish(id, ui::TaskState::Canceled);
  const ui::Task* over = tasks.find(id);
  REQUIRE(over != nullptr);
  CHECK(over->time(now + seconds(60)) == seconds(7));
  REQUIRE(over->steps.size() == 2);
  CHECK(over->steps[0].spent == seconds(3));
  CHECK(over->steps[1].spent == seconds(4));
  CHECK(chip.label() == QStringLiteral("1 stopped"));
  // Its room holds the words whole, however their width falls.
  CHECK(ui::words_width(chip.label(), chip.font()) > QFontMetricsF(chip.font()).horizontalAdvance(chip.label()));
}
