#pragma once

#include <QString>

#include <QStringList>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <utility>
#include <vector>

namespace geryon::ui::answer {

/// What a chip names in the program.
enum class Entity : std::uint8_t { None, Function, Label, Type, Variable, String, Address, Citation };

/// A stretch of words in one style: plain, strong, emphasized, struck, inline code, or a link;
/// or a chip, which names something in the program (its `link` where a click goes).
struct Run {
  QString text = {};
  bool strong = false;
  bool emphasis = false;
  bool struck = false;
  bool code = false;
  QString link = {};  ///< a link's target
  Entity entity = Entity::None;
  bool operator==(const Run&) const = default;
};

/// A call-out's tone: GitHub's alerts, `> [!NOTE]`, `> [!WARNING]` and `> [!CAUTION]` (`TIP` is a
/// note, `IMPORTANT` a warning).
enum class Tone : std::uint8_t { None, Note, Warning, Caution };

/// How a table's column is set.
enum class Align : std::uint8_t { Left, Center, Right };

/// One block of an answer, as it is drawn.
struct Block {
  enum class Kind : std::uint8_t {
    Paragraph,
    Heading,  ///< `level` 1 to 6
    Item,     ///< a list's item: `level` its depth (1 the outermost), `marker` "1." for an ordered one
    Quote,    ///< a paragraph of a quote; a call-out where `tone` says
    Code,     ///< `language` and its lines, one run
    Table,    ///< `cells`: rows of cells, the first row its head
    Rule,
  };
  Kind kind = Kind::Paragraph;
  int level = 0;
  QString marker = {};   ///< an ordered item's ("1."); empty for a bullet
  int task = -1;         ///< a task item: 0 open, 1 done; -1 not one
  Tone tone = Tone::None;
  bool opens = false;    ///< a quote's first paragraph (a quote after a blank line is another one)
  QString language = {};  ///< a code block's
  std::vector<Run> runs = {};
  std::vector<std::vector<std::vector<Run>>> cells = {};
  std::vector<Align> aligned = {};  ///< a table's columns: as the Markdown has them, numbers at the right
  bool operator==(const Block&) const = default;
};

/// An answer's Markdown (GitHub's: tables, task lists, struck text) as its blocks. Read with Qt's
/// own reader; consecutive lines of one fence make one code block; a call-out's tag is taken off
/// its first paragraph. Empty paragraphs aren't blocks.
[[nodiscard]] std::vector<Block> parse(const QString& markdown);

/// An answer's first sentence, as plain words: its first paragraph that isn't a heading, its
/// Markdown marks taken off, up to its first full stop (at most 240 characters). Empty for none.
[[nodiscard]] QString first_sentence(const QString& markdown);

/// What words name in the program, and where a click on them goes ("geryon:00101190"); nothing
/// where they name nothing. `quoted`: the words were in quotes, so they can only be a string.
struct Named {
  Entity entity = Entity::None;
  QString target = {};
  bool parameter = false;  ///< a variable that's one of its function's parameters
};
using Resolve = std::function<Named(const QString& words, bool quoted)>;

/// The chips in an answer: inline code that names something (a function, label, type, variable
/// or address; in quotes, a string), a link to an address that says the address, and words in
/// quotes that are one of the program's strings. Bare words never are. Code blocks aren't looked
/// in.
void find_chips(std::vector<Block>& blocks, const Resolve& resolve);

/// Where a code block's lines are from: a function's C as it was sent, their numbers there, and
/// where Go to goes.
struct CodeFrom {
  QString function = {};
  std::vector<int> lines = {};  ///< per line of the block: its number in the function's C; 0 for a blank one
  QString target = {};          ///< "geryon:<address>": its first line's, else the function's
};
using Locate = std::function<std::optional<CodeFrom>(const QString& code)>;

/// Each line of `code` in `sent` (a function's C, a line each), in order, spaces aside: their
/// numbers there from 1, 0 for a blank line of `code`. None when a line isn't there, or the block
/// is blank.
[[nodiscard]] std::optional<std::vector<int>> lines_in(const QString& code, const QStringList& sent);

/// A card's citation marks ("[1]") as links to the addresses each rests on
/// ("[1](geryon-cite:0010119e,001011cb)"), drawn as their numbers; a mark nothing's cited for
/// stays as it is. A mark already a link isn't touched.
[[nodiscard]] QString with_citations(const QString& markdown, const std::map<int, QStringList>& cited);

/// An answer's last line "Next: … | … | …" (the chat's follow-ups): the words without it, and
/// its questions (three at most); the words as they are where it has none.
[[nodiscard]] std::pair<QString, QStringList> take_follow_ups(const QString& answer);

/// The start of an answer that takes at most about `lines` lines of `across` characters: whole
/// paragraphs, lists' items and code blocks, a long first paragraph up to there. `more`: something
/// is left out.
struct Start {
  QString markdown;
  bool more = false;
};
[[nodiscard]] Start start_of(const QString& answer, int lines, int across);

/// An answer whose lines each tell of an address ("00101139: checks that the count is positive"),
/// as a list: Markdown would run them together into one paragraph.
[[nodiscard]] QString lines_listed(const QString& answer);

/// An answer still coming in, without the end of it that would be drawn one way and then another:
/// its last line while that may be its follow-ups ("Nex"), and a table's head until the line
/// under it says it's a table.
[[nodiscard]] QString settled_part(const QString& answer);

/// A table's columns' widths in `available` px, `spacing` between them, from the narrowest each
/// can be (its longest thing that can't break) and the width it has unwrapped. All of them
/// unwrapped where that fits, what's left over going to the widest; else each at least its
/// narrowest, the rest shared by how much more each wants. Where not even those fit, they're the
/// narrowest: the table is wider than its room.
[[nodiscard]] std::vector<int> column_widths(const std::vector<int>& narrowest, const std::vector<int>& unwrapped, int available, int spacing);

/// A block's words, as plain text (a table's cells by tabs and lines).
[[nodiscard]] QString plain(const Block& block);

}  // namespace geryon::ui::answer
