#pragma once

#include <QColor>
#include <QFont>
#include <QKeySequence>
#include <QPixmap>
#include <QStringList>
#include <QWidget>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/program/provenance.hh"
#include "geryon/ui/function_strip.hh"

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class DataTypeManager;
struct DataTypeRecord;
struct Function;
struct TypeComponent;
}

namespace geryon::ui {

/// A decimal number's digits in threes ("1 314 476 615"), with narrow spaces that don't break.
[[nodiscard]] QString digit_groups(const QString& digits);

/// One function that calls another: its entry (or the call's address, outside any function)
/// and how it reads, "name · address of the first call".
struct CallerLine {
  program::Address key;
  QString text;
};
/// The functions that call `f`, each once, as call graphs count calls (through its thunks and
/// pointers too); a call from outside any function is its own line.
[[nodiscard]] std::vector<CallerLine> callers_of(const listing::ListingModel& model, const program::Function& f);
/// The functions `f` calls, each once, as call graphs count them.
[[nodiscard]] std::size_t callees_of(const listing::ListingModel& model, const program::Function& f);

/// What the function card says of a function.
struct FunctionFacts {
  program::Address entry;
  std::vector<FunctionStrip::Piece> signature;  ///< its return type, name and parameters, as C writes them
  QString comment;                              ///< the first line of its plate comment, else of its repeatable one
  QString comment_kind;                         ///< which of them it is: "plate comment" …
  std::size_t callers = 0, callees = 0;
  std::uint64_t bytes = 0;
  QString address, block;
  QStringList tags;
  QString summary;  ///< the AI's kept summary of it
  QString ai;       ///< its AI changes and proposals: "2 unreviewed AI changes · 3 waiting"
};
/// The facts of the function at `entry`; none where no function starts there.
[[nodiscard]] std::optional<FunctionFacts> function_facts(const listing::ListingModel& model, program::Address entry);

/// What the provenance card says of an AI change: what it's about, what it was and is, why, who
/// made it and when, how sure it was; the run it came from.
struct ProvenanceFacts {
  program::Address at;
  QString about;  ///< the record's key ("name:12", "comment:eol", "var:Stack[-0x10]")
  program::Provenance state = program::Provenance::AiUnreviewed;
  QString kind;   ///< "Name", "EOL comment", "Variable" …
  QString was, now;
  QString reason;
  QString who;    ///< "qwen3-coder · local-vllm · built-in"
  QString when;   ///< local time
  int confidence = -1;
  QString run;
};
/// The AI change at `at` an item shows: the one about `prefer` ("name", "comment", "var", or any
/// with ""), still as the AI left it. None where there's no such change.
[[nodiscard]] std::optional<ProvenanceFacts> provenance_facts(const listing::ListingModel& model, program::Address at, std::string_view prefer);

/// A piece of a card's text: words, or in the code font what comes from the program.
struct CardText {
  QString text;
  QColor color = {};    ///< none: the text's
  bool code = false;
  bool struck = false;  ///< what something was before
};
using CardLine = std::vector<CardText>;

/// A fact on a card: what it is, quiet, and its value. A click on the row says its id; "copy:"
/// and a text copies that.
struct CardRow {
  QString label;
  CardLine value = {};
  QString aside = {};         ///< quiet, at the row's right end
  QString id = {}, tip = {};  ///< no id: nothing to click
  QKeySequence keys = {};     ///< a command's, at the row's right end
  QStringList chips = {};     ///< in place of a value: tags
};

/// Something a card does: a click on it, or its keys, say its id.
struct CardAction {
  QString id, words;
  QString tip = {};
  QKeySequence keys = {};
  bool ai = false;  ///< the answer the AI waits for, in its color
};

/// A part of a card: what it is on the first line, after its mark; words and code under that;
/// its facts in two columns; and buttons for it.
struct CardPart {
  /// A line of code, cut at the card's edge; or words, on up to `most` lines.
  struct Body {
    CardLine line;
    int most = 1;
  };
  std::string icon = {}, icon_token = "ui.icon";
  CardLine head = {};
  QString aside = {};         ///< quiet, at the head's right end
  QString id = {}, tip = {};  ///< a click on the head; no id: nothing to click
  std::vector<Body> body = {};
  std::vector<CardRow> rows = {};
  std::vector<CardAction> actions = {};
};

/// What a card says: its parts, a rule between them, and at its foot what it does, each with
/// its keys, and the pin.
struct CardContent {
  std::vector<CardPart> parts = {};
  QPixmap picture = {};               ///< under the parts
  QSize room = {};                    ///< left under the parts, edge to edge, for a view to stand in
  std::vector<CardAction> foot = {};
  QString hint = {};                  ///< quiet words at the foot
};

/// The words of a card in one color, and code in another.
[[nodiscard]] CardText card_words(const QString& text, std::string_view token = {});
[[nodiscard]] CardText card_code(const QString& text, std::string_view token = {});

/// A row whose click copies `text`.
[[nodiscard]] CardRow copy_row(QString label, CardLine value, const QString& text);

/// A function's part: its signature, the AI's summary and its comment, where it is and how
/// large, what it calls and is called by, its tags.
[[nodiscard]] CardPart function_part(const FunctionFacts& facts);
/// An AI change's: its state and what it is, what it was → what it is, the reason, who made it
/// and when; `actions` under it.
[[nodiscard]] CardPart change_part(const ProvenanceFacts& facts, std::vector<CardAction> actions);
/// A data type's: its declaration, it as C where that says more, its size and category.
[[nodiscard]] CardPart type_part(const program::DataTypeManager& types, std::int64_t id);
/// A field's: its declaration, where it is in the type that has it, its size.
[[nodiscard]] CardPart field_part(const program::DataTypeManager& types, const program::DataTypeRecord& holder, const program::TypeComponent& field);
/// A type as C declares it, in the code's colors, around `name` if there's one.
[[nodiscard]] CardLine declared(const program::DataTypeManager& types, std::int64_t id, const QString& name = {}, std::string_view name_token = "decompiler.variable");
/// An address: what's there as the program names it, its place in the function, the block and the
/// file, its source line, and the `layers` over it; a click on a row copies it.
[[nodiscard]] CardPart address_part(const listing::ListingModel& model, program::Address a, const QStringList& layers = {});
/// Where a reference goes that's no function's: the name there, its address and block.
[[nodiscard]] CardPart place_part(const listing::ListingModel& model, program::Address a);
/// A line of a source file ("/src/zoo.cc:32").
[[nodiscard]] CardPart source_part(const QString& line);

/// The hover card: what it says, painted, its parts lit under the pointer, a click on one said
/// by its id. It's as large as what it says, each time.
class HoverCard : public QWidget {
  Q_OBJECT

 public:
  explicit HoverCard(QWidget* parent = nullptr);
  /// `code`: the font of what comes from the program. `keys`: whether its keys work now, which
  /// is when it shows them.
  void set(CardContent content, const QFont& code, bool keys);
  [[nodiscard]] const CardContent& content() const { return content_; }
  /// The row called `label` says something else; the card stays the size it is.
  void set_row(const QString& label, CardRow row);
  /// What the row called `label` says; empty if there's none.
  [[nodiscard]] QString row(const QString& label) const;
  [[nodiscard]] QSize sizeHint() const override { return size_; }
  /// Where the view goes (CardContent::room).
  [[nodiscard]] QRect room() const { return room_; }
  /// Where the part `id` is; empty when there is none.
  [[nodiscard]] QRectF hit_rect(const QString& id) const;
  [[nodiscard]] QStringList hit_ids() const;
  /// What `keys` does here; empty for a key the card doesn't show.
  [[nodiscard]] QString action_of(const QKeySequence& keys) const;
  /// What it says, a line a part: for tests, and for reading it aloud.
  [[nodiscard]] QString text() const;

 Q_SIGNALS:
  void clicked(const QString& id);

 protected:
  void paintEvent(QPaintEvent* event) override;
  void mouseMoveEvent(QMouseEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void leaveEvent(QEvent* event) override;
  bool event(QEvent* event) override;

 private:
  struct Hit {
    QRectF rect;
    QString id, tip;
  };
  /// Lays it out, `width_` wide, and with a painter paints it.
  void lay_out(QPainter* p);
  /// How wide its longest line wants it, without the room at its sides.
  [[nodiscard]] double wanted_width() const;
  [[nodiscard]] double line_width(const CardLine& line) const;
  /// An action's words as it shows them.
  [[nodiscard]] QString said(const CardAction& a) const;
  [[nodiscard]] double action_width(const CardAction& a) const;
  [[nodiscard]] double caps_width(const QKeySequence& keys) const;
  [[nodiscard]] double label_width() const;
  [[nodiscard]] double row_height() const;
  /// The line in `width`: its longest name cut in the middle, where it's too long for that.
  [[nodiscard]] CardLine fitted(CardLine line, double width) const;
  /// Draws the runs from `x` along `baseline`, cut at `limit`; where they end.
  double draw_line(QPainter& p, const CardLine& line, double x, double baseline, double limit) const;
  void draw_caps(QPainter& p, const QKeySequence& keys, double x, double middle) const;
  [[nodiscard]] const QFont& face(const CardText& t) const { return t.code ? code_ : words_; }
  [[nodiscard]] int hit_at(QPointF at) const;

  CardContent content_;
  QFont code_, words_;
  bool keys_ = false;
  QSize size_;
  double inner_ = 0;  ///< the width between its sides' room
  QRect room_;
  std::vector<Hit> hits_;
  int lit_ = -1;
};

}  // namespace geryon::ui
