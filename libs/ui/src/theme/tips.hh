#pragma once

#include <QFont>
#include <QKeySequence>
#include <QLabel>
#include <QObject>
#include <QPointer>
#include <QRect>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

class QWidget;

namespace geryon::ui {

/// What a tooltip says: words, then a command's keys as caps, and under them any further parts.
/// All of it is text: nothing in it is read as markup.
struct Tip {
  struct Part {
    QString text;
    std::optional<QFont> code;  ///< the code font, for what comes from the program; none: words
  };
  std::vector<Part> parts;
  QKeySequence keys;

  Tip() = default;
  Tip(const QString& words, QKeySequence keys = {});  // NOLINT(google-explicit-constructor): a tip is mostly words
  Tip& add(const QString& words);
  Tip& add_code(const QString& text, const QFont& font);
  [[nodiscard]] bool empty() const { return parts.empty(); }
  /// The parts' texts, one under the other.
  [[nodiscard]] QString text() const;
};

/// The application's tooltips: every one is a TipCard, whoever has the words. A widget's
/// setToolTip(), a tab's, a table's or a header's and a tool button's command (with its keys)
/// need nothing more; a view that paints its own parts shows theirs with show() when it's sent
/// QEvent::ToolTip. A tip stands under what it's about, over it where there's no room, beside a
/// button of an upright bar, and goes when the pointer leaves that, or at a press, key or scroll.
class Tips : public QObject {
 public:
  static Tips* install();
  static Tips* instance();

  /// Shows `tip` about `part` of `over`, in its coordinates (all of it, if that's empty); an
  /// empty tip hides what shows.
  static void show(QWidget* over, const Tip& tip, const QRect& part = {});
  static void hide();
  /// What a ToolTip event at `at` in `w` shows by itself, and about which part of it; empty
  /// where it's left to `w`'s own handler.
  [[nodiscard]] static std::pair<Tip, QRect> tip_at(QWidget* w, QPoint at);

  /// The tip's window while one shows, otherwise null; and what it says, as text.
  [[nodiscard]] QWidget* shown() const;
  [[nodiscard]] QString text() const;
  [[nodiscard]] QKeySequence keys() const;

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  explicit Tips(QObject* parent);
  void show_tip(QWidget* over, const Tip& tip, const QRect& part, QPoint pointer);
  void hide_tip();

  QPointer<QWidget> tip_;
  QPointer<QWidget> over_;
  Tip says_;
  QRect part_;  ///< the part of over_ it's about; empty: all of it
  QTimer expire_;
};

/// The keys of a command of the main window `from` belongs to; none if it has none.
[[nodiscard]] QKeySequence command_keys(const QWidget* from, const QString& id);
/// `w`'s tooltip shows this command's keys after its words, as the keymap has them.
void set_tip_command(QWidget* w, const QString& id);
/// Or these, where they're no command's.
void set_tip_keys(QWidget* w, const QKeySequence& keys);

/// `text` on lines of at most `width` px: broken between words, inside one only where it's
/// longer than a line, and after `most` lines ended with "…".
[[nodiscard]] QStringList wrapped_lines(const QString& text, const QFont& font, double width, int most);
/// Bytes as text: 16 to a row, with each row's offset where there's more than one, and after
/// `rows` rows how many there are in all.
[[nodiscard]] QString bytes_text(const std::vector<std::uint8_t>& bytes, std::size_t total, int rows = 8);

/// A tip's words on a TipCard: wrapped, and always as they are.
class TipText : public QLabel {
 public:
  TipText(const QString& text, QWidget* parent);
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override { return sizeHint(); }
  /// Code keeps its own font and may be wider than words.
  void set_code(const QFont& font);

 protected:
  void paintEvent(QPaintEvent* event) override;

 private:
  [[nodiscard]] QStringList lines() const;
  bool code_ = false;
};

}  // namespace geryon::ui
