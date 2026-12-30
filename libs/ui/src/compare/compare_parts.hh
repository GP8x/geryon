#pragma once

// What a comparison is made of, whichever view it's in: code in its own colors, the names over the
// two sides, and how much differs.

#include <QFont>
#include <QString>
#include <QWidget>

#include <array>
#include <functional>
#include <initializer_list>
#include <string_view>
#include <vector>

#include "geryon/listing/format.hh"
#include "geryon/program/address.hh"

class QLabel;
class QPainter;

namespace geryon::decomp {
struct CLine;
}
namespace geryon::listing {
class ListingModel;
}

namespace geryon::ui {

/// A piece of code in one color, a theme token's.
struct CodeRun {
  QString text;
  std::string_view token;
};
[[nodiscard]] QString text_of(const std::vector<CodeRun>& runs);

/// An instruction, or data, as the listing writes it: what it does in a column of its own, then
/// what it does it to.
struct CodeLine {
  QString address;
  std::vector<CodeRun> mnemonic, operands;
};

/// Reads a program's code units as its listing writes them, names, markup and colors.
class CodeLines {
 public:
  explicit CodeLines(listing::ListingModel& model);
  [[nodiscard]] CodeLine at(program::Address a) const;

 private:
  listing::ListingModel* model_;
  listing::Formats formats_;
};

/// A line of C in the C view's colors, its indent first.
[[nodiscard]] std::vector<CodeRun> runs_of(const decomp::CLine& line);

/// The color code in `token` is drawn in. Over a color of the comparison's what's drawn quiet on
/// the page (addresses, comments) would fade into it, so it's drawn stronger there.
[[nodiscard]] QColor code_color(std::string_view token, bool over_color);
/// Draws `runs` with their baseline at `at`, in `room`, ending in "…" where they're cut short.
void paint_runs(QPainter& p, QPointF at, double room, const std::vector<CodeRun>& runs, const QFont& font, bool over_color);

/// The names over two things side by side, each over its own. Short of room, a name's folders go
/// first; the whole of it is its tooltip, and its text can be selected.
class SideHeads final : public QWidget {
  Q_OBJECT

 public:
  explicit SideHeads(QWidget* parent);
  /// Side 0 or 1: its letter, the program's path, and what follows it ("classify · 00101ad4").
  void set_name(int side, const QString& path, const QString& rest = {});
  [[nodiscard]] QString name(int side) const;
  /// The label a side's name is in.
  [[nodiscard]] QLabel* label(int side) const { return labels_[static_cast<std::size_t>(side)]; }
  /// Where the second side starts, from this strip's left: asked again when the strip or one of
  /// `watched` is moved or resized, and by place().
  void set_split(std::function<int()> at, std::initializer_list<QWidget*> watched);
  void place();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;
  void changeEvent(QEvent* event) override;

 private:
  struct Name {
    QString path, rest;
  };
  std::array<Name, 2> names_;
  std::array<QLabel*, 2> labels_{};
  std::function<int()> split_;
};

/// How much differs, in a bar: each kind of difference after a chip of the color it has in the
/// views. Short of room it keeps the chips and their numbers, the whole of it its tooltip.
class DiffCounts final : public QWidget {
  Q_OBJECT

 public:
  struct Part {
    QString text;
    std::string_view fill = {}, edge = {};  ///< the chip's colors, tokens; none for words alone
  };
  explicit DiffCounts(QWidget* parent);
  void set(std::vector<Part> parts);
  /// All of it, as it reads.
  [[nodiscard]] QString text() const;
  [[nodiscard]] const std::vector<Part>& parts() const { return parts_; }
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;

 protected:
  void paintEvent(QPaintEvent* event) override;
  bool event(QEvent* event) override;

 private:
  [[nodiscard]] int width_of(const Part& part) const;
  [[nodiscard]] int width_of(const std::vector<Part>& parts) const;
  /// What's drawn in this much room: all of it; else the chips with their words, for what the
  /// colors are; else the chips with their numbers.
  [[nodiscard]] std::vector<Part> fitted(int room) const;
  std::vector<Part> parts_;
};

/// The parts for what only A has, only B has, and both have but not alike.
[[nodiscard]] DiffCounts::Part only_a_part(int n);
[[nodiscard]] DiffCounts::Part only_b_part(int n);
[[nodiscard]] DiffCounts::Part changed_part(int n);

}  // namespace geryon::ui
