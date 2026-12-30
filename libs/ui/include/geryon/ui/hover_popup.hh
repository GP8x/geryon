#pragma once

#include <QString>
#include <map>
#include <memory>
#include <optional>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/program/program.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/floating_card.hh"
#include "geryon/ui/hover_cards.hh"

class QImage;
class QTimer;

namespace geryon::listing {
class ListingModel;
}
namespace geryon::search {
class Search;
}

namespace geryon::ui {

class Indicators;
class ListingView;

/// The card of what the pointer rests on in a code view: a function, the listing at another
/// link's target, a constant, an address, a type, a variable; who made it, where an AI did, over
/// that. Its buttons, and the keys it shows on them, act on what it shows.
class HoverPopup : public FloatingCard {
  Q_OBJECT

 public:
  HoverPopup(settings::Store& store, listing::ListingModel& model, QWidget* owner);
  ~HoverPopup() override;

  void set_indicators(Indicators* indicators) { indicators_ = indicators; }
  /// What's shown next is an AI's: who made it and why, over the rest, with what can be done
  /// about it.
  void set_change(std::optional<ProvenanceFacts> facts) { change_ = std::move(facts); }
  /// Words under the first line of what's shown next, such as where a name comes from.
  void set_note(const QString& words) { note_ = words; }

  /// Shows a card by the pointer at `global` (a screen point).
  void show_card(CardContent content, QPoint global);
  /// One of a single part.
  void show_part(CardPart part, QPoint global);
  /// The function at `entry`; false where none starts there.
  bool show_function(program::Address entry, QPoint global);
  /// The listing at `target`, under what's there.
  void show_listing(program::Address target, QPoint global);
  /// A constant; false when `text` isn't a scalar. `here`, where it is, looks for it elsewhere
  /// (in functions other than the one there) for the card's "Also in".
  bool show_scalar(const QString& text, QPoint global, std::optional<program::Address> here = std::nullopt);
  /// An address: what's there and where it is, a click on a row copying it.
  void show_address(program::Address a, const QStringList& layers, QPoint global);
  /// A data type, or `part` of one, that opens it in Data Types.
  void show_type(std::int64_t type, QPoint global, std::optional<CardPart> part = std::nullopt);
  /// The name an AI suggests for `name`, and why.
  void show_suggestion(const QString& name, const QString& suggested, const QString& why, QPoint global);
  /// A data item's image, shrunk to fit, under a caption.
  void show_image(const QImage& image, const QString& caption, QPoint global);

  [[nodiscard]] HoverCard* card() const { return card_; }
  /// What it says, a line a part.
  [[nodiscard]] QString text() const { return card_->text(); }
  /// Whether "Also in" is still being looked for.
  [[nodiscard]] bool searching() const { return also_ != nullptr; }

 Q_SIGNALS:
  /// What its buttons ask for: to go to what it shows, or for the references to it.
  void go_wanted(geryon::program::Address at);
  void references_wanted(geryon::program::Address at);
  /// A type, in Data Types.
  void type_wanted(std::int64_t type);
  /// A suggested name taken or dismissed, for the default name it's about.
  void suggestion_answered(const QString& name, bool take);
  /// A command about the AI's change it shows (Mark Reviewed …): the one at `at` about `about`.
  void change_answered(const QString& command, geryon::program::Address at, const QString& about);
  /// A command to run on what's pointed at: a constant's row, Set Equate, Also in.
  void command_wanted(const QString& id);

 protected:
  bool take_key(const QKeyEvent& key, bool act) override;
  void hideEvent(QHideEvent* event) override;

 private:
  void clicked(const QString& id);
  /// Go and References, with their keys.
  [[nodiscard]] std::vector<CardAction> places() const;
  [[nodiscard]] std::vector<CardAction> change_actions(const ProvenanceFacts& facts) const;
  /// Looks for "Also in" a slice at a time.
  void search_step();
  void stop_search();

  settings::Store& store_;
  listing::ListingModel& model_;
  HoverCard* card_ = nullptr;
  ListingView* preview_ = nullptr;
  Indicators* indicators_ = nullptr;
  std::optional<ProvenanceFacts> change_, shown_change_;  ///< the next card's, and the one's that shows
  QString note_;
  // What the card's buttons act on.
  program::Address at_;
  std::int64_t type_ = 0;
  QString name_;
  QTimer* search_timer_ = nullptr;
  std::optional<std::vector<program::Equate>> equates_;  ///< read on first use
  // "Also in": the search, the function it's in (left out), and the functions found.
  std::unique_ptr<search::Search> also_;
  std::optional<program::Address> also_skip_;
  std::map<program::Address, QString> also_functions_;
  std::size_t also_outside_ = 0, also_seen_ = 0;
};

/// A scalar as the listing shows it ("0x10", "-0x10", "10h", "17o", "101b", "16", "'A'", an
/// undefined byte's "31h    1"): its value, and whether it was written negative.
struct ScalarText {
  std::uint64_t value = 0;
  bool negative = false;
};
[[nodiscard]] std::optional<ScalarText> parse_scalar(const QString& text);

}  // namespace geryon::ui
