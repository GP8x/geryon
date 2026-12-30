#pragma once

#include <QObject>
#include <QPointer>
#include <memory>
#include <vector>

#include "geryon/search/search.hh"
#include "geryon/search/string_model.hh"
#include "geryon/search/strings.hh"
#include "geryon/settings/store.hh"

class QPushButton;
class QSpinBox;
class QTimer;
class QToolButton;

namespace geryon::listing {
class ListingModel;
}

namespace geryon::ui {

class ChipButton;
class ItemMenu;
class ListingView;
class ProgramDocument;
class TablePanel;
struct TableRows;

/// The Strings panel's candidates: with its Candidates chip on, the panel lists the
/// strings found in the background (Ghidra's String Search, Pascal strings, and any charsets
/// set) beside the defined ones, each with its status and, with a word model, Is Word; Make
/// String and Make Char Array make those selected, one step of undo. Its options are the
/// strings.candidates.* settings, and Make String's the strings.make.* ones and an offset.
class StringCandidates : public QObject {
  Q_OBJECT

 public:
  StringCandidates(settings::Store& store, TablePanel& panel, QObject* parent = nullptr);
  ~StringCandidates() override;

  [[nodiscard]] bool enabled() const;
  void set_enabled(bool on);
  /// Finds them again for the view in front, in slices; the table's rows when it's done.
  void refresh(ListingView* view, std::shared_ptr<ProgramDocument> document);
  /// Make String (or Make Char Array) on the candidates selected in the table: what it made, or
  /// why not.
  QString make_selected(bool char_array = false);
  /// The charset picker on the first string selected, or the bytes at the cursor: the charsets
  /// ticked there become the candidates' (strings.candidates.charsets). Why not, or nothing.
  QString choose_charsets();
  /// Make String's Offset, in characters, for this session.
  void set_offset(int chars);
  /// The word model strings.candidates.word_model names, loaded once; null for none, or one that
  /// can't be read.
  [[nodiscard]] std::shared_ptr<const search::StringModel> word_model();
  /// The same file read as Encoded Strings' trigram validator; null as word_model is.
  [[nodiscard]] std::shared_ptr<const search::TrigramModel> trigram_model();
  /// What the charsets' filters left out in the last search.
  [[nodiscard]] const search::EncodedStats& encoded_stats() const { return stats_; }
  [[nodiscard]] bool running() const;
  [[nodiscard]] const std::vector<search::Match>& candidates() const { return found_; }

 Q_SIGNALS:
  /// Turned on or off.
  void toggled(bool on);
  /// The candidates were found, and the table shows them.
  void changed();

 private:
  void step();
  void show_rows();
  void fill_models(ItemMenu* menu);
  void fill_scripts(ItemMenu* menu);
  /// How many strings the charsets' filters left out, for the footer, and which filters did.
  [[nodiscard]] QString left_out() const;
  [[nodiscard]] QString left_out_why() const;

  settings::Store& store_;
  TablePanel& panel_;
  ChipButton* toggle_ = nullptr;
  QToolButton* options_ = nullptr;
  QPushButton* make_ = nullptr;
  QSpinBox* offset_ = nullptr;
  std::shared_ptr<const search::StringModel> words_;
  std::string words_name_;  ///< what words_ was loaded for
  std::shared_ptr<const search::TrigramModel> trigrams_;
  std::string trigrams_name_;
  search::EncodedStats stats_;
  QPointer<ListingView> view_;
  std::shared_ptr<ProgramDocument> document_;
  std::unique_ptr<search::Search> run_;
  QTimer* timer_ = nullptr;
  std::vector<search::Match> found_;
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
