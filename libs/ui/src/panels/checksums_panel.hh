#pragma once

#include <QObject>
#include <QPointer>
#include <memory>
#include <vector>

#include "geryon/copy/checksums.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

class ChipButton;
class ChoiceChip;
class ListingView;
class ProgramDocument;
class TablePanel;
struct TableRows;

/// The Checksums panel: Ghidra's Generate Checksum results, and Geryon's further
/// algorithms, of the selection, the function or block at the cursor, all initialized memory, or
/// the imported file as it was or with its patches. Its options are the checksums.* settings.
/// Small inputs are summed again as the selection or cursor moves; larger ones on Refresh.
class ChecksumsPanel : public QObject {
  Q_OBJECT

 public:
  ChecksumsPanel(settings::Store& store, TablePanel& panel, QObject* parent = nullptr);
  ~ChecksumsPanel() override;

  [[nodiscard]] TableRows rows(ListingView& view, std::shared_ptr<ProgramDocument> document);
  [[nodiscard]] const std::vector<copy::ChecksumResult>& results() const { return results_; }
  /// Sums what's chosen now, whatever its size.
  void refresh_now();

 Q_SIGNALS:
  /// The table is wanted again: a choice changed, or what's chosen moved.
  void wanted();

 private:
  settings::Store& store_;
  TablePanel& panel_;
  ChoiceChip* source_ = nullptr;
  ChipButton* hex_ = nullptr;
  QPointer<ListingView> view_;
  std::shared_ptr<ProgramDocument> document_;
  std::vector<copy::ChecksumResult> results_;
  bool forced_ = false;  ///< Refresh: sum it however large
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
