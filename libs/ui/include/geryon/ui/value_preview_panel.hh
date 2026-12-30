#pragma once

// The Data Type Preview: Ghidra's DataTypePreviewPlugin as a docked panel.
// The bytes at the cursor (the byte the cursor is on in the Bytes field) read as each of a list of
// types, a structure's or array's members as a tree; each row with its own data settings; the
// list kept per project. The listing's hover card shows the same values (hover_part).

#include <QPointer>
#include <QWidget>

#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/value_preview.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

class QLabel;
class QStandardItem;
class QStandardItemModel;
class QTreeView;

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class DataTypeManager;
}

namespace geryon::ui {

struct CardPart;

class ArchiveRegistry;
class CommandRegistry;
class ListingView;
class PanelAbout;
class ProgramDocument;
class ProjectSession;

class ValuePreviewPanel : public QWidget {
  Q_OBJECT

 public:
  ValuePreviewPanel(settings::Store& store, ArchiveRegistry& archives, ProjectSession& session, QWidget* parent = nullptr);
  ~ValuePreviewPanel() override;

  /// The listing in front and its program; none: no program.
  void set_view(ListingView* view, std::shared_ptr<ProgramDocument> document);
  /// The cursor moved (the listing's location_changed): read again at its byte, unless pinned.
  void cursor_moved();
  /// The program's types changed: its rows read again.
  void program_types_changed();
  /// The listing's hover card: the rows' values at `a`, none when the hover is off or `model`
  /// isn't the program the panel shows.
  [[nodiscard]] std::optional<CardPart> hover_part(const listing::ListingModel* model, program::Address a);
  /// What a dragged Data Types item is as a row ("<root name>\n<path>" keys), for drops.
  void set_drop_mapper(std::function<std::optional<edit::PreviewRow>(const QString& key)> mapper) { drop_mapper_ = std::move(mapper); }
  /// A dialog's runner (tests answer it): exec by default.
  void set_dialog_runner(std::function<int(QDialog&)> runner) { dialog_runner_ = std::move(runner); }
  void add_commands(CommandRegistry& commands);

  // Actions, for the commands and tests.
  void add_row(const edit::PreviewRow& row);
  void add_chosen();
  void delete_selected();
  void apply_here();
  void set_pinned(bool pinned);
  void copy_selected();
  void edit_settings();
  void move_row(int from, int to);
  void activate(const QModelIndex& index);
  /// The As code groups' rows as text, "<group>: <line>", for tests.
  [[nodiscard]] QStringList code_lines() const;

  [[nodiscard]] const std::vector<edit::PreviewRow>& rows() const { return rows_; }
  [[nodiscard]] QTreeView* view() const { return view_; }
  [[nodiscard]] QStandardItemModel* model() const { return model_; }
  /// Where the values are read ("At …", "Pinned at …", "No program"), in the panel's bar
  /// wherever it rides.
  [[nodiscard]] PanelAbout* where() const { return where_; }
  [[nodiscard]] std::optional<program::Address> address() const { return address_; }
  [[nodiscard]] bool pinned() const { return pinned_; }

 Q_SIGNALS:
  void message(const QString& text);
  void go_to_requested(program::Address a);

 protected:
  void showEvent(QShowEvent* event) override;

 private:
  struct Resolved {
    Result<std::int64_t> id = std::unexpected(Error{Errc::NotFound, "not resolved"});
  };
  void load_rows();
  void save_rows() const;
  [[nodiscard]] std::filesystem::path state_file() const;
  /// The preview manager made again and every row resolved in it.
  void resolve_all();
  /// The tree built again from the rows' values at the address.
  void rebuild();
  /// The values read again into the tree as it is.
  void refresh_values();
  [[nodiscard]] const program::DataTypeManager* source_of(const edit::PreviewRow& row) const;
  [[nodiscard]] std::optional<program::Address> cursor_byte() const;
  void update_title();
  void apply_columns();
  [[nodiscard]] int selected_row() const;
  [[nodiscard]] std::vector<int> selected_rows() const;
  int run_dialog(QDialog& dialog);

  settings::Store& store_;
  ArchiveRegistry& archives_;
  ProjectSession& session_;
  QPointer<ListingView> listing_;
  std::shared_ptr<ProgramDocument> document_;
  std::vector<edit::PreviewRow> rows_;
  std::vector<Resolved> resolved_;
  std::unique_ptr<edit::ValuePreview> preview_;
  bool stale_ = true;  ///< the rows to resolve again before they're read
  std::optional<program::Address> address_;
  bool pinned_ = false;
  /// The As code groups after the rows: one per instruction-set mode, or one.
  int code_groups_ = 0;
  void append_code_groups();
  /// Disassemble Here from a group: the mode's field and value set at the address first.
  void disassemble_here(const std::optional<std::pair<std::string, std::uint64_t>>& mode);
  PanelAbout* where_ = nullptr;
  QTreeView* view_ = nullptr;
  QLabel* image_ = nullptr;
  void show_image();
  QStandardItemModel* model_ = nullptr;
  QAction* pin_ = nullptr;
  std::function<std::optional<edit::PreviewRow>(const QString&)> drop_mapper_;
  std::function<int(QDialog&)> dialog_runner_;
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
