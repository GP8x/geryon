#pragma once

// A table's rows taken elsewhere (Ghidra's GTable Copy Current Column and Export to CSV): any item
// view's shown columns, in the order its header shows them, and its rows in the order shown, all
// of them or the selected ones.

#include <QString>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"

class QAbstractItemView;
class QWidget;

namespace geryon::ui {

class ItemMenu;
enum class TableFormat : std::uint8_t { Csv, Tsv, JsonLines, Markdown };

/// As panels.export.format names them: csv, tsv, jsonl, markdown.
[[nodiscard]] std::optional<TableFormat> table_format_named(std::string_view name);
[[nodiscard]] std::string_view table_format_name(TableFormat format);
/// A file's extension for one: csv, tsv, jsonl, md.
[[nodiscard]] QString table_format_extension(TableFormat format);

/// The view's columns that show, by their model index, in the order its header shows them.
[[nodiscard]] std::vector<int> shown_columns(const QAbstractItemView& view);
/// Its rows in the order shown: the selected ones, or every one (those a filter left).
[[nodiscard]] std::vector<int> table_rows(const QAbstractItemView& view, bool selected_only);
/// How many rows are selected.
[[nodiscard]] int selected_row_count(const QAbstractItemView& view);
/// The table as text: the header first where asked (Markdown always has one), then a line a row.
/// CSV quotes as RFC 4180 does; TSV puts spaces for the tabs and new lines in a cell; JSON lines
/// are an object a row, its keys the columns' titles in order.
[[nodiscard]] QString table_text(const QAbstractItemView& view, TableFormat format, bool selected_only, bool header);
/// One column's cells, a line each: those of the selected rows, or of every row if none is.
[[nodiscard]] QString column_text(const QAbstractItemView& view, int column);
/// Writes table_text to a file.
[[nodiscard]] Result<void> write_table(const QAbstractItemView& view, const std::filesystem::path& file, TableFormat format, bool selected_only,
                                       bool header);
/// Whether an export takes the selected rows: panels.export.rows says (auto: when more than one is).
[[nodiscard]] bool export_selected(const settings::Store& store, const QAbstractItemView& view);

/// Export Table…: where to, and in which format (panels.export.*), asked; written. False if it
/// wasn't (canceled, or failed, which it says).
bool export_table(const QAbstractItemView& view, settings::Store& store, const QString& name, QWidget* parent);
/// Copy Column (`column`, by its model index) and Export Table… in a table's menu.
void add_table_actions(ItemMenu& menu, const QAbstractItemView& view, int column, settings::Store& store, const QString& name);
/// The item view the keyboard is in, or that holds the widget it's in: what the table.* commands
/// work on. None if it's in no table.
[[nodiscard]] QAbstractItemView* focused_table();

}  // namespace geryon::ui
