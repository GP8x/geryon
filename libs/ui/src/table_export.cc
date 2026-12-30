// A table's rows taken elsewhere: Copy Column and Export Table….

#include "geryon/ui/table_export.hh"

#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMenu>
#include <QPointer>
#include <QTableView>
#include <QTreeView>

#include <algorithm>
#include <fstream>
#include <functional>
#include <set>
#include <string>

#include "geryon/base/paths.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

const QHeaderView* header_of(const QAbstractItemView& view) {
  if (const auto* tree = qobject_cast<const QTreeView*>(&view)) return tree->header();
  if (const auto* table = qobject_cast<const QTableView*>(&view)) return table->horizontalHeader();
  return nullptr;
}

QString cell(const QAbstractItemView& view, int row, int column) {
  const QAbstractItemModel* model = view.model();
  return model->data(model->index(row, column), Qt::DisplayRole).toString();
}

QString title(const QAbstractItemView& view, int column) { return view.model()->headerData(column, Qt::Horizontal, Qt::DisplayRole).toString(); }

QString csv_field(const QString& text) {
  if (!text.contains(QLatin1Char(',')) && !text.contains(QLatin1Char('"')) && !text.contains(QLatin1Char('\n')) && !text.contains(QLatin1Char('\r'))) {
    return text;
  }
  QString quoted = text;
  quoted.replace(QLatin1String("\""), QLatin1String("\"\""));
  return QLatin1Char('"') + quoted + QLatin1Char('"');
}

QString tsv_field(QString text) {
  for (const QChar ch : {QLatin1Char('\t'), QLatin1Char('\n'), QLatin1Char('\r')}) text.replace(ch, QLatin1Char(' '));
  return text;
}

QString markdown_field(QString text) {
  text.replace(QLatin1String("\\"), QLatin1String("\\\\"));
  text.replace(QLatin1String("|"), QLatin1String("\\|"));
  text.replace(QLatin1String("\r\n"), QLatin1String("<br>"));
  text.replace(QLatin1String("\n"), QLatin1String("<br>"));
  return text;
}

QString json_string(const QString& text) {
  // A string as JSON writes it: an array of one, its brackets taken off.
  const QByteArray one = QJsonDocument(QJsonArray{text}).toJson(QJsonDocument::Compact);
  return QString::fromUtf8(one.mid(1, one.size() - 2));
}

}  // namespace

std::optional<TableFormat> table_format_named(std::string_view name) {
  if (name == "csv") return TableFormat::Csv;
  if (name == "tsv") return TableFormat::Tsv;
  if (name == "jsonl") return TableFormat::JsonLines;
  if (name == "markdown") return TableFormat::Markdown;
  return std::nullopt;
}

std::string_view table_format_name(TableFormat format) {
  switch (format) {
    case TableFormat::Csv: return "csv";
    case TableFormat::Tsv: return "tsv";
    case TableFormat::JsonLines: return "jsonl";
    case TableFormat::Markdown: return "markdown";
  }
  return "csv";
}

QString table_format_extension(TableFormat format) {
  return format == TableFormat::Markdown ? QStringLiteral("md") : QString::fromLatin1(table_format_name(format).data(), static_cast<qsizetype>(table_format_name(format).size()));
}

std::vector<int> shown_columns(const QAbstractItemView& view) {
  std::vector<int> out;
  if (view.model() == nullptr) return out;
  const int count = view.model()->columnCount();
  const QHeaderView* header = header_of(view);
  if (header == nullptr) {
    for (int c = 0; c < count; ++c) out.push_back(c);
    return out;
  }
  for (int visual = 0; visual < header->count(); ++visual) {
    const int logical = header->logicalIndex(visual);
    if (logical >= 0 && logical < count && !header->isSectionHidden(logical)) out.push_back(logical);
  }
  return out;
}

std::vector<int> table_rows(const QAbstractItemView& view, bool selected_only) {
  std::vector<int> out;
  if (view.model() == nullptr) return out;
  if (selected_only) {
    std::set<int> rows;
    if (const QItemSelectionModel* selection = view.selectionModel()) {
      for (const QModelIndex& index : selection->selectedIndexes()) {
        if (!index.parent().isValid()) rows.insert(index.row());
      }
    }
    out.assign(rows.begin(), rows.end());
    return out;
  }
  const int count = view.model()->rowCount();
  out.reserve(static_cast<std::size_t>(std::max(0, count)));
  for (int r = 0; r < count; ++r) out.push_back(r);
  return out;
}

int selected_row_count(const QAbstractItemView& view) { return static_cast<int>(table_rows(view, true).size()); }

QString table_text(const QAbstractItemView& view, TableFormat format, bool selected_only, bool header) {
  if (view.model() == nullptr) return {};
  const std::vector<int> columns = shown_columns(view);
  const std::vector<int> rows = table_rows(view, selected_only);
  QString out;
  const auto line = [&](const std::function<QString(int column)>& field) {
    QStringList fields;
    for (const int c : columns) fields.push_back(field(c));
    switch (format) {
      case TableFormat::Csv: out += fields.join(QLatin1Char(',')); break;
      case TableFormat::Tsv: out += fields.join(QLatin1Char('\t')); break;
      case TableFormat::Markdown: out += QLatin1String("| ") + fields.join(QLatin1String(" | ")) + QLatin1String(" |"); break;
      case TableFormat::JsonLines: break;
    }
    out += QLatin1Char('\n');
  };
  if (format == TableFormat::JsonLines) {
    for (const int r : rows) {
      QStringList pairs;
      for (const int c : columns) pairs.push_back(json_string(title(view, c)) + QLatin1String(": ") + json_string(cell(view, r, c)));
      out += QLatin1Char('{') + pairs.join(QLatin1String(", ")) + QLatin1String("}\n");
    }
    return out;
  }
  const auto escaped = [format](const QString& text) {
    if (format == TableFormat::Csv) return csv_field(text);
    if (format == TableFormat::Tsv) return tsv_field(text);
    return markdown_field(text);
  };
  if (header || format == TableFormat::Markdown) {
    line([&](int c) { return escaped(title(view, c)); });
    if (format == TableFormat::Markdown) line([](int) { return QStringLiteral("---"); });
  }
  for (const int r : rows) line([&](int c) { return escaped(cell(view, r, c)); });
  return out;
}

QString column_text(const QAbstractItemView& view, int column) {
  if (view.model() == nullptr || column < 0 || column >= view.model()->columnCount()) return {};
  std::vector<int> rows = table_rows(view, true);
  if (rows.empty()) rows = table_rows(view, false);
  QStringList lines;
  for (const int r : rows) lines.push_back(cell(view, r, column));
  return lines.join(QLatin1Char('\n'));
}

Result<void> write_table(const QAbstractItemView& view, const std::filesystem::path& file, TableFormat format, bool selected_only, bool header) {
  const QByteArray text = table_text(view, format, selected_only, header).toUtf8();
  std::ofstream out(file, std::ios::binary | std::ios::trunc);
  out.write(text.constData(), text.size());
  if (!out) return fail(Errc::Io, "can't write " + file.string());
  return {};
}

bool export_selected(const settings::Store& store, const QAbstractItemView& view) {
  const std::string rows = store.get(keys::export_rows);
  if (rows == "selected") return true;
  if (rows == "all") return false;
  return selected_row_count(view) > 1;
}

bool export_table(const QAbstractItemView& view, settings::Store& store, const QString& name, QWidget* parent) {
  const TableFormat chosen = table_format_named(store.get(keys::export_format)).value_or(TableFormat::Csv);
  const std::vector<std::pair<TableFormat, QString>> formats = {
      {TableFormat::Csv, QObject::tr("CSV (*.csv)")},
      {TableFormat::Tsv, QObject::tr("Tab-separated (*.tsv)")},
      {TableFormat::JsonLines, QObject::tr("JSON lines (*.jsonl)")},
      {TableFormat::Markdown, QObject::tr("Markdown table (*.md)")},
  };
  QStringList filters;
  QString selected_filter;
  for (const auto& [format, filter] : formats) {
    filters.push_back(filter);
    if (format == chosen) selected_filter = filter;
  }
  QString dir = QString::fromStdString(paths::expand_user(store.get(keys::export_directory)).string());
  if (dir.isEmpty() || !QDir(dir).exists()) dir = QDir::homePath();
  QString stem = name.isEmpty() ? QObject::tr("table") : name;
  stem.replace(QLatin1Char('/'), QLatin1Char('_'));
  const bool selected = export_selected(store, view);
  const QString caption = selected ? QObject::tr("Export %n Selected Row(s)", nullptr, selected_row_count(view)) : QObject::tr("Export Table");
  QString file = QFileDialog::getSaveFileName(parent, caption, QDir(dir).filePath(stem + QLatin1Char('.') + table_format_extension(chosen)), filters.join(QLatin1String(";;")),
                                              &selected_filter);
  if (file.isEmpty()) return false;
  TableFormat format = chosen;
  for (const auto& [f, filter] : formats) {
    if (filter == selected_filter) format = f;
  }
  if (QFileInfo(file).suffix().isEmpty()) file += QLatin1Char('.') + table_format_extension(format);
  if (auto written = write_table(view, file.toStdString(), format, selected, store.get(keys::export_header)); !written) {
    Note note;
    note.action = QObject::tr("Choose another file");
    note.act = [table = QPointer<QAbstractItemView>(const_cast<QAbstractItemView*>(&view)), &store, name, where = QPointer<QWidget>(parent)] {
      if (table != nullptr) (void)export_table(*table, store, name, where);
    };
    const QString raw = QString::fromStdString(written.error().message);
    notify_failure(parent, QObject::tr("Couldn't export %1 to %2").arg(name.isEmpty() ? QObject::tr("the table") : name, QFileInfo(file).fileName()), write_cause(raw, file), raw,
                   std::move(note));
    return false;
  }
  // What was picked is what comes next time.
  bool changed = false;
  if (format != chosen) changed = static_cast<bool>(store.set(keys::export_format.name, std::string(table_format_name(format)), settings::Scope::User)) || changed;
  const std::string folder = QFileInfo(file).absolutePath().toStdString();
  if (folder != store.get(keys::export_directory)) changed = static_cast<bool>(store.set(keys::export_directory.name, folder, settings::Scope::User)) || changed;
  if (changed) (void)settings::save_scope(store, settings::Scope::User, settings::standard_dirs().user);
  return true;
}

void add_table_actions(ItemMenu& menu, const QAbstractItemView& view, int column, settings::Store& store, const QString& name) {
  const QPointer<QAbstractItemView> table(const_cast<QAbstractItemView*>(&view));
  if (column >= 0 && view.model() != nullptr && column < view.model()->columnCount()) {
    menu.addAction(QObject::tr("Copy Column (%1)").arg(title(view, column)), &menu, [table, column] {
      if (table != nullptr) QGuiApplication::clipboard()->setText(column_text(*table, column));
    });
  }
  QWidget* parent = menu.parentWidget();
  menu.addAction(QObject::tr("Export Table…"), &menu, [table, &store, name, parent] {
    if (table != nullptr) (void)export_table(*table, store, name, parent);
  });
}

QAbstractItemView* focused_table() {
  for (QWidget* w = QApplication::focusWidget(); w != nullptr; w = w->parentWidget()) {
    if (auto* view = qobject_cast<QAbstractItemView*>(w)) return view;
  }
  return nullptr;
}

}  // namespace geryon::ui
