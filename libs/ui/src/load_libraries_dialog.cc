#include "geryon/ui/load_libraries_dialog.hh"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <map>
#include <variant>

#include "geryon/importer/importer_settings.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project.hh"
#include "geryon/project/project_state.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/option_editors.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

/// `one` for a count of one, else `many` with the count put in ("%1 libraries named").
QString counted(std::size_t n, const QString& one, const QString& many) { return n == 1 ? one : many.arg(n); }

/// How a library would be found, in words and with a mark.
struct Found {
  QString words;
  const char* glyph;
  const char* tone;
};
Found found_of(importer::LibraryLookup::State state) {
  using State = importer::LibraryLookup::State;
  switch (state) {
    case State::Linked: return {QObject::tr("linked already"), "link", "ui.icon"};
    case State::InProject: return {QObject::tr("in the project"), "folder", "ui.icon"};
    case State::OnDisk: return {QObject::tr("on disk, to load"), "file-down", "ui.accent"};
    case State::WrongArchitecture: return {QObject::tr("another architecture"), "triangle-alert", "ui.warning"};
    case State::Missing: break;
  }
  return {QObject::tr("not found"), "circle-x", "ui.error"};
}

}  // namespace

LoadLibrariesDialog::LoadLibrariesDialog(project::Project& project, const importer::Importer& importer, std::vector<std::string> default_paths,
                                         std::vector<Target> targets, importer::LibraryPlan plan, QWidget* parent)
    : FormDialog(parent, QStringLiteral("load_libraries"), QSize(760, 680)),
      project_(project),
      importer_(importer),
      default_paths_(std::move(default_paths)),
      targets_(std::move(targets)),
      plan_(std::move(plan)) {
  set_title(targets_.size() == 1 ? tr("Load libraries for %1").arg(name_of(targets_.front().path)) : tr("Load libraries for %1 programs").arg(targets_.size()));
  set_icon("boxes");

  // The options, the search on disk first. Only Load Libraries and Load Libraries From Disk are
  // forced on and not shown: Load Libraries is a load from disk of the libraries alone.
  std::vector<std::size_t> shown;
  for (std::size_t i = 0; i < plan_.options.size(); ++i) {
    const std::string& name = plan_.options[i].name;
    if (name != loaders::kLoadOnlyLibrariesOption && name != loaders::kLoadLibrariesOption) shown.push_back(i);
  }
  std::ranges::stable_sort(shown, {}, [this](std::size_t i) { return option_rank(plan_.options[i].name); });
  for (const std::size_t i : shown) body()->addWidget(option_row_for(i));

  // The libraries as the load would find them now, under a filter.
  body()->addWidget(form_heading(tr("Libraries"), this));
  list_ = new QTreeWidget(this);
  list_->setObjectName(QStringLiteral("FormList"));
  list_->setHeaderLabels({tr("Library"), tr("Found"), tr("Where")});
  list_->setRootIsDecorated(false);
  list_->setFrameShape(QFrame::NoFrame);
  list_->setSelectionMode(QAbstractItemView::SingleSelection);
  list_->setUniformRowHeights(true);
  list_->setTextElideMode(Qt::ElideMiddle);
  // A library's name and how it's found are shown whole, in the font they're drawn in; where
  // takes the rest.
  list_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  list_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  list_->header()->setStretchLastSection(true);
  list_->setMinimumHeight(list_->header()->sizeHint().height() + 4 * row_height(Density::Comfortable));
  filter_ = form_filter(this, tr("Filter libraries…"), list_);
  body()->addWidget(filter_);
  body()->addWidget(list_, 1);
  problems_ = new QLabel(this);
  problems_->setObjectName(QStringLiteral("LoadLibrariesProblems"));
  problems_->setProperty("error", true);
  problems_->setTextFormat(Qt::PlainText);
  problems_->setWordWrap(true);
  problems_->hide();
  body()->addWidget(problems_);

  QPushButton* again = add_secondary(tr("Search again"), false, "refresh-cw");
  again->setToolTip(tr("Look for the libraries again, on disk and in the project"));
  connect(again, &QPushButton::clicked, this, &LoadLibrariesDialog::refresh_preview);
  set_accept(tr("Load"));
  refresh_preview();
  // The first key goes to the filter (Down moves into the list); Enter still takes Load.
  filter_->setFocus();
}

LoadLibrariesDialog::~LoadLibrariesDialog() = default;

QWidget* LoadLibrariesDialog::option_row_for(std::size_t index) {
  const loaders::Option& o = plan_.options[index];
  if (o.name == loaders::kLibrarySearchPathsOption) return paths_row_ = paths_row();
  const OptionWords words = option_words(o, targets_.size() > 1);
  const int chars = fontMetrics().averageCharWidth();
  Control c{index, Shown::Editor, nullptr};
  QWidget* control = nullptr;
  if (o.kind == loaders::Option::Kind::Boolean) {
    auto* on = new Switch(this);
    on->setChecked(o.as_bool());
    connect(on, &Switch::toggled, this, &LoadLibrariesDialog::refresh_preview);
    c = {index, Shown::Switch, on};
    control = on;
  } else if (o.kind == loaders::Option::Kind::Integer) {
    // The depth: what it takes is found as the libraries load, so the preview stays as it is.
    auto* number = new QSpinBox(this);
    number->setRange(0, 999);
    number->setValue(static_cast<int>(std::clamp<std::int64_t>(o.as_long(), 0, 999)));
    number->setMinimumWidth(8 * chars);
    c = {index, Shown::Number, number};
    control = number;
  } else if (o.kind == loaders::Option::Kind::DomainFolder) {
    // A folder of the project: not typed but chosen from the project's folders.
    auto* box = new QWidget(this);
    box->setObjectName(QStringLiteral("PathControl"));
    auto* row = new QHBoxLayout(box);
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(space(Space::S));
    auto* field = new QLineEdit(qs(o.as_string()), box);
    field->setReadOnly(true);
    field->setPlaceholderText(targets_.size() > 1 ? tr("Each program's folder") : tr("The program's folder"));
    field->setMinimumWidth(24 * chars);
    auto* choose = new QPushButton(tr("Choose…"), box);
    choose->setObjectName(QStringLiteral("PathChoose"));
    connect(choose, &QPushButton::clicked, this, [this, field] {
      const QString chosen = choose_project_folder(project_, field->text().isEmpty() ? QStringLiteral("/") : field->text(), this);
      if (!chosen.isEmpty()) field->setText(chosen);
    });
    connect(field, &QLineEdit::textChanged, this, &LoadLibrariesDialog::refresh_preview);
    row->addWidget(field, 1);
    row->addWidget(choose);
    c = {index, Shown::Folder, field};
    control = box;
  } else {
    QWidget* editor = make_option_editor(o, nullptr, project_, this);
    c = {index, Shown::Editor, editor};
    control = editor;
  }
  controls_.push_back(c);
  return option_row(words.title, words.description, control, this);
}

QWidget* LoadLibrariesDialog::paths_row() {
  QStringList shown;
  for (const std::string& path : search_paths()) shown << (path == "." ? tr("beside the program") : qs(path));
  auto* edit = new QPushButton(tr("Edit…"), this);
  edit->setObjectName(QStringLiteral("LibraryPathsEdit"));
  edit->setToolTip(tr("Reorder, add and remove the paths, kept with the project"));
  connect(edit, &QPushButton::clicked, this, [this] {
    edit_library_paths(this, project_, default_paths_);
    // The row says what they are now; the one clicked goes once the click is over.
    QWidget* old = std::exchange(paths_row_, paths_row());
    delete body()->replaceWidget(old, paths_row_);
    old->hide();
    old->deleteLater();
    refresh_preview();
  });
  return option_row(tr("Search paths"), shown.isEmpty() ? tr("None: libraries are looked for in the project alone") : shown.join(QStringLiteral(", ")), edit,
                    this);
}

std::vector<std::string> LoadLibrariesDialog::search_paths() const {
  // As Edit… reads them: the project's own list, else the defaults.
  auto saved = project::saved_strings(project_.locator(), project::kLoaderOptionsState, project::kLibrarySearchPaths);
  if (saved && *saved) return **saved;
  return default_paths_.empty() ? importer::ghidra_default_search_paths() : default_paths_;
}

QString LoadLibrariesDialog::name_of(const std::string& path) const {
  for (const Target& t : targets_) {
    if (t.path == path && t.program != nullptr) return qs(t.program->name());
  }
  const std::size_t slash = path.find_last_of('/');
  return qs(slash == std::string::npos ? path : path.substr(slash + 1));
}

std::vector<loaders::Option> LoadLibrariesDialog::options() const {
  std::vector<loaders::Option> out = plan_.options;
  for (const Control& c : controls_) {
    loaders::Option& o = out[c.index];
    switch (c.shown) {
      case Shown::Switch: o.value = static_cast<const Switch*>(c.widget)->isChecked(); break;
      case Shown::Number: o.value = static_cast<std::int64_t>(static_cast<const QSpinBox*>(c.widget)->value()); break;
      case Shown::Folder: o.value = static_cast<const QLineEdit*>(c.widget)->text().toStdString(); break;
      case Shown::Editor: {
        loaders::Option taken = o;
        if (take_option_value(c.widget, taken, nullptr).isEmpty()) o = std::move(taken);
        break;
      }
    }
  }
  return out;
}

void LoadLibrariesDialog::set_option(const std::string& name, const loaders::Option::Value& value) {
  for (std::size_t i = 0; i < plan_.options.size(); ++i) {
    loaders::Option& o = plan_.options[i];
    if (o.name != name) continue;
    o.value = value;
    // Its control shows it as well, quietly: the preview is worked out once, below.
    for (Control& c : controls_) {
      if (c.index != i) continue;
      const QSignalBlocker quiet(c.widget);
      switch (c.shown) {
        case Shown::Switch:
          if (const bool* on = std::get_if<bool>(&value)) static_cast<Switch*>(c.widget)->setChecked(*on);
          break;
        case Shown::Number:
          if (const std::int64_t* n = std::get_if<std::int64_t>(&value)) static_cast<QSpinBox*>(c.widget)->setValue(static_cast<int>(*n));
          break;
        case Shown::Folder:
          if (const std::string* folder = std::get_if<std::string>(&value)) static_cast<QLineEdit*>(c.widget)->setText(qs(*folder));
          break;
        case Shown::Editor: {
          QWidget* row = c.widget->parentWidget();
          QWidget* fresh = make_option_editor(o, nullptr, project_, row);
          if (QLayout* line = row->layout()) delete line->replaceWidget(c.widget, fresh);
          c.widget->deleteLater();
          c.widget = fresh;
          break;
        }
      }
    }
  }
  refresh_preview();
}

void LoadLibrariesDialog::refresh_preview() {
  rows_.clear();
  importer::ImportRequest request;
  request.options = options();
  // The paths for a project that keeps none of its own are the settings', as the load takes them.
  request.default_search_paths = default_paths_;
  QStringList problems;
  for (const Target& t : targets_) {
    auto found = importer_.library_preview(project_, *t.program, *t.model, t.path, request);
    if (!found) {
      problems << tr("%1: %2").arg(name_of(t.path), qs(found.error().message));
      continue;
    }
    for (importer::LibraryLookup& row : *found) rows_.emplace_back(t.path, std::move(row));
  }
  fill_list();
  problems_->setText(problems.join(QLatin1Char('\n')));
  problems_->setVisible(!problems.isEmpty());
  update_state(problems.size());
}

void LoadLibrariesDialog::fill_list() {
  list_->clear();
  // With several programs, each one's libraries under its name.
  std::map<std::string, QTreeWidgetItem*> headings;
  for (const auto& [path, row] : rows_) {
    const Found found = found_of(row.state);
    auto* item = new QTreeWidgetItem({qs(row.name), found.words, qs(row.where)});
    item->setIcon(1, icon(found.glyph, found.tone));
    item->setToolTip(2, qs(row.where));
    if (targets_.size() < 2) {
      list_->addTopLevelItem(item);
      continue;
    }
    QTreeWidgetItem*& heading = headings[path];
    if (heading == nullptr) {
      heading = new QTreeWidgetItem(list_, {name_of(path), QString(), qs(path)});
      heading->setFlags(Qt::ItemIsEnabled);
    }
    heading->addChild(item);
  }
  list_->expandAll();
  // What's typed in the filter holds for the rows made again.
  if (const QString typed = filter_->text(); !typed.isEmpty()) {
    filter_->clear();
    filter_->setText(typed);
  }
}

void LoadLibrariesDialog::update_state(qsizetype problems) {
  using State = importer::LibraryLookup::State;
  std::size_t in_project = 0, on_disk = 0, missing = 0;
  for (const auto& [path, row] : rows_) {
    if (row.state == State::Linked || row.state == State::InProject) {
      ++in_project;
    } else if (row.state == State::OnDisk) {
      ++on_disk;
    } else {
      ++missing;  // not found, or found for another architecture
    }
  }
  if (rows_.empty()) {
    if (problems > 0) {
      set_state(tr("Couldn't look for the libraries"));
    } else {
      set_state(targets_.size() == 1 ? tr("The program names no libraries") : tr("These programs name no libraries"));
    }
    return;
  }
  QStringList parts{counted(rows_.size(), tr("1 library named"), tr("%1 libraries named"))};
  if (in_project > 0) parts << tr("%1 in the project").arg(in_project);
  if (on_disk > 0) parts << tr("%1 found on the search paths").arg(on_disk);
  if (missing > 0) parts << (missing == rows_.size() ? tr("none found on the search paths") : tr("%1 not found").arg(missing));
  set_state(parts.join(QStringLiteral(" · ")));
}

}  // namespace geryon::ui
