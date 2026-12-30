// The Help menu's dialogs.

#include "geryon/ui/help_dialogs.hh"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSortFilterProxyModel>
#include <QSplitter>
#include <QStandardItemModel>
#include <QSysInfo>
#include <QTextBlock>
#include <QTextBrowser>
#include <QTextCursor>
#include <QTextTable>
#include <QToolButton>
#include <QTreeView>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>

#include <fstream>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/base/log.hh"
#include "geryon/base/version.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_export.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/wordmark.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"

namespace geryon::ui {

namespace {

QString q(const std::string& s) { return QString::fromStdString(s); }

}  // namespace

QString about_text(const settings::Store& store, const QString& python) {
  QStringList lines;
  const std::string_view version = geryon_version();
  lines << QStringLiteral("Geryon: %1").arg(QString::fromUtf8(version.data(), static_cast<qsizetype>(version.size())));
  lines << QStringLiteral("Qt: %1 (built with %2)").arg(QString::fromLatin1(qVersion()), QStringLiteral(QT_VERSION_STR));
  lines << QStringLiteral("Python: %1").arg(python.isEmpty() ? QObject::tr("not started") : python);
  const ghidra_env::Discovery discovery = ghidra_env::discover(store);
  if (discovery.selected) {
    const ghidra_env::Install& install = *discovery.selected;
    lines << QStringLiteral("Ghidra: %1%2 at %3 (%4)")
                 .arg(q(install.version), install.revision.empty() ? QString() : QStringLiteral(" (%1)").arg(q(install.revision)), q(install.root.string()),
                      q(discovery.selected_by));
    for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
      if (tool.name != "decompile") continue;
      const ghidra_env::NativeLookup found = ghidra_env::find_native(install, tool);
      lines << QStringLiteral("Decompiler: %1").arg(found.path ? q(found.path->string()) : QObject::tr("not found"));
    }
  } else {
    lines << QStringLiteral("Ghidra: %1").arg(discovery.error ? q(discovery.error->message) : QObject::tr("none found"));
  }
  if (auto java = ghidra_env::find_java(store)) {
    lines << QStringLiteral("Java: %1 at %2").arg(q(java->version_text), q(java->executable.string()));
  } else {
    lines << QStringLiteral("Java: %1").arg(q(java.error().message));
  }
  lines << QStringLiteral("System: %1, kernel %2 %3, %4")
               .arg(QSysInfo::prettyProductName(), QSysInfo::kernelType(), QSysInfo::kernelVersion(), QSysInfo::currentCpuArchitecture());
  lines << QStringLiteral("Platform: %1").arg(QGuiApplication::platformName());
  return lines.join(QLatin1Char('\n'));
}

namespace {

/// The licenses of what the app bundles: the packages' copyright file, beside the app as
/// installed (none in a build tree).
QString licenses_file() {
  const QDir app(QCoreApplication::applicationDirPath());
  for (const QString& at : {QStringLiteral("../share/doc/geryon/copyright"), QStringLiteral("../../packaging/copyright")}) {
    if (QFileInfo f(app.filePath(at)); f.isFile()) return f.canonicalFilePath();
  }
  return {};
}

/// How many processors the Ghidra in use has; none without one.
std::optional<int> processor_count(const settings::Store& store) {
  const ghidra_env::Discovery discovery = ghidra_env::discover(store);
  if (!discovery.selected) return std::nullopt;
  auto languages = lang::LanguageRegistry::scan(ghidra_env::processors_dir(*discovery.selected));
  if (!languages) return std::nullopt;
  std::set<std::string> processors;
  for (const lang::LanguageDescription& d : languages->all()) processors.insert(d.processor);
  return static_cast<int>(processors.size());
}

/// A row of About: an icon, what it opens, and a count at the right.
QPushButton* about_row(const char* icon_name, const QString& text, const QString& trail, QWidget* parent) {
  auto* row = new QPushButton(parent);
  row->setObjectName(QStringLiteral("AboutRow"));
  row->setFlat(true);
  row->setAccessibleName(text);
  auto* line = new QHBoxLayout(row);
  line->setContentsMargins(space(Space::M), 0, space(Space::M), 0);
  line->setSpacing(space(Space::S));
  auto* glyph = new QLabel(row);
  set_label_icon(glyph, icon_name, icon_px(IconSize::Row));
  auto* label = new QLabel(text, row);
  line->addWidget(glyph);
  line->addWidget(label, 1);
  if (!trail.isEmpty()) {
    auto* count = new QLabel(trail, row);
    count->setEnabled(false);  // quiet
    line->addWidget(count);
  }
  for (QLabel* l : row->findChildren<QLabel*>()) l->setAttribute(Qt::WA_TransparentForMouseEvents);
  row->setMinimumHeight(control_height(row->font()) + space(Space::S));
  return row;
}

}  // namespace

AboutDialog::AboutDialog(const settings::Store& store, const QString& python, std::function<QString()> more, QWidget* parent,
                         const CommandRegistry* commands)
    : FormDialog(parent, QStringLiteral("about"), QSize(560, 0)), text_(about_text(store, python)), more_(std::move(more)) {
  setModal(false);
  setObjectName(QStringLiteral("AboutDialog"));
  set_title(tr("About Geryon"));
  set_icon("info");
  set_body_flush(true);
  // The icon, the wordmark, the version and what it reads and writes.
  auto* head = new QWidget(this);
  head->setObjectName(QStringLiteral("AboutHead"));
  auto* top = new QHBoxLayout(head);
  top->setContentsMargins(body_margins());
  top->setSpacing(space(Space::L));
  auto* mark = new QLabel(head);
  mark->setPixmap(app_icon().pixmap(QSize(88, 88)));  // lint:allow(raw-size): the app icon at About's size
  top->addWidget(mark, 0, Qt::AlignTop);
  auto* words = new QVBoxLayout;
  words->setSpacing(space(Space::XS));
  auto* wordmark = new Wordmark(36, head);
  wordmark->set_surface("ui.floating");
  words->addWidget(wordmark, 0, Qt::AlignLeft);
  words->addSpacing(space(Space::S));
  const std::string_view version = geryon_version();
  auto* name = new QLabel(tr("Version %1").arg(QString::fromUtf8(version.data(), static_cast<qsizetype>(version.size()))), head);
  name->setObjectName(QStringLiteral("AboutVersion"));
  set_text_role(name, TextRole::Heading);
  words->addWidget(name);
  auto* build = new QLabel(QStringLiteral("Qt %1 \u00b7 %2").arg(QString::fromLatin1(qVersion()), QSysInfo::buildCpuArchitecture()), head);
  build->setEnabled(false);
  build->setTextInteractionFlags(Qt::TextSelectableByMouse);
  words->addWidget(build);
  const ghidra_env::Discovery discovery = ghidra_env::discover(store);
  auto* reads = new QLabel(discovery.selected ? tr("Reads and writes Ghidra %1 projects").arg(q(discovery.selected->version)) : tr("No Ghidra found: projects can't be opened"), head);
  reads->setObjectName(QStringLiteral("AboutGhidra"));
  words->addWidget(reads);
  top->addLayout(words, 1);
  body()->addWidget(head);
  // Where to read more, and the details for a bug report.
  auto* rows = new QWidget(this);
  auto* list = new QVBoxLayout(rows);
  // A row's icon stands on the card's line, its own block reaching out past it.
  list->setContentsMargins(space(Space::XL) - space(Space::M), space(Space::S), space(Space::XL) - space(Space::M), space(Space::S));
  list->setSpacing(0);
  const auto command_row = [&](const char* id, const char* icon_name, const QString& text, const QString& trail = {}) {
    QAction* a = commands != nullptr ? commands->action(QString::fromLatin1(id)) : nullptr;
    if (a == nullptr) return;
    QPushButton* row = about_row(icon_name, text, trail, rows);
    connect(row, &QPushButton::clicked, a, &QAction::trigger);
    list->addWidget(row);
  };
  command_row("help.scripting", "book-open", tr("Scripting reference"));
  command_row("help.shortcuts", "keyboard", tr("Shortcut cheatsheet"));
  if (const QString file = licenses_file(); !file.isEmpty()) {
    QPushButton* row = about_row("scale", tr("Licenses of bundled software"), {}, rows);
    connect(row, &QPushButton::clicked, this, [this, file] {
      auto* box = new FormDialog(this, QStringLiteral("licenses"), QSize(760, 560));
      box->set_beside();
      box->set_title(tr("Licenses of bundled software"));
      box->set_icon("scale");
      auto* text = new QPlainTextEdit(box);
      text->setReadOnly(true);
      QFile in(file);
      if (in.open(QIODevice::ReadOnly)) text->setPlainText(QString::fromUtf8(in.readAll()));
      box->body()->addWidget(text);
      box->show();
    });
    list->addWidget(row);
  }
  const std::optional<int> processors = commands != nullptr ? processor_count(store) : std::nullopt;
  command_row("help.processors", "cpu", tr("Installed processors"), processors ? QString::number(*processors) : QString());
  QPushButton* copy = about_row("copy", tr("Copy version details"), {}, rows);
  copy->setProperty("copies_details", true);
  connect(copy, &QPushButton::clicked, this, [this] { QGuiApplication::clipboard()->setText(report()); });
  list->addWidget(copy);
  body()->addWidget(rows);
  cancel_button()->setFocus();  // not the first row, lit as if chosen
}

QString AboutDialog::report() const {
  QString out = text_ + QLatin1Char('\n');
  if (more_) {
    if (const QString extra = more_(); !extra.isEmpty()) out += QLatin1Char('\n') + extra + (extra.endsWith(QLatin1Char('\n')) ? QString() : QStringLiteral("\n"));
  }
  return out;
}

LogDialog::LogDialog(const settings::Store& store, QWidget* parent, std::function<void(const QString&)> show_setting)
    : FormDialog(parent, QStringLiteral("log"), QSize(900, 560)) {
  setModal(false);
  set_title(tr("Log"));
  set_icon("scroll-text");
  // What's in it, in words: the levels from log.level up, and how many lines are kept.
  const std::string level = store.get(settings::keys::log_level);
  const QString lines = QLocale().toString(static_cast<qlonglong>(store.get(settings::keys::log_kept_lines)));
  set_state(level == "off"     ? tr("Nothing is written to it: Settings turns it on")
            : level == "error" ? tr("The last %1 lines: errors").arg(lines)
            : level == "warn"  ? tr("The last %1 lines: warnings and errors").arg(lines)
            : level == "info"  ? tr("The last %1 lines: what's done, warnings and errors").arg(lines)
                               : tr("The last %1 lines, with those for finding faults").arg(lines));
  text_ = new QPlainTextEdit(this);
  text_->setReadOnly(true);
  text_->setLineWrapMode(QPlainTextEdit::NoWrap);
  body()->addWidget(text_, 1);
  none_ = new EmptyState(this);
  none_->set_empty(EmptyPicture::Listing, tr("Nothing logged yet"), tr("What goes wrong while Geryon runs is written here."));
  body()->addWidget(none_, 1);
  if (show_setting) {
    auto* more = new QPushButton(tr("Choose how much is written"), this);
    more->setObjectName(QStringLiteral("LogSetting"));
    more->setProperty("link", true);
    connect(more, &QPushButton::clicked, this, [show_setting = std::move(show_setting)] { show_setting(QStringLiteral("log.level")); });
    body()->addWidget(more, 0, Qt::AlignLeft);
  }
  connect(add_secondary(tr("Refresh"), false, "refresh-cw"), &QPushButton::clicked, this, &LogDialog::refresh);
  QPushButton* copy = add_secondary(tr("Copy"), false, "copy");
  QPushButton* save = add_secondary(tr("Save…"), false, "save");
  QPushButton* clear = add_secondary(tr("Clear"), false, "eraser");
  of_text_ = {copy, save, clear};
  connect(copy, &QPushButton::clicked, this, [this] { QGuiApplication::clipboard()->setText(text()); });
  connect(save, &QPushButton::clicked, this, [this] {
    const QString file = QFileDialog::getSaveFileName(this, tr("Save Log"), QDir::home().filePath(QStringLiteral("geryon.log")));
    if (file.isEmpty()) return;
    std::ofstream out(file.toStdString(), std::ios::binary | std::ios::trunc);
    out << text().toStdString();
  });
  connect(clear, &QPushButton::clicked, this, [this] {
    clear_kept_log();
    refresh();
  });
  refresh();
}

void LogDialog::refresh() {
  QStringList lines;
  for (const std::string& line : kept_log()) lines.push_back(q(line));
  text_->setPlainText(lines.isEmpty() ? QString() : lines.join(QLatin1Char('\n')) + QLatin1Char('\n'));
  text_->moveCursor(QTextCursor::End);
  text_->setVisible(!lines.isEmpty());
  none_->setVisible(lines.isEmpty());
  for (QPushButton* b : of_text_) b->setEnabled(!lines.isEmpty());
}

QString LogDialog::text() const { return text_->toPlainText(); }

namespace {

const QString kReferencePages = QStringLiteral(":/geryon/docs/scripting");

/// A page's Markdown, without the comment at its top for whoever changes it.
QString page_text(const QByteArray& all) {
  static const QRegularExpression comment(QStringLiteral("<!--.*?-->\\s*"), QRegularExpression::DotMatchesEverythingOption);
  return QString::fromUtf8(all).remove(comment);
}

/// What a link to a heading calls it, as Markdown's readers make it of the heading's words.
QString anchor_of(const QString& heading) {
  QString out;
  for (const QChar c : heading.toLower()) {
    if (c == QLatin1Char(' ')) out += QLatin1Char('-');
    if (c.isLetterOrNumber() || c == QLatin1Char('_') || c == QLatin1Char('-')) out += c;
  }
  return out;
}

/// A page of the reference in the theme's looks: code in the code font on its own background, a
/// line too long for the page wrapped after a comma, and headings that links lead to.
class ReferencePage final : public QTextBrowser {
 public:
  explicit ReferencePage(QWidget* parent) : QTextBrowser(parent) {
    setObjectName(QStringLiteral("ScriptingReferenceText"));
    setSearchPaths({kReferencePages});
    setOpenExternalLinks(true);
    connect(this, &QTextBrowser::sourceChanged, this, [this](const QUrl& url) {
      if (!dressed()) dress();
      if (url.hasFragment()) scrollToAnchor(url.fragment());
    });
  }

  QVariant loadResource(int type, const QUrl& name) override {
    const QVariant all = QTextBrowser::loadResource(type, name);
    return type == QTextDocument::MarkdownResource ? QVariant(page_text(all.toByteArray())) : all;
  }

 protected:
  void changeEvent(QEvent* event) override {
    QTextBrowser::changeEvent(event);
    if (event->type() == QEvent::PaletteChange && dressed()) dress();
  }

 private:
  /// Marks a page that has these looks. One read anew starts without the mark.
  static constexpr int kDressed = QTextFormat::UserProperty + 1;
  [[nodiscard]] bool dressed() const { return document()->rootFrame()->frameFormat().boolProperty(kDressed); }

  void dress() {
    const ThemeManager* tm = ThemeManager::instance();
    if (tm == nullptr) return;
    QTextCharFormat code;
    code.setFont(code_face(font()));
    code.setForeground(tm->color("code.text"));
    code.setBackground(tm->color("code.background"));
    const double in = fontMetrics().averageCharWidth() * 4.0;
    QTextCursor c(document());
    c.beginEditBlock();
    for (QTextBlock b = document()->begin(); b.isValid(); b = b.next()) {
      QTextBlockFormat f = b.blockFormat();
      c.setPosition(b.position());
      if (f.hasProperty(QTextFormat::BlockCodeFence)) {
        f.setNonBreakableLines(false);
        f.setBackground(tm->color("code.background"));
        f.setLeftMargin(in);
        f.setTextIndent(-in / 2);  // what's wrapped is set in from the line's start
        c.setBlockFormat(f);
        c.movePosition(QTextCursor::EndOfBlock, QTextCursor::KeepAnchor);
        QString line = c.selectedText();
        for (qsizetype i = 0; i < line.size(); ++i) {
          if (line[i] == QLatin1Char(' ') && (i == 0 || line[i - 1] != QLatin1Char(','))) line[i] = QChar::Nbsp;  // copied as a space
        }
        c.insertText(line, code);
        continue;
      }
      if (f.headingLevel() > 0) {
        QTextCharFormat at;
        at.setAnchor(true);
        at.setAnchorNames({anchor_of(b.text())});
        c.movePosition(QTextCursor::EndOfBlock, QTextCursor::KeepAnchor);
        c.mergeCharFormat(at);
        continue;
      }
      std::vector<std::pair<int, int>> said;  // code among the words
      for (auto it = b.begin(); !it.atEnd(); ++it) {
        if (const QTextFragment part = it.fragment(); part.isValid() && part.charFormat().fontFixedPitch()) said.emplace_back(part.position(), part.length());
      }
      for (const auto& [at, length] : said) {
        QTextCharFormat of_link = code;
        c.setPosition(at);
        c.setPosition(at + length, QTextCursor::KeepAnchor);
        if (c.charFormat().isAnchor()) of_link.clearForeground();
        c.mergeCharFormat(of_link);
      }
    }
    const QList<QTextFrame*> frames = document()->rootFrame()->childFrames();
    for (QTextFrame* frame : frames) {
      auto* table = qobject_cast<QTextTable*>(frame);
      if (table == nullptr) continue;
      QTextTableFormat f = table->format();
      f.setBorder(1);
      f.setBorderStyle(QTextFrameFormat::BorderStyle_Solid);
      f.setBorderBrush(tm->color("ui.border"));
      f.setBorderCollapse(true);
      f.setCellSpacing(0);
      f.setCellPadding(space(Space::S));
      table->setFormat(f);
      QTextCharFormat strong;
      strong.setFontWeight(QFont::DemiBold);
      for (int column = 0; column < table->columns(); ++column) {
        const QTextTableCell cell = table->cellAt(0, column);
        QTextCursor head = cell.firstCursorPosition();
        // Read from Markdown, the first heading has an empty line over it.
        if (head.block().length() == 1 && head.position() < cell.lastPosition()) head.deleteChar();
        head.setPosition(cell.lastPosition(), QTextCursor::KeepAnchor);
        head.mergeCharFormat(strong);
      }
    }
    c.endEditBlock();
    QTextFrameFormat whole = document()->rootFrame()->frameFormat();
    whole.setProperty(kDressed, true);
    document()->rootFrame()->setFrameFormat(whole);
  }
};

}  // namespace

ScriptingReference::ScriptingReference(QWidget* parent) : FormDialog(parent, QStringLiteral("scripting_reference"), QSize(980, 700)) {
  setObjectName(QStringLiteral("ScriptingReference"));
  set_beside();
  set_title(tr("Scripting reference"));
  set_icon("book-open");
  page_ = new ReferencePage(this);
  names_ = new QTreeWidget(this);
  names_->setObjectName(QStringLiteral("ScriptingReferenceNames"));
  names_->setHeaderHidden(true);
  names_->setUniformRowHeights(true);
  list_names();
  auto* bar = new QHBoxLayout;
  bar->setSpacing(space(Space::S));
  QToolButton* back = bar_icon("arrow-left", tr("Back"), tr("the page shown before"), this);
  back->setObjectName(QStringLiteral("ScriptingReferenceBack"));
  back->setEnabled(false);
  bar->addWidget(back);
  bar->addWidget(form_filter(this, tr("Filter names"), names_), 1);
  body()->addLayout(bar);
  auto* split = new QSplitter(Qt::Horizontal, this);
  split->setChildrenCollapsible(false);
  split->addWidget(names_);
  split->addWidget(page_);
  split->setStretchFactor(1, 1);
  split->setSizes({kFilterWidth, 3 * kFilterWidth});
  body()->addWidget(split, 1);
  connect(page_, &QTextBrowser::backwardAvailable, back, &QWidget::setEnabled);
  connect(back, &QToolButton::clicked, page_, &QTextBrowser::backward);
  const auto show_row = [this](const QTreeWidgetItem* row) { open(row->data(0, Qt::UserRole).toString()); };
  connect(names_, &QTreeWidget::itemClicked, this, show_row);
  connect(names_, &QTreeWidget::itemActivated, this, show_row);
  open(QStringLiteral("index.md"));
}

void ScriptingReference::open(const QString& page) { page_->setSource(QUrl(page), QTextDocument::MarkdownResource); }

void ScriptingReference::list_names() {
  const auto read = [](const QString& name) {
    QFile file(kReferencePages + QLatin1Char('/') + name);
    return file.open(QIODevice::ReadOnly) ? page_text(file.readAll()) : QString();
  };
  static const QRegularExpression page(QStringLiteral("^\\| \\[(.+?)\\]\\((.+?\\.md)\\)"), QRegularExpression::MultilineOption);
  static const QRegularExpression name(QStringLiteral("^##+ (.+)$"), QRegularExpression::MultilineOption);
  const QString index = read(QStringLiteral("index.md"));
  for (auto p = page.globalMatch(index); p.hasNext();) {
    const QRegularExpressionMatch found = p.next();
    const QString file = found.captured(2);
    auto* heading = new QTreeWidgetItem(names_, {found.captured(1)});
    heading->setData(0, Qt::UserRole, file);
    const QString text = read(file);
    for (auto n = name.globalMatch(text); n.hasNext();) {
      const QString said = n.next().captured(1).remove(QLatin1Char('`')).remove(QLatin1Char('\\'));
      auto* row = new QTreeWidgetItem(heading, {said});
      row->setData(0, Qt::UserRole, file + QLatin1Char('#') + anchor_of(said));
      row->setFont(0, code_face(names_->font()));
    }
  }
}

TableDialog::TableDialog(settings::Store& store, const QString& name, const QString& title, const QStringList& columns, QWidget* parent)
    : FormDialog(parent, name, QSize(980, 600)), store_(store) {
  setModal(false);
  set_title(title);
  set_icon("list");
  filter_ = form_filter(this);
  body()->addWidget(filter_);
  model_ = new QStandardItemModel(0, static_cast<int>(columns.size()), this);
  model_->setHorizontalHeaderLabels(columns);
  proxy_ = new QSortFilterProxyModel(this);
  proxy_->setSourceModel(model_);
  proxy_->setFilterKeyColumn(-1);
  proxy_->setFilterCaseSensitivity(Qt::CaseInsensitive);
  view_ = new QTreeView(this);
  view_->setModel(proxy_);
  view_->setRootIsDecorated(false);
  view_->setUniformRowHeights(true);
  view_->setSortingEnabled(true);
  view_->sortByColumn(0, Qt::AscendingOrder);
  view_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  view_->setSelectionBehavior(QAbstractItemView::SelectRows);
  view_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(view_, &QTreeView::customContextMenuRequested, this, [this, title](const QPoint& at) {
    ItemMenu menu(this);
    add_table_actions(menu, *view_, view_->columnAt(at.x()), store_, title);
    menu.exec(view_->viewport()->mapToGlobal(at));
  });
  body()->addWidget(view_, 1);
  connect(filter_, &QLineEdit::textChanged, this, &TableDialog::set_filter);
}

void TableDialog::add_row(const QStringList& cells) {
  QList<QStandardItem*> items;
  for (const QString& c : cells) {
    auto* item = new QStandardItem(c);
    item->setEditable(false);
    items.push_back(item);
  }
  model_->appendRow(items);
}

void TableDialog::settle() {
  for (int c = 0; c + 1 < model_->columnCount(); ++c) view_->resizeColumnToContents(c);
  set_note(tr("%n row(s)", nullptr, shown_rows()));
}

int TableDialog::shown_rows() const { return proxy_->rowCount(); }

void TableDialog::set_filter(const QString& text) {
  if (filter_->text() != text) filter_->setText(text);
  proxy_->setFilterFixedString(text);
  set_note(tr("%n row(s)", nullptr, shown_rows()));
}

TableDialog* processors_dialog(settings::Store& store, QWidget* parent) {
  auto* dialog = new TableDialog(store, QStringLiteral("processors"), QObject::tr("Installed processors"),
                                 {QObject::tr("Language"), QObject::tr("Processor"), QObject::tr("Endian"), QObject::tr("Size"), QObject::tr("Variant"),
                                  QObject::tr("Version"), QObject::tr("Compiler Specs"), QObject::tr("Description"), QObject::tr("Deprecated")},
                                 parent);
  dialog->set_icon("cpu");
  const ghidra_env::Discovery discovery = ghidra_env::discover(store);
  if (!discovery.selected) {
    dialog->add_row({QObject::tr("No Ghidra install: set ghidra.install_dir")});
    dialog->settle();
    return dialog;
  }
  auto languages = lang::LanguageRegistry::scan(ghidra_env::processors_dir(*discovery.selected));
  if (!languages) {
    dialog->add_row({q(languages.error().message)});
    dialog->settle();
    return dialog;
  }
  for (const lang::LanguageDescription& d : languages->all()) {
    QStringList specs;
    for (const lang::CompilerSpecRef& c : d.compiler_specs) specs.push_back(c.id == c.name ? q(c.id) : QStringLiteral("%1 (%2)").arg(q(c.id), q(c.name)));
    dialog->add_row({q(d.id), q(d.processor), q(d.endian), QString::number(d.size), q(d.variant), q(d.version), specs.join(QStringLiteral(", ")), q(d.description),
                     d.deprecated ? QObject::tr("yes") : QString()});
  }
  dialog->settle();
  return dialog;
}

TableDialog* shortcuts_dialog(settings::Store& store, const CommandRegistry& commands, QWidget* parent) {
  auto* dialog = new TableDialog(store, QStringLiteral("shortcuts"), QObject::tr("Shortcut cheatsheet"), {QObject::tr("Keys"), QObject::tr("Command"), QObject::tr("Category")}, parent);
  dialog->set_icon("keyboard");
  for (const QAction* a : commands.actions()) {
    QStringList keys;
    for (const QKeySequence& k : a->shortcuts()) keys << k.toString(QKeySequence::NativeText);
    if (keys.isEmpty()) continue;
    QString name = a->text();
    name.remove(QLatin1Char('&'));
    dialog->add_row({keys.join(QStringLiteral(", ")), name, CommandRegistry::category_of(a)});
  }
  dialog->settle();
  return dialog;
}

}  // namespace geryon::ui
