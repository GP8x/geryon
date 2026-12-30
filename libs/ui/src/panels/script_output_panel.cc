#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/script_output_panel.hh"

#include <QAbstractTextDocumentLayout>
#include <QClipboard>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QSortFilterProxyModel>
#include <QStandardItemModel>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableView>
#include <QTextBlock>
#include <QTextBrowser>
#include <QPushButton>
#include <QToolButton>
#include <QTimer>
#include <QPointer>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>

#include "geryon/program/program.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/script_editor.hh"
#include "geryon/ui/table_export.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

namespace {

constexpr int kAddressRole = Qt::UserRole + 1;  ///< a cell's "space:offset", if it is a link
constexpr int kSortRole = Qt::UserRole + 2;     ///< a number's value, so columns of them sort as numbers
constexpr int kMostTextHeight = 480;            ///< a text block's height before it scrolls itself

/// A text block that is as tall as what it holds, up to a point: a run's tab scrolls as a whole.
class FitBrowser : public QTextBrowser {
 public:
  explicit FitBrowser(bool wrap, QWidget* parent = nullptr) : QTextBrowser(parent) {
    setOpenLinks(false);
    setFrameShape(QFrame::NoFrame);
    setLineWrapMode(wrap ? QTextEdit::WidgetWidth : QTextEdit::NoWrap);
    setHorizontalScrollBarPolicy(wrap ? Qt::ScrollBarAlwaysOff : Qt::ScrollBarAsNeeded);
    setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    connect(document()->documentLayout(), &QAbstractTextDocumentLayout::documentSizeChanged, this, [this] { fit(); });
  }
  void fit() {
    const int scrollbar = lineWrapMode() == QTextEdit::NoWrap && horizontalScrollBar()->isVisible() ? horizontalScrollBar()->height() : 0;
    const int height = static_cast<int>(document()->size().height()) + 2 * frameWidth() + scrollbar + 4;
    setFixedHeight(std::min(height, kMostTextHeight));
  }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QTextBrowser::resizeEvent(event);
    fit();
  }
};

/// Appends printed text as it is, what reads as an address (eight or more hex digits, 0x or not)
/// a link. Plain text, not HTML: print() writes a line in pieces, a lone space among them.
void append_linked(QTextBrowser& browser, const QString& text, const QColor& link, bool error) {
  // In errors a traceback's `File "…", line N` is the link, to the file at that line;
  // elsewhere what reads as an address is.
  static const QRegularExpression address(QStringLiteral(R"(\b(?:0x)?[0-9A-Fa-f]{8,16}\b)"));
  static const QRegularExpression traceback(QStringLiteral(R"re(File "([^"]+)", line (\d+))re"));
  QTextCursor cursor(browser.document());
  cursor.movePosition(QTextCursor::End);
  QTextCharFormat plain;
  QTextCharFormat linking;
  linking.setAnchor(true);
  linking.setForeground(link);
  linking.setFontUnderline(true);
  qsizetype at = 0;
  for (auto it = (error ? traceback : address).globalMatch(text); it.hasNext();) {
    const QRegularExpressionMatch m = it.next();
    cursor.insertText(text.mid(at, m.capturedStart() - at), plain);
    linking.setAnchorHref(error ? edit_link(m.captured(1), m.captured(2).toInt()) : QStringLiteral("text:") + m.captured());
    cursor.insertText(m.captured(), linking);
    at = m.capturedEnd();
  }
  cursor.insertText(text.mid(at), plain);
}

[[nodiscard]] QLabel* title_label(const QString& title, QWidget* parent) {
  auto* label = new QLabel(title, parent);
  set_text_role(label, TextRole::Strong);
  return label;
}

[[nodiscard]] QString state_text(ScriptRun::State state) {
  switch (state) {
    case ScriptRun::State::Queued: return QObject::tr("waiting");
    case ScriptRun::State::Running: return QObject::tr("running");
    case ScriptRun::State::Succeeded: return QObject::tr("done");
    case ScriptRun::State::Failed: return QObject::tr("failed");
    case ScriptRun::State::Canceled: return QObject::tr("canceled");
  }
  return {};
}

}  // namespace

std::optional<program::Address> address_of_link(const program::AddressFactory& spaces, const QString& link) {
  if (link.startsWith(QLatin1String("text:"))) return spaces.parse(link.mid(5).toStdString());
  const qsizetype colon = link.lastIndexOf(QLatin1Char(':'));
  if (colon <= 0) return std::nullopt;
  bool ok = false;
  const std::uint64_t offset = link.mid(colon + 1).toULongLong(&ok, 16);
  const program::AddressSpace* space = spaces.find(link.left(colon).toStdString());
  if (space == nullptr || !ok) return std::nullopt;
  return program::Address{space, offset};
}

ScriptOutputPanel::ScriptOutputPanel(settings::Store& store, ScriptHost& host, MainWindow& window, QWidget* parent)
    : QWidget(parent), store_(store), host_(host), window_(window) {
  tabs_ = new QTabWidget(this);
  tabs_->setTabsClosable(true);
  tabs_->setDocumentMode(true);
  tabs_->setElideMode(Qt::ElideRight);
  keep_tab_widths(tabs_->tabBar());
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  // Find and Scroll Lock, over the tabs.
  QHBoxLayout* bar = bar_layout();
  find_ = panel_filter(this, tr("Find…"));
  find_->setObjectName(QStringLiteral("ScriptOutputFind"));
  connect(find_, &QLineEdit::returnPressed, this, [this] { (void)find_next(find_->text()); });
  bar->addWidget(find_);
  lock_ = bar_button("pin", tr("Scroll Lock: what's shown stays put as a script prints; off, a run's tab follows its output"), this);
  lock_->setObjectName(QStringLiteral("ScriptOutputScrollLock"));
  lock_->setCheckable(true);
  lock_->setChecked(scroll_lock_);
  connect(lock_, &QToolButton::toggled, this, [this](bool on) { scroll_lock_ = on; });
  bar->addWidget(lock_);
  layout->addLayout(bar);
  // The runs' tabs, or with none the empty state, which offers to run one.
  stack_ = new EmptyStack(tabs_, this);
  layout->addWidget(stack_, 1);
  show_runs();
  connect(tabs_, &QTabWidget::tabCloseRequested, this, [this](int index) {
    QWidget* closed = tabs_->widget(index);
    for (auto it = pages_.begin(); it != pages_.end(); ++it) {
      if (it->second.page != closed) continue;
      // Closing the tab of a run that hasn't ended cancels it.
      if (const ScriptRun* run = host_.script_run(it->first); run != nullptr && run->active()) host_.cancel_run(it->first);
      closed_.insert(it->first);
      pages_.erase(it);
      break;
    }
    tabs_->removeTab(index);
    closed->deleteLater();
    show_runs();
  });
  connect(&host_, &ScriptHost::run_changed, this, [this](int id) {
    changed(id);
    show_runs();
  });
  connect(&host_, &ScriptHost::run_output, this, &ScriptOutputPanel::print);
  connect(&host_, &ScriptHost::run_shown, this, &ScriptOutputPanel::show);
}

void ScriptOutputPanel::show_runs() {
  if (tabs_->count() > 0) return stack_->show_content();
  // Made again only when it isn't shown already: its button may be the one being clicked.
  if (!stack_->showing_content()) return;
  QList<QAction*> actions;
  if (QAction* run = window_.commands().action(QStringLiteral("script.quick_launch"))) actions << run;
  stack_->show_empty(EmptyPicture::Code, tr("No script output"), tr("What scripts print and show comes here: a tab for each run."), actions);
}

QWidget* ScriptOutputPanel::run_page(int id) const {
  const auto it = pages_.find(id);
  return it != pages_.end() ? it->second.page : nullptr;
}

ScriptOutputPanel::Page* ScriptOutputPanel::page(int id) {
  if (const auto it = pages_.find(id); it != pages_.end()) return &it->second;
  if (closed_.contains(id)) return nullptr;
  const ScriptRun* run = host_.script_run(id);
  if (run == nullptr) return nullptr;
  Page made;
  made.page = new QWidget(tabs_);
  made.page->setObjectName(QStringLiteral("ScriptRun%1").arg(id));
  auto* outer = new QVBoxLayout(made.page);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);
  // What it is doing, and its Cancel.
  QHBoxLayout* top = bar_layout();
  auto* status = new QLabel(made.page);
  status->setObjectName(QStringLiteral("RunStatus"));
  auto* cancel = new QPushButton(tr("Cancel"), made.page);
  cancel->setObjectName(QStringLiteral("RunCancel"));
  connect(cancel, &QPushButton::clicked, this, [this, id] { host_.cancel_run(id); });
  top->addWidget(status, 1);
  top->addWidget(cancel);
  outer->addLayout(top);
  auto* scroll = new QScrollArea(made.page);
  made.scroll = scroll;
  scroll->setWidgetResizable(true);
  scroll->setFrameShape(QFrame::NoFrame);
  auto* inner = new QWidget(scroll);
  made.blocks = new QVBoxLayout(inner);
  made.blocks->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::S));
  made.blocks->addStretch(1);
  scroll->setWidget(inner);
  outer->addWidget(scroll, 1);
  tabs_->addTab(made.page, run->title);
  tabs_->setCurrentWidget(made.page);
  const auto [it, added] = pages_.emplace(id, made);
  trim();
  return &it->second;
}

void ScriptOutputPanel::add_block(Page& p, QWidget* block) {
  // Before the stretch that keeps what's shown at the top.
  p.blocks->insertWidget(p.blocks->count() - 1, block);
  p.text = nullptr;
  scroll_to_end(p);
}

void ScriptOutputPanel::scroll_to_end(Page& p) {
  if (scroll_lock_ || p.scroll == nullptr) return;
  QPointer<QScrollArea> area(p.scroll);
  QPointer<QTextBrowser> text(p.text);
  QTimer::singleShot(0, this, [area, text] {
    if (text != nullptr) text->verticalScrollBar()->setValue(text->verticalScrollBar()->maximum());
    if (area != nullptr) area->verticalScrollBar()->setValue(area->verticalScrollBar()->maximum());
  });
}

void ScriptOutputPanel::set_scroll_lock(bool on) {
  scroll_lock_ = on;
  if (lock_ != nullptr && lock_->isChecked() != on) lock_->setChecked(on);
}

void ScriptOutputPanel::focus_find() {
  find_->setFocus();
  find_->selectAll();
}

bool ScriptOutputPanel::find_next(const QString& text) {
  if (text.isEmpty()) return false;
  QWidget* current = tabs_->currentWidget();
  Page* p = nullptr;
  for (auto& [id, page] : pages_) {
    if (page.page == current) p = &page;
  }
  if (p == nullptr) return false;
  // The text blocks in order; on from the one holding the last match, then round to the start.
  std::vector<QTextBrowser*> blocks;
  for (int i = 0; i < p->blocks->count(); ++i) {
    if (auto* b = qobject_cast<QTextBrowser*>(p->blocks->itemAt(i)->widget())) blocks.push_back(b);
  }
  if (blocks.empty()) return false;
  std::size_t from = 0;
  for (std::size_t i = 0; i < blocks.size(); ++i) {
    if (blocks[i]->textCursor().hasSelection()) from = i;
  }
  for (std::size_t n = 0; n <= blocks.size(); ++n) {
    QTextBrowser* b = blocks[(from + n) % blocks.size()];
    if (n > 0) b->moveCursor(QTextCursor::Start);
    if (b->find(text)) {
      for (QTextBrowser* other : blocks) {
        if (other != b) {
          QTextCursor c = other->textCursor();
          c.clearSelection();
          other->setTextCursor(c);
        }
      }
      if (p->scroll != nullptr) p->scroll->ensureWidgetVisible(b);
      return true;
    }
  }
  return false;
}

void ScriptOutputPanel::changed(int id) {
  Page* p = page(id);
  if (p == nullptr) return;
  retitle(id);
  if (const ScriptRun* run = host_.script_run(id); run != nullptr && !run->active()) trim();
}

void ScriptOutputPanel::retitle(int id) {
  const ScriptRun* run = host_.script_run(id);
  const auto it = pages_.find(id);
  if (run == nullptr || it == pages_.end()) return;
  const int index = tabs_->indexOf(it->second.page);
  if (index < 0) return;
  tabs_->setTabText(index, run->active() ? run->title + QStringLiteral(" …") : run->title);
  tabs_->setTabToolTip(index, run->path);
  if (const ThemeManager* tm = ThemeManager::instance()) {
    const char* token = run->state == ScriptRun::State::Failed ? "ui.error" : run->state == ScriptRun::State::Canceled ? "ui.warning" : "ui.text";
    tabs_->tabBar()->setTabTextColor(index, tm->color(token));
  }
  QString said = state_text(run->state);
  if (!run->status.isEmpty()) said += QStringLiteral(" · ") + run->status;
  if (!run->active() && run->elapsed_ms > 0) said += QStringLiteral(" · %1 s").arg(run->elapsed_ms / 1000.0, 0, 'f', 1);
  if (auto* status = it->second.page->findChild<QLabel*>(QStringLiteral("RunStatus"))) status->setText(said);
  if (auto* cancel = it->second.page->findChild<QToolButton*>(QStringLiteral("RunCancel"))) cancel->setVisible(run->active());
}

void ScriptOutputPanel::trim() {
  const auto kept = static_cast<std::size_t>(std::max<std::int64_t>(1, store_.get(keys::output_runs_kept)));
  while (pages_.size() > kept) {
    // The oldest run that has ended goes; one still running stays, however many there are.
    auto oldest = std::ranges::find_if(pages_, [&](const auto& entry) {
      const ScriptRun* run = host_.script_run(entry.first);
      return run == nullptr || !run->active();
    });
    if (oldest == pages_.end()) return;
    const int index = tabs_->indexOf(oldest->second.page);
    if (index >= 0) tabs_->removeTab(index);
    oldest->second.page->deleteLater();
    closed_.insert(oldest->first);
    pages_.erase(oldest);
  }
}

void ScriptOutputPanel::print(int id, const QString& text, bool error) {
  Page* p = page(id);
  if (p == nullptr || text.isEmpty()) return;
  if (p->text == nullptr || p->error != error) {
    auto* browser = new FitBrowser(false, p->page);
    browser->setFont(code_font(store_));
    browser->setObjectName(error ? QStringLiteral("RunErrors") : QStringLiteral("RunText"));
    if (error) {
      if (const ThemeManager* tm = ThemeManager::instance()) {
        QPalette palette = browser->palette();
        palette.setColor(QPalette::Text, tm->color("ui.error"));
        browser->setPalette(palette);
      }
    }
    connect(browser, &QTextBrowser::anchorClicked, this, [this, id](const QUrl& url) { follow(id, url.toString()); });
    add_block(*p, browser);
    p->text = browser;
    p->error = error;
  }
  QColor link = palette().color(QPalette::Link);
  if (const ThemeManager* tm = ThemeManager::instance()) link = tm->color("ui.link");
  append_linked(*p->text, text, link, error);
  scroll_to_end(*p);
}

void ScriptOutputPanel::show(int id, const QString& kind, const QString& payload) {
  Page* p = page(id);
  if (p == nullptr) return;
  const QJsonObject shown = QJsonDocument::fromJson(payload.toUtf8()).object();
  const QString title = shown.value(QStringLiteral("title")).toString();
  auto* block = new QWidget(p->page);
  auto* layout = new QVBoxLayout(block);
  layout->setContentsMargins(0, space(Space::XS), 0, space(Space::XS));
  if (!title.isEmpty()) layout->addWidget(title_label(title, block));
  QColor link = palette().color(QPalette::Link);
  if (const ThemeManager* tm = ThemeManager::instance()) link = tm->color("ui.link");

  if (kind == QLatin1String("table")) {
    block->setObjectName(QStringLiteral("RunTable"));
    const QJsonArray columns = shown.value(QStringLiteral("columns")).toArray();
    const QJsonArray rows = shown.value(QStringLiteral("rows")).toArray();
    auto* model = new QStandardItemModel(static_cast<int>(rows.size()), static_cast<int>(columns.size()), block);
    for (int c = 0; c < columns.size(); ++c) model->setHeaderData(c, Qt::Horizontal, columns[c].toString());
    for (int r = 0; r < rows.size(); ++r) {
      const QJsonArray row = rows[r].toArray();
      for (int c = 0; c < row.size() && c < columns.size(); ++c) {
        const QJsonObject cell = row[c].toObject();
        auto* item = new QStandardItem(cell.value(QStringLiteral("text")).toString());
        item->setEditable(false);
        const QString where = cell.value(QStringLiteral("address")).toString();
        if (!where.isEmpty()) {
          item->setData(where, kAddressRole);
          item->setForeground(link);
          QFont font = item->font();
          font.setUnderline(true);
          item->setFont(font);
        }
        if (cell.value(QStringLiteral("number")).toBool()) {
          item->setData(item->text().toDouble(), kSortRole);
          item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        } else {
          item->setData(item->text(), kSortRole);
        }
        model->setItem(r, c, item);
      }
    }
    auto* filter = new QLineEdit(block);
    filter->setObjectName(QStringLiteral("RunTableFilter"));
    filter->setPlaceholderText(tr("Filter %n row(s)", nullptr, static_cast<int>(rows.size())));
    filter->setClearButtonEnabled(true);
    auto* proxy = new QSortFilterProxyModel(block);
    proxy->setSourceModel(model);
    proxy->setSortRole(kSortRole);
    proxy->setFilterKeyColumn(-1);
    proxy->setFilterCaseSensitivity(Qt::CaseInsensitive);
    connect(filter, &QLineEdit::textChanged, proxy, &QSortFilterProxyModel::setFilterFixedString);
    auto* view = new QTableView(block);
    view->setModel(proxy);
    view->setSortingEnabled(true);
    view->sortByColumn(-1, Qt::AscendingOrder);  // as the script gave them, until a header is clicked
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->verticalHeader()->setVisible(false);
    view->horizontalHeader()->setStretchLastSection(true);
    view->setFont(code_font(store_));
    view->resizeColumnsToContents();
    const int shown_rows = static_cast<int>(std::min<std::int64_t>(store_.get(keys::output_table_rows), std::max<qsizetype>(1, rows.size())));
    view->setFixedHeight(view->horizontalHeader()->sizeHint().height() + shown_rows * view->verticalHeader()->defaultSectionSize() + 2 * view->frameWidth() + 2);
    const auto go = [this, id, proxy](const QModelIndex& index) {
      const QString where = proxy->data(index, kAddressRole).toString();
      if (!where.isEmpty()) follow(id, where);
    };
    connect(view, &QTableView::clicked, this, [this, go](const QModelIndex& index) {
      if (click_goes(store_)) go(index);
    });
    connect(view, &QTableView::activated, this, go);
    // Copy Rows, Copy Column and Export Table…, as a panel's table has them.
    view->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(view, &QTableView::customContextMenuRequested, this, [this, view, name = title](const QPoint& at) {
      ItemMenu menu(this);
      menu.addAction(tr("Copy Rows"), this, [view] { QGuiApplication::clipboard()->setText(table_text(*view, TableFormat::Tsv, selected_row_count(*view) > 0, false)); });
      add_table_actions(menu, *view, view->columnAt(at.x()), store_, name.isEmpty() ? tr("script table") : name);
      menu.exec(view->viewport()->mapToGlobal(at));
    });
    if (rows.size() > 5) layout->addWidget(filter);
    else filter->hide();
    layout->addWidget(view);
  } else if (kind == QLatin1String("addresses")) {
    block->setObjectName(QStringLiteral("RunAddresses"));
    auto* list = new QTreeWidget(block);
    list->setHeaderLabels({tr("Address"), tr("What")});
    list->setRootIsDecorated(false);
    list->setUniformRowHeights(true);
    list->setFont(code_font(store_));
    const QJsonArray items = shown.value(QStringLiteral("items")).toArray();
    for (const QJsonValue& value : items) {
      const QJsonObject place = value.toObject();
      auto* item = new QTreeWidgetItem(list, {place.value(QStringLiteral("shown")).toString(), place.value(QStringLiteral("text")).toString()});
      const QString where = place.value(QStringLiteral("address")).toString();
      item->setData(0, kAddressRole, where.isEmpty() ? QStringLiteral("text:") + item->text(0) : where);
      item->setForeground(0, link);
    }
    list->resizeColumnToContents(0);
    const int shown_rows = static_cast<int>(std::min<std::int64_t>(store_.get(keys::output_table_rows), std::max<qsizetype>(1, items.size())));
    list->setFixedHeight(list->header()->sizeHint().height() + shown_rows * std::max(list->sizeHintForRow(0), 18) + 2 * list->frameWidth() + 2);
    connect(list, &QTreeWidget::itemClicked, this, [this, id](QTreeWidgetItem* item) {
      if (click_goes(store_)) follow(id, item->data(0, kAddressRole).toString());
    });
    connect(list, &QTreeWidget::itemActivated, this, [this, id](QTreeWidgetItem* item) { follow(id, item->data(0, kAddressRole).toString()); });
    layout->addWidget(list);
  } else {
    block->setObjectName(QStringLiteral("RunMarkdown"));
    auto* browser = new FitBrowser(true, block);
    browser->setMarkdown(shown.value(QStringLiteral("text")).toString());
    connect(browser, &QTextBrowser::anchorClicked, this, [this, id](const QUrl& url) { follow(id, url.toString()); });
    layout->addWidget(browser);
  }
  add_block(*p, block);
}

void ScriptOutputPanel::follow(int id, const QString& where) {
  if (const auto target = edit_target(where)) {
    // A traceback's line: the file, in the user's editor.
    if (auto opened = open_in_editor(store_, target->first, target->second); !opened) notify_error(&window_, tr("Couldn't open it in the editor"), QString::fromStdString(opened.error().message));
    return;
  }
  const ScriptRun* run = host_.script_run(id);
  // The run's program: in front already, or brought to the front.
  std::shared_ptr<ProgramDocument> document = window_.current_document();
  if (run != nullptr && !run->program.isEmpty() && (document == nullptr || document->path() != run->program)) {
    if (!window_.has_program(run->program)) {
      window_.refuse(tr("%1 isn't open in this window").arg(run->program));
      return;
    }
    window_.open_program(run->program);
    document = window_.current_document();
  }
  ListingView* view = window_.current_view();
  if (document == nullptr || view == nullptr) return;
  const std::optional<program::Address> address = address_of_link(document->program().addresses(), where);
  if (!address) {
    window_.refuse(tr("%1 isn't an address of %2").arg(where.section(QLatin1Char(':'), -1), document->path()));
    return;
  }
  view->go_to(*address);
  view->setFocus();
  Q_EMIT followed(*address);
}

QStringList ScriptOutputPanel::run_links(int id) const {
  QStringList out;
  const auto it = pages_.find(id);
  if (it == pages_.end()) return out;
  for (QTextBrowser* text : it->second.page->findChildren<QTextBrowser*>()) {
    for (QTextBlock block = text->document()->begin(); block.isValid(); block = block.next()) {
      for (auto f = block.begin(); !f.atEnd(); ++f) {
        if (f.fragment().isValid() && f.fragment().charFormat().isAnchor()) out << f.fragment().charFormat().anchorHref();
      }
    }
  }
  return out;
}

QString ScriptOutputPanel::run_text(int id) const {
  const auto it = pages_.find(id);
  if (it == pages_.end()) return {};
  QStringList out;
  const QVBoxLayout* blocks = it->second.blocks;
  for (int i = 0; i < blocks->count(); ++i) {
    QWidget* block = blocks->itemAt(i)->widget();
    if (block == nullptr) continue;
    if (auto* text = qobject_cast<QTextBrowser*>(block)) {
      out << text->toPlainText();
    } else if (auto* view = block->findChild<QTableView*>()) {
      const QAbstractItemModel* model = view->model();
      QStringList header;
      for (int c = 0; c < model->columnCount(); ++c) header << model->headerData(c, Qt::Horizontal).toString();
      out << header.join(QLatin1Char('|'));
      for (int r = 0; r < model->rowCount(); ++r) {
        QStringList row;
        for (int c = 0; c < model->columnCount(); ++c) row << model->index(r, c).data().toString();
        out << row.join(QLatin1Char('|'));
      }
    } else if (auto* list = block->findChild<QTreeWidget*>()) {
      for (int r = 0; r < list->topLevelItemCount(); ++r) out << list->topLevelItem(r)->text(0) + QLatin1Char('|') + list->topLevelItem(r)->text(1);
    } else if (auto* markdown = block->findChild<QTextBrowser*>()) {
      out << markdown->toPlainText();
    }
  }
  return out.join(QLatin1Char('\n'));
}

}  // namespace geryon::ui
