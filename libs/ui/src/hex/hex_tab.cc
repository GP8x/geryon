#include "geryon/ui/hex_tab.hh"

#include <QActionGroup>
#include <QDesktopServices>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "hex_view.hh"
#include "setting_links.hh"

namespace geryon::ui {

namespace {

using program::Address;

QString qs(const std::string& s) { return QString::fromStdString(s); }

}  // namespace

HexTab::HexTab(Workspace& workspace, QWidget* parent) : EditorTab(parent), workspace_(workspace) {
  setObjectName(QStringLiteral("HexTab"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  edit_ = new QToolButton(this);
  edit_->setText(tr("Edit"));
  edit_->setCheckable(true);
  edit_->setObjectName(QStringLiteral("Chip"));
  edit_->setToolTip(tr("Type over bytes (Insert): what's typed is patched as one step on Enter, on leaving it, or after a pause"));
  auto* columns = new QToolButton(this);
  columns->setIcon(icon("columns-3"));
  columns->setProperty("iconOnly", true);
  columns->setToolTip(tr("Columns: the formats bytes show in"));
  auto* address = new QToolButton(this);
  address->setIcon(icon("hash"));
  address->setProperty("iconOnly", true);
  address->setToolTip(tr("What the first column shows: addresses, file offsets or block offsets"));
  file_ = new QToolButton(this);
  file_->setText(tr("File"));
  file_->setCheckable(true);
  file_->setObjectName(QStringLiteral("Chip"));
  file_->setToolTip(tr("The imported file's bytes by offset, what no block maps grayed, patched bytes marked (read only); off, the program's memory"));
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("PanelCount"));
  bar->addWidget(edit_);
  bar->addWidget(file_);
  bar->addWidget(status_, 1);
  bar->addWidget(columns);
  bar->addWidget(address);
  layout->addLayout(bar);
  auto* rule = new QFrame(this);
  rule->setObjectName(QStringLiteral("FormRule"));
  rule->setFixedHeight(metrics::hairline);
  layout->addWidget(rule);
  view_ = new HexView(workspace.store(), this);
  view_->setFrameShape(QFrame::NoFrame);
  layout->addWidget(view_, 1);
  connect(edit_, &QToolButton::toggled, this, [this](bool on) { view_->set_editing(on); });
  connect(file_, &QToolButton::toggled, this, [this](bool on) { set_file_mode(on); });
  connect(view_, &HexView::editing_changed, this, [this](bool on) {
    const QSignalBlocker block(edit_);
    edit_->setChecked(on);
  });
  connect(columns, &QToolButton::clicked, this, &HexTab::columns_menu);
  connect(address, &QToolButton::clicked, this, &HexTab::address_menu);
  connect(view_, &HexView::cursor_moved, this, &HexTab::hex_moved);
  connect(view_, &HexView::follow_requested, this, [this](program::Address a) {
    if (source_ != nullptr && source_->view() != nullptr) source_->view()->go_to(a);
    view_->go_to(a);
  });
  connect(view_, &HexView::selection_changed, this, &HexTab::hex_selected);
  // The listing's menu, for the byte the cursor is on: its commands act where the listing is.
  connect(view_, &HexView::menu_requested, this, [this](QPoint global) {
    if (source_ == nullptr || source_->view() == nullptr) return;
    ListingView* listing = source_->view();
    const std::optional<Address> to = view_->memory_address(view_->cursor());
    if (!to) {
      // A byte of the file that isn't in memory: the listing has no place for it, and it can only be copied.
      const MainWindow* w = workspace_.active_window();
      QAction* copy = w != nullptr ? w->commands().action(QStringLiteral("code.copy")) : nullptr;
      if (copy == nullptr) return;
      ItemMenu menu;
      menu.addAction(copy);
      menu.exec(global);
      return;
    }
    if (listing->selection().empty()) listing->go_to(*to);
    Q_EMIT listing->context_requested(global, listing->context_here());
  });
  connect(view_, &HexView::message, this, [this](const QString& text) { status_->setText(text); });
  set_editing(workspace.store().get(keys::hex_edit_default));
}

HexTab::~HexTab() = default;

QString HexTab::title() const {
  if (document_ == nullptr) return tr("Hex");
  return tr("Hex: %1").arg(qs(document_->program().name()));
}

QString HexTab::short_title() const { return document_ == nullptr ? title() : qs(document_->program().name()); }

QString HexTab::tip() const { return source_ != nullptr ? source_->path() + tr(" — bytes") : title(); }

QJsonObject HexTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("hex");
  out[QStringLiteral("pinned")] = pinned();
  out[QStringLiteral("editing")] = view_->editing();
  out[QStringLiteral("file")] = view_->file_mode();
  if (view_->cursor().valid()) out[QStringLiteral("address")] = qs(view_->cursor().str());
  out[QStringLiteral("column")] = view_->current_column();
  return out;
}

void HexTab::restore(const QJsonObject& state) {
  set_pinned(state[QStringLiteral("pinned")].toBool());
  set_file_mode(state[QStringLiteral("file")].toBool());
  set_editing(state[QStringLiteral("editing")].toBool());
  view_->set_current_column(state[QStringLiteral("column")].toInt());
  pending_state_ = state;
}

void HexTab::set_pinned(bool pinned) { EditorTab::set_pinned(pinned); }

void HexTab::set_file_mode(bool on) {
  view_->set_file_mode(on);
  const QSignalBlocker block(file_);
  file_->setChecked(view_->file_mode());
  edit_->setEnabled(!view_->file_mode());
  update_status();
}

bool HexTab::file_mode() const { return view_->file_mode(); }

void HexTab::set_editing(bool on) {
  view_->set_editing(on);
  const QSignalBlocker block(edit_);
  edit_->setChecked(view_->editing());
}

bool HexTab::editing() const { return view_->editing(); }

FindBar* HexTab::find_bar() { return &view_->find_bar(); }

void HexTab::focus_view() { view_->setFocus(); }

void HexTab::follow(ProgramTab* tab) {
  if (tab == source_ || pinned()) return;
  if (source_ != nullptr) disconnect(source_, nullptr, this, nullptr);
  if (source_ != nullptr && source_->view() != nullptr) disconnect(source_->view(), nullptr, this, nullptr);
  if (document_ != nullptr) disconnect(document_.get(), nullptr, this, nullptr);
  source_ = tab;
  document_ = tab != nullptr ? tab->document() : nullptr;
  if (tab == nullptr) {
    view_->set_document(nullptr, nullptr);
    Q_EMIT title_changed();
    return;
  }
  const auto attach = [this, tab] {
    if (source_ != tab) return;
    document_ = tab->document();
    view_->set_document(document_, workspace_.overlays().of(document_));
    connect(tab->view(), &ListingView::cursor_moved, this, &HexTab::listing_moved);
    connect(tab->view(), &ListingView::selection_changed, this, &HexTab::listing_selected);
    // Go to: the byte asked for, which the listing's cursor is only the code unit of. Pinned as
    // well, where this tab is what's in front of the listing.
    connect(tab->view(), &ListingView::went_to, this, [this](Address a) {
      if (following_ || source_ == nullptr || (pinned() && (!view_->isVisible() || source_->isVisible()))) return;
      view_->go_to(a);
      update_status();
    });
    connect(document_.get(), &ProgramDocument::edited, this, [this](const ProgramDocument::Touched& t) {
      if (t.memory || t.code) view_->refresh();
    });
    ProgramOverlays* overlays = workspace_.overlays().of(document_);
    if (overlays != nullptr) connect(overlays, &ProgramOverlays::changed, view_->viewport(), qOverload<>(&QWidget::update));
    // Where it was when the session was saved, else where the listing is.
    const QString saved = pending_state_[QStringLiteral("address")].toString();
    std::optional<Address> at;
    if (!saved.isEmpty()) {
      if (const auto parsed = document_->program().addresses().parse(saved.toStdString())) at = *parsed;
    }
    pending_state_ = {};
    view_->go_to(at.value_or(tab->view()->cursor_address()));
    view_->set_selection(tab->view()->selection());
    update_status();
    Q_EMIT title_changed();
  };
  if (tab->view() != nullptr) {
    attach();
  } else {
    connect(tab, &ProgramTab::loaded, this, attach);
  }
}

void HexTab::listing_moved() {
  if (following_ || pinned() || source_ == nullptr || source_->view() == nullptr) return;
  following_ = true;
  view_->go_to(source_->view()->cursor_address());
  following_ = false;
  update_status();
}

void HexTab::listing_selected() {
  if (following_ || pinned() || view_->file_mode() || source_ == nullptr || source_->view() == nullptr) return;
  view_->set_selection(source_->view()->selection());
}

void HexTab::hex_moved() {
  update_status();
  if (following_ || pinned() || source_ == nullptr || source_->view() == nullptr) return;
  // In File mode, the address its byte is mapped to, if a block maps it.
  const std::optional<Address> to = view_->memory_address(view_->cursor());
  if (!to) return;
  following_ = true;
  source_->view()->go_to(*to);
  following_ = false;
}

void HexTab::hex_selected() {
  update_status();
  if (following_ || pinned() || view_->file_mode() || source_ == nullptr || source_->view() == nullptr) return;
  following_ = true;
  source_->view()->set_selection(view_->selection());
  following_ = false;
}

void HexTab::update_status() {
  if (document_ == nullptr || !view_->cursor().valid()) {
    status_->clear();
    return;
  }
  const program::Program& p = document_->program();
  if (const std::optional<std::uint64_t> offset = view_->file_offset(view_->cursor())) {
    // File mode: the offset, and where a block maps it.
    QString text = tr("file 0x%1").arg(*offset, 0, 16);
    if (const auto mapped = view_->memory_address(view_->cursor())) text += tr("  ·  at %1").arg(qs(program::ghidra_address_string(*mapped)));
    else text += tr("  ·  not in memory");
    status_->setText(text);
    return;
  }
  const Address a = view_->cursor();
  QString text = qs(program::ghidra_address_string(a));
  if (const program::MemoryBlock* b = p.block_at(a)) {
    text += QStringLiteral("  ·  %1+0x%2").arg(qs(b->name)).arg(a.offset - b->start.offset, 0, 16);
  }
  const std::uint64_t selected = view_->selection().count();
  if (selected > 0) text += tr("  ·  %n byte(s) selected", nullptr, static_cast<int>(std::min<std::uint64_t>(selected, 1u << 30)));
  status_->setText(text);
}

void HexTab::columns_menu() {
  settings::Store& store = workspace_.store();
  ItemMenu menu;
  const settings::StringList now = store.get(keys::hex_columns);
  const auto has = [&](const std::string& spec) { return std::ranges::find(now, spec) != now.end(); };
  const std::vector<std::pair<QString, std::string>> choices = {
      {tr("Hex"), "hex"},           {tr("Hex ×2"), "hex2"},           {tr("Hex ×4"), "hex4"},           {tr("Hex ×8"), "hex8"},
      {tr("Hex ×4, as numbers"), "hex4:program"}, {tr("Decimal ×1"), "dec1"}, {tr("Decimal ×2"), "dec2"}, {tr("Decimal ×4"), "dec4"},
      {tr("Decimal ×8"), "dec8"},   {tr("Unsigned ×4"), "dec4:u"},    {tr("Octal"), "oct"},             {tr("Binary"), "bin"},
      {tr("Float ×4"), "float"},    {tr("Float ×8"), "float8"},       {tr("Text"), "text"},             {tr("Text (UTF-16)"), "text:UTF-16"},
  };
  for (const auto& [label, spec] : choices) {
    QAction* a = menu.addAction(label);
    a->setCheckable(true);
    a->setChecked(has(spec));
    connect(a, &QAction::toggled, &menu, [&store, spec](bool on) {
      settings::StringList list = store.get(keys::hex_columns);
      std::erase(list, spec);
      if (on) list.push_back(spec);
      if (list.empty()) list.push_back("hex");
      (void)store.set(keys::hex_columns.name, settings::Value(list), settings::Scope::User);
    });
  }
  menu.addSeparator();
  connect(menu.addAction(tr("More in Settings…")), &QAction::triggered, this, [] { QDesktopServices::openUrl(QUrl(setting_link(keys::hex_columns.name))); });
  menu.exec(QCursor::pos());
}

void HexTab::address_menu() {
  settings::Store& store = workspace_.store();
  ItemMenu menu;
  auto* group = new QActionGroup(&menu);
  const std::string now = store.get(keys::hex_address_mode);
  for (const auto& [label, mode] : std::vector<std::pair<QString, std::string>>{{tr("Addresses"), "address"}, {tr("File Offsets"), "file_offset"}, {tr("Block Offsets"), "block_offset"}}) {
    QAction* a = menu.addAction(label);
    a->setCheckable(true);
    a->setChecked(now == mode);
    group->addAction(a);
    connect(a, &QAction::triggered, &menu, [&store, mode] { (void)store.set(keys::hex_address_mode.name, settings::Value(mode), settings::Scope::User); });
  }
  menu.exec(QCursor::pos());
}

}  // namespace geryon::ui
