#include "geryon/ui/field_header.hh"

#include <QActionGroup>
#include <QApplication>
#include <QContextMenuEvent>
#include <QDesktopServices>
#include <QFileDialog>
#include <QFileInfo>
#include <QHelpEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPointer>
#include <QTabBar>
#include <QToolButton>
#include <QUrl>
#include <algorithm>
#include <cmath>

#include "geryon/listing/model.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/layout_manager.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

using listing::FieldSpec;
using listing::Formats;

/// How near a field's right edge the mouse resizes it.
constexpr int kEdgeReach = 4;

}  // namespace

FieldHeader::FieldHeader(ListingView& view, LayoutManager& layouts, settings::Store& store)
    : QWidget(&view), view_(view), layouts_(layouts), store_(store) {
  setObjectName(QStringLiteral("FieldHeader"));
  setMouseTracking(true);
  tabs_ = new QTabBar(this);
  tabs_->setDrawBase(false);
  tabs_->setExpanding(false);
  tabs_->setFocusPolicy(Qt::NoFocus);
  formats_ = view_.model().formats();
  for (const listing::FormatModel& m : formats_.models) tabs_->addTab(QString::fromStdString(m.name));
  tabs_->setCurrentIndex(Formats::CodeUnit);
  connect(tabs_, &QTabBar::currentChanged, this, [this] {
    mark_row_ = mark_column_ = -1;
    update();
  });
  layout_button_ = new QToolButton(this);
  layout_button_->setObjectName(QStringLiteral("FieldHeaderLayout"));
  layout_button_->setAutoRaise(true);
  layout_button_->setFocusPolicy(Qt::NoFocus);
  layout_button_->setPopupMode(QToolButton::InstantPopup);
  layout_button_->setToolTip(tr("The listing's field layout"));
  auto* menu = new ItemMenu(layout_button_);
  connect(menu, &QMenu::aboutToShow, this, [this, menu] {
    menu->clear();
    fill_layouts(*menu);
  });
  layout_button_->setMenu(menu);
  if (auto* themes = ThemeManager::instance()) {
    connect(themes, &ThemeManager::changed, this, [this] { update(); });
  }
  read_formats();
}

FieldHeader::~FieldHeader() = default;

void FieldHeader::read_formats() {
  formats_ = view_.model().formats();
  layout_button_->setText(layouts_.current_name());
  place_controls();
}

void FieldHeader::reload() {
  read_formats();
  view_.update_header();  // the tallest format may have changed
  update();
}

void FieldHeader::place_controls() {
  const QSize button = layout_button_->sizeHint();
  const QSize bar = tabs_->sizeHint();
  tabs_->setGeometry(0, 0, std::min(bar.width(), std::max(0, width() - button.width() - 8)), bar.height());
  layout_button_->setGeometry(width() - button.width() - 4, (bar.height() - button.height()) / 2, button.width(), button.height());
}

void FieldHeader::follow(Formats::Model model, int row, int column) {
  if (drag_ != Drag::None) return;
  tabs_->setCurrentIndex(model);
  mark_row_ = row;
  mark_column_ = column;
  update();
}

Formats::Model FieldHeader::model() const { return static_cast<Formats::Model>(tabs_->currentIndex()); }

int FieldHeader::row_height() const { return fontMetrics().height() + 6; }

int FieldHeader::rows_top() const { return tabs_->sizeHint().height(); }

int FieldHeader::wanted_height() const {
  std::size_t rows = 1;
  for (const listing::FormatModel& m : formats_.models) rows = std::max(rows, m.rows.size());
  return rows_top() + static_cast<int>(rows) * row_height() + 1;
}

QRectF FieldHeader::box(int row, int column) const {
  const FieldSpec& f = formats_[model()].rows[static_cast<std::size_t>(row)].fields[static_cast<std::size_t>(column)];
  return {view_.field_x(f.x), static_cast<double>(rows_top() + row * row_height()), f.width * view_.field_scale(),
          static_cast<double>(row_height())};
}

FieldHeader::Place FieldHeader::place_at(QPoint at) const {
  Place out;
  const auto& rows = formats_[model()].rows;
  if (at.y() < rows_top() || rows.empty()) return out;
  const int row = (at.y() - rows_top()) / row_height();
  if (row >= static_cast<int>(rows.size())) return out;
  out.row = row;
  const auto& fields = rows[static_cast<std::size_t>(row)].fields;
  for (int c = 0; c < static_cast<int>(fields.size()); ++c) {
    const QRectF b = box(row, c);
    if (std::abs(at.x() - b.right()) <= kEdgeReach) {
      out.column = c;
      out.edge = true;
      return out;
    }
    if (at.x() >= b.left() && at.x() < b.right()) out.column = c;
  }
  return out;
}

std::pair<int, int> FieldHeader::drop_at(QPoint at) const {
  const auto& rows = formats_[model()].rows;
  const int last = std::max(0, static_cast<int>(rows.size()) - 1);
  const int row = std::clamp((at.y() - rows_top()) / row_height(), 0, last);
  // Counted without the dragged field, as Formats::move_field wants the column.
  int column = 0;
  const auto& fields = rows[static_cast<std::size_t>(row)].fields;
  for (int c = 0; c < static_cast<int>(fields.size()); ++c) {
    if (row == drag_row_ && c == drag_column_) continue;
    const QRectF b = box(row, c);
    if (at.x() < b.center().x()) break;
    ++column;
  }
  return {row, column};
}

QColor FieldHeader::token(std::string_view name, QPalette::ColorRole fallback) const {
  if (auto* themes = ThemeManager::instance()) return themes->color(name);
  return palette().color(fallback);
}

void FieldHeader::paintEvent(QPaintEvent* /*event*/) {
  QPainter p(this);
  p.setRenderHint(QPainter::Antialiasing);
  p.fillRect(rect(), token("ui.panel", QPalette::Window));
  p.setPen(token("ui.border", QPalette::Mid));
  p.drawLine(0, height() - 1, width(), height() - 1);
  const double radius = std::min<double>(static_cast<double>(store_.get(keys::corner_radius)), 3.0);
  const QColor text = token("ui.text", QPalette::Text), dim = token("ui.placeholder_text", QPalette::PlaceholderText);
  const QColor off = token("ui.disabled_text", QPalette::PlaceholderText), accent = token("ui.accent", QPalette::Highlight);
  const auto& rows = formats_[model()].rows;
  const auto paint_box = [&](QRectF b, const QString& label, const QColor& fill, const QColor& line, const QColor& ink) {
    b.adjust(0.5, 1.5, -0.5, -1.5);
    QPainterPath path;
    path.addRoundedRect(b, radius, radius);
    p.fillPath(path, fill);
    p.setPen(line);
    p.drawPath(path);
    p.setPen(ink);
    const QRectF inner = b.adjusted(5, 0, -3, 0);
    p.drawText(inner, Qt::AlignVCenter | Qt::AlignLeft, fontMetrics().elidedText(label, Qt::ElideRight, static_cast<int>(inner.width())));
  };
  for (int r = 0; r < static_cast<int>(rows.size()); ++r) {
    const auto& fields = rows[static_cast<std::size_t>(r)].fields;
    for (int c = 0; c < static_cast<int>(fields.size()); ++c) {
      const QRectF b = box(r, c);
      if (b.right() < 0 || b.left() > width()) continue;
      const FieldSpec& f = fields[static_cast<std::size_t>(c)];
      const bool spacer = f.name == "Spacer";
      const bool dragged = drag_ == Drag::Move && r == drag_row_ && c == drag_column_;
      const bool marked = r == mark_row_ && c == mark_column_;
      const QColor fill = token(marked ? "ui.highlight" : spacer ? "ui.alternate_base" : "ui.button", QPalette::Button);
      const QString label = spacer ? QString::fromStdString(f.text) : QString::fromStdString(f.name);
      paint_box(b, dragged ? QString() : label, dragged ? token("ui.panel", QPalette::Window) : fill, token("ui.light", QPalette::Mid),
                !f.enabled ? off : marked ? token("ui.highlighted_text", QPalette::HighlightedText) : spacer ? dim : text);
    }
  }
  if (drag_ == Drag::Move) {
    // Where it would land, and the field itself under the mouse.
    const auto [row, column] = drop_at(drag_at_);
    Formats after = formats_;
    after.move_field(model(), drag_row_, drag_column_, row, column);
    const FieldSpec& moved = after[model()].rows[static_cast<std::size_t>(row)].fields[static_cast<std::size_t>(column)];
    const double x = view_.field_x(moved.x);
    p.setPen(QPen(accent, 2));
    const int top = rows_top() + row * row_height();
    p.drawLine(QPointF(x, top + 1), QPointF(x, top + row_height() - 1));
    const QRectF from = box(drag_row_, drag_column_);
    QColor ghost = accent;
    ghost.setAlphaF(0.35F);
    p.setOpacity(0.9);
    paint_box(from.translated(drag_at_ - drag_start_), QString::fromStdString(moved.name), ghost, accent, token("ui.bright_text", QPalette::BrightText));
    p.setOpacity(1);
  }
}

void FieldHeader::mousePressEvent(QMouseEvent* event) {
  if (event->button() != Qt::LeftButton) return;
  const Place at = place_at(event->pos());
  if (at.column < 0) return;
  drag_ = at.edge ? Drag::Resize : Drag::Pending;
  drag_row_ = at.row;
  drag_column_ = at.column;
  drag_start_ = drag_at_ = event->pos();
  before_drag_ = formats_;
  drag_width_ = formats_[model()].rows[static_cast<std::size_t>(at.row)].fields[static_cast<std::size_t>(at.column)].width;
}

void FieldHeader::mouseMoveEvent(QMouseEvent* event) {
  drag_at_ = event->pos();
  switch (drag_) {
    case Drag::None: {
      const Place at = place_at(event->pos());
      setCursor(at.column < 0 ? Qt::ArrowCursor : at.edge ? Qt::SplitHCursor : Qt::OpenHandCursor);
      break;
    }
    case Drag::Pending:
      if ((event->pos() - drag_start_).manhattanLength() < QApplication::startDragDistance()) break;
      drag_ = Drag::Move;
      setCursor(Qt::ClosedHandCursor);
      update();
      break;
    case Drag::Move:
      update();
      break;
    case Drag::Resize: {
      // Live: the listing's columns follow the mouse.
      const double delta = (event->pos().x() - drag_start_.x()) / view_.field_scale();
      formats_.set_width(model(), drag_row_, drag_column_, drag_width_ + static_cast<int>(std::lround(delta)));
      view_.preview_formats(formats_);
      update();
      break;
    }
  }
}

void FieldHeader::mouseReleaseEvent(QMouseEvent* event) {
  if (event->button() != Qt::LeftButton) return;
  const Drag drag = std::exchange(drag_, Drag::None);
  setCursor(Qt::ArrowCursor);
  if (drag == Drag::Move) {
    const auto [row, column] = drop_at(event->pos());
    Formats after = formats_;
    after.move_field(model(), drag_row_, drag_column_, row, column);
    commit(after);
  } else if (drag == Drag::Resize) {
    commit(formats_);
  }
  update();
}

void FieldHeader::show_failure(const QString& what, const Error& error, bool again) {
  // A toast: what failed, the raw message kept with it, and where to look (or another file).
  Note note;
  note.details = QString::fromStdString(error.message);
  if (again) {
    note.action = tr("Choose another file");
    note.act = [header = QPointer<FieldHeader>(this)] {
      if (header != nullptr) header->import_layout();
    };
  } else {
    note.action = tr("Open layouts folder");
    note.act = [header = QPointer<FieldHeader>(this)] {
      if (header != nullptr) header->open_layouts_folder();
    };
  }
  ui::notify_error(this, what, {}, std::move(note));
}

void FieldHeader::open_layouts_folder() {
  std::error_code ec;
  std::filesystem::create_directories(layouts_.directory(), ec);
  QDesktopServices::openUrl(QUrl::fromLocalFile(QString::fromStdString(layouts_.directory().string())));
}

void FieldHeader::commit(const Formats& after) {
  if (after.to_toml({}) == before_drag_.to_toml({})) return;
  const QString layout = layouts_.current_name();
  if (auto r = layouts_.edited(after); !r) {
    show_failure(tr("Couldn't save the layout %1, so the change was put back").arg(layout), r.error());
    view_.apply_layout();
  }
}

void FieldHeader::edit(const std::function<void(Formats&)>& change) {
  before_drag_ = view_.model().formats();
  Formats after = before_drag_;
  change(after);
  commit(after);
}

void FieldHeader::contextMenuEvent(QContextMenuEvent* event) {
  ItemMenu menu(this);
  fill_menu(menu, place_at(event->pos()));
  menu.exec(event->globalPos());
}

bool FieldHeader::event(QEvent* e) {
  if (e->type() == QEvent::ToolTip) {
    const Place at = place_at(static_cast<QHelpEvent*>(e)->pos());
    if (at.column >= 0) {
      const FieldSpec& f = formats_[model()].rows[static_cast<std::size_t>(at.row)].fields[static_cast<std::size_t>(at.column)];
      Tips::show(this, f.enabled ? QString::fromStdString(f.name) : tr("%1, disabled").arg(QString::fromStdString(f.name)), box(at.row, at.column).toAlignedRect());
    } else {
      Tips::hide();
    }
    return true;
  }
  if (e->type() == QEvent::Resize) place_controls();
  if (e->type() == QEvent::Leave && drag_ == Drag::None) unsetCursor();
  return QWidget::event(e);
}

void FieldHeader::fill_menu(ItemMenu& menu, Place at) {
  const Formats::Model m = model();
  const int row_count = static_cast<int>(formats_[m].rows.size());
  const int row = at.row >= 0 ? at.row : std::max(0, row_count - 1);
  const bool empty_row = at.row >= 0 && formats_[m].rows[static_cast<std::size_t>(at.row)].fields.empty();
  if (at.column >= 0) {
    const int column = at.column;
    const FieldSpec& f = formats_[m].rows[static_cast<std::size_t>(row)].fields[static_cast<std::size_t>(column)];
    const QString title = f.enabled ? tr("Disable Field") : tr("Enable Field");
    if (f.name == "PCode") {
      // The setting says whether the PCode field shows, in every layout.
      menu.addAction(title, this, [this, on = !f.enabled] {
        if (store_.set(keys::pcode_show.name, on, settings::Scope::User)) {
          (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
        }
      });
    } else {
      menu.addAction(title, this, [this, m, row, column, on = !f.enabled] {
        edit([=](Formats& out) { out.set_enabled(m, row, column, on); });
      });
    }
    if (f.name == "Spacer") {
      menu.addAction(tr("Set Text…"), this, [this, m, row, column, text = QString::fromStdString(f.text)] {
        Prompt p;
        p.title = tr("Change the spacer's text?");
        p.value = text;
        p.hint = tr("Blank leaves the spacer empty");
        p.accept = tr("Set text");
        p.allow_empty = true;
        const std::optional<QString> wanted = ui::prompt(this, p);
        if (wanted) edit([&](Formats& out) { out.set_text(m, row, column, wanted->trimmed().toStdString()); });
      });
    }
    menu.addAction(tr("Remove Field"), this, [this, m, row, column] {
      edit([=](Formats& out) { out.remove_field(m, row, column); });
    });
    menu.addSeparator();
  }
  ItemMenu* add = menu.addMenu(tr("Add Field"));
  const auto add_field = [this, m, row, column = at.column](const std::string& name) {
    edit([&](Formats& out) {
      if (out[m].rows.empty()) out.insert_row(m, 0);
      const auto& fields = out[m].rows[static_cast<std::size_t>(row)].fields;
      out.insert_field(m, row, column >= 0 ? column : static_cast<int>(fields.size()), {name, 0, listing::kDefaultFieldWidth, true});
    });
  };
  add->addAction(tr("All"), this, [this, m] { edit([=](Formats& out) { out.add_all_fields(m); }); });
  add->addSeparator();
  for (const std::string& name : listing::available_fields(m)) {
    add->addAction(QString::fromStdString(name), this, [add_field, name] { add_field(name); });
  }
  QAction* above = menu.addAction(tr("Insert Row Above"), this, [this, m, row] { edit([=](Formats& out) { out.insert_row(m, row); }); });
  QAction* below = menu.addAction(tr("Insert Row Below"), this, [this, m, row, row_count] {
    edit([=](Formats& out) { out.insert_row(m, std::min(row + 1, row_count)); });
  });
  above->setEnabled(static_cast<std::size_t>(row_count) < listing::kMaximumRows);
  below->setEnabled(above->isEnabled());
  // As Ghidra's: fields go first, so nothing is lost by a slip.
  QAction* remove_row = menu.addAction(tr("Remove Row"), this, [this, m, row] { edit([=](Formats& out) { out.remove_row(m, row); }); });
  remove_row->setEnabled(empty_row);
  menu.addAction(tr("Remove All Fields"), this, [this, m] { edit([=](Formats& out) { out.remove_all_fields(m); }); });
  menu.addSeparator();
  menu.addAction(tr("Reset Format"), this, [this, m] {
    // A built-in layout stays as it is (the edit starts a layout of the user's), so only one of
    // the user's loses anything.
    const QString current = layouts_.current_id();
    const auto layouts = layouts_.layouts();
    const bool builtin = std::ranges::any_of(layouts, [&](const LayoutManager::Entry& e) { return e.id == current && e.builtin; });
    if (!builtin) {
      Ask a;
      a.kind = AskKind::Destructive;
      a.title = tr("Reset the %1 format?").arg(QString::fromStdString(formats_[m].name));
      a.body = tr("Its rows and fields in the layout <b>%1</b> go back to Ghidra's. Undo can't bring them back.").arg(layouts_.current_name().toHtmlEscaped());
      a.accept = tr("Reset format");
      if (!ui::ask(this, a).accepted()) return;
    }
    edit([this, m](Formats& out) { out.models[m] = view_.model().default_formats().models[m]; });
  });
  // Nothing to confirm: this chooses Ghidra's layout, and the one in use stays as it is.
  menu.addAction(tr("Reset All Formats"), this, [this] { layouts_.choose(QStringLiteral("ghidra")); });
  menu.addSeparator();
  fill_layouts(*menu.addMenu(tr("Layouts")));
}

void FieldHeader::fill_layouts(ItemMenu& menu) {
  auto* group = new QActionGroup(&menu);
  const QString current = layouts_.current_id();
  bool own = false, separated = false;
  for (const LayoutManager::Entry& e : layouts_.layouts()) {
    if (!e.builtin && !separated) {
      menu.addSeparator();
      separated = true;
    }
    QAction* a = menu.addAction(e.name, this, [this, id = e.id] { layouts_.choose(id); });
    a->setCheckable(true);
    a->setChecked(e.id == current);
    group->addAction(a);
    own = own || (!e.builtin && e.id == current);
  }
  menu.addSeparator();
  menu.addAction(tr("Save Layout As…"), this, &FieldHeader::save_layout_as);
  menu.addAction(tr("Import Layout…"), this, &FieldHeader::import_layout);
  QAction* remove = menu.addAction(tr("Delete Layout"), this, &FieldHeader::delete_layout);
  remove->setEnabled(own);
  menu.addAction(tr("Open Layouts Folder"), this, &FieldHeader::open_layouts_folder);
}

void FieldHeader::choose_layout() { choose_layout(this, layouts_); }

void FieldHeader::choose_layout(QWidget* over, LayoutManager& manager) {
  // The layouts as a quick pick: the built-in ones, then the user's.
  const std::vector<LayoutManager::Entry> layouts = manager.layouts();
  const QString current = manager.current_id();
  Pick k;
  k.title = tr("Lay the listing out as");
  k.what = tr("layout(s)");
  for (std::size_t i = 0; i < layouts.size(); ++i) {
    const LayoutManager::Entry& e = layouts[i];
    k.rows.push_back({e.name, e.builtin ? tr("built-in") : tr("yours"), e.id == current ? tr("in use") : QString()});
    if (e.id == current) k.current = static_cast<int>(i);
  }
  if (const std::optional<int> chosen = ui::pick(over, k)) manager.choose(layouts[static_cast<std::size_t>(*chosen)].id);
}

void FieldHeader::save_layout_as() {
  const QString was = layouts_.current_name();
  Prompt p;
  p.title = tr("Save %1 as a new layout?").arg(was);
  p.value = was;
  p.accept = tr("Save layout");
  p.hint = tr("%1 stays as it is.").arg(was);
  p.live = [this](const QString& typed) {
    PromptLive live;
    const QString free = layouts_.free_name(typed);
    if (free != typed.trimmed()) live.note = tr("Saved as %1: %2 exists").arg(free, typed.trimmed());
    return live;
  };
  const std::optional<QString> name = ui::prompt(this, p);
  if (!name || name->trimmed().isEmpty()) return;
  if (auto r = layouts_.save_as(*name, view_.model().formats()); !r) {
    show_failure(tr("Couldn't save the layout %1").arg(name->trimmed()), r.error());
    return;
  }
  ui::notify(this, tr("Saved the layout %1").arg(layouts_.current_name()), Tone::Success);
}

void FieldHeader::import_layout() {
  const QString file = QFileDialog::getOpenFileName(this, tr("Import Layout"), {}, tr("Layouts (*.toml)"));
  if (file.isEmpty()) return;
  if (auto r = layouts_.import_file(file.toStdString()); !r) {
    show_failure(tr("Couldn't import %1").arg(QFileInfo(file).fileName()), r.error(), true);
  }
}

void FieldHeader::delete_layout() {
  const QString name = layouts_.current_name();
  Ask a;
  a.kind = AskKind::Destructive;
  a.title = tr("Delete the layout %1?").arg(name);
  a.body = tr("Its file goes from the layouts folder and the default layout takes over. Undo can't bring it back.");
  a.accept = tr("Delete layout");
  if (!ui::ask(this, a).accepted()) return;
  if (auto r = layouts_.remove(layouts_.current_id()); !r) show_failure(tr("Couldn't delete the layout %1").arg(name), r.error());
}

}  // namespace geryon::ui
