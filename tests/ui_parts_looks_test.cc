// How controls look: each kind's looks on each surface in every theme, the style sheet's order, and
// the one mark of the keyboard's focus.

#include <doctest/doctest.h>

#include <QAbstractButton>
#include <QApplication>
#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QEnterEvent>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QImage>
#include <QItemSelectionModel>
#include <QMouseEvent>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QRadioButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTableWidget>
#include <QTest>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <DockWidget.h>

#include <cmath>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/looks.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "theme/focus.hh"
#include "theme/sheet.hh"
#include "ui_support.hh"

using namespace geryon;
using namespace geryon::test;

namespace {

ui::Rgba rgba(const QColor& c) {
  return {static_cast<std::uint8_t>(c.red()), static_cast<std::uint8_t>(c.green()), static_cast<std::uint8_t>(c.blue()), 255};
}
double contrast(const QColor& a, const QColor& b) { return ui::contrast(rgba(a), rgba(b)); }
int apart(const QColor& a, const QColor& b) { return std::abs(a.red() - b.red()) + std::abs(a.green() - b.green()) + std::abs(a.blue() - b.blue()); }

/// `area` of a widget as it's drawn, four times as large: thin strokes have their whole color there.
QImage enlarged(QWidget* w, const QRect& area) {
  constexpr int kScale = 4;
  QImage image(area.size() * kScale, QImage::Format_ARGB32_Premultiplied);
  image.setDevicePixelRatio(kScale);
  image.fill(Qt::black);
  w->render(&image, QPoint(), area);
  return image;
}

/// What a control shows: the fill (what most of it is) and what's written on it (what stands out most).
struct Seen {
  QColor fill, ink, edge;
};
Seen seen(QWidget* host, QWidget* control, int inside = 4) {
  const QImage image = enlarged(host, QRect(control->mapTo(host, QPoint()), control->size()));
  const int in = inside * 4;
  std::map<QRgb, int> count;
  for (int y = in; y < image.height() - in; ++y) {
    for (int x = in; x < image.width() - in; ++x) ++count[image.pixel(x, y)];
  }
  Seen s;
  int most = 0;
  for (const auto& [color, n] : count) {
    if (n > most) {
      most = n;
      s.fill = QColor(color);
    }
  }
  double best = 0;
  for (const auto& [color, n] : count) {
    if (const double c = contrast(QColor(color), s.fill); n >= 6 && c > best) {
      best = c;
      s.ink = QColor(color);
    }
  }
  s.edge = image.pixelColor(2, image.height() / 2);
  return s;
}

enum class State : std::uint8_t { Rest, Hover, Press, On, OnHover, Off };
constexpr std::pair<State, const char*> kStates[] = {{State::Rest, "at rest"}, {State::Hover, "under the pointer"}, {State::Press, "pressed"},
                                                     {State::On, "on"},        {State::OnHover, "on, under the pointer"}, {State::Off, "off"}};

void put(QAbstractButton* b, State s) {
  const bool hover = s == State::Hover || s == State::OnHover || s == State::Press;
  b->setEnabled(s != State::Off);
  if (b->isCheckable()) b->setChecked(s == State::On || s == State::OnHover);
  b->setDown(s == State::Press);
  b->setAttribute(Qt::WA_UnderMouse, hover);
  if (hover) {
    QEnterEvent enter(QPointF(2, 2), QPointF(2, 2), QPointF(2, 2));
    QApplication::sendEvent(b, &enter);
    b->setAttribute(Qt::WA_UnderMouse);
    // A push button counts the pointer as over it once it has moved there.
    QMouseEvent move(QEvent::MouseMove, QPointF(6, 6), b->mapToGlobal(QPointF(6, 6)), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
    QApplication::sendEvent(b, &move);
  } else {
    QEvent leave(QEvent::Leave);
    QApplication::sendEvent(b, &leave);
  }
  b->setAttribute(Qt::WA_UnderMouse, hover);
}

/// A kind of control, made in a host: the button to put in its states, and what its ink must have.
struct Kind {
  const char* name;
  std::function<QAbstractButton*(QWidget*)> make;
  double least = 4.5;
};

QAbstractButton* push(QWidget* host, ui::ButtonKind kind) {
  auto* b = new QPushButton(QStringLiteral("Rename"), host);
  b->setAutoDefault(false);
  ui::set_kind(b, kind);
  return b;
}

const std::vector<Kind>& kinds() {
  static const std::vector<Kind> all = {
      {"a plain button", [](QWidget* h) { return push(h, ui::ButtonKind::Plain); }},
      {"a plain button that can be on",
       [](QWidget* h) {
         auto* b = push(h, ui::ButtonKind::Plain);
         b->setCheckable(true);
         return b;
       }},
      {"the main button", [](QWidget* h) { return push(h, ui::ButtonKind::Primary); }},
      {"the AI's button", [](QWidget* h) { return push(h, ui::ButtonKind::Ai); }},
      {"a red button", [](QWidget* h) { return push(h, ui::ButtonKind::Danger); }},
      {"an outlined red button", [](QWidget* h) { return push(h, ui::ButtonKind::Lose); }},
      {"a quiet button", [](QWidget* h) { return push(h, ui::ButtonKind::Quiet); }},
      {"an icon in a bar", [](QWidget* h) -> QAbstractButton* {
         auto* b = ui::bar_button("pencil", QStringLiteral("Edit"), h);
         b->setCheckable(true);
         b->setIconSize(QSize(64, 64));  // strokes wide enough to have their whole color
         return b;
       }, 3},
      {"a tool button with words", [](QWidget* h) -> QAbstractButton* {
         auto* b = new QToolButton(h);
         b->setText(QStringLiteral("Columns"));
         b->setCheckable(true);
         return b;
       }},
      {"a chip", [](QWidget* h) -> QAbstractButton* { return new ui::ChipButton(QStringLiteral("Plate"), {}, h); }},
      {"a flat tab", [](QWidget* h) -> QAbstractButton* { return new ui::FlatTab(QStringLiteral("Review"), {}, h); }},
      {"one of a joined choice", [](QWidget* h) -> QAbstractButton* {
         QButtonGroup* group = nullptr;
         ui::segmented_switch({QStringLiteral("One"), QStringLiteral("Two"), QStringLiteral("Three")}, h, group);
         group->setExclusive(false);
         return group->button(1);
       }},
      {"one of a pill", [](QWidget* h) -> QAbstractButton* {
         QButtonGroup* group = nullptr;
         ui::pill_switch({QStringLiteral("Ask"), QStringLiteral("Agent")}, h, group);
         group->setExclusive(false);
         return group->button(1);
       }},
      {"a switch", [](QWidget* h) -> QAbstractButton* { return new ui::Switch(h); }, 3},
  };
  return all;
}

void set_theme(Gui& gui, const char* theme) {
  REQUIRE(gui.store->set(ui::keys::theme.name, std::string(theme), settings::Scope::User));
  QCoreApplication::processEvents();
  REQUIRE(gui.themes->active().id() == theme);
}

}  // namespace

TEST_CASE("every kind of button has looks that can be told apart and read, on every surface, in every theme") {
  Gui gui;
  auto* dock = gui.window->findChild<ads::CDockWidget*>();
  REQUIRE(dock != nullptr);
  for (const char* theme : {"graphite", "midnight", "ink", "paper"}) {
    set_theme(gui, theme);
    QDialog dialog;
    struct Surface {
      const char* name;
      QWidget* in;
      const char* token;
    };
    for (const Surface& surface : {Surface{"a panel", dock, "ui.panel"}, Surface{"a dialog", &dialog, "ui.floating"}, Surface{"the window", dock, "ui.window"}}) {
      auto host = std::make_unique<QWidget>(surface.in);
      host->resize(400, 60);
      QPalette ground = host->palette();
      ground.setColor(QPalette::Window, gui.themes->color(surface.token));
      host->setPalette(ground);
      host->setAutoFillBackground(true);
      for (const Kind& kind : kinds()) {
        QAbstractButton* b = kind.make(host.get());
        QWidget* whole = b->parentWidget() == host.get() ? b : b->parentWidget();
        whole->ensurePolished();
        whole->resize(whole->sizeHint());
        whole->move(20, 12);
        if (whole->layout() != nullptr) whole->layout()->activate();
        std::map<State, Seen> looks;
        for (const auto& [state, words] : kStates) {
          if ((state == State::On || state == State::OnHover) && !b->isCheckable()) continue;
          put(b, state);
          looks[state] = seen(host.get(), b, b->height() < 20 ? 2 : 4);
          INFO(std::string(theme), ": ", std::string(kind.name), " on ", std::string(surface.name), ", ", std::string(words));
          const Seen& s = looks[state];
          if (state != State::Off) CHECK_MESSAGE(contrast(s.ink, s.fill) >= kind.least, s.ink.name().toStdString(), " on ", s.fill.name().toStdString(), ": ", contrast(s.ink, s.fill));
        }
        for (auto a = looks.begin(); a != looks.end(); ++a) {
          for (auto c = std::next(a); c != looks.end(); ++c) {
            const int fills = apart(a->second.fill, c->second.fill), inks = apart(a->second.ink, c->second.ink), edges = apart(a->second.edge, c->second.edge);
            CHECK_MESSAGE(std::max({fills, inks / 2, edges / 2}) >= 14, std::string(theme), ": ", std::string(kind.name), " on ", std::string(surface.name), ": ",
                          std::string(kStates[static_cast<int>(a->first)].second), " and ", std::string(kStates[static_cast<int>(c->first)].second), " look alike: fills ",
                          a->second.fill.name().toStdString(), " ", c->second.fill.name().toStdString(), ", words ", a->second.ink.name().toStdString(), " ",
                          c->second.ink.name().toStdString());
          }
        }
        delete whole;
      }
    }
  }
}

TEST_CASE("the mark of a check box or a radio button that's on can be seen on its fill") {
  Gui gui;
  for (const char* theme : {"graphite", "midnight", "ink", "paper"}) {
    set_theme(gui, theme);
    QDialog dialog;
    for (QAbstractButton* b : {static_cast<QAbstractButton*>(new QCheckBox(&dialog)), static_cast<QAbstractButton*>(new QRadioButton(&dialog))}) {
      b->resize(b->sizeHint());
      b->setChecked(true);
      const QColor accent = gui.themes->color("ui.accent");
      const QImage image = enlarged(b, b->rect());
      double best = 0;
      for (int y = image.height() / 3; y < image.height() * 2 / 3; ++y) {
        for (int x = 20; x < 44; ++x) best = std::max(best, contrast(image.pixelColor(x, y), accent));
      }
      INFO(std::string(theme));
      CHECK(best >= 3);
    }
  }
}

TEST_CASE("the X of Close can be read on the red it's on under the pointer, and tabs' icons keep their color") {
  Gui gui;
  const auto ink = [](const QIcon& icon, QIcon::Mode mode, QIcon::State state) {
    const QImage image = icon.pixmap(QSize(64, 64), 1.0, mode, state).toImage();
    QColor strongest;
    for (int y = 0; y < image.height(); ++y) {
      for (int x = 0; x < image.width(); ++x) {
        if (image.pixelColor(x, y).alpha() == 255) strongest = image.pixelColor(x, y);
      }
    }
    return strongest;
  };
  const QIcon close = ui::icon_with_hover("x", "ui.rail_icon", "ui.error:ink");
  for (const char* theme : {"graphite", "midnight", "ink", "paper"}) {
    set_theme(gui, theme);
    INFO(std::string(theme));
    CHECK(contrast(ink(close, QIcon::Active, QIcon::Off), gui.themes->color("ui.error")) >= 4.5);
    CHECK(ink(close, QIcon::Normal, QIcon::Off) == gui.themes->color("ui.rail_icon"));
    for (const char* view : {"view.listing", "view.decompiler", "view.graph", "view.bytes", "view.table", "view.other"}) {
      CHECK(ink(ui::icon("code", view), QIcon::Normal, QIcon::On) == gui.themes->color(view));
    }
    CHECK(ink(ui::icon("pencil"), QIcon::Normal, QIcon::On) == gui.themes->color("ui.accent"));  // a button's, lit
  }
}

TEST_CASE("an accent of the user's own leaves none of the theme's behind") {
  // What has a color of its own meaning keeps it, though a theme's accent may be the same: a
  // state's, and the logo's blocks', which are code's.
  constexpr std::string_view kOwn[] = {"ui.info", "ui.warning", "ui.motif_1", "ui.motif_2"};
  Gui gui;
  for (const char* theme : {"graphite", "midnight", "ink", "paper"}) {
    set_theme(gui, theme);
    REQUIRE(gui.store->set(ui::keys::accent.name, std::string("theme"), settings::Scope::User));
    QCoreApplication::processEvents();
    const auto own = gui.themes->active().resolve();
    REQUIRE(own);
    const ui::Rgba was = own->at("ui.accent");
    for (const char* accent : {"#ff7800", "#ffffff", "#000080", "#8a8a8a"}) {
      INFO(std::string(theme), " with ", std::string(accent));
      REQUIRE(gui.store->set(ui::keys::accent.name, std::string(accent), settings::Scope::User));
      QCoreApplication::processEvents();
      for (const auto& [token, color] : *own) {
        if (!token.starts_with("ui.") || std::ranges::contains(kOwn, token) || color.r != was.r || color.g != was.g || color.b != was.b) continue;
        CHECK_MESSAGE(gui.themes->color(token).rgb() != QColor(was.r, was.g, was.b).rgb(), token);
      }
      CHECK(contrast(gui.themes->color("ui.link"), gui.themes->color("ui.window")) >= 4.45);
      CHECK(contrast(gui.themes->color("ui.highlighted_text"), gui.themes->color("ui.highlight")) >= 4.5);
    }
  }
}

TEST_CASE("the row chosen in a dialog's list has one color and one height, whichever list it is") {
  Gui gui;
  QDialog dialog;
  const QColor chosen = ui::look("ui.accent/18@ui.floating");
  const auto check = [&](QAbstractItemView* view) {
    const QModelIndex row = view->model()->index(0, 0);
    INFO(view->objectName().toStdString());
    view->resize(300, 200);
    view->ensurePolished();
    view->selectionModel()->select(row, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    view->doItemsLayout();
    const QRect at = view->visualRect(row);
    CHECK(at.height() == ui::row_height(ui::Density::Comfortable));
    const QImage shot = view->viewport()->grab().toImage();
    CHECK(shot.pixelColor(QPoint(at.right() - 12, at.center().y()) * shot.devicePixelRatio()) == chosen);
  };
  for (const bool design : {false, true}) {
    for (const char* name : {"FormList", "PickerList"}) {
      auto* tree = new QTreeWidget(&dialog);
      tree->setObjectName(QString::fromLatin1(name));
      tree->setHeaderHidden(true);
      tree->setRootIsDecorated(false);
      if (design) ui::use_row_design(tree);
      new QTreeWidgetItem(tree, {QStringLiteral("x86")});
      check(tree);
    }
    auto* list = new QListWidget(&dialog);
    list->setObjectName(QStringLiteral("PickList"));
    if (design) ui::use_row_design(list);
    list->addItem(QStringLiteral("x86"));
    check(list);
  }
}

TEST_CASE("a table lights the whole row under the pointer, and a cell keeps the color that says what changed") {
  Gui gui;
  QTableWidget table(3, 3);
  table.setShowGrid(false);
  table.horizontalHeader()->hide();
  table.verticalHeader()->hide();
  ui::use_row_design(&table);
  const QColor changed(0x3a, 0x34, 0x20);
  for (int r = 0; r < 3; ++r) {
    for (int c = 0; c < 3; ++c) table.setItem(r, c, new QTableWidgetItem);
  }
  table.item(1, 2)->setBackground(changed);
  table.resize(table.horizontalHeader()->length() + 4, 120);
  const auto at = [&](int row, int column) {
    const QRect cell = table.visualRect(table.model()->index(row, column));
    const QImage shot = table.viewport()->grab().toImage();
    return shot.pixelColor(cell.center() * shot.devicePixelRatio());
  };
  CHECK(at(1, 2) == changed);
  const QColor ground = at(1, 0);
  QMouseEvent move(QEvent::MouseMove, QPointF(table.visualRect(table.model()->index(1, 0)).center()), QPointF(), Qt::NoButton, Qt::NoButton, Qt::NoModifier);
  QApplication::sendEvent(table.viewport(), &move);
  // The tint of everything under the pointer, over the row's own ground.
  const QColor tint = ui::look(*gui.themes, "hover");
  const auto lit = [&](const QColor& c) {
    const auto close = [&](int got, int over, int under) { return std::abs(got - (over * tint.alphaF() + under * (1 - tint.alphaF()))) <= 1.5; };
    return c != ground && close(c.red(), tint.red(), ground.red()) && close(c.green(), tint.green(), ground.green()) && close(c.blue(), tint.blue(), ground.blue());
  };
  CHECK(lit(at(1, 0)));
  CHECK(lit(at(1, 1)));
  CHECK(at(0, 1) == ground);
  CHECK(at(1, 2) != changed);  // lighter, and still its own
  CHECK(apart(at(1, 2), changed) < apart(at(1, 2), at(1, 1)));
  QEvent leave(QEvent::Leave);
  QApplication::sendEvent(table.viewport(), &leave);
  table.selectRow(1);
  CHECK(at(1, 1) == gui.themes->color("ui.highlight"));
  CHECK(at(1, 2) == changed);
}

TEST_CASE("in the style sheets a rule never stands before one that weighs less") {
  Gui gui;
  static const QRegularExpression rule(QStringLiteral(R"(([^{}]+)\{[^{}]*\})"));
  for (const QString& css : {ui::shell_stylesheet(*gui.themes, 10), ui::dock_stylesheet(*gui.themes, 10)}) {
    int last = 0, rules = 0;
    for (auto it = rule.globalMatch(css); it.hasNext(); ++rules) {
      const QString selectors = it.next().captured(1).trimmed();
      for (const QString& selector : selectors.split(QLatin1Char(','))) {
        const int weight = ui::selector_weight(selector);
        CHECK_MESSAGE(weight >= last, selector.trimmed().toStdString());
        last = std::max(last, weight);
      }
    }
    CHECK(rules > 40);
    CHECK_FALSE(css.contains(QLatin1String(":is(")));
  }
  // By Qt's own count: an element, an attribute or a state, a name.
  CHECK(ui::selector_weight(u"#TopBar QToolButton") == 0x101);
  CHECK(ui::selector_weight(u"ads--CDockWidget QToolButton[iconOnly=\"true\"]:hover::menu-indicator") == 0x32);
  CHECK(ui::sheet_in_order(QStringLiteral("/* a { } */ #A :is(X, Y):hover { b: 1 } Z { c: 2 }")) == QLatin1String("Z { c: 2 }\n#A X:hover, #A Y:hover { b: 1 }\n"));
}

TEST_CASE("a rule far down a long style sheet doesn't beat a more specific one") {
  Gui gui;
  QWidget outer;
  outer.setObjectName(QStringLiteral("Outer"));
  auto* inner = new QPushButton(QStringLiteral("x"), &outer);
  inner->setObjectName(QStringLiteral("Inner"));
  QString css = QStringLiteral("#Outer QPushButton#Inner { background: #00ff00; border: none; }\n");
  for (int i = 0; i < 300; ++i) css += QStringLiteral("#Unused%1 { color: red; }\n").arg(i);
  css += QStringLiteral("QWidget#Outer QPushButton { background: #ff0000; border: none; }\n#Outer #Inner { background: #0000ff; border: none; }\n");
  outer.setStyleSheet(ui::sheet_in_order(css));
  inner->resize(40, 20);
  CHECK(inner->grab().toImage().pixelColor(2, 2) == QColor(0, 255, 0));
}

TEST_CASE("a switch looks the same whatever it is named and wherever it stands") {
  Gui gui;
  QDialog dialog;
  QButtonGroup* group = nullptr;
  const auto joined = [&](const char* name) {
    QWidget* w = ui::segmented_switch({QStringLiteral("Assembly"), QStringLiteral("C")}, &dialog, group);
    if (name != nullptr) w->setObjectName(QString::fromLatin1(name));
    w->resize(w->sizeHint());
    return w->grab().toImage();
  };
  CHECK(joined(nullptr) == joined("ParseMode"));
  // The top bar's own rules are for its buttons, not for the switch in it.
  auto* bar = gui.window->findChild<QWidget*>(QStringLiteral("TopBar"));
  REQUIRE(bar != nullptr);
  QWidget* there = ui::pill_switch({QStringLiteral("Code"), QStringLiteral("AI")}, bar, group);
  QWidget* here = ui::pill_switch({QStringLiteral("Code"), QStringLiteral("AI")}, &dialog, group);
  for (QWidget* w : {there, here}) w->ensurePolished();
  CHECK(there->sizeHint().height() == here->sizeHint().height());
  CHECK(there->sizeHint().width() == here->sizeHint().width());
  auto* go_to = bar->findChild<QLineEdit*>(QStringLiteral("Omnibox"));
  REQUIRE(go_to != nullptr);
  CHECK(std::abs(there->sizeHint().height() - go_to->sizeHint().height()) <= 1);
}

TEST_CASE("fields, number fields, menus and buttons are one height, and a switch keeps its size in any font") {
  Gui gui;
  QDialog dialog;
  const std::vector<QWidget*> controls = {new QLineEdit(&dialog), new QSpinBox(&dialog), new QDoubleSpinBox(&dialog), new QComboBox(&dialog),
                                          new QPushButton(QStringLiteral("Open"), &dialog)};
  for (const double points : {0.0, 9.0, 10.0, 10.5, 11.0, 12.0, 13.0, 14.0, 16.0, 18.0, 11.5}) {  // 0: the system's own
    REQUIRE(gui.store->set("appearance.ui_font.size", points, settings::Scope::User));
    CAPTURE(points);
    QCoreApplication::processEvents();  // the window gives the application its font, and its sheet anew
    if (points > 0) REQUIRE(QApplication::font().pointSizeF() == points);
    const int height = ui::control_height(QApplication::font());
    for (QWidget* w : controls) {
      w->ensurePolished();
      INFO(std::string(w->metaObject()->className()));
      CHECK(std::clamp(w->sizeHint().height(), w->minimumHeight(), w->maximumHeight()) == height);  // as a layout gives it
    }
  }
  ui::Switch large(&dialog), small(&dialog);
  QFont f = small.font();
  f.setPointSizeF(f.pointSizeF() * 0.8);
  small.setFont(f);
  CHECK(small.sizeHint() == large.sizeHint());
}

TEST_CASE("the ring is the only mark of the focus, and only a key brings it") {
  Gui gui;
  QDialog dialog(gui.window.get());
  auto* layout = new QVBoxLayout(&dialog);
  auto* pages = new QStackedWidget(&dialog);
  auto* field = new QLineEdit;
  auto* next = new QPushButton(QStringLiteral("Waiting"));
  pages->addWidget(field);
  pages->addWidget(next);
  auto* review = new QPushButton(QStringLiteral("Review"));
  review->setFocusPolicy(Qt::TabFocus);
  review->setAutoDefault(false);
  next->setAutoDefault(false);
  layout->addWidget(pages);
  layout->addWidget(review);
  QObject::connect(review, &QPushButton::clicked, pages, [pages] { pages->setCurrentIndex(1); });
  dialog.show();
  dialog.activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(&dialog));
  ui::FocusRing* focus = ui::FocusRing::instance();
  REQUIRE(focus != nullptr);

  // A click hides what had the keys, and Qt passes them on as if Tab had been pressed.
  QTest::mouseClick(field, Qt::LeftButton);
  REQUIRE(field->hasFocus());
  QTest::mouseClick(review, Qt::LeftButton);
  CHECK(pages->currentIndex() == 1);
  CHECK(focus->ring() == nullptr);

  // Reached with Tab, a button looks as it did but for the ring round it.
  field->setFocus();
  review->clearFocus();
  const QImage before = review->grab().toImage();
  pages->setCurrentIndex(0);
  field->setFocus();
  QTest::keyClick(field, Qt::Key_Tab);
  REQUIRE(QApplication::focusWidget() != nullptr);
  while (!review->hasFocus() && QApplication::focusWidget() != field) QTest::keyClick(QApplication::focusWidget(), Qt::Key_Tab);
  REQUIRE(review->hasFocus());
  CHECK(focus->target() == review);
  CHECK(review->grab().toImage() == before);
}

TEST_CASE("the ring is whole round a control at the edge of a list that scrolls") {
  Gui gui;
  QDialog dialog(gui.window.get());
  auto* layout = new QVBoxLayout(&dialog);
  layout->setContentsMargins(20, 20, 20, 20);
  auto* scroll = new QScrollArea;
  scroll->setFrameShape(QFrame::NoFrame);
  scroll->setWidgetResizable(true);
  auto* content = new QWidget;
  auto* column = new QVBoxLayout(content);
  column->setContentsMargins(0, 0, 0, 0);
  auto* first = new QPushButton(QStringLiteral("Explain"));
  column->addWidget(first);
  for (int i = 0; i < 30; ++i) column->addWidget(new QPushButton(QStringLiteral("Name")));
  scroll->setWidget(content);
  layout->addWidget(scroll);
  dialog.resize(300, 200);
  dialog.show();
  dialog.activateWindow();
  REQUIRE(QTest::qWaitForWindowActive(&dialog));
  QTest::keyClick(&dialog, Qt::Key_Tab);
  first->setFocus(Qt::TabFocusReason);
  ui::FocusRing* focus = ui::FocusRing::instance();
  REQUIRE(focus->target() == first);
  const QImage shot = dialog.grab().toImage();
  const QRect at(first->mapTo(&dialog, QPoint()), first->size());
  const QColor accent = gui.themes->color("ui.accent");
  CHECK(apart(shot.pixelColor(at.left() - 3, at.center().y()), accent) < 12);
  CHECK(apart(shot.pixelColor(at.center().x(), at.top() - 3), accent) < 12);
  // Scrolled half away, only what shows of it has the ring.
  scroll->verticalScrollBar()->setValue(first->height() / 2);
  REQUIRE(first->mapTo(&dialog, QPoint()).y() < scroll->mapTo(&dialog, QPoint()).y());
  CHECK(apart(dialog.grab().toImage().pixelColor(at.center().x(), scroll->mapTo(&dialog, QPoint()).y() - 3), accent) > 60);
}
