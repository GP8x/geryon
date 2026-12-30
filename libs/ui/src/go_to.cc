#include "geryon/ui/go_to.hh"

#include <QAction>
#include <QApplication>
#include <QFile>
#include <QFocusEvent>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QMenu>
#include <QPainter>
#include <QRegularExpression>
#include <QSaveFile>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <filesystem>
#include <string>
#include <tuple>
#include <vector>

#include "geryon/base/paths.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/finder_rows.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/signature.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/fuzzy.hh"
#include "theme/shadow.hh"

namespace geryon::ui {

/// What a row of the list stands for.
struct GoToTarget {
  enum class What : std::uint8_t { Note, Place, Type, Command, Script };
  What what = What::Note;
  QString said;              ///< its kind, in words: Tab steps from one to the next
  program::Address address;  ///< a place's
  QString program;           ///< another open program's path; empty for the one in front
  std::string type;          ///< a data type's path
  QPointer<QAction> action;
  std::function<void()> run;  ///< a script's
  [[nodiscard]] bool peeks() const { return what == What::Place && address.valid() && program.isEmpty(); }
};

namespace {

using Model = listing::ListingModel;
using Place = Model::Place;
using Fit = FuzzyMatch::Fit;
using What = GoToTarget::What;

constexpr QChar kCommands(u'>'), kNames(u'@'), kTypes(u'#'), kStrings(u'"'), kAddress(u':'), kScripts(u'$');
constexpr std::size_t kMost = 80;  ///< rows listed; the foot says how many more there are
constexpr int kInView = 12;        ///< and in view at once
constexpr int kPad = 5;            ///< px inside the card's edge, as in a menu
constexpr int kOffLoses = 10;      ///< what can't run now comes after its equals

/// Something found, before it's a row: many more are found than are listed.
struct Hit {
  /// What comes first, whatever it scores.
  enum class Group : std::uint8_t { Program, Others, Commands };
  Group group = Group::Program;
  int score = 0;
  int order = 0;  ///< ties: an address, functions, labels, strings, bookmarks
  bool loose = false;
  bool whole = false;  ///< it's called what was typed
  // One of these.
  const Place* place = nullptr;
  const Model::Mark* mark = nullptr;
  const program::DataTypeRecord* type = nullptr;
  QAction* action = nullptr;
  program::Address address = {};    ///< one typed in
  std::size_t other = 0;  ///< which of the other programs, from 1
};

QString qs(const std::string& s) { return QString::fromStdString(s); }
QString address_text(const program::Address& a) { return qs(program::ghidra_address_string(a)); }

/// What a type is, and its size: "struct · 24 bytes".
QString type_quiet(const program::DataTypeManager& types, const program::DataTypeRecord& t) {
  QString what;
  switch (program::type_kind(t.id)) {
    case program::TypeKind::Composite: what = t.is_union ? QStringLiteral("union") : QStringLiteral("struct"); break;
    case program::TypeKind::Enum: what = QStringLiteral("enum"); break;
    case program::TypeKind::Typedef: what = QStringLiteral("typedef"); break;
    case program::TypeKind::Pointer: what = QStringLiteral("pointer"); break;
    case program::TypeKind::Array: what = QStringLiteral("array"); break;
    case program::TypeKind::FunctionDef: what = QStringLiteral("function"); break;
    default: break;
  }
  const int bytes = types.length(t.id);
  const QString size = bytes <= 0 ? QString() : GoToPopup::tr("%n byte(s)", nullptr, static_cast<int>(bytes));
  if (what.isEmpty()) return size;
  return size.isEmpty() ? what : what + QStringLiteral(" \u00b7 ") + size;
}

Kind type_mark(const program::DataTypeRecord& t) {
  switch (program::type_kind(t.id)) {
    case program::TypeKind::Composite: return Kind::Struct;
    case program::TypeKind::Enum: return Kind::Enum;
    default: return Kind::Type;
  }
}

/// A type's name: a pointer's or an array's is made from what it's of.
std::string type_name(const program::DataTypeManager& types, const program::DataTypeRecord& t) { return t.name.empty() ? types.name(t.id) : t.name; }

Kind place_mark(Place::Kind kind) {
  switch (kind) {
    case Place::Kind::Function: return Kind::Function;
    case Place::Kind::External: return Kind::Import;
    case Place::Kind::String: return Kind::String;
    case Place::Kind::Label: break;
  }
  return Kind::Label;
}

QString place_kind(Place::Kind kind) {
  switch (kind) {
    case Place::Kind::Function: return GoToPopup::tr("Function");
    case Place::Kind::External: return GoToPopup::tr("External");
    case Place::Kind::String: return GoToPopup::tr("String");
    case Place::Kind::Label: break;
  }
  return GoToPopup::tr("Label");
}

/// Whether the text may be an address or an expression that makes one ("401000", "ram:1000",
/// "main+0x24"), rather than a name, which is found by what it's called.
bool may_be_address(const QString& text) {
  static const QRegularExpression address(QStringLiteral("[-:+*/%&|^~<>()]|^(0[xX])?[0-9a-fA-F]+$"));
  return address.match(text).hasMatch();
}

/// Marks what was typed in the title as it's shown. Not letters strewn through it that only the
/// name in full has together.
void mark_typed(FinderRow& row, const std::string& typed) {
  if (typed.empty()) return;
  if (const auto m = fuzzy_match(typed, row.title.toStdString()); m && m->fit != Fit::Loose) row.matched = matched_characters(row.title, m->positions);
}

FinderRow place_row(const Model& model, const Place& place, const std::string& typed) {
  FinderRow row;
  row.text = place.kind == Place::Kind::String;
  // A text on one line, its breaks and tabs a space each; a name as the listing has it.
  row.title = row.text ? qs(place.name).simplified() : qs(model.simplified(place.name));
  if (!row.text) row.tail = name_tail(row.title);
  row.kind = place_mark(place.kind);
  row.code = row.code_trail = true;
  row.trail = address_text(place.address);
  mark_typed(row, typed);
  if (place.kind == Place::Kind::Function) {
    if (const program::Function* f = model.function_at(place.address)) {
      Signature s = signature_of(model, *f);
      s.scope.clear();  // the title has the name
      s.name.clear();
      row.quiet = signature_text(s, SignatureForm::NameFirst).trimmed();
    }
  }
  return row;
}

/// An address typed in: what is there marks it and stands after it.
FinderRow address_row(const Model& model, const program::Address& a) {
  FinderRow row;
  row.title = address_text(a);
  row.code = true;
  const auto there = std::ranges::find_if(model.places(), [&](const Place& p) { return p.address == a; });
  if (there != model.places().end()) {
    row.kind = place_mark(there->kind);
    row.quiet = there->kind == Place::Kind::String ? qs(there->name).simplified() : qs(model.simplified(there->name));
  } else if (const program::Function* f = model.function_containing(a)) {
    row.kind = Kind::Function;
    const auto entry = std::ranges::find_if(model.places(), [&](const Place& p) { return p.address == f->entry; });
    if (entry != model.places().end()) row.quiet = GoToPopup::tr("in %1").arg(qs(model.simplified(entry->name)));
  } else {
    row.kind = Kind::Data;
  }
  return row;
}

QStringList keys_of(const QAction& a) {
  if (const QStringList caps = KeyCaps::caps(a.shortcut()); !caps.isEmpty()) return caps;
  // One that takes its keys another way says them so.
  const QVariant shown = a.property("shown_keys");
  return shown.canConvert<QKeySequence>() ? KeyCaps::caps(shown.value<QKeySequence>()) : QStringList();
}

bool is_setting(const QAction* a) { return CommandRegistry::id_of(a).startsWith(QLatin1String("settings.")); }
QString command_title(const QAction* a) { return a->text().remove(QLatin1Char('&')); }

FinderRow command_row(const QAction& a, const QString& typed, const QString& why) {
  FinderRow row;
  row.title = command_title(&a);
  row.kind = Kind::Command;
  if (!typed.isEmpty()) {
    if (const auto fit = fit_row(typed, row.title)) row.matched = fit->matched;
  }
  if (is_setting(&a)) {
    // The value it sets is the word that tells it from the next; its key gives way first.
    row.tail = static_cast<int>(row.title.indexOf(QStringLiteral(" \u2192 ")));
    row.quiet = a.property(CommandRegistry::kAside).toString();
    row.quiet_cut = Qt::ElideMiddle;
    row.quiet_least = 200;
  } else {
    row.quiet = CommandRegistry::category_of(&a);
  }
  row.off = !why.isEmpty();
  if (row.off) row.trail = why;
  else row.keys = keys_of(a);
  return row;
}

FinderRow note_row(const QString& words) {
  FinderRow row;
  row.title = words;
  row.note = true;
  return row;
}

QString counted(std::size_t n) { return QLocale().toString(static_cast<qulonglong>(n)); }

}  // namespace

GoToPopup::GoToPopup(QLineEdit& omnibox, CommandRegistry& commands, std::function<ListingView*()> current, QWidget* window)
    : QFrame(window), omnibox_(omnibox), commands_(commands), current_(std::move(current)) {
  setObjectName(QStringLiteral("GoToPopup"));
  setFrameShape(QFrame::NoFrame);
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(kMenuShadowRoom + QMargins(kPad, kPad, kPad, kPad));
  layout->setSpacing(kPad);
  list_ = finder_list(this);
  layout->addWidget(list_);
  // In the list's place with nothing typed: each sign, and what it finds. A click types it.
  signs_ = new QWidget(this);
  signs_->setObjectName(QStringLiteral("GoToSigns"));
  auto* grid = new QGridLayout(signs_);
  grid->setContentsMargins(space(Space::S), space(Space::S), space(Space::S), space(Space::S));
  grid->setHorizontalSpacing(space(Space::L));
  grid->setVerticalSpacing(space(Space::S));
  const auto pair = [](QWidget* parent, const QKeySequence& caps, const QString& words, QLabel** label = nullptr) {
    auto* both = new QWidget(parent);
    auto* row = new QHBoxLayout(both);
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(space(Space::S));
    auto* key = new KeyCaps(caps, both);
    auto* said = new QLabel(words, both);
    said->setEnabled(false);  // quiet
    for (QWidget* w : std::initializer_list<QWidget*>{key, said}) {
      w->setAttribute(Qt::WA_TransparentForMouseEvents);
      row->addWidget(w);
    }
    if (label != nullptr) *label = said;
    return both;
  };
  const std::pair<QChar, QString> signs[] = {{kCommands, tr("a command")}, {kNames, tr("a function or label")}, {kTypes, tr("a type")},
                                             {kStrings, tr("a string")},   {kAddress, tr("an address")},        {kScripts, tr("a script")}};
  for (int i = 0; i < static_cast<int>(std::size(signs)); ++i) {
    const QString sign(signs[i].first);
    QWidget* both = pair(signs_, QKeySequence(sign), signs[i].second);
    static_cast<QHBoxLayout*>(both->layout())->addStretch(1);
    both->setProperty("sign", sign);
    both->setCursor(Qt::PointingHandCursor);
    both->installEventFilter(this);
    grid->addWidget(both, i / 2, i % 2);
  }
  signs_->hide();
  layout->addWidget(signs_);
  // The foot: the keys that work on the row chosen, and how many were found.
  foot_ = new QWidget(this);
  foot_->setObjectName(QStringLiteral("GoToFooter"));
  auto* keys = new QHBoxLayout(foot_);
  keys->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), 0);
  keys->setSpacing(space(Space::M));
  // As eventFilter() takes them (Enter, as the keys are called).
  enter_ = pair(foot_, QKeySequence(Qt::Key_Enter), tr("go"), &does_);              // lint:allow(raw-keys): the list's own key, shown
  peek_ = pair(foot_, QKeySequence(Qt::ALT | Qt::Key_Enter), tr("peek"));           // lint:allow(raw-keys): the list's own key, shown
  kinds_ = pair(foot_, QKeySequence(Qt::Key_Tab), tr("next kind"));                 // lint:allow(raw-keys): the list's own key, shown
  for (QWidget* key : {enter_, peek_, kinds_}) {
    set_text_role(key->findChild<QLabel*>(), TextRole::Small);
    keys->addWidget(key);
  }
  keys->addStretch(1);
  count_ = new QLabel(foot_);
  count_->setObjectName(QStringLiteral("GoToCount"));
  count_->setEnabled(false);
  set_text_role(count_, TextRole::Small);
  keys->addWidget(count_);
  layout->addWidget(foot_);
  hide();
  connect(&omnibox_, &QLineEdit::textEdited, this, [this] { refilter(); });
  connect(list_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) { accept(list_->row(item)); });
  connect(list_, &QListWidget::currentRowChanged, this, &GoToPopup::update_foot);
  connect(qApp, &QApplication::focusChanged, this, [this](QWidget* was, QWidget* now) {
    if (now == &omnibox_ && was != nullptr && was != &omnibox_) back_ = was;
  });
  omnibox_.installEventFilter(this);
}

GoToPopup::~GoToPopup() = default;

// --- What's found ------------------------------------------------------------------------------

void GoToPopup::refilter() {
  QString text = omnibox_.text().trimmed();
  QChar sign;
  if (!text.isEmpty() && QStringLiteral(">@#\":$").contains(text.front())) {
    sign = text.front();
    text = text.mid(1).trimmed();
  }
  if (sign != kScripts) scripts_.reset();
  if (text.isEmpty() && sign.isNull()) {
    // Typed away: gone, or what there is to type where the list was asked for.
    list_->clear();
    targets_.clear();
    if (asked_) reveal(true);
    else hide();
    return;
  }
  if (sign == kScripts) return refilter_scripts(text);

  ListingView* view = current_ ? current_() : nullptr;
  const Model* model = view != nullptr ? &view->model() : nullptr;
  const std::string typed = text.toStdString();
  const bool names = sign.isNull() || sign == kNames || sign == kStrings;
  const bool addresses = !text.isEmpty() && (sign == kAddress || (sign.isNull() && may_be_address(text)));
  std::vector<Hit> hits;
  const auto find_names = [&](const Model& in, std::size_t other) {
    for (const Place& place : in.places()) {
      const bool is_text = place.kind == Place::Kind::String;
      if ((sign == kNames && is_text) || (sign == kStrings && !is_text)) continue;
      const auto m = fuzzy_match(typed, place.name);
      if (!m || (other > 0 && (m->fit == Fit::Loose || typed.empty()))) continue;
      Hit h;
      h.group = other > 0 ? Hit::Group::Others : Hit::Group::Program;
      h.score = m->score;
      h.order = place.kind == Place::Kind::Function ? 1 : is_text ? 3 : 2;
      h.loose = m->fit == Fit::Loose;
      h.whole = m->fit == Fit::Whole;
      h.place = &place;
      h.other = other;
      hits.push_back(h);
    }
  };
  const auto find_address = [&](const Model& in, std::size_t other) {
    const auto a = in.find(typed);
    // One a name stands for is found by that name.
    if (!a || std::ranges::any_of(hits, [&](const Hit& h) { return h.whole && h.other == other && h.place->address == *a; })) return;
    Hit h;
    h.group = other > 0 ? Hit::Group::Others : Hit::Group::Program;
    h.score = 1 << 30;
    h.address = *a;
    h.other = other;
    hits.push_back(h);
  };
  if (model != nullptr && names) find_names(*model, 0);
  if (model != nullptr && addresses) find_address(*model, 0);
  // The other open programs', offered below these, never gone to unasked.
  std::vector<Other> others;
  if (others_ && !text.isEmpty() && (names || sign == kAddress)) others = others_();
  std::erase_if(others, [](const Other& o) { return o.view == nullptr; });
  for (std::size_t i = 0; i < others.size(); ++i) {
    if (names) find_names(others[i].view->model(), i + 1);
    if (addresses) find_address(others[i].view->model(), i + 1);
  }
  // The program's data types, each to the Data Types panel.
  if (model != nullptr && sign == kTypes) {
    for (const program::DataTypeRecord* t : model->types().listed()) {
      const auto m = fuzzy_match(typed, type_name(model->types(), *t));
      if (!m) continue;
      Hit h;
      h.score = m->score;
      h.loose = m->fit == Fit::Loose;
      h.type = t;
      hits.push_back(h);
    }
  }
  // Bookmarks, by their comment or category.
  std::vector<Model::Mark> marks;
  const auto said = [](const Model::Mark& mark) -> const std::string& { return mark.comment.empty() ? mark.category : mark.comment; };
  if (model != nullptr && sign.isNull()) {
    for (const program::MemoryBlock& b : model->program().blocks()) {
      const program::Address last{b.start.space, b.start.offset + (b.length == 0 ? 0 : b.length - 1)};
      for (Model::Mark& mark : model->marks(b.start, last)) marks.push_back(std::move(mark));
    }
    for (const Model::Mark& mark : marks) {
      const auto m = fuzzy_match(typed, said(mark));
      if (!m) continue;
      Hit h;
      h.score = m->score;
      h.order = 4;
      h.loose = m->fit == Fit::Loose;
      h.mark = &mark;
      hits.push_back(h);
    }
  }
  // The commands: all of them after ">", with what can't run and why.
  const QPointer<QWidget> keys = back_;
  const auto why_off = [&](const QAction& a) { return commands_.why_off(&a, keys); };
  if (sign.isNull() || sign == kCommands) {
    const QStringList front = front_ && text.isEmpty() ? front_(keys) : QStringList();
    for (QAction* a : commands_.actions()) {
      // What's hidden (the AI's, with it off) isn't offered, nor what only opens a menu, nor this
      // list from itself.
      if (!a->isVisible() || a->menu() != nullptr || CommandRegistry::id_of(a) == QLatin1String("app.command_palette")) continue;
      Hit h;
      h.group = Hit::Group::Commands;
      h.action = a;
      if (sign.isNull()) {
        // Beside names, only what is called so: never a setting, which Enter would change.
        if (is_setting(a) || !a->isEnabled()) continue;
        const auto m = fuzzy_match(typed, command_title(a).toStdString());
        if (!m || m->fit < Fit::Word || !commands_.missing(a, keys).isEmpty()) continue;
        h.score = m->score;
      } else if (text.isEmpty()) {
        if (!why_off(*a).isEmpty()) continue;
        // Those used last, then those for what's in front.
        const qsizetype at = used().indexOf(CommandRegistry::id_of(a));
        h.score = at >= 0 ? 1000 - static_cast<int>(at) : front.contains(CommandRegistry::category_of(a)) ? 1 : 0;
      } else {
        const QString beside = CommandRegistry::category_of(a) + QLatin1Char(' ') + a->property(CommandRegistry::kAside).toString();
        const auto fit = fit_row(text, command_title(a), beside);
        if (!fit) continue;
        h.score = fit->score - (why_off(*a).isEmpty() ? 0 : kOffLoses);
        h.loose = fit->loose || (fit->letters && is_setting(a));
      }
      hits.push_back(h);
    }
  }
  // Whether what was typed is there: neither letters strewn through a name nor another program's
  // are it, nor is a command to one who typed no sign.
  const auto is_it = [&](const Hit& h) { return !h.loose && (h.group == Hit::Group::Program || sign == kCommands); };
  const bool sure = std::ranges::any_of(hits, is_it);
  // Strewn letters only where there's nothing better.
  if (std::ranges::any_of(hits, [&](const Hit& h) { return is_it(h) || h.group == Hit::Group::Others; })) std::erase_if(hits, [](const Hit& h) { return h.loose; });

  const std::size_t found = hits.size(), listed = std::min(found, kMost);
  std::vector<std::size_t> order(found);
  for (std::size_t i = 0; i < found; ++i) order[i] = i;
  std::partial_sort(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(listed), order.end(), [&](std::size_t a, std::size_t b) {
    const Hit &x = hits[a], &y = hits[b];
    return std::tuple(x.group, -x.score, x.order, a) < std::tuple(y.group, -y.score, y.order, b);
  });

  list_->clear();
  targets_.clear();
  const auto add = [&](const FinderRow& row, GoToTarget target, const QString& tip = {}) {
    add_finder_row(*list_, row)->setToolTip(tip);
    targets_.push_back(std::move(target));
  };
  // Nothing has the name: said first, and then nothing is chosen for Enter to do instead.
  if (!sure) {
    const QString shown = QStringLiteral("\u201c") + text + QStringLiteral("\u201d");
    QString words = tr("Nothing is named %1").arg(shown);
    if (sign == kCommands) words = tr("No command is called %1").arg(shown);
    else if (model == nullptr) words = tr("No program is open to look for %1 in").arg(shown);
    else if (sign == kTypes) words = tr("No type is named %1").arg(shown);
    else if (sign == kStrings) words = tr("No string has %1 in it").arg(shown);
    else if (sign == kAddress) words = text.isEmpty() ? tr("An address in the program, or a name and an offset: main+0x24") : tr("%1 isn\u2019t an address in the program").arg(shown);
    if (found == 0 && text.isEmpty() && sign != kAddress) words = tr("The program has none");
    add(note_row(words), {});
  }
  for (std::size_t n = 0; n < listed; ++n) {
    const Hit& h = hits[order[n]];
    const Model* in = h.other > 0 ? &others[h.other - 1].view->model() : model;
    GoToTarget target;
    FinderRow row;
    QString tip;
    if (h.place != nullptr) {
      row = place_row(*in, *h.place, typed);
      target.what = What::Place;
      target.said = place_kind(h.place->kind);
      target.address = h.place->address;
      if (const QString whole = qs(h.place->name); whole != row.title) tip = whole;
    } else if (h.mark != nullptr) {
      row.title = qs(said(*h.mark)).simplified();
      row.text = row.code_trail = true;
      row.glyph = QStringLiteral("bookmark");
      row.quiet = qs(h.mark->type);
      row.trail = address_text(h.mark->address);
      mark_typed(row, typed);
      target.what = What::Place;
      target.said = tr("Bookmark");
      target.address = h.mark->address;
    } else if (h.type != nullptr) {
      const program::DataTypeManager& types = in->types();
      const std::string path = types.path(h.type->id);
      row.title = qs(type_name(types, *h.type));
      row.kind = type_mark(*h.type);
      row.code = true;
      row.quiet = type_quiet(types, *h.type);
      // Its folder; none for a type in the root.
      row.trail = qs(path);
      if (row.trail.endsWith(QLatin1Char('/') + row.title)) row.trail.chop(row.title.size() + 1);
      mark_typed(row, typed);
      target.what = What::Type;
      target.said = tr("Type");
      target.type = path;
    } else if (h.action != nullptr) {
      row = command_row(*h.action, text, why_off(*h.action));
      target.what = What::Command;
      target.said = tr("Command");
      target.action = h.action;
      if (is_setting(h.action)) tip = row.quiet;
    } else {
      row = address_row(*in, h.address);
      target.what = What::Place;
      target.said = tr("Address");
      target.address = h.address;
    }
    if (h.other > 0) {
      const Other& o = others[h.other - 1];
      target.program = o.path;
      target.said = tr("In %1").arg(o.name);
      row.quiet = tr("in %1").arg(o.name);
      row.quiet_kept = true;
    }
    add(row, std::move(target), tip);
  }
  if (found > listed) {
    add(note_row(text.isEmpty() ? tr("The first %1 of %2: type to narrow them").arg(counted(listed), counted(found))
                                : tr("The best %1 of %2: type more to narrow it").arg(counted(listed), counted(found))),
        {});
  }
  count_->setText(found > listed ? tr("%1 of %2").arg(counted(listed), counted(found)) : tr("%1 found").arg(counted(found)));
  list_->setCurrentRow(sure && found > 0 ? 0 : -1);
  reveal(false);
}

void GoToPopup::refilter_scripts(const QString& typed) {
  if (!scripts_) scripts_ = read_scripts_ ? read_scripts_() : std::vector<GoToScript>();
  // In their own order, or the best first once something is typed.
  std::vector<std::pair<const GoToScript*, RowFit>> found;
  for (const GoToScript& script : *scripts_) {
    if (typed.isEmpty()) found.emplace_back(&script, RowFit{});
    else if (auto fit = fit_row(typed, script.title, script.folder + QLatin1Char(' ') + script.detail); fit && !fit->loose) found.emplace_back(&script, *std::move(fit));
  }
  std::ranges::stable_sort(found, std::greater<>{}, [](const auto& f) { return f.second.score; });
  list_->clear();
  targets_.clear();
  for (const auto& [script, fit] : found) {
    FinderRow row;
    row.title = script->title;
    row.quiet = script->folder;
    row.trail = script->detail;
    row.keys = script->keys;
    row.glyph = QStringLiteral("file-code");
    row.matched = fit.matched;
    add_finder_row(*list_, row)->setToolTip(script->tip);
    GoToTarget target;
    target.what = What::Script;
    target.said = tr("Script");
    target.run = script->run;
    targets_.push_back(std::move(target));
  }
  if (found.empty()) {
    add_finder_row(*list_, note_row(typed.isEmpty() ? tr("There are no scripts") : tr("No script is called \u201c%1\u201d").arg(typed)));
    targets_.emplace_back();
  }
  count_->setText(tr("%1 found").arg(counted(found.size())));
  list_->setCurrentRow(found.empty() ? -1 : 0);
  reveal(false);
}

void GoToPopup::refresh() {
  if (!scripts_) return;
  scripts_.reset();
  refilter();
}

// --- How it shows ------------------------------------------------------------------------------

void GoToPopup::reveal(bool signs) {
  signs_->setVisible(signs);
  list_->setVisible(!signs);
  update_foot();
  place();
  if (isVisible()) return;
  show();
  motion_in(this, Motion::Quick, QPoint(0, -space(Space::XS)));
}

void GoToPopup::place() {
  QWidget* window = parentWidget();
  const QMargins shadow = kMenuShadowRoom;
  const int edge = space(Space::XS);
  const QPoint under = omnibox_.mapTo(window, QPoint(0, omnibox_.height() + space(Space::XS)));
  const int width = std::min(std::max(omnibox_.width(), kWidth), std::max(omnibox_.width(), window->width() - 2 * edge));
  const int x = std::clamp(under.x() - (width - omnibox_.width()) / 2, edge, std::max(edge, window->width() - width - edge));
  // As tall as its rows, up to a dozen and to the window's end.
  const int row = std::max(1, list_->sizeHintForRow(0));
  const int room = window->height() - under.y() - shadow.bottom() - 3 * kPad - foot_->sizeHint().height();
  list_->setFixedHeight(row * std::clamp(std::min(kInView, room / row), 1, std::max(1, list_->count())));
  setFixedWidth(width + shadow.left() + shadow.right());
  layout()->activate();
  setGeometry(x - shadow.left(), under.y() - shadow.top(), QWidget::width(), layout()->sizeHint().height());
  if (const int at = list_->currentRow(); at >= 0) list_->scrollToItem(list_->item(at));
  raise();
}

void GoToPopup::update_foot() {
  const int row = list_->currentRow();
  const bool chosen = row >= 0 && static_cast<std::size_t>(row) < targets_.size() && !finder_row(*list_->item(row)).off;
  const GoToTarget* target = chosen ? &targets_[static_cast<std::size_t>(row)] : nullptr;
  enter_->setVisible(target != nullptr);
  if (target != nullptr) {
    does_->setText(target->what == What::Type ? tr("show") : target->what == What::Command || target->what == What::Script ? tr("run") : tr("go"));
  }
  peek_->setVisible(target != nullptr && target->peeks());
  QStringList kinds;
  for (const GoToTarget& t : targets_) {
    if (t.what != What::Note && !kinds.contains(t.said)) kinds << t.said;
  }
  kinds_->setVisible(kinds.size() > 1);
  foot_->setVisible(!list_->isHidden() && std::ranges::any_of(targets_, [](const GoToTarget& t) { return t.what != What::Note; }));
}

void GoToPopup::paintEvent(QPaintEvent*) {
  const auto ink = [this](std::string_view token, QPalette::ColorRole fallback) {
    const ThemeManager* t = ThemeManager::instance();
    return t != nullptr ? t->color(token) : palette().color(fallback);
  };
  QPainter p(this);
  const QRect card = rect().marginsRemoved(kMenuShadowRoom);
  const double r = current_radii().card;
  p.drawImage(QPoint(0, 0), drop_shadow(size(), card, r, kMenuShadowBlur, kMenuShadowDrop, ink("ui.drop_shadow", QPalette::Shadow), devicePixelRatioF()));
  p.setRenderHint(QPainter::Antialiasing);
  p.setPen(ink("ui.control_border", QPalette::Mid));
  p.setBrush(ink("ui.floating", QPalette::Window));
  p.drawRoundedRect(QRectF(card).adjusted(0.5, 0.5, -0.5, -0.5), r, r);
  if (foot_->isHidden()) return;
  // The foot under a line of its own.
  const double y = foot_->y() + metrics::hairline / 2.0;
  p.drawLine(QPointF(card.left() + metrics::hairline, y), QPointF(card.right(), y));
}

// --- What's done with it ------------------------------------------------------------------------

void GoToPopup::open(const QString& text) {
  if (QWidget* had = QApplication::focusWidget(); had != nullptr && had != &omnibox_) back_ = had;
  if (!omnibox_.isActiveWindow()) omnibox_.window()->activateWindow();  // asked for in a panel's own window
  omnibox_.setFocus(Qt::ShortcutFocusReason);
  if (text.isEmpty()) return omnibox_.selectAll();
  omnibox_.setText(text);
  asked_ = true;
  refilter();
}

void GoToPopup::accept(int row, bool peek) {
  if (row < 0 || static_cast<std::size_t>(row) >= targets_.size()) return;
  const GoToTarget target = targets_[static_cast<std::size_t>(row)];  // the rows go with the list
  if (target.what == What::Note || finder_row(*list_->item(row)).off) return;
  ListingView* view = current_ ? current_() : nullptr;
  // A peek: there, the list kept and the keyboard in the box. Not in another program, unasked.
  if (peek) {
    if (target.peeks() && view != nullptr) view->go_to(target.address);
    return;
  }
  // Gone there: the box is empty for the next; Up brings this back.
  last_ = omnibox_.text();
  dismiss();
  omnibox_.clear();
  switch (target.what) {
    case What::Note: break;
    case What::Script: hand_back(target.run); break;
    case What::Command:
      if (target.action != nullptr) remember(CommandRegistry::id_of(target.action));
      hand_back([action = target.action] {
        if (action != nullptr) action->trigger();
      });
      break;
    case What::Type:
      hand_back([this, type = target.type] {
        if (open_type_) open_type_(type);
      });
      break;
    case What::Place:
      if (!target.program.isEmpty()) {
        if (go_other_) go_other_(target.program, target.address);
      } else if (view != nullptr) {
        view->go_to(target.address);
        hand_back({}, true);
      }
      break;
  }
}

void GoToPopup::hand_back(const std::function<void()>& then, bool editor) {
  const auto in_editor = [](const QWidget* w) {
    while (w != nullptr && qobject_cast<const EditorTab*>(w) == nullptr) w = w->parentWidget();
    return w != nullptr;
  };
  QWidget* before = back_ != nullptr && back_->isVisible() && back_->isEnabled() ? back_.data() : nullptr;
  ListingView* listing = current_ ? current_() : nullptr;
  if (listing != nullptr && !listing->isVisible()) listing = nullptr;
  QWidget* to = before != nullptr && (listing == nullptr || !editor || in_editor(before)) ? before : listing;
  if (to == nullptr) {
    omnibox_.clearFocus();
    if (then) then();
    return;
  }
  const bool elsewhere = !to->isActiveWindow() && to->window() != window();
  if (elsewhere) to->window()->activateWindow();
  to->setFocus(Qt::OtherFocusReason);
  if (!then) return;
  // A panel's own window has the keyboard once the desktop has brought it to the front.
  constexpr int kInFront = 150;
  if (elsewhere) QTimer::singleShot(kInFront, this, then);
  else then();
}

void GoToPopup::dismiss() {
  hide();
  list_->clear();
  targets_.clear();
  scripts_.reset();
  asked_ = false;
}

void GoToPopup::step_kind(int step) {
  const int n = list_->count();
  const auto said = [&](int row) { return targets_[static_cast<std::size_t>(row)].said; };
  const auto note = [&](int row) { return targets_[static_cast<std::size_t>(row)].what == What::Note; };
  std::vector<int> firsts;  // each run of one kind
  for (int i = 0; i < n; ++i) {
    if (!note(i) && (i == 0 || note(i - 1) || said(i) != said(i - 1))) firsts.push_back(i);
  }
  if (firsts.empty()) return;
  const int from = list_->currentRow();
  // Forward: the first row of the next kind. Back: the first row of this kind, or of the one before.
  if (step > 0) {
    const auto next = std::ranges::find_if(firsts, [&](int row) { return row > from; });
    return list_->setCurrentRow(next == firsts.end() ? firsts.front() : *next);
  }
  const auto after = std::ranges::find_if(firsts, [&](int row) { return row >= from; });
  list_->setCurrentRow(after == firsts.begin() ? firsts.front() : *(after - 1));
}

const QStringList& GoToPopup::used() {
  if (used_) return *used_;
  used_.emplace();
  QFile file(qs((paths::user_state_dir() / "commands_used.json").string()));
  if (!file.open(QIODevice::ReadOnly)) return *used_;
  const QJsonArray ids = QJsonDocument::fromJson(file.readAll()).array();
  for (const QJsonValue& id : ids) used_->push_back(id.toString());
  return *used_;
}

void GoToPopup::remember(const QString& id) {
  constexpr qsizetype kKept = 8;
  QStringList ids = used();
  ids.removeAll(id);
  ids.prepend(id);
  used_ = ids.mid(0, kKept);
  std::error_code ec;
  std::filesystem::create_directories(paths::user_state_dir(), ec);
  QSaveFile file(qs((paths::user_state_dir() / "commands_used.json").string()));
  if (!file.open(QIODevice::WriteOnly)) return;
  file.write(QJsonDocument(QJsonArray::fromStringList(*used_)).toJson(QJsonDocument::Compact));
  (void)file.commit();
}

bool GoToPopup::eventFilter(QObject* watched, QEvent* event) {
  if (event->type() == QEvent::MouseButtonRelease && watched->property("sign").isValid()) {
    omnibox_.setText(watched->property("sign").toString());
    refilter();
    return true;
  }
  if (watched != &omnibox_) return QFrame::eventFilter(watched, event);
  if (event->type() == QEvent::KeyPress) {
    auto* key = static_cast<QKeyEvent*>(event);
    switch (key->key()) {
      case Qt::Key_Down:
      case Qt::Key_Up:
      case Qt::Key_PageDown:
      case Qt::Key_PageUp:
        if (omnibox_.text().isEmpty()) {
          if (key->key() == Qt::Key_Up && !last_.isEmpty()) {
            omnibox_.setText(last_);
            omnibox_.selectAll();
            refilter();
          } else {
            reveal(true);
          }
          return true;
        }
        if (!isVisible()) refilter();
        else (void)move_in_finder_list(*list_, key->key());
        return true;
      case Qt::Key_Return:
      case Qt::Key_Enter:
        if (!isVisible()) refilter();
        accept(list_->currentRow(), (key->modifiers() & Qt::AltModifier) != 0);
        return true;
      case Qt::Key_Tab:
      case Qt::Key_Backtab:
        if (!isVisible() || list_->isHidden()) break;
        step_kind(key->key() == Qt::Key_Tab && (key->modifiers() & Qt::ShiftModifier) == 0 ? 1 : -1);
        return true;
      case Qt::Key_Escape:
        // Opened to do one thing, it closes whole; else the list goes, then the words, then the box
        // gives the keys back.
        if (!asked_ && isVisible()) {
          dismiss();
        } else if (!asked_ && !omnibox_.text().isEmpty()) {
          omnibox_.clear();
        } else {
          dismiss();
          omnibox_.clear();
          hand_back();
        }
        return true;
      default: break;
    }
  }
  if (event->type() == QEvent::FocusOut) {
    const bool clear = asked_ && static_cast<QFocusEvent*>(event)->reason() != Qt::PopupFocusReason;  // but not for its own menu
    dismiss();
    if (clear) omnibox_.clear();
  }
  if ((event->type() == QEvent::Resize || event->type() == QEvent::Move) && isVisible()) place();
  return QFrame::eventFilter(watched, event);
}

QStringList GoToPopup::rows() const {
  QStringList out;
  for (int i = 0; i < list_->count(); ++i) {
    const FinderRow row = finder_row(*list_->item(i));
    out << targets_[static_cast<std::size_t>(i)].said + QLatin1Char('\t') + row.title + QLatin1Char('\t') + (row.trail.isEmpty() ? row.keys.join(QLatin1Char('+')) : row.trail);
  }
  return out;
}

QString GoToPopup::quiet(int row) const {
  const QListWidgetItem* item = list_->item(row);
  return item != nullptr ? finder_row(*item).quiet : QString();
}

}  // namespace geryon::ui
