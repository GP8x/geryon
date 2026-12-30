#include "geryon/ui/hover_popup.hh"

#include <QAction>
#include <QClipboard>
#include <QGuiApplication>
#include <QImage>
#include <QKeyEvent>
#include <QPixmap>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cmath>
#include <utility>

#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/search/scalars.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/value_hints.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "live_fonts.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

/// "Also in": at most this many places, and only for values that aren't everywhere.
constexpr std::size_t kAlsoLimit = 5000;
constexpr std::int64_t kAlsoFrom = 0x100;
/// An image's longer side at most, and the listing's preview at least and at most, in px.
constexpr int kImageSide = 320, kPreviewLeast = 420, kPreviewMost = 980;

QString qs(const std::string& t) { return QString::fromStdString(t); }

/// The row "Also in" of a constant's card, as far as it's known.
CardRow also_row(const QWidget* owner, const QString& says) {
  CardRow out{HoverPopup::tr("Also in"), {card_code(says)}};
  out.id = QStringLiteral("search.scalar_at_cursor");
  out.tip = HoverPopup::tr("Every place it's in");
  out.keys = command_keys(owner, out.id);
  return out;
}

/// A value's bits read as a float (four bytes) or a double, when that's a number someone
/// might have meant: normal, and not absurdly large or small.
std::optional<std::pair<QString, int>> float_reading(std::uint64_t bits) {
  const bool single = bits <= 0xffffffffULL;
  const double x = single ? static_cast<double>(std::bit_cast<float>(static_cast<std::uint32_t>(bits))) : std::bit_cast<double>(bits);
  if (!std::isnormal(x) || std::fabs(x) < 1e-6 || std::fabs(x) >= 1e15) return std::nullopt;
  const int bytes = single ? 4 : 8;
  const auto text = program::float_round_text(bits, bytes);
  if (!text) return std::nullopt;
  return std::pair{QString::fromStdString(*text), bytes};
}

}  // namespace

std::optional<ScalarText> parse_scalar(const QString& text) {
  // An undefined byte shows its character after its value ("31h    1"): the value is first.
  QString t = text.trimmed();
  if (!t.startsWith(QLatin1Char('\''))) t = t.section(QLatin1Char(' '), 0, 0, QString::SectionSkipEmpty);
  ScalarText out;
  if (t.size() >= 3 && t.front() == QLatin1Char('\'') && t.back() == QLatin1Char('\'')) {
    const QString inner = t.mid(1, t.size() - 2);
    if (inner.size() != 1) return std::nullopt;
    out.value = inner.at(0).unicode();
    return out;
  }
  if (t.startsWith(QLatin1Char('-'))) {
    out.negative = true;
    t = t.mid(1);
  }
  if (t.isEmpty()) return std::nullopt;
  int base = 10;
  if (t.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) {
    base = 16;
    t = t.mid(2);
  } else if (t.endsWith(QLatin1Char('h'))) {
    base = 16;
    t.chop(1);
  } else if (t.endsWith(QLatin1Char('o'))) {
    base = 8;
    t.chop(1);
  } else if (t.endsWith(QLatin1Char('b')) && t.size() > 1) {
    base = 2;
    t.chop(1);
  }
  bool ok = false;
  out.value = t.toULongLong(&ok, base);
  if (!ok) return std::nullopt;
  return out;
}

HoverPopup::HoverPopup(settings::Store& store, listing::ListingModel& model, QWidget* owner) : FloatingCard(owner), store_(store), model_(model) {
  setObjectName(QStringLiteral("HoverPopup"));
  card_ = new HoverCard(this);
  layout()->addWidget(card_);
  connect(card_, &HoverCard::clicked, this, &HoverPopup::clicked);
  search_timer_ = new QTimer(this);
  search_timer_->setInterval(0);
  connect(search_timer_, &QTimer::timeout, this, &HoverPopup::search_step);
}

HoverPopup::~HoverPopup() = default;

std::vector<CardAction> HoverPopup::places() const {
  // Go is the view's Enter unless the keymap gives Follow keys of its own.
  QKeySequence follow = command_keys(parentWidget(), QStringLiteral("code.follow"));
  if (follow.isEmpty()) follow = QKeySequence(Qt::Key_Enter);  // lint:allow(raw-keys): the view's own key, shown
  return {{QStringLiteral("go"), tr("Go"), {}, follow},
          {QStringLiteral("references"), tr("References"), {}, command_keys(parentWidget(), QStringLiteral("nav.show_references"))}};
}

std::vector<CardAction> HoverPopup::change_actions(const ProvenanceFacts& facts) const {
  // Each as its command offers it (the transcript's goes with the AI's switch).
  std::vector<CardAction> out;
  const auto* w = qobject_cast<const MainWindow*>(parentWidget()->window());
  const auto act = [&](const char* id, const QString& words) {
    const QAction* a = w != nullptr ? w->commands().action(QLatin1String(id)) : nullptr;
    if (w == nullptr || (a != nullptr && a->isVisible())) out.push_back({QLatin1String(id), words});
  };
  if (facts.state == program::Provenance::AiUnreviewed) act("ai.mark_reviewed", tr("Mark reviewed"));
  act("ai.mark_mine", tr("Mark as mine"));
  if (!facts.at.valid()) return out;  // a type's record keeps nothing to put back
  act("ai.revert", tr("Revert"));
  if (!facts.run.isEmpty()) act("ai.open_transcript", tr("Open transcript"));
  return out;
}

void HoverPopup::show_card(CardContent content, QPoint global) {
  stop_search();
  if (!note_.isEmpty() && !content.parts.empty()) {
    std::vector<CardPart::Body>& body = content.parts.front().body;
    body.insert(body.begin(), {{card_words(note_, "ui.secondary_text")}, 2});
  }
  note_.clear();
  shown_change_ = std::exchange(change_, std::nullopt);
  if (shown_change_) content.parts.insert(content.parts.begin(), change_part(*shown_change_, change_actions(*shown_change_)));
  const bool room = !content.room.isEmpty();
  card_->set(std::move(content), code_font(store_), owner_has_keys());
  if (preview_ != nullptr) {
    preview_->setVisible(room);
    if (room) preview_->setGeometry(card_->room());
  }
  show_by(global, card_->sizeHint() + QSize(2 * metrics::hairline, 2 * metrics::hairline));
}

void HoverPopup::show_part(CardPart part, QPoint global) {
  CardContent content;
  content.parts.push_back(std::move(part));
  show_card(std::move(content), global);
}

bool HoverPopup::show_function(program::Address entry, QPoint global) {
  const std::optional<FunctionFacts> facts = function_facts(model_, entry);
  if (!facts) return false;
  CardContent content;
  content.parts.push_back(function_part(*facts));
  content.foot = places();
  at_ = entry;
  show_card(std::move(content), global);
  return true;
}

void HoverPopup::show_listing(program::Address target, QPoint global) {
  if (preview_ == nullptr) {
    preview_ = new ListingView(store_, model_, card_);
    preview_->set_preview(true);
    preview_->set_indicators(indicators_);
  }
  CardContent content;
  content.parts.push_back(place_part(model_, target));
  // As wide as the listing it previews (up to the bytes, mnemonic and operands' end), as
  // tall as listing.hover.lines.
  const int lines = static_cast<int>(store_.get(keys::hover_lines));
  content.room = QSize(std::clamp(parentWidget()->width() - 2 * space(Space::XL), kPreviewLeast, kPreviewMost), lines * static_cast<int>(code_line_height(store_, QFontMetricsF(code_font(store_)))) + space(Space::S));
  content.foot = places();
  at_ = target;
  show_card(std::move(content), global);
  preview_->relayout();  // the layout in use may have changed since the last one
  preview_->go_to(target);
}

void HoverPopup::show_address(program::Address a, const QStringList& layers, QPoint global) {
  CardContent content;
  content.parts.push_back(address_part(model_, a, layers));
  content.hint = tr("Click a row to copy it");
  show_card(std::move(content), global);
}

void HoverPopup::show_type(std::int64_t type, QPoint global, std::optional<CardPart> part) {
  CardContent content;
  content.parts.push_back(part ? std::move(*part) : type_part(model_.types(), type));
  content.foot = {{QStringLiteral("type"), tr("Show in Data Types"), {}, places().front().keys}};
  type_ = type;
  show_card(std::move(content), global);
}

void HoverPopup::show_suggestion(const QString& name, const QString& suggested, const QString& why, QPoint global) {
  CardContent content;
  CardPart part;
  part.icon = "sparkles";
  part.icon_token = "ui.ai";
  part.head = {card_code(name, "ui.secondary_text"), card_code(QStringLiteral(" → "), "ui.secondary_text"), card_code(suggested)};
  if (!why.isEmpty()) part.body.push_back({{card_words(why)}, 4});
  content.parts.push_back(std::move(part));
  CardAction take{QStringLiteral("take"), tr("Take it"), {}, QKeySequence(Qt::Key_Tab)};  // lint:allow(raw-keys): the view's own key, shown
  take.ai = true;
  content.foot = {std::move(take), {QStringLiteral("dismiss"), tr("Dismiss"), {}, QKeySequence(Qt::SHIFT | Qt::Key_Tab)}};  // lint:allow(raw-keys): as above
  name_ = name;
  show_card(std::move(content), global);
}

void HoverPopup::show_image(const QImage& image, const QString& caption, QPoint global) {
  // Kept within the card's room: shrunk, never enlarged.
  QImage shown = image;
  if (shown.width() > kImageSide || shown.height() > kImageSide) shown = shown.scaled(kImageSide, kImageSide, Qt::KeepAspectRatio, Qt::SmoothTransformation);
  CardContent content;
  CardPart part;
  part.icon = "swatch-book";
  part.head = {card_words(caption)};
  content.parts.push_back(std::move(part));
  content.picture = QPixmap::fromImage(shown);
  show_card(std::move(content), global);
}

bool HoverPopup::show_scalar(const QString& text, QPoint global, std::optional<program::Address> here) {
  const auto s = parse_scalar(text);
  if (!s) return false;
  const std::uint64_t v = s->negative ? ~s->value + 1 : s->value;
  const auto as_signed = static_cast<std::int64_t>(v);
  const QWidget* owner = parentWidget();
  CardContent content;
  CardPart part;
  part.icon = "hash";
  // Its value, and it in other forms: a click on one shows it so in the code.
  part.head = {card_code((s->negative ? QStringLiteral("-0x") : QStringLiteral("0x")) + QString::number(s->value, 16))};
  part.id = s->negative ? QStringLiteral("edit.convert_signed_hex") : QStringLiteral("edit.convert_hex");
  part.tip = tr("Show it in hex");
  const auto row = [&](const QString& label, const QString& value, const QString& command, const QString& tip) {
    CardRow r{label, {card_code(value)}};
    r.id = command;
    r.tip = tip;
    r.keys = command_keys(owner, command);
    part.rows.push_back(std::move(r));
  };
  const QString decimal = (s->negative ? QStringLiteral("-") : QString()) + QString::number(s->value);
  row(tr("Decimal"), digit_groups(decimal), s->negative ? QStringLiteral("edit.convert_signed_decimal") : QStringLiteral("edit.convert_decimal"), tr("Show it in decimal"));
  if (s->negative) row(tr("Unsigned"), digit_groups(QString::number(v)), QStringLiteral("edit.convert_decimal"), tr("Show it in decimal, unsigned"));
  // As text: one character, or several bytes that all read as text.
  if (!s->negative) {
    if (s->value >= 0x20 && s->value < 0x7f) {
      row(tr("Text"), QStringLiteral("'%1'").arg(QChar(static_cast<char16_t>(s->value))), QStringLiteral("edit.convert_char"), tr("Show it as a character"));
    } else if (const auto t = constant_text((QStringLiteral("0x") + QString::number(s->value, 16)).toStdString(), model_.program().big_endian())) {
      row(tr("Text"), QLatin1Char('"') + *t + QLatin1Char('"'), QStringLiteral("edit.convert_char"), tr("Show it as characters"));
    }
    if (const auto f = float_reading(s->value)) {
      row(tr("Float"), f->first, f->second == 4 ? QStringLiteral("edit.convert_float") : QStringLiteral("edit.convert_double"),
          f->second == 4 ? tr("Show it as a float") : tr("Show it as a double"));
    }
  }
  // The equates with this value (Ghidra's Set Equate choices).
  if (!equates_) {
    auto e = model_.program().equates();
    equates_ = e ? std::move(*e) : std::vector<program::Equate>{};
  }
  QStringList names;
  for (const program::Equate& e : *equates_) {
    if (e.value == as_signed) names << qs(e.name);
  }
  if (!names.isEmpty()) part.rows.push_back({tr("Equates"), {card_code(names.join(QStringLiteral(", ")))}});
  // The address it would be in the default space, when that's in memory: a click makes the
  // operand a reference to it.
  std::optional<QString> where;
  if (const program::AddressSpace* space = model_.program().addresses().default_space(); space != nullptr && !s->negative && s->value <= space->max_offset()) {
    const program::Address a{space, s->value};
    if (auto cu = model_.containing(a)) {
      const std::string label = model_.field_text(*cu, "Label");
      where = qs(program::ghidra_address_string(a));
      if (!label.empty()) *where += QStringLiteral("  ") + qs(label.substr(0, label.find('\n')));
    }
  }
  if (where) {
    row(tr("As address"), *where, QStringLiteral("edit.default_reference"), tr("Make it a reference to there"));
  } else {
    part.rows.push_back({tr("As address"), {card_words(tr("not in memory"), "ui.secondary_text")}});
  }
  // Where else, for a value that isn't everywhere: its row is there from the start, so that the
  // card keeps its size while it's looked for.
  const bool elsewhere = here.has_value() && (as_signed >= kAlsoFrom || as_signed <= -kAlsoFrom);
  if (elsewhere) part.rows.push_back(also_row(owner, QStringLiteral("…")));
  content.parts.push_back(std::move(part));
  content.foot = {{QStringLiteral("edit.equate"), tr("Set equate"), {}, command_keys(owner, QStringLiteral("edit.equate"))}};
  show_card(std::move(content), global);
  if (elsewhere) {
    search::ScalarQuery query;
    const search::ScalarQuery::Wide value = s->negative ? search::ScalarQuery::Wide{as_signed} : search::ScalarQuery::Wide{s->value};
    query.ranges.emplace_back(value, value);
    if (auto found = search::find_scalars(model_, query, search::Scope{}, kAlsoLimit)) {
      also_ = std::move(*found);
      const program::Function* in = model_.functions().containing(*here);
      also_skip_ = in != nullptr ? in->entry : *here;
      search_timer_->start();
    }
  }
  return true;
}

void HoverPopup::search_step() {
  if (also_ == nullptr) return stop_search();
  const bool more = also_->step(std::chrono::milliseconds(8));
  const std::vector<search::Match>& matches = also_->results().matches;
  for (; also_seen_ < matches.size(); ++also_seen_) {
    const program::Address a = matches[also_seen_].address;
    const program::Function* f = model_.functions().containing(a);
    if (also_skip_ && (f != nullptr ? f->entry == *also_skip_ : a == *also_skip_)) continue;
    if (f == nullptr) {
      ++also_outside_;
      continue;
    }
    if (also_functions_.contains(f->entry)) continue;
    also_functions_.emplace(f->entry, f->symbol != nullptr ? qs(model_.symbols().shown_name(*f->symbol)) : qs(program::ghidra_address_string(f->entry)));
  }
  QStringList names;
  for (const auto& [entry, name] : also_functions_) {
    if (names.size() == 3) break;
    names << name;
  }
  const std::size_t rest = also_functions_.size() - static_cast<std::size_t>(names.size()) + also_outside_;
  if (!names.isEmpty() || rest > 0 || !more) {
    QString says = names.join(QStringLiteral(", "));
    if (rest > 0) says += names.isEmpty() ? tr("%n place(s) outside functions", nullptr, static_cast<int>(rest)) : tr(" and %1 more").arg(rest);
    if (says.isEmpty()) says = tr("nowhere else");
    card_->set_row(tr("Also in"), also_row(parentWidget(), more ? says + QStringLiteral(" …") : says));
  }
  if (!more) stop_search();
}

void HoverPopup::stop_search() {
  search_timer_->stop();
  also_.reset();
  also_skip_.reset();
  also_functions_.clear();
  also_outside_ = 0;
  also_seen_ = 0;
}

void HoverPopup::clicked(const QString& id) {
  const QString what = id;  // the card may be laid out again by what follows
  if (what == QLatin1String("pin")) return pinned() ? dismiss() : pin();
  if (what.startsWith(QLatin1String("copy:"))) {
    const QString value = what.mid(5);
    QGuiApplication::clipboard()->setText(value);
    return notify(parentWidget(), tr("Copied %1").arg(value), Tone::Success);
  }
  const std::optional<ProvenanceFacts> change = shown_change_;
  dismiss();
  if (change && what.startsWith(QLatin1String("ai."))) {
    Q_EMIT change_answered(what, change->at, change->about);
  } else if (what == QLatin1String("go")) {
    Q_EMIT go_wanted(at_);
  } else if (what == QLatin1String("references")) {
    Q_EMIT references_wanted(at_);
  } else if (what == QLatin1String("type")) {
    Q_EMIT type_wanted(type_);
  } else if (what == QLatin1String("take") || what == QLatin1String("dismiss")) {
    Q_EMIT suggestion_answered(name_, what == QLatin1String("take"));
  } else {
    Q_EMIT command_wanted(what);
  }
}

bool HoverPopup::take_key(const QKeyEvent& key, bool act) {
  if (!owner_has_keys()) return false;
  // As the keymap writes them: no keypad's, and Shift+Tab.
  const bool back = key.key() == Qt::Key_Backtab;
  const QKeySequence pressed(QKeyCombination(key.modifiers() & ~Qt::KeypadModifier, back ? Qt::Key_Tab : static_cast<Qt::Key>(key.key())));
  const QString id = card_->action_of(pressed);
  if (id.isEmpty()) return false;
  if (act) clicked(id);
  return true;
}

void HoverPopup::hideEvent(QHideEvent* event) {
  stop_search();
  FloatingCard::hideEvent(event);
}

}  // namespace geryon::ui
