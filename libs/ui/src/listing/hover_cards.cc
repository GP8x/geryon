#include "geryon/ui/hover_cards.hh"

#include <QHelpEvent>
#include <QMouseEvent>
#include <QPainter>

#include <algorithm>
#include <cmath>
#include <functional>
#include <map>

#include "geryon/analysis/calls.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/program/type_text.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/floating_card.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/signature.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/design.hh"
#include "theme/tips.hh"

namespace geryon::ui {

namespace {

QColor theme_color(std::string_view token) {
  if (const ThemeManager* t = ThemeManager::instance()) return t->color(token);
  return {};
}

QColor quiet() { return theme_color("ui.secondary_text"); }

/// What a card's parts are measured by.
constexpr double kNarrowest = 276, kWidest = 576;  // px between its sides' room
constexpr double kWordsWide = 400;                 // px words alone may ask for
constexpr double kShortestName = 96;               // px a name cut in the middle keeps
constexpr int kHeadLines = 3;                      // a long declaration's
constexpr int kTypeLines = 16;                     // of a type written as C
constexpr int kChangeLetters = 60;                 // of what something was, and is

}  // namespace

/// "1 314 476 615": a number's digits in threes, as the card shows them.
QString digit_groups(const QString& digits) {
  QString sign, body = digits;
  if (body.startsWith(QLatin1Char('-'))) {
    sign = QStringLiteral("-");
    body = body.mid(1);
  }
  QString out;
  for (qsizetype i = 0; i < body.size(); ++i) {
    if (i > 0 && (body.size() - i) % 3 == 0) out += QChar(0x202f);  // a narrow space, which doesn't break
    out += body.at(i);
  }
  return sign + out;
}

// --- What the cards say ----------------------------------------------------------------------

std::vector<CallerLine> callers_of(const listing::ListingModel& model, const program::Function& f) {
  const analysis::calls::ListingReader reader(model);
  std::vector<CallerLine> out;
  for (const analysis::calls::Call& call : analysis::calls::callers(reader, f)) {
    if (call.caller == nullptr) {
      // Calls from outside any function: each its own.
      for (const analysis::calls::Site& site : call.sites) out.push_back({site.from, QString::fromStdString(program::ghidra_address_string(site.from))});
      continue;
    }
    const program::Address first = call.sites.empty() ? call.caller->entry : call.sites.front().from;
    const QString where = QString::fromStdString(program::ghidra_address_string(first));
    const QString name = call.caller->symbol != nullptr ? QString::fromStdString(model.symbols().shown_name(*call.caller->symbol)) : QString();
    out.push_back({call.caller->entry, name.isEmpty() ? where : name + QStringLiteral(" · ") + where});
  }
  return out;
}

std::size_t callees_of(const listing::ListingModel& model, const program::Function& f) {
  const analysis::calls::ListingReader reader(model);
  return analysis::calls::callees(reader, f).size();
}

std::optional<FunctionFacts> function_facts(const listing::ListingModel& model, program::Address entry) {
  const program::Function* fn = model.function_at(entry);
  if (fn == nullptr || fn->entry != entry) return std::nullopt;
  FunctionFacts out;
  out.entry = entry;
  out.signature = signature_pieces(signature_of(model, *fn), SignatureForm::AsC);
  // The first line of its plate comment (CommentType 3), else of its repeatable one (4).
  for (const auto& [kind, said] : {std::pair{3, QT_TR_NOOP("plate comment")}, std::pair{4, QT_TR_NOOP("repeatable comment")}}) {
    const std::optional<std::string> comment = model.comment_at(entry, kind);
    if (!comment) continue;
    for (const QString& line : QString::fromStdString(*comment).split(QLatin1Char('\n'))) {
      if (line.trimmed().isEmpty()) continue;
      out.comment = line.trimmed();
      out.comment_kind = QObject::tr(said);
      break;
    }
    if (!out.comment.isEmpty()) break;
  }
  std::map<program::Address, bool> callers;
  for (const CallerLine& c : callers_of(model, *fn)) callers.emplace(c.key, true);
  out.callers = callers.size();
  out.callees = callees_of(model, *fn);
  for (const auto& [first, last] : fn->body) out.bytes += last.offset - first.offset + 1;
  out.address = QString::fromStdString(program::ghidra_address_string(entry));
  if (const program::MemoryBlock* block = model.program().block_at(entry)) out.block = QString::fromStdString(block->name);
  for (const std::string& tag : fn->tags) out.tags << QString::fromStdString(tag);
  // What the AI knows of it: its summary, its changes and proposals.
  if (const std::optional<FunctionAiFacts> ai = ai_facts(model, entry)) {
    out.summary = ai->summary;
    QStringList said;
    if (ai->unreviewed > 0) said << (QObject::tr("%n unreviewed AI change(s)", nullptr, static_cast<int>(ai->unreviewed)));
    if (ai->waiting > 0) said << QObject::tr("%1 waiting").arg(ai->waiting);
    out.ai = said.join(QStringLiteral(" · "));
  }
  return out;
}

std::optional<ProvenanceFacts> provenance_facts(const listing::ListingModel& model, program::Address at, std::string_view prefer) {
  const auto& all = model.provenance_records().all();
  const auto here = all.find(at);
  if (here == all.end()) return std::nullopt;
  const auto kind_of = [](std::string_view about) -> QString {
    if (about.starts_with("name:")) return QObject::tr("Name");
    if (about == "signature") return QObject::tr("Signature");
    if (about.starts_with("vartype:")) return QObject::tr("Variable type");
    if (about.starts_with("var:")) return QObject::tr("Variable");
    if (about == "comment:eol") return QObject::tr("EOL comment");
    if (about == "comment:pre") return QObject::tr("Pre-comment");
    if (about == "comment:post") return QObject::tr("Post comment");
    if (about == "comment:plate") return QObject::tr("Plate comment");
    if (about == "comment:repeatable") return QObject::tr("Repeatable comment");
    if (about == "data") return QObject::tr("Data type");
    return QString::fromUtf8(about.data(), static_cast<qsizetype>(about.size()));
  };
  for (const bool any : {false, true}) {
    for (const auto& [about, record] : here->second) {
      if (!record.ai || (!any && !prefer.empty() && !about.starts_with(prefer))) continue;
      const std::optional<program::Provenance> state = listing::recorded_provenance(model, at, about);
      if (!state || (*state != program::Provenance::AiUnreviewed && *state != program::Provenance::AiReviewed)) continue;
      ProvenanceFacts f;
      f.at = at;
      f.about = QString::fromStdString(about);
      f.state = *state;
      f.kind = kind_of(about);
      f.was = QString::fromStdString(record.previous);
      if (const auto now = listing::provenance_content(model, at, about)) f.now = QString::fromStdString(*now);
      f.reason = QString::fromStdString(record.reason);
      QStringList who;
      for (const std::string& part : {record.model, record.profile, record.client}) {
        if (!part.empty()) who << QString::fromStdString(part);
      }
      f.who = who.join(QStringLiteral(" · "));
      if (const QDateTime when = QDateTime::fromString(QString::fromStdString(record.time), Qt::ISODateWithMs); when.isValid()) {
        f.when = date_text(when);
      }
      f.confidence = record.confidence;
      f.run = QString::fromStdString(record.run);
      return f;
    }
    if (prefer.empty()) break;
  }
  return std::nullopt;
}

// --- The parts of a card ---------------------------------------------------------------------

CardText card_words(const QString& text, std::string_view token) { return {text, token.empty() ? QColor() : theme_color(token)}; }
CardText card_code(const QString& text, std::string_view token) { return {text, token.empty() ? QColor() : theme_color(token), true}; }

namespace {

QString qs(const std::string& t) { return QString::fromStdString(t); }
QString byte_count(std::int64_t n) { return count_text(n, "byte(s)"); }

}  // namespace

CardRow copy_row(QString label, CardLine value, const QString& text) {
  CardRow out{std::move(label), std::move(value)};
  out.id = QStringLiteral("copy:") + text;
  return out;
}

CardPart function_part(const FunctionFacts& f) {
  CardPart out;
  out.icon = "square-function";
  out.icon_token = "ui.accent";
  for (const FunctionStrip::Piece& piece : f.signature) out.head.push_back({piece.text, piece.color, true});
  // The AI's summary of it, as kept; then its comment.
  if (!f.summary.isEmpty()) out.body.push_back({{card_words(f.summary)}, 2});
  if (!f.comment.isEmpty()) out.body.push_back({{card_words(f.comment + QStringLiteral(" — ") + f.comment_kind, "ui.secondary_text")}, 2});
  CardLine at{card_code(f.address)};
  if (!f.block.isEmpty()) at.insert(at.end(), {card_words(QObject::tr(" in ")), card_code(f.block)});
  at.push_back(card_words(QStringLiteral(", ") + byte_count(static_cast<std::int64_t>(f.bytes))));
  out.rows.push_back(copy_row(QObject::tr("At"), std::move(at), f.address));
  const QString callers = count_text(static_cast<std::int64_t>(f.callers), "caller(s)"), callees = count_text(static_cast<std::int64_t>(f.callees), "callee(s)");
  out.rows.push_back({QObject::tr("Calls"), {card_words(callers + QStringLiteral(", ") + callees)}});
  if (!f.ai.isEmpty()) out.rows.push_back({QObject::tr("AI"), {card_words(f.ai, "ui.ai")}});
  if (!f.tags.isEmpty()) {
    CardRow tags{QObject::tr("Tags"), {}};
    tags.chips = f.tags;
    out.rows.push_back(std::move(tags));
  }
  return out;
}

namespace {

CardLine type_line(const program::TypeLine& spans, std::string_view name_token) {
  using Kind = program::TypeSpan::Kind;
  CardLine out;
  for (const program::TypeSpan& s : spans) {
    const std::string_view token = s.kind == Kind::Type      ? "decompiler.type"
                                   : s.kind == Kind::Keyword ? "decompiler.keyword"
                                   : s.kind == Kind::Name    ? name_token
                                   : s.kind == Kind::Number  ? "decompiler.constant"
                                   : s.kind == Kind::Comment ? "decompiler.comment"
                                                             : "decompiler.text";
    out.push_back(card_code(QString::fromStdString(s.text), token));
  }
  return out;
}

}  // namespace

CardLine declared(const program::DataTypeManager& types, std::int64_t id, const QString& name, std::string_view name_token) {
  return type_line(program::declaration(types, id, name.toStdString()), name_token);
}

CardPart type_part(const program::DataTypeManager& types, std::int64_t id) {
  CardPart out;
  out.icon = "braces";
  const program::DataTypeRecord* t = types.find(id);
  out.head = t != nullptr && (t->kind == program::TypeKind::Composite || t->kind == program::TypeKind::Enum || t->kind == program::TypeKind::Typedef)
                 ? CardLine{card_code(QString::fromStdString(types.display_name(id)), "decompiler.type")}
                 : declared(types, id);
  if (t == nullptr) return out;
  // It as C, where that says more than its name does.
  if (t->kind == program::TypeKind::Composite || t->kind == program::TypeKind::Enum || t->kind == program::TypeKind::Typedef) {
    std::vector<program::TypeLine> lines = program::type_as_c(types, id);
    // Its size has a row.
    if (!lines.empty() && !lines.back().empty() && lines.back().back().kind == program::TypeSpan::Kind::Comment) lines.back().pop_back();
    const int most = static_cast<int>(lines.size()) > kTypeLines ? kTypeLines - 1 : kTypeLines;
    for (int i = 0; i < static_cast<int>(lines.size()) && i < most; ++i) out.body.push_back({type_line(lines[static_cast<std::size_t>(i)], "decompiler.variable")});
    if (static_cast<int>(lines.size()) > most) out.body.push_back({{card_words(QObject::tr("… and %1 more").arg(static_cast<int>(lines.size()) - most), "ui.secondary_text")}});
  }
  const int length = types.length(id);
  QString size = length >= 0 ? byte_count(length) : QObject::tr("not fixed");
  if (t->kind == program::TypeKind::Array && t->count > 0 && length > 0) size += QObject::tr(", %1 of %2").arg(t->count).arg(length / t->count);
  out.rows.push_back({QObject::tr("Size"), {card_words(size)}});
  // Where it's kept: its path without its own name.
  const QString path = QString::fromStdString(types.path(id)), own = QString::fromStdString(types.display_name(id));
  QString from = path.endsWith(own) ? path.chopped(own.size()) : path.section(QLatin1Char('/'), 0, -2);
  while (from.size() > 1 && from.endsWith(QLatin1Char('/'))) from.chop(1);
  out.rows.push_back(copy_row(QObject::tr("From"), {card_code(from.isEmpty() ? QStringLiteral("/") : from)}, path));
  return out;
}

CardPart field_part(const program::DataTypeManager& types, const program::DataTypeRecord& holder, const program::TypeComponent& field) {
  CardPart out;
  out.icon = "braces";
  out.head = declared(types, field.type, qs(field.name.value_or(std::string())));
  const QString offset = QStringLiteral("0x") + QString::number(field.offset, 16);
  out.rows.push_back({QObject::tr("In"), {card_code(qs(types.display_name(holder.id)), "decompiler.type"), card_code(QStringLiteral(" + ") + offset)}});
  if (const int length = types.length(field.type); length >= 0) out.rows.push_back({QObject::tr("Size"), {card_words(byte_count(length))}});
  return out;
}

CardPart address_part(const listing::ListingModel& model, program::Address a, const QStringList& layers) {
  CardPart out;
  out.icon = "map-pin";
  const QString address = qs(program::ghidra_address_string(a));
  out.head = {card_code(address)};
  out.id = QStringLiteral("copy:") + address;
  const std::vector<listing::ListingModel::AddressFact> facts = model.describe_address(a);
  const auto each = [&facts](std::string_view kind, const auto& say) {
    for (const listing::ListingModel::AddressFact& f : facts) {
      if (f.kind == kind) say(qs(f.label), qs(f.value));
    }
  };
  const auto plain_row = [&out](const QString& label) {
    return [&out, label](const QString&, const QString& value) { out.rows.push_back(copy_row(label, {card_code(value)}, value)); };
  };
  each("function", plain_row(QObject::tr("In")));
  each("data", plain_row(QObject::tr("Data")));
  each("block", plain_row(QObject::tr("Block")));
  each("imagebase", [&out](const QString&, const QString& value) { out.rows.push_back(copy_row(QObject::tr("Image base"), {card_code(QStringLiteral("+ ") + value)}, value)); });
  each("file", [&out](const QString& file, const QString& value) { out.rows.push_back(copy_row(QObject::tr("File"), {card_code(file + QStringLiteral(" + ") + value)}, value)); });
  // Its source lines, those of one file on one row.
  QString path;
  each("source", [&](const QString&, const QString& value) {
    const qsizetype colon = value.lastIndexOf(QLatin1Char(':'));
    const QString file = value.left(colon), line = value.mid(colon + 1);
    if (!path.isNull() && file == path) {
      QString& more = out.rows.back().aside;
      if (more.count(QLatin1Char(',')) < 2) more += more.isEmpty() ? QObject::tr("and %1").arg(line) : QStringLiteral(", ") + line;
      return;
    }
    path = file;
    out.rows.push_back(copy_row(QObject::tr("Source"), {card_code(file.section(QLatin1Char('/'), -1) + QLatin1Char(':') + line)}, value));
    out.rows.back().tip = value;
  });
  if (!layers.isEmpty()) out.rows.push_back({QObject::tr("Layers"), {card_words(layers.join(QStringLiteral(", ")))}});
  return out;
}

CardPart place_part(const listing::ListingModel& model, program::Address a) {
  CardPart out;
  out.icon = "map-pin";
  const QString address = qs(program::ghidra_address_string(a));
  QString name;
  for (const listing::ListingModel::StoredSymbol& s : model.symbols_at(a)) {
    if (s.primary) name = qs(s.shown);
  }
  if (name.isEmpty()) name = qs(model.data_path_at(a).value_or(std::string()));
  out.head = {card_code(name.isEmpty() ? address : name)};
  if (!name.isEmpty() && name != address) out.aside = address;
  if (const program::MemoryBlock* block = model.program().block_at(a)) out.aside += (out.aside.isEmpty() ? QObject::tr("in %1") : QObject::tr(" in %1")).arg(qs(block->name));
  return out;
}

CardPart source_part(const QString& line) {
  CardPart out;
  out.icon = "file-text";
  out.head = {card_code(line.section(QLatin1Char('/'), -1))};
  out.rows.push_back(copy_row(QObject::tr("Path"), {card_code(line.left(line.lastIndexOf(QLatin1Char(':'))))}, line));
  return out;
}

CardPart change_part(const ProvenanceFacts& f, std::vector<CardAction> actions) {
  CardPart out;
  out.icon = "sparkles";
  out.icon_token = "ui.ai";
  out.head = {card_words(f.state == program::Provenance::AiReviewed ? QObject::tr("AI · reviewed") : QObject::tr("AI · unreviewed"), "ui.ai"),
              card_words(QStringLiteral(" · ") + f.kind, "ui.secondary_text")};
  if (f.confidence >= 0) out.aside = QStringLiteral("%1%").arg(f.confidence);
  const auto cut = [](const QString& t) { return t.size() > kChangeLetters ? t.left(kChangeLetters - 1) + QChar(0x2026) : t; };
  CardLine change;
  if (!f.was.isEmpty()) change = {{cut(f.was.simplified()), quiet(), true, true}, card_code(QStringLiteral(" → "), "ui.secondary_text")};
  change.push_back(card_code(cut(f.now.simplified())));
  out.body.push_back({std::move(change), 2});  // the names cut in the middle, not the line at its end
  if (!f.reason.isEmpty()) out.body.push_back({{card_words(f.reason)}, 3});
  QStringList who;
  if (!f.who.isEmpty()) who << f.who;
  if (!f.when.isEmpty()) who << f.when;
  if (!who.isEmpty()) out.body.push_back({{card_words(who.join(QStringLiteral(" · ")), "ui.secondary_text")}, 2});
  out.actions = std::move(actions);
  return out;
}

// --- HoverCard -------------------------------------------------------------------------------

namespace {

/// A line too long for `width` broken after its commas and brackets, on `most` lines at most.
std::vector<CardLine> broken(const CardLine& line, double width, int most, const std::function<double(const CardText&)>& measure) {
  std::vector<CardLine> out(1);
  double x = 0;
  CardLine chunk;
  double wide = 0;
  const auto take = [&] {
    if (x > 0 && x + wide > width && static_cast<int>(out.size()) < most) {
      out.emplace_back();
      x = 0;
    }
    for (CardText& t : chunk) out.back().push_back(std::move(t));
    x += wide;
    chunk.clear();
    wide = 0;
  };
  for (const CardText& t : line) {
    chunk.push_back(t);
    wide += measure(t);
    if (t.text.endsWith(QStringLiteral(", ")) || t.text.endsWith(QLatin1Char('('))) take();
  }
  take();
  return out;
}

QString plain(const CardLine& line) {
  QString out;
  for (const CardText& t : line) out += t.text;
  return out;
}

QFont caps_face(const QFont& words) {
  QFont f = role_font(TextRole::Small, words);
  f.setCapitalization(QFont::MixedCase);
  return f;
}

/// The view's own Enter is either of the two.
QKeySequence one_enter(const QKeySequence& keys) {
  if (keys.count() != 1 || keys[0].key() != Qt::Key_Return) return keys;
  return {QKeyCombination(keys[0].keyboardModifiers(), Qt::Key_Enter)};
}

}  // namespace

HoverCard::HoverCard(QWidget* parent) : QWidget(parent) { setMouseTracking(true); }

void HoverCard::set(CardContent content, const QFont& code, bool keys) {
  content_ = std::move(content);
  code_ = code;
  words_ = font();
  keys_ = keys;
  lit_ = -1;
  inner_ = std::ceil(std::clamp(wanted_width(), kNarrowest, std::max(kWidest, static_cast<double>(content_.room.width() - 2 * space(Space::M)))));
  lay_out(nullptr);
  setAccessibleName(text());
  updateGeometry();
  update();
}

void HoverCard::set_row(const QString& label, CardRow row) {
  for (CardPart& part : content_.parts) {
    for (CardRow& r : part.rows) {
      if (r.label != label) continue;
      r = std::move(row);
      lay_out(nullptr);
      update();
      return;
    }
  }
}

QString HoverCard::row(const QString& label) const {
  for (const CardPart& part : content_.parts) {
    for (const CardRow& r : part.rows) {
      if (r.label == label) return plain(r.value);
    }
  }
  return {};
}

double HoverCard::line_width(const CardLine& line) const {
  double w = 0;
  for (const CardText& t : line) w += QFontMetricsF(face(t)).horizontalAdvance(t.text);
  return w;
}

double HoverCard::caps_width(const QKeySequence& keys) const { return !keys_ || keys.isEmpty() ? 0.0 : key_caps_size(KeyCaps::caps(keys), caps_face(words_)).width(); }

QString HoverCard::said(const CardAction& a) const {
  // After its keys a small word, as every key hint has it.
  return caps_width(a.keys) > 0 ? a.words.left(1).toLower() + a.words.mid(1) : a.words;
}

double HoverCard::action_width(const CardAction& a) const {
  const double caps = caps_width(a.keys);
  return 2 * space(Space::S) + QFontMetricsF(words_).horizontalAdvance(said(a)) + (caps > 0 ? caps + space(Space::S) : 0.0);
}

double HoverCard::label_width() const {
  double w = 0;
  for (const CardPart& part : content_.parts) {
    for (const CardRow& r : part.rows) w = std::max(w, QFontMetricsF(words_).horizontalAdvance(r.label));
  }
  return w + space(Space::L);
}

double HoverCard::row_height() const {
  const double caps = key_caps_size({QStringLiteral("X")}, caps_face(words_)).height();
  return std::ceil(std::max({QFontMetricsF(code_).lineSpacing(), QFontMetricsF(words_).lineSpacing(), caps}) + space(Space::XS));
}

double HoverCard::wanted_width() const {
  const QFontMetricsF words(words_);
  const double gap = space(Space::S), mark = icon_px(IconSize::Row);
  const double labels = label_width();
  const auto actions = [&](const std::vector<CardAction>& all) {
    double w = 0;
    for (const CardAction& a : all) w += action_width(a) + space(Space::XS);
    return w - (all.empty() ? 0.0 : 2 * gap);  // their words in line with the rest
  };
  double w = content_.picture.isNull() ? content_.room.width() - 2.0 * space(Space::M) : content_.picture.deviceIndependentSize().width();
  for (const CardPart& part : content_.parts) {
    w = std::max(w, (part.icon.empty() ? 0.0 : mark + gap) + line_width(part.head) + (part.aside.isEmpty() ? 0.0 : words.horizontalAdvance(part.aside) + 2 * gap));
    for (const CardPart::Body& b : part.body) w = std::max(w, b.most > 1 ? std::min(line_width(b.line), kWordsWide) : line_width(b.line));
    for (const CardRow& r : part.rows) {
      double value = line_width(r.value);
      for (const QString& tag : r.chips) value += chip_size(tag, words_).width() + gap;
      if (!r.aside.isEmpty()) value += words.horizontalAdvance(r.aside) + 2 * gap;
      if (const double caps = caps_width(r.keys); caps > 0) value += caps + 2 * gap;
      if (r.id.startsWith(QLatin1String("copy:"))) value += mark + gap;
      w = std::max(w, labels + value);
    }
    w = std::max(w, actions(part.actions));
  }
  const double foot = actions(content_.foot) + (content_.hint.isEmpty() ? 0.0 : words.horizontalAdvance(content_.hint)) + space(Space::XL) + mark;
  return std::max(w, foot);
}

CardLine HoverCard::fitted(CardLine line, double width) const {
  const auto wide = [this](const CardText& t) { return t.code ? QFontMetricsF(face(t)).horizontalAdvance(t.text) : 0.0; };
  for (double over = line_width(line) - width; over > 0.5; over = line_width(line) - width) {
    const auto longest = std::ranges::max_element(line, {}, wide);
    const double now = wide(*longest), to = std::max(now - over, kShortestName);
    if (now <= to + 1) break;  // nothing left to cut but the line's end
    longest->text = QFontMetricsF(face(*longest)).elidedText(longest->text, Qt::ElideMiddle, to);
  }
  return line;
}

double HoverCard::draw_line(QPainter& p, const CardLine& line, double x, double baseline, double limit) const {
  const QColor text = theme_color("ui.text");
  for (const CardText& t : line) {
    QFont f = face(t);
    f.setStrikeOut(t.struck);
    const QFontMetricsF m(f);
    const double w = m.horizontalAdvance(t.text), left = std::max(0.0, limit - x);
    p.setFont(f);
    p.setPen(t.color.isValid() ? t.color : text);
    if (w <= left + 0.5) {
      p.drawText(QPointF(x, baseline), t.text);
      x += w;
      continue;
    }
    const QString cut = m.elidedText(t.text, Qt::ElideRight, left);
    p.drawText(QPointF(x, baseline), cut);
    return x + m.horizontalAdvance(cut);
  }
  return x;
}

void HoverCard::draw_caps(QPainter& p, const QKeySequence& keys, double x, double middle) const {
  if (caps_width(keys) <= 0) return;
  const QStringList caps = KeyCaps::caps(keys);
  const QFont f = caps_face(words_);
  const double h = key_caps_size(caps, f).height();
  paint_key_caps(p, QPointF(std::round(x), std::round(middle - h / 2)), h, caps, f, theme_color("ui.raised"), theme_color("ui.control_border"), theme_color("ui.status_text"));
}

void HoverCard::lay_out(QPainter* p) {
  const QFontMetricsF code(code_), words(words_);
  const double pad = space(Space::M), gap = space(Space::S), tight = space(Space::XS);
  const double left = pad, right = pad + inner_, full = inner_ + 2 * pad;
  const double line_h = std::ceil(std::max(code.lineSpacing(), words.lineSpacing()));
  const double row_h = row_height(), labels = label_width();
  const int mark = icon_px(IconSize::Row);
  const auto on = [](double top, double height, const QFontMetricsF& m) { return std::round(top + (height - m.height()) / 2 + m.ascent()); };
  const auto drawn = [&](std::string_view name, const std::string& token, double x, double middle) {
    p->drawPixmap(QPointF(std::round(x), std::round(middle - mark / 2.0)), icon(name, token).pixmap(QSize(mark, mark), devicePixelRatioF()));
  };
  const auto rule = [&](double y) {
    if (p != nullptr) p->fillRect(QRectF(0, y, full, metrics::hairline), theme_color("ui.raised_border"));
  };
  // A part to click (or, without an id, only to say more): its lit back while the pointer is on it.
  std::size_t next = 0;
  if (p == nullptr) hits_.clear();
  const auto hit = [&](const QRectF& box, const QString& id, const QString& tip) {
    if (p == nullptr) {
      hits_.push_back({box, id, tip});
      return false;
    }
    if (static_cast<int>(next++) != lit_ || id.isEmpty()) return false;
    p->setPen(Qt::NoPen);
    p->setBrush(look("hover"));
    const double r = current_radii().small;
    p->drawRoundedRect(box, r, r);
    return true;
  };
  const auto action = [&](const CardAction& a, double x, double top, double height, const QColor& color) {
    const QRectF box(x, top, action_width(a), height);
    hit(box, a.id, a.tip);
    if (p == nullptr) return box.right();
    const double caps = caps_width(a.keys);
    draw_caps(*p, a.keys, box.left() + gap, box.center().y());
    p->setFont(words_);
    p->setPen(a.ai ? theme_color("ui.ai") : color);
    p->drawText(QPointF(box.left() + gap + (caps > 0 ? caps + gap : 0.0), on(top, height, words)), said(a));
    return box.right();
  };

  double y = pad;
  for (std::size_t i = 0; i < content_.parts.size(); ++i) {
    const CardPart& part = content_.parts[i];
    if (i > 0) {
      y += gap;
      rule(y);
      y += metrics::hairline + gap;
    }
    // What it is, after its mark.
    const double x = left + (part.icon.empty() ? 0.0 : mark + gap);
    const double aside = part.aside.isEmpty() ? 0.0 : words.horizontalAdvance(part.aside);
    const double limit = right - (aside > 0 ? aside + 2 * gap : 0.0);
    const std::vector<CardLine> head = broken(part.head, limit - x, kHeadLines, [this](const CardText& t) { return line_width({t}); });
    if (!part.id.isEmpty()) hit(QRectF(x - tight, y - tight / 2, std::min(line_width(part.head), limit - x) + 2 * tight, line_h + tight), part.id, part.tip);
    if (p != nullptr) {
      if (!part.icon.empty()) drawn(part.icon, part.icon_token, left, y + line_h / 2);
      if (aside > 0) {
        p->setFont(words_);
        p->setPen(quiet());
        p->drawText(QPointF(right - aside, on(y, line_h, words)), part.aside);
      }
    }
    for (const CardLine& line : head) {
      if (p != nullptr) draw_line(*p, fitted(line, limit - x), x, on(y, line_h, line.empty() || line.front().code ? code : words), limit);
      y += line_h;
    }
    // Its words and code.
    if (!part.body.empty()) y += tight;
    for (const CardPart::Body& b : part.body) {
      if (b.most <= 1 || b.line.size() != 1) {
        if (p != nullptr && !b.line.empty()) draw_line(*p, b.line.size() > 1 && b.most > 1 ? fitted(b.line, inner_) : b.line, left, on(y, line_h, b.line.front().code ? code : words), right);
        y += line_h;
        continue;
      }
      const CardText& t = b.line.front();
      const QFontMetricsF m(face(t));
      for (const QString& line : wrapped_lines(t.text, face(t), inner_, b.most)) {
        if (p != nullptr) draw_line(*p, {{line, t.color, t.code}}, left, std::round(y + m.ascent()), right);
        y += std::ceil(m.lineSpacing());
      }
    }
    // Its facts.
    if (!part.rows.empty()) y += tight;
    for (const CardRow& r : part.rows) {
      const double at = left + labels;
      const double caps = caps_width(r.keys);
      const bool copies = r.id.startsWith(QLatin1String("copy:"));
      double end = right;
      if (caps > 0) end -= caps + gap;
      if (!r.aside.isEmpty()) end -= words.horizontalAdvance(r.aside) + gap;
      const bool cut = r.chips.isEmpty() && line_width(r.value) > end - (copies ? mark + gap : 0.0) - at + 0.5;
      bool lit = false;
      if (!r.id.isEmpty() || cut) lit = hit(QRectF(at - gap, y, right - at + 2 * gap, row_h), r.id, cut ? plain(r.value) : r.tip);
      if (p != nullptr) {
        p->setFont(words_);
        p->setPen(quiet());
        p->drawText(QPointF(left, on(y, row_h, words)), r.label);
        if (!r.aside.isEmpty() && !lit) p->drawText(QPointF(end + gap, on(y, row_h, words)), r.aside);
        draw_caps(*p, r.keys, right - caps, y + row_h / 2);
        if (lit && copies) drawn("copy", "ui.bright_text", right - mark, y + row_h / 2);
        // Each run on its own font's line.
        const double edge = copies && (lit || cut) ? end - mark - gap : end;
        draw_line(*p, fitted(r.value, edge - at), at, on(y, row_h, r.value.empty() || r.value.front().code ? code : words), edge);
        double chip_x = at;
        for (qsizetype c = 0; c < r.chips.size(); ++c) {
          const QSize s = chip_size(r.chips[c], words_);
          if (chip_x > at && chip_x + s.width() > right) {
            p->setPen(quiet());
            p->drawText(QPointF(chip_x, on(y, row_h, words)), QStringLiteral("+%1").arg(r.chips.size() - c));
            break;
          }
          paint_chip(*p, QRectF(chip_x, std::round(y + (row_h - s.height()) / 2), s.width(), s.height()), r.chips[c], Tone::Neutral, words_, theme_color("ui.panel"));
          chip_x += s.width() + gap;
        }
      }
      y += row_h;
    }
    // What can be done about it.
    if (!part.actions.empty()) y += tight;
    double button = left - gap;
    for (const CardAction& a : part.actions) button = action(a, button, y, row_h, theme_color("ui.text")) + tight;
    if (!part.actions.empty()) y += row_h;
  }
  if (!content_.picture.isNull()) {
    const QSizeF size = content_.picture.deviceIndependentSize();
    y += gap;
    if (p != nullptr) p->drawPixmap(QPointF(left, y), content_.picture);
    y += std::ceil(size.height());
  }
  if (!content_.room.isEmpty()) {
    y += gap;
    rule(y);
    y += metrics::hairline;
    room_ = QRect(0, static_cast<int>(y), static_cast<int>(full), content_.room.height());
    y += content_.room.height();
  } else {
    y += gap;
    room_ = {};
  }
  // The foot: what it does, and the pin.
  rule(y);
  y += metrics::hairline;
  const double foot_h = row_h + 2 * gap;
  double x = left - gap;
  for (const CardAction& a : content_.foot) x = action(a, x, y + gap, row_h, quiet()) + tight;
  if (p != nullptr && !content_.hint.isEmpty()) {
    p->setFont(words_);
    p->setPen(quiet());
    p->drawText(QPointF(x + gap, on(y, foot_h, words)), content_.hint);
  }
  const QRectF pin(right - mark - gap, y + gap, mark + 2 * gap, row_h);
  hit(pin, QStringLiteral("pin"), tr("Keep it open, as Ctrl does"));
  const auto* window = qobject_cast<const FloatingCard*>(parentWidget());
  if (p != nullptr) drawn("pin", window != nullptr && window->pinned() ? "ui.accent" : "ui.icon", right - mark, pin.center().y());
  y += foot_h;
  if (p == nullptr) size_ = QSize(static_cast<int>(std::ceil(full)), static_cast<int>(std::ceil(y)));
}

void HoverCard::paintEvent(QPaintEvent*) {
  QPainter p(this);
  p.setRenderHints(QPainter::Antialiasing | QPainter::TextAntialiasing);
  lay_out(&p);
}

QRectF HoverCard::hit_rect(const QString& id) const {
  for (const Hit& h : hits_) {
    if (h.id == id) return h.rect;
  }
  return {};
}

QStringList HoverCard::hit_ids() const {
  QStringList out;
  for (const Hit& h : hits_) {
    if (!h.id.isEmpty()) out << h.id;
  }
  return out;
}

QString HoverCard::action_of(const QKeySequence& keys) const {
  if (!keys_ || keys.isEmpty()) return {};
  const QKeySequence wanted = one_enter(keys);
  for (const CardAction& a : content_.foot) {
    if (one_enter(a.keys) == wanted) return a.id;
  }
  for (const CardPart& part : content_.parts) {
    for (const CardAction& a : part.actions) {
      if (one_enter(a.keys) == wanted) return a.id;
    }
    for (const CardRow& r : part.rows) {
      if (one_enter(r.keys) == wanted) return r.id;
    }
  }
  return {};
}

QString HoverCard::text() const {
  QStringList lines;
  const auto did = [this](const std::vector<CardAction>& actions) {
    QStringList out;
    for (const CardAction& a : actions) {
      out << (keys_ && !a.keys.isEmpty() ? QStringLiteral("%1 [%2]").arg(said(a), KeyCaps::caps(a.keys).join(QLatin1Char('+'))) : a.words);
    }
    return out;
  };
  for (const CardPart& part : content_.parts) {
    lines << plain(part.head) + (part.aside.isEmpty() ? QString() : QStringLiteral(" · ") + part.aside);
    for (const CardPart::Body& b : part.body) lines << plain(b.line);
    for (const CardRow& r : part.rows) {
      lines << QStringLiteral("%1: %2").arg(r.label, r.chips.isEmpty() ? plain(r.value) : r.chips.join(QStringLiteral(", "))) + (r.aside.isEmpty() ? QString() : QLatin1Char(' ') + r.aside);
    }
    if (!part.actions.empty()) lines << did(part.actions).join(QStringLiteral(" · "));
  }
  QStringList foot = did(content_.foot);
  if (!content_.hint.isEmpty()) foot << content_.hint;
  if (!foot.isEmpty()) lines << foot.join(QStringLiteral(" · "));
  return lines.join(QLatin1Char('\n'));
}

int HoverCard::hit_at(QPointF at) const {
  for (std::size_t i = 0; i < hits_.size(); ++i) {
    if (hits_[i].rect.contains(at)) return static_cast<int>(i);
  }
  return -1;
}

void HoverCard::mouseMoveEvent(QMouseEvent* event) {
  const int i = hit_at(event->position());
  if (i != lit_) {
    lit_ = i;
    update();
  }
  setCursor(i >= 0 && !hits_[static_cast<std::size_t>(i)].id.isEmpty() ? Qt::PointingHandCursor : Qt::ArrowCursor);
  QWidget::mouseMoveEvent(event);
}

void HoverCard::mousePressEvent(QMouseEvent* event) {
  const int i = hit_at(event->position());
  if (event->button() == Qt::LeftButton && i >= 0 && !hits_[static_cast<std::size_t>(i)].id.isEmpty()) {
    const QString id = hits_[static_cast<std::size_t>(i)].id;  // the card may be laid out again by what follows
    Q_EMIT clicked(id);
  }
}

void HoverCard::leaveEvent(QEvent* event) {
  if (lit_ >= 0) {
    lit_ = -1;
    update();
  }
  QWidget::leaveEvent(event);
}

bool HoverCard::event(QEvent* event) {
  if (event->type() == QEvent::ToolTip) {
    const int i = hit_at(static_cast<QHelpEvent*>(event)->pos());
    Tips::show(this, i >= 0 ? hits_[static_cast<std::size_t>(i)].tip : QString(), i >= 0 ? hits_[static_cast<std::size_t>(i)].rect.toAlignedRect() : QRect());
    return true;
  }
  return QWidget::event(event);
}

}  // namespace geryon::ui
