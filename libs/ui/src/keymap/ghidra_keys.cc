#include "ghidra_keys.hh"

#include <QKeySequence>
#include <QRegularExpression>
#include <QXmlStreamReader>

#include <algorithm>
#include <array>
#include <set>
#include <string_view>
#include <utility>

namespace geryon::ui {

namespace {

struct Action {
  std::string_view name;
  std::string_view owners;   ///< "A|B"
  std::string_view command;  ///< empty: none
  std::string_view keys;     ///< Ghidra's defaults as its sources spell them, "|" between
};

constexpr Action kActions[] = {
#include "ghidra_actions.inc"
};
static_assert(std::ranges::is_sorted(kActions, {}, &Action::name), "find_action looks names up by halves");

QString q(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }

/// Java's key names (KeyEvent's VK_ names without it) that aren't one letter, digit or F-key.
constexpr std::array<std::pair<std::string_view, Qt::Key>, 36> kNames{{
    {"ENTER", Qt::Key_Return},      {"BACK_SPACE", Qt::Key_Backspace}, {"TAB", Qt::Key_Tab},
    {"ESCAPE", Qt::Key_Escape},     {"SPACE", Qt::Key_Space},          {"PAGE_UP", Qt::Key_PageUp},
    {"PAGE_DOWN", Qt::Key_PageDown}, {"END", Qt::Key_End},             {"HOME", Qt::Key_Home},
    {"LEFT", Qt::Key_Left},         {"UP", Qt::Key_Up},                {"RIGHT", Qt::Key_Right},
    {"DOWN", Qt::Key_Down},         {"COMMA", Qt::Key_Comma},          {"MINUS", Qt::Key_Minus},
    {"PERIOD", Qt::Key_Period},     {"SLASH", Qt::Key_Slash},          {"SEMICOLON", Qt::Key_Semicolon},
    {"EQUALS", Qt::Key_Equal},      {"OPEN_BRACKET", Qt::Key_BracketLeft}, {"BACK_SLASH", Qt::Key_Backslash},
    {"CLOSE_BRACKET", Qt::Key_BracketRight}, {"MULTIPLY", Qt::Key_Asterisk}, {"ADD", Qt::Key_Plus},
    {"SUBTRACT", Qt::Key_Minus},    {"DECIMAL", Qt::Key_Period},       {"DIVIDE", Qt::Key_Slash},
    {"DELETE", Qt::Key_Delete},     {"INSERT", Qt::Key_Insert},        {"BACK_QUOTE", Qt::Key_QuoteLeft},
    {"QUOTE", Qt::Key_Apostrophe},  {"PLUS", Qt::Key_Plus},            {"CONTEXT_MENU", Qt::Key_Menu},
    {"PRINTSCREEN", Qt::Key_Print}, {"PAUSE", Qt::Key_Pause},          {"NUMBER_SIGN", Qt::Key_NumberSign},
}};

Qt::Key key_named(const QString& word) {
  const QString up = word.toUpper();
  if (up.size() == 1) {
    const QChar c = up.front();
    if (c >= QLatin1Char('A') && c <= QLatin1Char('Z')) return static_cast<Qt::Key>(Qt::Key_A + (c.unicode() - 'A'));
    if (c >= QLatin1Char('0') && c <= QLatin1Char('9')) return static_cast<Qt::Key>(Qt::Key_0 + (c.unicode() - '0'));
  }
  if (up.size() > 1 && up.front() == QLatin1Char('F')) {
    bool ok = false;
    const int n = up.mid(1).toInt(&ok);
    if (ok && n >= 1 && n <= 24) return static_cast<Qt::Key>(Qt::Key_F1 + (n - 1));
  }
  if (up.startsWith(QLatin1String("NUMPAD")) && up.size() == 7 && up.back().isDigit()) return static_cast<Qt::Key>(Qt::Key_0 + up.back().digitValue());
  const std::string name = up.toStdString();
  for (const auto& [java, key] : kNames) {
    if (java == name) return key;
  }
  return Qt::Key_unknown;
}

/// KeyEvent's key codes, for files from before Ghidra kept keys as text.
Qt::Key key_coded(int code) {
  if ((code >= 'A' && code <= 'Z') || (code >= '0' && code <= '9')) return key_named(QString(QChar(code)));
  if (code >= 112 && code <= 123) return static_cast<Qt::Key>(Qt::Key_F1 + (code - 112));
  if (code >= 96 && code <= 105) return static_cast<Qt::Key>(Qt::Key_0 + (code - 96));
  static constexpr std::array<std::pair<int, std::string_view>, 31> kCodes{{
      {10, "ENTER"}, {8, "BACK_SPACE"}, {9, "TAB"}, {27, "ESCAPE"}, {32, "SPACE"}, {33, "PAGE_UP"}, {34, "PAGE_DOWN"},
      {35, "END"}, {36, "HOME"}, {37, "LEFT"}, {38, "UP"}, {39, "RIGHT"}, {40, "DOWN"}, {44, "COMMA"}, {45, "MINUS"},
      {46, "PERIOD"}, {47, "SLASH"}, {59, "SEMICOLON"}, {61, "EQUALS"}, {91, "OPEN_BRACKET"}, {92, "BACK_SLASH"},
      {93, "CLOSE_BRACKET"}, {106, "MULTIPLY"}, {107, "ADD"}, {109, "SUBTRACT"}, {110, "DECIMAL"}, {111, "DIVIDE"},
      {127, "DELETE"}, {155, "INSERT"}, {192, "BACK_QUOTE"}, {222, "QUOTE"},
  }};
  for (const auto& [c, name] : kCodes) {
    if (c == code) return key_named(q(name));
  }
  return Qt::Key_unknown;
}

QString portable(Qt::KeyboardModifiers mods, Qt::Key key) {
  if (key == Qt::Key_unknown) return {};
  return QKeySequence(QKeyCombination(mods, key)).toString(QKeySequence::PortableText);
}

QStringList java_keys(std::string_view joined) {
  QStringList out;
  for (const QString& part : q(joined).split(QLatin1Char('|'), Qt::SkipEmptyParts)) {
    if (QString k = java_key(part); !k.isEmpty() && !out.contains(k)) out << k;
  }
  return out;
}

/// The action a file's "Name (Owner)" is: the one its owner has, else the first that has a
/// command (a shared key binding's owner is "Shared").
const Action* find_action(const QString& full) {
  QString name = full;
  QString owner;
  if (const auto open = full.lastIndexOf(QLatin1String(" (")); open > 0 && full.endsWith(QLatin1Char(')'))) {
    name = full.left(open);
    owner = full.mid(open + 2, full.size() - open - 3);
  }
  const std::string wanted = name.toStdString();
  const auto [from, to] = std::ranges::equal_range(kActions, std::string_view(wanted), {}, &Action::name);
  const Action* first = nullptr;
  const Action* commanded = nullptr;
  for (const Action* a = from; a != to; ++a) {
    if (q(a->owners).split(QLatin1Char('|')).contains(owner)) return a;
    if (first == nullptr) first = a;
    if (commanded == nullptr && !a->command.empty()) commanded = a;
  }
  return commanded != nullptr ? commanded : first;
}

}  // namespace

QString java_key(QStringView text) {
  Qt::KeyboardModifiers mods;
  QString key;
  for (const QString& word : text.toString().split(QRegularExpression(QStringLiteral("[\\s-]+")), Qt::SkipEmptyParts)) {
    const QString w = word.toLower();
    if (w == QLatin1String("shift")) {
      mods |= Qt::ShiftModifier;
    } else if (w == QLatin1String("ctrl") || w == QLatin1String("control")) {
      mods |= Qt::ControlModifier;
    } else if (w == QLatin1String("alt")) {
      mods |= Qt::AltModifier;
    } else if (w == QLatin1String("meta")) {
      mods |= Qt::MetaModifier;
    } else if (w == QLatin1String("pressed") || w == QLatin1String("released") || w == QLatin1String("typed")) {
      continue;
    } else if (!key.isEmpty()) {
      return {};  // two keys: not a stroke
    } else {
      key = word;
    }
  }
  return portable(mods, key_named(key));
}

Result<GhidraKeys> read_ghidra_keys(const QByteArray& xml) {
  GhidraKeys out;
  QXmlStreamReader r(xml);
  if (!r.readNextStartElement()) return fail(Errc::Parse, r.hasError() ? r.errorString().toStdString() : std::string("it's empty"));
  if (r.name() != QLatin1String("CATEGORY")) return fail(Errc::Parse, "it isn't a Ghidra key bindings file: its first element isn't CATEGORY");
  while (r.readNextStartElement()) {
    if (r.name() != QLatin1String("WRAPPED_OPTION")) {
      r.skipCurrentElement();
      continue;
    }
    const QString full = r.attributes().value(QLatin1String("NAME")).toString();
    const QString kind = r.attributes().value(QLatin1String("CLASS")).toString();
    QString stroke;
    int code = -1;
    int java_mods = 0;
    bool cleared = false;
    while (r.readNextStartElement()) {
      if (r.name() == QLatin1String("CLEARED_VALUE")) {
        cleared = true;
      } else if (r.name() == QLatin1String("STATE")) {
        const auto field = r.attributes().value(QLatin1String("NAME"));
        const auto value = r.attributes().value(QLatin1String("VALUE"));
        if (field == QLatin1String("KeyStroke")) stroke = value.toString();
        if (field == QLatin1String("KeyCode")) code = value.toInt();
        if (field == QLatin1String("Modifiers")) java_mods = value.toInt();
      }
      r.skipCurrentElement();
    }
    if (!kind.endsWith(QLatin1String("WrappedActionTrigger")) && !kind.endsWith(QLatin1String("WrappedKeyStroke"))) continue;
    QStringList keys;
    QString unbindable;
    if (!cleared && !stroke.trimmed().isEmpty()) {
      if (QString k = java_key(stroke); !k.isEmpty()) {
        keys << k;
      } else {
        unbindable = stroke;
      }
    } else if (!cleared && code >= 0) {
      Qt::KeyboardModifiers mods;
      if ((java_mods & (1 | 64)) != 0) mods |= Qt::ShiftModifier;
      if ((java_mods & (2 | 128)) != 0) mods |= Qt::ControlModifier;
      if ((java_mods & (4 | 256)) != 0) mods |= Qt::MetaModifier;
      if ((java_mods & (8 | 512)) != 0) mods |= Qt::AltModifier;
      if (QString k = portable(mods, key_coded(code)); !k.isEmpty()) keys << k;
      else unbindable = QString::number(code);
    }
    const Action* action = find_action(full);
    if (action == nullptr) {
      if (!keys.isEmpty() || !unbindable.isEmpty()) out.unknown << full;
      continue;
    }
    if (!unbindable.isEmpty()) {
      out.unknown << QStringLiteral("%1 (%2)").arg(full, unbindable);
      continue;
    }
    GhidraKeyChange change{full, q(action->command), java_keys(action->keys), keys};
    if (std::set<QString>(change.was.begin(), change.was.end()) == std::set<QString>(keys.begin(), keys.end())) {
      ++out.same;
      continue;
    }
    out.changes.push_back(std::move(change));
  }
  if (r.hasError()) return fail(Errc::Parse, QStringLiteral("line %1: %2").arg(r.lineNumber()).arg(r.errorString()).toStdString());
  return out;
}

}  // namespace geryon::ui
