#include "geryon/ui/signature.hh"

#include <QGuiApplication>
#include <QPalette>
#include <QRegularExpression>

#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/theme_manager.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QColor themed(std::string_view token) {
  const ThemeManager* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(token) : QGuiApplication::palette().color(QPalette::Text);
}

/// A scope with its templates' arguments left out, which can be longer than all the rest:
/// "std::vector<…>::".
QString short_scope(const QString& scope) {
  QString out;
  int depth = 0;
  for (qsizetype i = 0; i < scope.size(); ++i) {
    const QChar c = scope.at(i);
    // An argument list follows a name; "<lambda>" is one itself.
    if (c == QLatin1Char('<') && (depth > 0 || (!out.isEmpty() && out.back() != QLatin1Char(':')))) {
      if (depth++ == 0) out += QStringLiteral("<…>");
      continue;
    }
    if (depth == 0) {
      out += c;
    } else if (c == QLatin1Char('>')) {
      --depth;
    }
  }
  return depth == 0 ? out : scope;
}

}  // namespace

QString type_text(std::string_view type) {
  std::string out;
  out.reserve(type.size());
  for (std::size_t i = 0; i < type.size(); ++i) {
    if (type[i] == ' ' && !out.empty() && out.back() == '*' && i + 1 < type.size() && type[i + 1] == '*') continue;
    out += type[i];
  }
  return qs(out);
}

Signature signature_of(const listing::ListingModel& model, const program::Function& f) {
  const program::FunctionManager& functions = model.functions();
  const program::SymbolTable& symbols = model.symbols();
  const auto type = [&](const program::VarType& t) { return type_text(program::var_type_display(model.types(), t)); };
  Signature s;
  if (f.symbol != nullptr) {
    s.name = qs(symbols.shown_name(*f.symbol));
    // An external function's parent is its library.
    if (const program::Symbol* in = f.external ? nullptr : symbols.find(symbols.parent_namespace(*f.symbol))) s.scope = qs(symbols.shown_path(*in)) + QStringLiteral("::");
  }
  if (const std::string convention = functions.convention_name(f); convention != "default" && convention != "unknown" && convention != functions.default_convention_name()) {
    s.convention = qs(convention);
  }
  s.returns = type(functions.data_type(functions.return_value(f), true));
  for (const program::Variable& p : functions.parameters(f)) s.parameters.push_back({type(functions.data_type(p)), qs(p.name)});
  s.varargs = functions.resolved(f).varargs();
  s.takes_none = s.parameters.empty() && !s.varargs && functions.signature_source(f) != symbols.default_source;
  return s;
}

Signature signature_of(const decomp::DecodedFunction& c) {
  Signature s;
  // The name is the first token that names a function; "zoo", "::" before it are its scope. The
  // C says the convention only where it isn't the usual one.
  std::string scope, last;
  bool convention = false;
  const auto name = [&] {
    for (const decomp::CLine& line : c.lines) {
      for (const decomp::CToken& t : line.tokens) {
        if (t.kind == decomp::CToken::Kind::FunctionName) return qs(t.text);
        if (t.kind == decomp::CToken::Kind::Comment || t.text.find_first_not_of(' ') == std::string::npos) continue;
        if (t.text == "::") {
          scope += last + "::";
        } else if (last != "::") {
          scope.clear();
        }
        convention = convention || t.text == c.locals.convention;
        last = t.text;
      }
    }
    return QString();
  }();
  if (name.isEmpty()) return s;
  s.name = name;
  s.scope = qs(scope);
  if (convention) s.convention = qs(c.locals.convention);
  s.returns = type_text(decomp::high_type_name(c.locals.return_type));
  for (const int i : c.locals.params) {
    const decomp::HighSymbol& p = c.locals.symbols[static_cast<std::size_t>(i)];
    s.parameters.push_back({type_text(decomp::high_type_name(p.type)), qs(p.name)});
  }
  s.varargs = c.locals.varargs;
  s.takes_none = s.parameters.empty() && !s.varargs;
  return s;
}

std::vector<FunctionStrip::Piece> signature_pieces(const Signature& s, SignatureForm form) {
  const bool header = form == SignatureForm::NameFirst;
  const QColor dim = themed("ui.secondary_text"), type = themed("code.type"), parameter = header ? dim : themed("code.parameter");
  std::vector<FunctionStrip::Piece> out;
  const auto name = [&] {
    if (!s.scope.isEmpty()) out.push_back({short_scope(s.scope), dim});
    out.push_back({s.name, themed("code.function")});
  };
  const auto returns = [&] {
    out.push_back({s.returns, type});
    if (!s.convention.isEmpty()) out.push_back({QLatin1Char(' ') + s.convention, themed("code.keyword")});
  };
  // A name goes after its type, right after a pointer's star.
  const auto gap = [](const QString& before) { return before.endsWith(QLatin1Char('*')) ? QString() : QStringLiteral(" "); };
  if (!header) {
    returns();
    if (const QString space = s.convention.isEmpty() ? gap(s.returns) : QStringLiteral(" "); !space.isEmpty()) out.push_back({space, dim});
  }
  name();
  out.push_back({header ? QStringLiteral(" (") : QStringLiteral("("), dim});
  for (std::size_t i = 0; i < s.parameters.size(); ++i) {
    if (i > 0) out.push_back({QStringLiteral(", "), dim});
    out.push_back({s.parameters[i].type, type});
    if (!s.parameters[i].name.isEmpty()) out.push_back({gap(s.parameters[i].type) + s.parameters[i].name, parameter});
  }
  if (s.varargs) {
    out.push_back({s.parameters.empty() ? QStringLiteral("...") : QStringLiteral(", ..."), dim});
  } else if (s.takes_none) {
    out.push_back({QStringLiteral("void"), type});
  }
  out.push_back({QStringLiteral(")"), dim});
  if (header) {
    out.push_back({QStringLiteral(" → "), dim});
    returns();
  }
  return out;
}

QString signature_text(const Signature& s, SignatureForm form) {
  QString out;
  const std::vector<FunctionStrip::Piece> pieces = signature_pieces(s, form);
  for (const FunctionStrip::Piece& p : pieces) out += p.text;
  return out;
}

QString signature_text(const std::string& prototype) {
  QString out = type_text(prototype);
  static const QRegularExpression star(QStringLiteral(R"(\* (?=\w))"));
  out.replace(star, QStringLiteral("*"));
  if (const qsizetype open = out.indexOf(QStringLiteral(" (")); open > 0) out.remove(open, 1);
  return out;
}

}  // namespace geryon::ui
