#include "listing_export.hh"

#include "geryon/listing/model.hh"
#include "geryon/listing/text.hh"
#include "geryon/program/program.hh"

namespace geryon::exporting {

namespace {

using listing::Style;
using program::Address;

constexpr int kStyles = static_cast<int>(Style::DiffReject) + 1;

/// Paper's colors: the light theme's hues, darkened where paper would lose them. The same with or
/// without a theme, so they're literals here, the one place they're kept.
constexpr std::string_view kPaper = "#ffffff", kInk = "#000000";  // lint:allow(raw-color): paper's colors, theme-independent (the CLI has none)
constexpr std::string_view kAddress = "#555555", kBytes = "#666666", kComment = "#5f5f5f";  // lint:allow(raw-color): paper's colors, theme-independent
constexpr std::string_view kMnemonic = "#0033b3", kRegister = "#871094", kConstant = "#1750eb";  // lint:allow(raw-color): paper's colors, theme-independent
constexpr std::string_view kLabel = "#00627a", kString = "#067d17", kType = "#008080";  // lint:allow(raw-color): paper's colors, theme-independent
constexpr std::string_view kParameter = "#a35e00", kGlobal = "#660e7a", kError = "#c4202f", kWarning = "#a36d00";  // lint:allow(raw-color): paper's colors, theme-independent

std::string_view print_color(Style s) {
  constexpr std::string_view text = kInk, address = kAddress, bytes = kBytes, comment = kComment, mnemonic = kMnemonic, reg = kRegister, constant = kConstant,
                             label = kLabel, string = kString, type = kType, keyword = kMnemonic, parameter = kParameter, global = kGlobal, error = kError,
                             warning = kWarning;
  switch (s) {
    case Style::Address: return address;
    case Style::Bytes: return bytes;
    case Style::BytesAlignment: return comment;
    case Style::Mnemonic: return mnemonic;
    case Style::MnemonicOverride: return warning;
    case Style::BadPrototype: return error;
    case Style::Register: return reg;
    case Style::Scalar: return constant;
    case Style::Label:
    case Style::LabelPrimary:
    case Style::LabelUnreferenced: return label;
    case Style::LabelNonPrimary: return global;
    case Style::LabelExternal: return type;
    case Style::LabelLocal: return comment;
    case Style::ParamDynamic:
    case Style::ParamCustom: return parameter;
    case Style::ParamAuto: return comment;
    case Style::BadReference: return error;
    case Style::FunctionName: return label;
    case Style::FunctionReturnType: return type;
    case Style::FunctionCallFixup: return keyword;
    case Style::FunctionTag: return global;
    case Style::Comment: return error;  // an offcut comment
    case Style::CommentEol:
    case Style::CommentPre:
    case Style::CommentPost:
    case Style::CommentPlate:
    case Style::CommentRepeatable:
    case Style::CommentRefRepeatable:
    case Style::CommentAuto:
    case Style::XrefHeader: return comment;
    case Style::Xref: return address;
    case Style::XrefOffcut: return comment;
    case Style::XrefRead: return label;
    case Style::XrefWrite: return warning;
    case Style::BlockStart: return keyword;
    case Style::RegisterValue: return global;
    case Style::SourceMap: return comment;
    case Style::Parallel: return keyword;
    case Style::Offset: return comment;
    case Style::FunctionPurge: return keyword;
    case Style::SignatureSource: return comment;
    case Style::VariableAssigned: return global;
    case Style::MaskLabel: return comment;
    case Style::MaskBits: return keyword;
    case Style::MaskValue:
    case Style::String: return string;
    case Style::FunctionModifier: return keyword;
    case Style::Error: return error;
    case Style::DiffRemoved:
    case Style::DiffAdded:
    case Style::DiffAccept:
    case Style::DiffReject:
    case Style::Ghost:
    case Style::GhostKey: return comment;
    default: return text;
  }
}

void escape(std::string& out, std::string_view text) {
  for (const char c : text) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      default: out += c;
    }
  }
}

/// An address as an element id: its text with anything an id can't hold made '_'.
std::string anchor(const Address& a) {
  std::string id = "a-" + a.str();
  for (char& c : id) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '.' || c == '_' || c == '-';
    if (!ok) c = '_';
  }
  return id;
}

/// The code units to write: the program's, or those a selection touches.
template <typename Each>
Result<void> each_unit(listing::ListingModel& m, const Request& r, Each&& each) {
  const std::uint64_t total = std::max<std::uint64_t>(m.index_size(), 1);
  std::uint64_t n = 0;
  const auto step = [&](Address a) -> Result<void> {
    each(a);
    if ((++n & 0xff) == 0) {
      const auto index = m.index_of(a);
      return detail::canceled_if(r, index ? static_cast<double>(*index) / static_cast<double>(total) : 0.0);
    }
    return {};
  };
  if (!r.within) {
    for (auto a = m.first(); a; a = m.after(*a)) {
      if (auto s = step(*a); !s) return s;
    }
    return {};
  }
  std::optional<Address> last;  // a unit two ranges share goes once
  for (const program::AddressSet::Range& range : r.within->ranges()) {
    for (auto a = m.containing(range.first); a && *a <= range.last; a = m.after(*a)) {
      if (last && *a <= *last) continue;
      last = *a;
      if (auto s = step(*a); !s) return s;
    }
  }
  return {};
}

}  // namespace

Palette Palette::print() {
  Palette p;
  p.background = kPaper;
  p.foreground = kInk;
  for (int i = 0; i < kStyles; ++i) p.styles.emplace_back(print_color(static_cast<Style>(i)));
  // The decompiler's, by syntax color: keyword, comment, type, function, variable, constant,
  // parameter, global, text, error, special.
  for (const std::string_view c : {kMnemonic, kComment, kType, kLabel, kInk, kConstant, kParameter, kGlobal, kInk, kError, kError}) p.code.emplace_back(c);
  return p;
}

namespace detail {

Result<Report> listing_export(const Source& s, const Request& r, bool html) {
  if (s.model == nullptr) return fail(Errc::InvalidArgument, "There's no listing to export");
  listing::ListingModel& m = *s.model;
  AtomicOut out(r.out);
  if (!out.ok()) return fail(Errc::Io, "Can't write " + r.out.string());
  const Options o{r.options};
  const auto theme = r.options.find("theme");
  const bool current = theme != r.options.end() && theme->second == "current" && s.palette.has_value();
  const Palette palette = current ? *s.palette : Palette::print();
  // A link leads somewhere only when what it leads to is written too.
  const auto written = [&](Address to) -> std::optional<Address> {
    if (!to.valid() || (r.within && !r.within->contains(to))) return std::nullopt;
    return m.containing(to);
  };
  if (html) {
    std::string head = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>";
    escape(head, s.program->name());
    head += "</title>\n<style>\nbody{margin:0;background:" + palette.background + ";color:" + palette.foreground + "}\n";
    head += "pre{margin:16px;font-family:\"JetBrains Mono\",\"DejaVu Sans Mono\",monospace;font-size:13px;line-height:1.35}\n";
    head += "a{color:inherit;text-decoration:none}a[href]:hover{text-decoration:underline}\n";
    for (std::size_t i = 0; i < palette.styles.size(); ++i) {
      if (!palette.styles[i].empty() && palette.styles[i] != palette.foreground) head += ".s" + std::to_string(i) + "{color:" + palette.styles[i] + "}\n";
    }
    head += "</style></head><body><pre>";
    out.line(head);
  }
  const bool with_links = o.flag("links", true);
  auto done = each_unit(m, r, [&](Address a) {
    const std::optional<listing::Layout> layout = m.layout(a, m.is_gap(a));
    if (!layout) return;
    const std::vector<listing::TextLine> lines = listing::text_lines(*layout);
    for (std::size_t k = 0; k < lines.size(); ++k) {
      if (!html) {
        out.line(listing::line_string(lines[k]));
        continue;
      }
      std::string row;
      if (k == 0) row += "<a id=\"" + anchor(a) + "\"></a>";
      for (const listing::TextPiece& piece : lines[k]) {
        const auto style = static_cast<std::size_t>(piece.style);
        const bool colored = style < palette.styles.size() && !palette.styles[style].empty() && palette.styles[style] != palette.foreground;
        const std::optional<Address> to = with_links ? written(piece.link) : std::nullopt;
        if (to) row += "<a href=\"#" + anchor(*to) + "\">";
        if (colored) row += "<span class=\"s" + std::to_string(style) + "\">";
        escape(row, piece.text);
        if (colored) row += "</span>";
        if (to) row += "</a>";
      }
      out.line(row);
    }
  });
  if (!done) return std::unexpected(done.error());
  if (html) out.line("</pre></body></html>");
  auto bytes = out.commit();
  if (!bytes) return std::unexpected(bytes.error());
  Report report{*bytes, {}};
  if (theme != r.options.end() && theme->second == "current" && !s.palette) report.notes.emplace_back("Without the window there's no theme: written in the print colors");
  return report;
}

}  // namespace detail

}  // namespace geryon::exporting
