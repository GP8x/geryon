#include "geryon/search/text.hh"

#include <chrono>
#include <functional>

#include "geryon/listing/format.hh"
#include "geryon/listing/layout.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/code_units.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "regex.hh"
#include "text_match.hh"

namespace geryon::search {

using program::Address;
using program::AddressSet;

std::string_view match_name(TextMatch match) {
  switch (match) {
    case TextMatch::Contains: return "contains";
    case TextMatch::StartsWith: return "starts_with";
    case TextMatch::Exact: return "exact";
    case TextMatch::Glob: return "glob";
    case TextMatch::Regex: return "regex";
  }
  return "?";
}

std::optional<TextMatch> match_named(std::string_view name) {
  for (TextMatch m : {TextMatch::Contains, TextMatch::StartsWith, TextMatch::Exact, TextMatch::Glob, TextMatch::Regex}) {
    if (match_name(m) == name) return m;
  }
  return std::nullopt;
}

bool TextFields::any() const {
  return plate || pre || eol || repeatable || post || labels || functions || instruction_mnemonics || instruction_operands || data_mnemonics || data_values;
}

namespace {

std::string quote(std::string_view text) {
  std::string out;
  for (char c : text) {
    if (std::string_view("\\^$.|?*+()[]{}").find(c) != std::string_view::npos) out += '\\';
    out += c;
  }
  return out;
}

/// UserSearchUtils' wildcards: `\*` and `\?` themselves, any other backslash itself, `*` the
/// shortest run within a line, `?` one character of it.
std::string glob(std::string_view text) {
  std::string out;
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '\\' && i + 1 < text.size() && (text[i + 1] == '*' || text[i + 1] == '?')) {
      out += quote(text.substr(i + 1, 1));
      ++i;
    } else if (c == '*') {
      out += "[^\\r\\n]*?";
      while (i + 1 < text.size() && text[i + 1] == '*') ++i;
    } else if (c == '?') {
      out += "[^\\r\\n]";
    } else {
      out += quote(text.substr(i, 1));
    }
  }
  return out;
}

Result<detail::Regex> compile(const TextQuery& q) { return detail::compile_text(q.text, q.match, q.case_sensitive, q.whole_word, false); }

/// Each line of a text.
std::vector<std::string_view> lines(std::string_view text) {
  std::vector<std::string_view> out;
  std::size_t start = 0;
  while (start <= text.size()) {
    const std::size_t end = text.find('\n', start);
    out.push_back(text.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
    if (end == std::string_view::npos) break;
    start = end + 1;
  }
  return out;
}

// Context::CommentType's order, the Comments table's columns.
enum Comment : int { Eol = 0, Pre = 1, Post = 2, Plate = 3, Repeatable = 4 };

std::string_view comment_field(int kind) {
  switch (kind) {
    case Eol: return "EOL Comment";
    case Pre: return "Pre-Comment";
    case Post: return "Post-Comment";
    case Plate: return "Plate Comment";
    case Repeatable: return "Repeatable Comment";
  }
  return "Comment";
}

class TextSearch final : public Search {
 public:
  TextSearch(listing::ListingModel& model, TextQuery query, detail::Regex regex, const AddressSet& set, std::size_t max)
      : model_(model), query_(std::move(query)), regex_(std::move(regex)), ranges_(set.ranges()), max_(max) {
    for (const AddressSet::Range& r : ranges_) total_ += static_cast<double>(r.last.offset - r.first.offset) + 1;
    if (!ranges_.empty()) cursor_ = ranges_.front().first;
    // The code unit's Mnemonic and Operands fields alone, laid out as the listing has them.
    const listing::Formats& shown = model_.formats();
    unit_formats_ = shown;
    listing::FormatModel& unit = unit_formats_.models[listing::Formats::CodeUnit];
    listing::RowSpec row;
    for (const listing::RowSpec& r : shown[listing::Formats::CodeUnit].rows) {
      for (const listing::FieldSpec& f : r.fields) {
        if (f.name == "Mnemonic" || f.name == "Operands") row.fields.push_back(f);
      }
    }
    unit.rows = {row};
  }

  bool step(std::chrono::milliseconds budget) override {
    const auto until = std::chrono::steady_clock::now() + budget;
    int visited = 0;
    while (range_ < ranges_.size()) {
      const AddressSet::Range& r = ranges_[range_];
      const std::optional<Address> at = query_.source == TextSource::Displayed ? next_unit(r) : next_significant(r);
      if (!at) {
        done_ += static_cast<double>(r.last.offset - cursor_.offset) + 1;
        if (++range_ < ranges_.size()) cursor_ = ranges_[range_].first;
        continue;
      }
      if (!(query_.source == TextSource::Displayed ? visit_displayed(*at) : visit(*at))) {
        percent_ = 100;
        return false;
      }
      done_ += static_cast<double>(at->offset - cursor_.offset);
      if (*at >= r.last || at->offset == ~std::uint64_t{0}) {
        if (++range_ < ranges_.size()) cursor_ = ranges_[range_].first;
      } else {
        cursor_ = Address{at->space, at->offset + 1};
      }
      percent_ = total_ <= 0 ? 100 : static_cast<int>(std::min(99.0, 100 * done_ / total_));
      if (++visited % 64 == 0 && std::chrono::steady_clock::now() >= until) return true;
    }
    percent_ = 100;
    return false;
  }

 private:
  /// The first address at or after the cursor, within the range, where a chosen field has
  /// something.
  std::optional<Address> next_significant(const AddressSet::Range& r) const {
    std::optional<Address> best;
    const auto offer = [&](std::optional<Address> a) {
      if (a && *a >= cursor_ && *a <= r.last && (!best || *a < *best)) best = a;
    };
    const TextFields& f = query_.fields;
    if (f.plate || f.pre || f.eol || f.repeatable || f.post) offer(model_.next_comment(cursor_));
    if (f.functions) {
      const auto& entries = model_.functions().entries();
      if (auto it = entries.lower_bound(cursor_); it != entries.end()) offer(it->first);
    }
    if (f.labels) {
      const auto& symbols = model_.symbols_by_address();
      if (auto it = symbols.lower_bound(cursor_); it != symbols.end()) offer(it->first);
      const auto& to = model_.references().to();
      if (auto it = to.lower_bound(cursor_); it != to.end()) offer(it->first);
    }
    if (f.instruction_mnemonics || f.instruction_operands) offer(model_.is_instruction(cursor_) ? std::optional<Address>(cursor_) : model_.next_instruction(cursor_));
    if (f.data_mnemonics || f.data_values) {
      const auto& data = model_.defined_data();
      if (auto it = data.lower_bound(cursor_); it != data.end()) offer(it->first);
    }
    return best;
  }

  /// The next code unit's start at or after the cursor, within the range.
  std::optional<Address> next_unit(const AddressSet::Range& r) const {
    std::optional<Address> unit = model_.containing(cursor_);
    if (unit && *unit < cursor_) unit = model_.after(*unit);
    if (!unit) unit = model_.after(cursor_);
    if (!unit || *unit > r.last) return std::nullopt;
    return unit;
  }

  /// Where a match shows: the code unit holding the address.
  [[nodiscard]] Address shown_at(Address a) const { return model_.containing(a).value_or(a); }

  /// Each match in a field's text, a line at a time. False once the limit's passed.
  bool match(Address at, std::string_view field, std::string_view text, std::size_t from_column = 0,
             const std::function<std::optional<std::string_view>(std::size_t, std::size_t)>& classify = {}) {
    for (std::string_view line : lines(text)) {
      for (std::size_t from = from_column; from <= line.size();) {
        const auto m = regex_.find(line, from);
        if (!m) break;
        from = m->first + m->second;
        std::string_view name = field;
        if (classify) {
          const std::optional<std::string_view> kind = classify(m->first, m->second);
          if (!kind) continue;
          name = *kind;
        }
        if (results_.matches.size() >= max_) {
          results_.more = true;
          return false;
        }
        Match out;
        out.address = at;
        out.field = std::string(name);
        out.text = std::string(line);
        out.start = m->first;
        out.size = m->second;
        results_.matches.push_back(std::move(out));
      }
      from_column = 0;
    }
    return true;
  }

  bool comment(Address a, int kind) {
    const std::optional<std::string> text = model_.comment_at(a, kind);
    if (!text) return true;
    return match(shown_at(a), comment_field(kind), *text);
  }

  bool visit(Address a) {
    const TextFields& f = query_.fields;
    const bool comments = model_.next_comment(a) == a;
    if (comments && f.plate && !comment(a, Plate)) return false;
    if (f.functions) {
      const auto& entries = model_.functions().entries();
      if (auto it = entries.find(a); it != entries.end() && !function(*it->second)) return false;
    }
    if (comments && f.pre && !comment(a, Pre)) return false;
    if (f.labels && !labels(a)) return false;
    if ((f.data_mnemonics || f.data_values) && model_.defined_data().contains(a) && !unit(a, f.data_mnemonics, f.data_values)) return false;
    if ((f.instruction_mnemonics || f.instruction_operands) && model_.is_instruction(a) && !unit(a, f.instruction_mnemonics, f.instruction_operands)) return false;
    if (comments && f.eol && !comment(a, Eol)) return false;
    if (comments && f.repeatable && !comment(a, Repeatable)) return false;
    if (comments && f.post && !comment(a, Post)) return false;
    return true;
  }

  bool function(const program::Function& fn) {
    const Address at = fn.entry;
    if (!match(at, "Function Signature", model_.signature(fn))) return false;
    const program::FunctionManager& functions = model_.functions();
    const program::DataTypeManager& types = model_.types();
    const auto variable = [&](const program::Variable& v) {
      if (!match(at, "Variable Type", program::var_type_display(types, v.type))) return false;
      if (!match(at, "Variable Name", v.name)) return false;
      if (!match(at, "Variable Location", program::storage_string(v.storage, model_.program().registers()))) return false;
      if (v.symbol != 0) {
        const program::Symbol* s = model_.symbols().find(v.symbol);
        if (s != nullptr && s->comment && !match(at, "Variable Comment", *s->comment)) return false;
      }
      return true;
    };
    for (const program::Variable& v : functions.parameters(fn)) {
      if (!variable(v)) return false;
    }
    for (const program::Variable& v : functions.local_variables(fn)) {
      if (!variable(v)) return false;
    }
    return true;
  }

  bool labels(Address a) {
    // As the Label field lists them: the others, then the primary.
    std::vector<listing::ListingModel::StoredSymbol> symbols = model_.symbols_at(a);
    std::ranges::stable_partition(symbols, [](const auto& s) { return !s.primary; });
    const Address at = shown_at(a);
    for (const auto& s : symbols) {
      if (!match(at, "Label", s.shown)) return false;
    }
    if (symbols.empty() && model_.has_dynamic_symbol(a)) return match(at, "Label", model_.dynamic_name(a));
    return true;
  }

  /// An instruction's or a data unit's mnemonic and operands, as the listing shows them: one text,
  /// so a pattern can run from one into the other; a match is the mnemonic's if it starts there.
  bool unit(Address a, bool mnemonics, bool operands) {
    const std::optional<listing::Layout> layout = model_.layout_with(a, unit_formats_);
    if (!layout) return true;
    std::string mnemonic, ops;
    for (const listing::Field& f : layout->fields) {
      if (f.name == "Mnemonic" && mnemonic.empty()) mnemonic = f.text();
      if (f.name == "Operands" && ops.empty()) ops = f.text();
    }
    if (mnemonics && !operands) return match(a, "Mnemonic", mnemonic);
    if (!mnemonics) return match(a, "Operands", ops);
    const std::string text = ops.empty() ? mnemonic : mnemonic + " " + ops;
    const std::size_t split = mnemonic.size();
    return match(a, "Mnemonic", text, 0, [split](std::size_t start, std::size_t) -> std::optional<std::string_view> {
      return start <= split ? std::string_view("Mnemonic") : std::string_view("Operands");
    });
  }

  /// Every field of the code unit's rows, as laid out.
  bool visit_displayed(Address a) {
    const std::optional<listing::Layout> layout = model_.layout(a);
    if (!layout) return true;
    for (const listing::Field& f : layout->fields) {
      const std::string text = f.text();
      if (!text.empty() && !match(a, f.name, text)) return false;
    }
    return true;
  }

  listing::ListingModel& model_;
  TextQuery query_;
  detail::Regex regex_;
  std::vector<AddressSet::Range> ranges_;
  std::size_t max_;
  std::size_t range_ = 0;
  Address cursor_;
  listing::Formats unit_formats_;
  double total_ = 0, done_ = 0;
};

}  // namespace

Result<void> check(const TextQuery& query) {
  if (query.text.empty()) return fail(Errc::InvalidArgument, "Enter something to look for");
  if (query.match == TextMatch::Glob && query.text.find_first_not_of('*') == std::string::npos) {
    return fail(Errc::InvalidArgument, "The pattern needs something besides wildcards");
  }
  if (query.source == TextSource::Fields && !query.fields.any()) return fail(Errc::InvalidArgument, "Choose at least one field to look in");
  auto re = compile(query);
  if (!re) return std::unexpected(re.error());
  return {};
}

Result<std::unique_ptr<Search>> find_text(listing::ListingModel& model, const TextQuery& query, const Scope& scope, std::size_t max) {
  if (auto ok = check(query); !ok) return std::unexpected(ok.error());
  auto re = compile(query);
  if (!re) return std::unexpected(re.error());
  return std::make_unique<TextSearch>(model, query, std::move(*re), addresses_in(model.program(), scope), max);
}

namespace detail {

Result<Regex> compile_text(std::string_view text, TextMatch match, bool case_sensitive, bool whole_word, bool whole_glob) {
  std::string pattern;
  switch (match) {
    case TextMatch::Contains: pattern = quote(text); break;
    case TextMatch::StartsWith: pattern = "\\A" + quote(text); break;
    case TextMatch::Exact: pattern = "\\A" + quote(text) + "\\z"; break;
    case TextMatch::Glob: pattern = whole_glob ? "\\A" + glob(text) + "\\z" : glob(text); break;
    case TextMatch::Regex: pattern = std::string(text); break;
  }
  if (whole_word) pattern = "(?<!\\w)(?:" + pattern + ")(?!\\w)";
  return Regex::compile(pattern, case_sensitive, Regex::Subject::Text, false);
}

}  // namespace detail

TextPattern::TextPattern(std::unique_ptr<detail::Regex> regex) : regex_(std::move(regex)) {}
TextPattern::TextPattern(TextPattern&&) noexcept = default;
TextPattern& TextPattern::operator=(TextPattern&&) noexcept = default;
TextPattern::~TextPattern() = default;

Result<TextPattern> TextPattern::make(std::string_view text, TextMatch match, bool case_sensitive, bool whole_word) {
  auto re = detail::compile_text(text, match, case_sensitive, whole_word, false);
  if (!re) return std::unexpected(re.error());
  return TextPattern(std::make_unique<detail::Regex>(std::move(*re)));
}

std::optional<std::pair<std::size_t, std::size_t>> TextPattern::find(std::string_view text, std::size_t from) const { return regex_->find(text, from); }

Result<std::string> TextPattern::replace_all(std::string_view text, std::string_view replacement, bool groups) const {
  if (groups) return regex_->substitute(text, replacement);
  std::string out;
  std::size_t from = 0, copied = 0;
  while (from <= text.size()) {
    const auto m = regex_->find(text, from);
    if (!m) break;
    out.append(text.substr(copied, m->first - copied));
    out.append(replacement);
    copied = from = m->first + m->second;
  }
  out.append(text.substr(copied));
  return out;
}

}  // namespace geryon::search
