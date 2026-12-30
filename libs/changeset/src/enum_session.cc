// The enum editor's model: EnumDataType's rules (EnumSignedState, its value ranges, its smallest
// size), EnumTableModel's edits and EnumEditorProvider.applyChanges' order.

#include "geryon/changeset/enum_session.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <limits>
#include <regex>

#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"

namespace geryon::changeset {

namespace {

constexpr std::int64_t kMin64 = std::numeric_limits<std::int64_t>::min();
constexpr std::int64_t kMax64 = std::numeric_limits<std::int64_t>::max();

std::int64_t signed_max(int length) { return length >= 8 ? kMax64 : (std::int64_t{1} << (8 * length - 1)) - 1; }
std::int64_t signed_min(int length) { return length >= 8 ? kMin64 : -(std::int64_t{1} << (8 * length - 1)); }
std::int64_t unsigned_max(int length) { return length >= 8 ? kMax64 : (std::int64_t{1} << (8 * length)) - 1; }

Item make(std::string op, Value::Object fields) {
  Item item;
  item.op = std::move(op);
  item.fields = std::move(fields);
  return item;
}

std::string trim(std::string_view s) {
  std::size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a])) != 0) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1])) != 0) --b;
  return std::string(s.substr(a, b - a));
}

/// NumericUtilities.parseLong: a sign, then 0x for hex or else decimal, its magnitude at most 64
/// bits, wrapping above the signed range.
std::optional<std::int64_t> parse_long(std::string_view text) {
  std::string t = trim(text);
  bool negative = false;
  if (!t.empty() && (t[0] == '-' || t[0] == '+')) {
    negative = t[0] == '-';
    t.erase(0, 1);
  }
  int base = 10;
  if (t.size() > 1 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
    base = 16;
    t.erase(0, 2);
  }
  if (t.empty()) return std::nullopt;
  std::uint64_t u = 0;
  constexpr std::uint64_t kMax = std::numeric_limits<std::uint64_t>::max();
  for (char c : t) {
    int d = -1;
    if (c >= '0' && c <= '9') d = c - '0';
    else if (base == 16 && c >= 'a' && c <= 'f') d = c - 'a' + 10;
    else if (base == 16 && c >= 'A' && c <= 'F') d = c - 'A' + 10;
    if (d < 0) return std::nullopt;
    const auto b = static_cast<std::uint64_t>(base), digit = static_cast<std::uint64_t>(d);
    if (u > (kMax - digit) / b) return std::nullopt;  // "exceeds maximum data type size"
    u = u * b + digit;
  }
  return static_cast<std::int64_t>(negative ? ~u + 1 : u);
}

bool valid_name(const std::string& name) {
  // DataUtilities.isValidDataTypeName: not blank, no ISO control characters.
  if (trim(name).empty()) return false;
  return std::ranges::none_of(name, [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; });
}

}  // namespace

Result<std::unique_ptr<EnumSession>> EnumSession::open(edit::Editor& target, std::int64_t id) {
  const program::DataTypeManager& types = target.types();
  const program::DataTypeRecord* t = types.find(id);
  if (t == nullptr || t->kind != program::TypeKind::Enum) return fail(Errc::NotFound, "no enum " + std::to_string(id));
  std::unique_ptr<EnumSession> out(new EnumSession());
  out->target_ = &target;
  out->original_ = id;
  State& s = out->state_;
  s.name = types.name(id);
  s.category = types.type_category(id);
  s.description = t->description;
  s.length = t->length;
  for (std::size_t i = 0; i < t->values.size(); ++i) {
    // A blank comment is none (EnumDB stores it as null).
    std::optional<std::string> comment = i < t->value_comments.size() ? t->value_comments[i] : std::nullopt;
    if (comment && trim(*comment).empty()) comment.reset();
    s.values.push_back({t->values[i].first, t->values[i].second, std::move(comment)});
  }
  out->sort();
  out->loaded_ = out->state_;
  return out;
}

Result<std::unique_ptr<EnumSession>> EnumSession::open_new(edit::Editor& target, const std::string& category, const std::string& name) {
  std::unique_ptr<EnumSession> out(new EnumSession());
  out->target_ = &target;
  out->state_.name = name;
  out->state_.category = category.empty() ? "/" : category;
  out->state_.length = 1;
  out->loaded_ = out->state_;
  return out;
}

std::string EnumSession::path() const { return (state_.category == "/" ? std::string() : state_.category) + "/" + state_.name; }

void EnumSession::sort() {
  // getNames: by value, then by name.
  std::ranges::stable_sort(state_.values, [](const EnumEntry& a, const EnumEntry& b) { return a.value != b.value ? a.value < b.value : a.name < b.name; });
}

void EnumSession::keep() {
  undo_.push_back(state_);
  redo_.clear();
}

void EnumSession::undo() {
  if (undo_.empty()) return;
  redo_.push_back(state_);
  state_ = undo_.back();
  undo_.pop_back();
}

void EnumSession::redo() {
  if (redo_.empty()) return;
  undo_.push_back(state_);
  state_ = redo_.back();
  redo_.pop_back();
}

bool EnumSession::has_changes() const { return is_new() || !(state_ == loaded_); }

namespace {
EnumSession::Signedness signedness_of(const std::vector<EnumEntry>& values, int length) {
  // EnumDataType.computeSignedness.
  if (values.empty()) return EnumSession::Signedness::None;
  std::int64_t lo = values.front().value, hi = values.front().value;
  for (const EnumEntry& e : values) {
    lo = std::min(lo, e.value);
    hi = std::max(hi, e.value);
  }
  if (hi > signed_max(length)) return lo < 0 ? EnumSession::Signedness::Invalid : EnumSession::Signedness::Unsigned;
  return lo < 0 ? EnumSession::Signedness::Signed : EnumSession::Signedness::None;
}
}  // namespace

EnumSession::Signedness EnumSession::signedness() const { return signedness_of(state_.values, state_.length); }

std::pair<std::int64_t, std::int64_t> EnumSession::range(const std::optional<std::string>& without) const {
  std::vector<EnumEntry> values = state_.values;
  if (without) {
    if (const auto it = std::ranges::find(values, *without, &EnumEntry::name); it != values.end()) values.erase(it);
  }
  const Signedness s = signedness_of(values, state_.length);
  const std::int64_t lo = s != Signedness::Unsigned ? signed_min(state_.length) : 0;
  const std::int64_t hi = s == Signedness::Signed ? signed_max(state_.length) : unsigned_max(state_.length);
  return {lo, hi};
}

int EnumSession::min_length() const { return min_length_of(state_.values); }

int EnumSession::min_length_of(const std::vector<EnumEntry>& values) {
  // getMinimumPossibleLength: the smallest size holding the values, signed if any is negative.
  if (values.empty()) return 1;
  std::int64_t lo = values.front().value, hi = lo;
  for (const EnumEntry& e : values) {
    lo = std::min(lo, e.value);
    hi = std::max(hi, e.value);
  }
  for (int length : {1, 2, 4}) {
    if (lo < 0 ? (lo >= signed_min(length) && hi <= signed_max(length)) : hi <= unsigned_max(length)) return length;
  }
  return 8;
}

Result<void> EnumSession::check(std::int64_t value, const State& in) const {
  // EnumDataType.checkValue: an 8-byte enum takes any; others the range their values allow.
  if (in.length >= 8) return {};
  const Signedness s = signedness_of(in.values, in.length);
  const std::int64_t lo = s != Signedness::Unsigned ? signed_min(in.length) : 0;
  const std::int64_t hi = s == Signedness::Signed ? signed_max(in.length) : unsigned_max(in.length);
  if (value < lo || value > hi) {
    return fail(Errc::InvalidArgument, "Attempted to add a value outside the range for this enum: (" + std::to_string(lo) + ", " + std::to_string(hi) +
                                           "): " + std::to_string(value));
  }
  return {};
}

Result<int> EnumSession::add(std::optional<int> selected) {
  // addEntry: "New_Name" made unique; findNextValue after the selected row's value (row 0's), a
  // long's + 1 wrapping as Java's does, back to 0 once past the range, and given up past it again
  // (the value then out of range, which add refuses: "Enum is full").
  std::string name = "New_Name";
  for (int i = 1; std::ranges::find(state_.values, name, &EnumEntry::name) != state_.values.end(); ++i) name = "New_Name_(" + std::to_string(i) + ")";
  const auto [lo, hi] = range();
  const auto valid = [&](std::int64_t v) { return v >= lo && v <= hi; };
  const auto next = [](std::int64_t v) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(v) + 1); };
  const auto used = [&](std::int64_t v) { return std::ranges::find(state_.values, v, &EnumEntry::value) != state_.values.end(); };
  std::int64_t value = 0;
  if (!state_.values.empty()) {
    const int row = selected && *selected >= 0 && *selected < static_cast<int>(state_.values.size()) ? *selected : 0;
    value = next(state_.values[static_cast<std::size_t>(row)].value);
    if (!valid(value)) value = 0;
    bool wrap = value != 0;
    while (used(value)) {
      value = next(value);
      if (valid(value)) continue;
      if (!wrap) break;
      value = 0;
      wrap = false;
    }
  }
  if (!check(value, state_)) return fail(Errc::InvalidArgument, "All possible Enum values have already been used");
  keep();
  state_.values.push_back({name, value, std::nullopt});
  sort();
  return static_cast<int>(std::ranges::find(state_.values, name, &EnumEntry::name) - state_.values.begin());
}

Result<void> EnumSession::remove(const std::vector<int>& indexes) {
  if (indexes.empty()) return {};
  keep();
  std::vector<int> doomed = indexes;
  std::ranges::sort(doomed, std::greater<>());
  for (int i : doomed) {
    if (i >= 0 && i < static_cast<int>(state_.values.size())) state_.values.erase(state_.values.begin() + i);
  }
  return {};
}

Result<void> EnumSession::set_entry_name(int index, const std::string& name) {
  if (index < 0 || index >= static_cast<int>(state_.values.size())) return fail(Errc::InvalidArgument, "no value " + std::to_string(index));
  if (name.empty()) return fail(Errc::InvalidArgument, "Please enter a name");
  if (state_.values[static_cast<std::size_t>(index)].name == name) return {};
  if (std::ranges::find(state_.values, name, &EnumEntry::name) != state_.values.end()) return fail(Errc::InvalidArgument, name + " already exists");
  keep();
  state_.values[static_cast<std::size_t>(index)].name = name;
  sort();
  return {};
}

Result<void> EnumSession::set_entry_value(int index, std::string_view text) {
  if (index < 0 || index >= static_cast<int>(state_.values.size())) return fail(Errc::InvalidArgument, "no value " + std::to_string(index));
  if (trim(text).empty()) return {};
  const std::optional<std::int64_t> value = parse_long(text);
  if (!value) return fail(Errc::InvalidArgument, "Invalid number entered");
  EnumEntry& e = state_.values[static_cast<std::size_t>(index)];
  if (e.value == *value) return {};
  // Taken out, then added with the new value: the range as if it weren't there.
  State without = state_;
  without.values.erase(without.values.begin() + index);
  if (auto c = check(*value, without); !c) return std::unexpected(c.error());
  keep();
  e.value = *value;
  sort();
  return {};
}

Result<void> EnumSession::set_entry_comment(int index, const std::optional<std::string>& comment) {
  if (index < 0 || index >= static_cast<int>(state_.values.size())) return fail(Errc::InvalidArgument, "no value " + std::to_string(index));
  const std::optional<std::string> want = comment && !trim(*comment).empty() ? comment : std::nullopt;
  if (state_.values[static_cast<std::size_t>(index)].comment == want) return {};
  keep();
  state_.values[static_cast<std::size_t>(index)].comment = want;
  return {};
}

Result<void> EnumSession::set_length(int length) {
  if (length != 1 && length != 2 && length != 4 && length != 8) return fail(Errc::InvalidArgument, "an enum's size is 1, 2, 4 or 8");
  if (length == state_.length) return {};
  const int min = min_length();
  if (length < min) return fail(Errc::InvalidArgument, "Enum size of " + std::to_string(length) + " is smaller than minimum enum size of " + std::to_string(min));
  keep();
  state_.length = length;
  return {};
}

Result<void> EnumSession::set_name(const std::string& name) {
  const std::string t = trim(name);
  if (t.empty() || t == state_.name) return {};
  if (!valid_name(t)) return fail(Errc::InvalidArgument, "'" + t + "' is not a valid name");
  keep();
  state_.name = t;
  return {};
}

Result<void> EnumSession::set_description(const std::optional<std::string>& description) {
  const std::optional<std::string> want = description && !trim(*description).empty() ? std::optional<std::string>(trim(*description)) : std::nullopt;
  if (want.value_or("") == state_.description.value_or("")) return {};
  keep();
  state_.description = want;
  return {};
}

Result<std::vector<EnumSession::EquateConflict>> EnumSession::equate_conflicts() const {
  // resolveEquateConflicts: a program's equates based on this enum (its universal id) whose value
  // the edited enum gives no name.
  std::vector<EquateConflict> out;
  if (!original_ || target_->program() == nullptr) return out;
  const program::DataTypeRecord* t = target_->types().find(*original_);
  if (t == nullptr || t->universal_id == 0) return out;
  auto equates = target_->program()->equates();
  if (!equates) return std::unexpected(equates.error());
  const std::string tag = "dtID:" + std::to_string(t->universal_id) + ":";
  for (const program::Equate& eq : *equates) {
    if (!eq.name.starts_with(tag)) continue;
    if (std::ranges::find(state_.values, eq.value, &EnumEntry::value) != state_.values.end()) continue;
    EquateConflict c;
    c.equate = eq.name;
    c.value = eq.value;
    // originalEnum.getName(value): the first name of that value, as getNames orders them.
    for (std::size_t i = 0; i < t->values.size(); ++i) {
      if (t->values[i].second == eq.value && (c.field.empty() || t->values[i].first < c.field)) c.field = t->values[i].first;
    }
    if (const auto it = std::ranges::find(state_.values, c.field, &EnumEntry::name); it != state_.values.end()) c.now = it->value;
    out.push_back(std::move(c));
  }
  return out;
}

Result<std::vector<Item>> EnumSession::apply_items(bool remove_conflicting_equates) const {
  if (state_.values.empty()) return fail(Errc::InvalidArgument, "Empty enum is not allowed");
  std::vector<Item> items;
  if (remove_conflicting_equates) {
    auto conflicts = equate_conflicts();
    if (!conflicts) return std::unexpected(conflicts.error());
    for (const EquateConflict& c : *conflicts) items.push_back(make("equate_remove", {{"name", Value::text(c.equate)}}));
  }
  Value::List values;
  for (const EnumEntry& e : state_.values) {
    Value::Object v{{"name", Value::text(e.name)}, {"value", Value::integer(e.value)}};
    if (e.comment) v.emplace_back("comment", Value::text(*e.comment));
    values.push_back(Value::object(std::move(v)));
  }
  if (is_new() || target_->types().find(*original_) == nullptr) {
    Value::Object f{{"kind", Value::text("enum")}, {"path", Value::text(path())}, {"length", Value::integer(state_.length)}, {"values", Value::list(values)}};
    if (state_.description) f.emplace_back("description", Value::text(*state_.description));
    items.push_back(make("type_define", std::move(f)));
    return items;
  }
  // applyName, applyDescription, then replaceWith of the copy; then the category the C view gave.
  const program::DataTypeManager& types = target_->types();
  std::string at = types.path(*original_);
  const std::string where = types.type_category(*original_);
  if (state_.name != types.name(*original_)) {
    items.push_back(make("type_rename", {{"type", Value::text(at)}, {"name", Value::text(state_.name)}}));
    at = (where == "/" ? std::string() : where) + "/" + state_.name;
  }
  const std::optional<std::string>& stored = types.find(*original_)->description;
  if (state_.description != stored) {
    // applyDescription: the field's text trimmed, or none where it's empty.
    Value::Object f{{"type", Value::text(at)}};
    if (state_.description) f.emplace_back("description", Value::text(*state_.description));
    items.push_back(make("type_description", std::move(f)));
  }
  Value::Object define{{"kind", Value::text("enum")}, {"path", Value::text(at)}, {"length", Value::integer(state_.length)}, {"values", Value::list(values)}};
  items.push_back(make("type_replace_definition", {{"type", Value::text(at)}, {"define", Value::object(std::move(define))}}));
  if (state_.category != where) items.push_back(make("type_move", {{"type", Value::text(at)}, {"category", Value::text(state_.category)}}));
  return items;
}

std::string EnumSession::shown(std::int64_t value, bool hex) const {
  if (!hex) return std::to_string(value);
  char buf[40];
  if (signedness() == Signedness::Signed) {
    // toSignedHexString.
    const std::uint64_t magnitude = value < 0 ? ~static_cast<std::uint64_t>(value) + 1 : static_cast<std::uint64_t>(value);
    std::snprintf(buf, sizeof buf, "%s0x%llx", value < 0 ? "-" : "", static_cast<unsigned long long>(magnitude));
    return buf;
  }
  // toHexString(value, length): masked to the size.
  const std::uint64_t mask = state_.length >= 8 ? ~std::uint64_t{0} : (std::uint64_t{1} << (8 * state_.length)) - 1;
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(static_cast<std::uint64_t>(value) & mask));
  return buf;
}

EditableC EnumSession::as_c(bool hex) const {
  EditableC out;
  const auto add = [&](std::string line) {
    out.text += line + "\n";
    out.lines.push_back({});
  };
  add("enum " + state_.name + " __attribute__((size(" + std::to_string(state_.length) + "))) {");
  for (std::size_t i = 0; i < state_.values.size(); ++i) {
    const EnumEntry& e = state_.values[i];
    std::string line = "    " + e.name + " = " + shown(e.value, hex) + (i + 1 < state_.values.size() ? "," : "");
    if (e.comment) {
      std::string c = *e.comment;
      std::ranges::replace(c, '\n', ' ');
      line += " // " + c;
    }
    add(std::move(line));
  }
  add("};" + written_category(state_.category));
  return out;
}

std::expected<void, CProblem> EnumSession::from_c(std::string_view text) {
  const auto problem = [](int line, std::string message) { return std::unexpected(CProblem{line, std::move(message)}); };
  const auto line_of = [&](std::size_t at) { return 1 + static_cast<int>(std::count(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(std::min(at, text.size())), '\n')); };
  const std::size_t open = text.find('{'), close = closing_brace(text);
  if (open == std::string_view::npos || close == std::string_view::npos || close < open) return problem(1, "an enum is enum NAME { A = 1, ... };");
  std::string head = trim(text.substr(0, open));
  State next = state_;
  next.values.clear();
  static const std::regex category(R"re(__attribute__\s*\(\(\s*category\s*\(\s*"([^"]*)"\s*\)\s*\)\))re");
  static const std::regex size(R"(__attribute__\s*\(\(\s*size\s*\(\s*(\d+)\s*\)\s*\)\))");
  std::smatch m;
  if (std::regex_search(head, m, category)) {
    next.category = m[1].str();
    head = trim(m.prefix().str() + " " + m.suffix().str());
  }
  if (std::regex_search(head, m, size)) {
    next.length = std::stoi(m[1].str());
    head = trim(m.prefix().str() + " " + m.suffix().str());
  }
  std::optional<std::string> where;
  const auto after = after_the_brace(text, close, where);
  if (!after) return std::unexpected(after.error());
  if (where) next.category = *where;
  static const std::regex named(R"(enum\s+(\S+))");
  if (!std::regex_match(head, m, named)) return problem(1, "an enum is enum NAME { A = 1, ... };");
  next.name = m[1].str();
  // The values: NAME = VALUE, a comment after it on its line.
  std::size_t p = open + 1;
  while (p < close) {
    const std::size_t eol = std::min(text.find('\n', p), close);
    std::string line(text.substr(p, eol - p));
    const int at_line = line_of(p);
    p = eol + 1;
    std::optional<std::string> comment;
    if (const std::size_t slashes = line.find("//"); slashes != std::string::npos) {
      const std::string c = trim(std::string_view(line).substr(slashes + 2));
      if (!c.empty()) comment = c;
      line = line.substr(0, slashes);
    }
    line = trim(line);
    if (!line.empty() && line.back() == ',') line.pop_back();
    if (trim(line).empty()) continue;
    static const std::regex entry(R"(\s*([^\s=]+)\s*=\s*(\S+)\s*)");
    std::smatch em;
    if (!std::regex_match(line, em, entry)) return problem(at_line, "a value is NAME = VALUE");
    const std::optional<std::int64_t> value = parse_long(em[2].str());
    if (!value) return problem(at_line, "Invalid number entered");
    if (std::ranges::find(next.values, em[1].str(), &EnumEntry::name) != next.values.end()) return problem(at_line, em[1].str() + " already exists");
    if (auto c = check(*value, next); !c) return problem(at_line, c.error().message);
    next.values.push_back({em[1].str(), *value, comment});
  }
  if (next.length != 1 && next.length != 2 && next.length != 4 && next.length != 8) return problem(1, "an enum's size is 1, 2, 4 or 8");
  if (!valid_name(next.name)) return problem(1, "'" + next.name + "' is not a valid name");
  if (const int min = min_length_of(next.values); next.length < min) {
    return problem(1, "Enum size of " + std::to_string(next.length) + " is smaller than minimum enum size of " + std::to_string(min));
  }
  std::ranges::stable_sort(next.values, [](const EnumEntry& a, const EnumEntry& b) { return a.value != b.value ? a.value < b.value : a.name < b.name; });
  if (next == state_) return {};
  keep();
  state_ = std::move(next);
  return {};
}

}  // namespace geryon::changeset
