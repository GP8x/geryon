// The stack editor's frame: Ghidra 12.2's StackFrameDataType and StackEditorModel rules.

#include "geryon/edit/stack_frame.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ranges>

namespace geryon::edit {

namespace {

bool hex_digits(std::string_view s) {
  // Integer.parseInt(s, 16): a sign, then hex digits.
  if (!s.empty() && (s.front() == '-' || s.front() == '+')) s.remove_prefix(1);
  return !s.empty() && std::ranges::all_of(s, [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; });
}

bool decimal_digits(std::string_view s) {
  if (!s.empty() && (s.front() == '-' || s.front() == '+')) s.remove_prefix(1);
  return !s.empty() && std::ranges::all_of(s, [](char c) { return c >= '0' && c <= '9'; });
}

/// SymbolUtilities.removeFirstUseOffset: a trailing _<decimal> taken off.
std::string_view without_first_use(std::string_view s) {
  const std::size_t at = s.rfind('_');
  if (at == std::string_view::npos) return s;
  return decimal_digits(s.substr(at + 1)) ? s.substr(0, at) : s;
}

}  // namespace

std::string StackFrame::hex(int value) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%s0x%x", value < 0 ? "-" : "", static_cast<unsigned>(value < 0 ? -static_cast<long long>(value) : value));
  return buf;
}

bool StackFrame::is_default_name(std::string_view name) {
  // isDefaultName: stack_ taken off, then isDefaultLocalStackName or isDefaultParameterName.
  if (name.starts_with("stack_")) name.remove_prefix(6);
  if (name.starts_with("local_res")) {
    if (hex_digits(without_first_use(name.substr(9)))) return true;
  }
  if (name.starts_with("local_")) {
    if (hex_digits(without_first_use(name.substr(6)))) return true;
  }
  return name.starts_with("param_") && decimal_digits(name.substr(6));
}

StackFrame::StackFrame(bool grows_negative, int return_offset, int parameter_offset, int local_size, int parameter_size, std::vector<StackVariable> variables)
    : grows_negative_(grows_negative), return_offset_(return_offset), parameter_offset_(parameter_offset) {
  negative_ = grows_negative ? local_size : parameter_size;
  positive_ = grows_negative ? parameter_size : local_size;
  // initializeFromStackFrame: from the highest offset down, each replacing what it overlaps; one
  // outside the frame is left out (its last byte may be one past the end, which grows it).
  std::ranges::sort(variables, std::greater<>{}, &StackVariable::offset);
  for (StackVariable& v : variables) {
    if (!v.type) v.length = 1;
    v.length = std::max(1, v.length);
    if (v.offset < min_offset() || v.offset + v.length - 1 > positive_ + parameter_offset_) {
      skipped_.push_back(v.key);
      continue;
    }
    std::erase_if(variables_, [&](const StackVariable& w) { return w.offset < v.offset + v.length && v.offset < w.offset + w.length; });
    variables_.push_back(std::move(v));
    // checkForStackGrowth.
    positive_ = std::max(positive_, variables_.back().offset + variables_.back().length - parameter_offset_);
  }
  sort();
}

StackFrame StackFrame::of_function(bool grows_negative, int return_offset, std::optional<int> base, std::vector<StackVariable> variables) {
  std::ranges::sort(variables, {}, &StackVariable::offset);
  const int b = base.value_or(0);
  int local = b, params = 0;
  if (grows_negative) {
    // getLocalSize: from the lowest, a local; getParameterSize: to the highest, a parameter's end.
    if (!variables.empty() && !variables.front().parameter) local = b - std::min(variables.front().offset, 0);
    if (!variables.empty() && variables.back().parameter) params = variables.back().offset - b + variables.back().length;
  } else {
    local = -b;
    if (!variables.empty() && !variables.back().parameter) local = std::max(variables.back().offset, 0) - b + variables.back().length;
    if (!variables.empty() && variables.front().parameter) params = b - variables.front().offset;
  }
  return StackFrame(grows_negative, return_offset, base.value_or(kUnknownParameterOffset), std::max(0, local), std::max(0, params), std::move(variables));
}

void StackFrame::sort() { std::ranges::sort(variables_, {}, &StackVariable::offset); }

bool StackFrame::is_parameter_offset(int offset) const { return grows_negative_ ? offset >= parameter_offset_ : offset < parameter_offset_; }

std::vector<StackRow> StackFrame::rows() const {
  std::vector<StackRow> out;
  std::size_t next = 0;
  for (int at = min_offset(); at <= max_offset();) {
    while (next < variables_.size() && variables_[next].offset < at) ++next;
    if (next < variables_.size() && variables_[next].offset == at) {
      out.push_back({at, variables_[next].length, static_cast<int>(next)});
      at += variables_[next].length;
      ++next;
      continue;
    }
    out.push_back({at, 1, -1});
    ++at;
  }
  return out;
}

int StackFrame::containing(int offset) const {
  for (std::size_t i = 0; i < variables_.size(); ++i) {
    if (offset >= variables_[i].offset && offset < variables_[i].offset + variables_[i].length) return static_cast<int>(i);
  }
  return -1;
}

int StackFrame::at(int offset) const {
  for (std::size_t i = 0; i < variables_.size(); ++i) {
    if (variables_[i].offset == offset) return static_cast<int>(i);
  }
  return -1;
}

int StackFrame::max_length(int offset) const {
  // getMaxLength: from the offset to the next variable after what holds it, or the frame's end;
  // not across 0 nor from the locals into the parameters.
  if (offset < min_offset() || offset > max_offset()) return -1;
  const int holder = containing(offset);
  const int end = holder >= 0 ? variables_[static_cast<std::size_t>(holder)].offset + variables_[static_cast<std::size_t>(holder)].length : offset + 1;
  int next = max_offset() + 1;
  for (const StackVariable& v : variables_) {
    if (v.offset >= end) {
      next = v.offset;
      break;
    }
  }
  if (offset < 0 && next > 0) next = 0;
  if (offset < parameter_offset_ && next >= parameter_offset_) next = parameter_offset_;
  return next - offset;
}

std::string StackFrame::default_name(int variable) const {
  const StackVariable& v = variables_[static_cast<std::size_t>(variable)];
  const bool local = grows_negative_ ? v.offset < parameter_offset_ : v.offset >= parameter_offset_;
  if (local) {
    // SymbolUtilities.getDefaultLocalName(program, offset, 0): local_res in the reserved area.
    const bool reserved = grows_negative_ ? v.offset >= 0 : v.offset < 0;
    char buf[32];
    std::snprintf(buf, sizeof buf, "%s%x", reserved ? "local_res" : "local_", static_cast<unsigned>(std::abs(v.offset)));
    return buf;
  }
  // getParameterIndex: its place among the parameters, moving away from the parameter offset.
  int index = 0;
  if (grows_negative_) {
    for (const StackVariable& w : variables_) {
      if (w.offset < parameter_offset_) continue;
      if (w.offset == v.offset) break;
      ++index;
    }
  } else {
    for (auto it = variables_.rbegin(); it != variables_.rend(); ++it) {
      if (it->offset >= parameter_offset_) continue;
      if (it->offset == v.offset) break;
      ++index;
    }
  }
  return "stack_param_" + std::to_string(index + 1);
}

std::string StackFrame::shown_name(int variable) const {
  const StackVariable& v = variables_[static_cast<std::size_t>(variable)];
  return v.name ? *v.name : default_name(variable);
}

Result<void> StackFrame::set_type(int offset, const StackVariable& typed) {
  // setComponentDataType, then StackFrameDataType.setDataType (replace): the name and comment kept.
  const int row = at(offset);
  if (row < 0 && containing(offset) >= 0) return fail(Errc::InvalidArgument, hex(offset) + " is not the start of a row.");
  if (offset < min_offset() || offset > max_offset()) return fail(Errc::InvalidArgument, hex(offset) + " is not an offset in this stack frame.");
  const int length = typed.type ? typed.length : 1;
  if (row >= 0) {
    const StackVariable& was = variables_[static_cast<std::size_t>(row)];
    if (was.type && typed.type && was.type_name == typed.type_name && was.length == length) return {};
  }
  const int room = max_length(offset);
  if (length > room) {
    return fail(Errc::InvalidArgument, typed.type_name + " doesn't fit within " + std::to_string(room) + " bytes, need " + std::to_string(length) + " bytes");
  }
  StackVariable v = typed;
  v.offset = offset;
  v.length = length;
  if (row >= 0) {
    const StackVariable& was = variables_[static_cast<std::size_t>(row)];
    v.name = was.name;
    v.comment = was.comment;
    v.key = was.key;
    // DEFAULT keeps a variable only for its name or comment.
    if (!v.type && !v.name && !v.comment) {
      variables_.erase(variables_.begin() + row);
      return {};
    }
    variables_[static_cast<std::size_t>(row)] = std::move(v);
  } else {
    v.name.reset();
    v.comment.reset();
    v.key = 0;
    if (!v.type) return {};
    variables_.push_back(std::move(v));
  }
  sort();
  return {};
}

Result<void> StackFrame::set_name(int offset, const std::optional<std::string>& wanted, const std::function<bool(std::string_view)>& taken) {
  // setComponentName and StackFrameDataType.setName (checkNameChange).
  const int row = at(offset);
  if (row < 0 && containing(offset) >= 0) return fail(Errc::InvalidArgument, hex(offset) + " is not the start of a row.");
  std::optional<std::string> name;
  if (wanted) {
    std::string n = *wanted;
    while (!n.empty() && std::isspace(static_cast<unsigned char>(n.front())) != 0) n.erase(n.begin());
    while (!n.empty() && std::isspace(static_cast<unsigned char>(n.back())) != 0) n.pop_back();
    if (!n.empty()) name = n;
  }
  const std::string shown = row >= 0 ? shown_name(row) : std::string();
  if (name && is_default_name(*name)) {
    if (*name == shown) return {};
    return fail(Errc::InvalidArgument, "Cannot set a stack variable name to a default value");
  }
  if (name) {
    // SymbolUtilities.validateName.
    if (name->size() > 2000) return fail(Errc::InvalidArgument, "Symbol name exceeds maximum length of 2000, length=" + std::to_string(name->size()));
    if (std::ranges::any_of(*name, [](char c) { return static_cast<unsigned char>(c) <= ' '; })) {
      return fail(Errc::InvalidArgument, "Symbol name contains invalid characters: " + *name);
    }
  }
  const std::optional<std::string> old = row >= 0 ? variables_[static_cast<std::size_t>(row)].name : std::nullopt;
  if (name == old) return {};
  if (name) {
    const bool clash = std::ranges::any_of(variables_, [&](const StackVariable& v) { return v.offset != offset && v.name == name; });
    if (clash || (taken && taken(*name))) return fail(Errc::InvalidArgument, "Name conflicts with another variable: " + *name);
  }
  if (row < 0) {
    // An undefined byte named: a 1-byte DEFAULT variable.
    if (!name) return {};
    StackVariable v;
    v.offset = offset;
    v.length = 1;
    v.type_name = "undefined";
    v.type_length = 1;
    v.name = name;
    variables_.push_back(std::move(v));
    sort();
    return {};
  }
  StackVariable& v = variables_[static_cast<std::size_t>(row)];
  if (!v.type && !name && !v.comment) {
    variables_.erase(variables_.begin() + row);
    return {};
  }
  v.name = name;
  return {};
}

Result<void> StackFrame::set_comment(int offset, const std::optional<std::string>& wanted) {
  const int row = at(offset);
  if (row < 0 && containing(offset) >= 0) return fail(Errc::InvalidArgument, hex(offset) + " is not the start of a row.");
  std::optional<std::string> comment;
  if (wanted) {
    std::string c = *wanted;
    while (!c.empty() && std::isspace(static_cast<unsigned char>(c.front())) != 0) c.erase(c.begin());
    while (!c.empty() && std::isspace(static_cast<unsigned char>(c.back())) != 0) c.pop_back();
    if (!c.empty()) comment = c;
  }
  if (row < 0) {
    if (!comment) return {};
    StackVariable v;
    v.offset = offset;
    v.length = 1;
    v.type_name = "undefined";
    v.type_length = 1;
    v.comment = comment;
    variables_.push_back(std::move(v));
    sort();
    return {};
  }
  StackVariable& v = variables_[static_cast<std::size_t>(row)];
  if (comment == v.comment) return {};
  if (!v.type && !v.name && !comment) {
    variables_.erase(variables_.begin() + row);
    return {};
  }
  v.comment = comment;
  return {};
}

Result<void> StackFrame::move(int from, int to) {
  // validateComponentOffset, then StackFrameDataType.setOffset.
  const int row = at(from);
  if (row < 0) return fail(Errc::InvalidArgument, "Only a stack variable is moved.");
  if (to < min_offset() || to > max_offset()) return fail(Errc::InvalidArgument, hex(to) + " is not an offset in this stack frame.");
  const StackVariable v = variables_[static_cast<std::size_t>(row)];
  const int length = v.length;
  if (to == from) return {};
  int start = to, check = length;
  if (to < from) {
    if (to + length > from) check = from - to;
  } else if (to < from + length) {
    start = from + length;
    check = to - from;
  }
  // getComponentAt(start): what starts there.
  const bool in_frame = start >= min_offset() && start <= max_offset();
  const int holder = in_frame ? containing(start) : -1;
  const bool starts_there = in_frame && (holder < 0 || variables_[static_cast<std::size_t>(holder)].offset == start);
  if (!starts_there) {
    if (start + length > max_offset()) return fail(Errc::InvalidArgument, v.type_name + " doesn't fit in the stack frame when placed at offset " + hex(to) + ".");
    return fail(Errc::InvalidArgument, v.type_name + " doesn't fit at offset " + hex(to) + ".");
  }
  if (holder >= 0) return fail(Errc::InvalidArgument, "There is already a stack variable at offset " + hex(to) + ".");
  const int unavailable = to - start;
  const int room = max_length(to) - unavailable;
  if (room != -1 && check > room) {
    return fail(Errc::InvalidArgument, v.type_name + " doesn't fit at offset " + hex(to) + ". It needs " + std::to_string(length) + " bytes, but " +
                                           std::to_string(room + (length - check)) + " bytes are available.");
  }
  // setOffset's own checks.
  if ((from >= parameter_offset_ && to < parameter_offset_) || (from < parameter_offset_ && to + length - 1 >= parameter_offset_)) {
    return fail(Errc::InvalidArgument, "Cannot move a stack variable/parameter across the parameter offset.");
  }
  if ((from >= 0 && to < 0) || (from < 0 && to + length - 1 >= 0)) return fail(Errc::InvalidArgument, "Cannot move a stack variable/parameter across the 0-offset point.");
  const int there = containing(to);
  if (there >= 0 && there != row) return fail(Errc::InvalidArgument, "There is already another stack variable at offset " + hex(to) + ".");
  // Cleared, then placed where it fits.
  StackFrame trial = *this;
  trial.variables_.erase(trial.variables_.begin() + row);
  const int fits = trial.max_length(to);
  if (fits != -1 && length > fits) {
    return fail(Errc::InvalidArgument, v.type_name + " doesn't fit at offset " + hex(to) + ". It needs " + std::to_string(length) + " bytes, but " +
                                           std::to_string(fits) + " bytes are available.");
  }
  variables_[static_cast<std::size_t>(row)].offset = to;
  sort();
  return {};
}

void StackFrame::clear(int from, int to) {
  std::erase_if(variables_, [&](const StackVariable& v) { return v.offset >= from && v.offset <= to; });
}

Result<void> StackFrame::remove(int from, int to) {
  // isDeleteAllowed: one range at either end of the frame, not across 0 or the parameter offset.
  if (from > to) return fail(Errc::InvalidArgument, "Deleting is not allowed.");
  const int holder = containing(to);
  const int end = holder >= 0 ? variables_[static_cast<std::size_t>(holder)].offset + variables_[static_cast<std::size_t>(holder)].length - 1 : to;
  if (from != min_offset() && end != max_offset()) return fail(Errc::InvalidArgument, "Deleting is not allowed.");
  if (from < 0 && end >= 0) return fail(Errc::InvalidArgument, "Deleting is not allowed.");
  if (from < parameter_offset_ && end >= parameter_offset_) return fail(Errc::InvalidArgument, "Deleting is not allowed.");
  // delete(ordinal) for each row: the variables go and the frame shrinks by their bytes.
  const int bytes = end - from + 1;
  std::erase_if(variables_, [&](const StackVariable& v) { return v.offset >= from && v.offset <= end; });
  // Not across the parameter offset, so all of it on one side of it.
  (end < parameter_offset_ ? negative_ : positive_) -= bytes;
  return {};
}

std::vector<int> StackFrame::trimmed(int from, int to) const {
  // deleteRange: every variable with a byte in [from, to] goes whole.
  std::vector<int> out;
  for (std::size_t i = 0; i < variables_.size(); ++i) {
    const StackVariable& v = variables_[i];
    if (v.offset <= to && v.offset + v.length - 1 >= from) out.push_back(static_cast<int>(i));
  }
  return out;
}

void StackFrame::trim(int from, int to) {
  for (const int i : std::views::reverse(trimmed(from, to))) variables_.erase(variables_.begin() + i);
}

std::vector<int> StackFrame::removed_by_local_size(int size) const {
  const int delta = size - local_size();
  if (size < 0 || delta >= 0) return {};
  return grows_negative_ ? trimmed(min_offset(), min_offset() - delta - 1) : trimmed(max_offset() + delta + 1, max_offset());
}

std::vector<int> StackFrame::removed_by_parameter_size(int size) const {
  const int delta = size - parameter_size();
  if (size < 0 || delta >= 0) return {};
  return !grows_negative_ ? trimmed(min_offset(), min_offset() - delta - 1) : trimmed(max_offset() + delta + 1, max_offset());
}

void StackFrame::adjust(int size, int old_size, bool negative) {
  // adjustStackFrameSize: grown at the side's end with undefined bytes, or trimmed there.
  const int delta = size - old_size;
  if (delta == 0) return;
  if (delta > 0) {
    (negative ? negative_ : positive_) += delta;
    return;
  }
  if (negative) {
    trim(min_offset(), min_offset() - delta - 1);
    negative_ += delta;
  } else {
    trim(max_offset() + delta + 1, max_offset());
    positive_ += delta;
  }
  negative_ = std::max(0, negative_);
  positive_ = std::max(0, positive_);
}

Result<void> StackFrame::set_local_size(int size) {
  if (size < 0) return fail(Errc::InvalidArgument, "Local size cannot be negative.");
  adjust(size, local_size(), grows_negative_);
  return {};
}

Result<void> StackFrame::set_parameter_size(int size) {
  // A negative one changes nothing (adjustStackFrameSize returns false), without a word.
  if (size < 0) return {};
  adjust(size, parameter_size(), !grows_negative_);
  return {};
}

}  // namespace geryon::edit
