#include "geryon/copy/formats.hh"

#include "geryon/copy/markup.hh"

#include <algorithm>
#include <cctype>
#include <cstdio>

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/search/bytes.hh"
#include "geryon/search/instructions.hh"

namespace geryon::copy {

namespace {

using program::Address;

constexpr char kHex[] = "0123456789abcdef";

std::string hex2(std::uint8_t b) { return {kHex[b >> 4], kHex[b & 15]}; }

std::string joined(const std::vector<std::uint8_t>& bytes, std::string_view before, std::string_view between) {
  std::string out;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    if (i > 0) out += between;
    out += before;
    out += hex2(bytes[i]);
  }
  return out;
}

std::string hex_number(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

std::string base64(const std::vector<std::uint8_t>& bytes) {
  static constexpr char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  std::size_t i = 0;
  for (; i + 2 < bytes.size(); i += 3) {
    const unsigned v = (static_cast<unsigned>(bytes[i]) << 16) | (static_cast<unsigned>(bytes[i + 1]) << 8) | bytes[i + 2];
    out += kTable[(v >> 18) & 63];
    out += kTable[(v >> 12) & 63];
    out += kTable[(v >> 6) & 63];
    out += kTable[v & 63];
  }
  if (i + 1 == bytes.size()) {
    const unsigned v = static_cast<unsigned>(bytes[i]) << 16;
    out += kTable[(v >> 18) & 63];
    out += kTable[(v >> 12) & 63];
    out += "==";
  } else if (i + 2 == bytes.size()) {
    const unsigned v = (static_cast<unsigned>(bytes[i]) << 16) | (static_cast<unsigned>(bytes[i + 1]) << 8);
    out += kTable[(v >> 18) & 63];
    out += kTable[(v >> 12) & 63];
    out += kTable[(v >> 6) & 63];
    out += '=';
  }
  return out;
}

/// What's chosen as ranges: the selection, else the cursor's code unit.
std::vector<std::pair<Address, Address>> ranges_of(const listing::ListingModel& model, const What& what) {
  std::vector<std::pair<Address, Address>> out;
  if (!what.selection.empty()) {
    for (const auto& r : what.selection.ranges()) out.emplace_back(r.first, r.last);
    return out;
  }
  if (!what.cursor.valid()) return out;
  if (const auto unit = model.defined_unit(what.cursor)) {
    out.emplace_back(unit->first, unit->last);
  } else {
    out.emplace_back(what.cursor, what.cursor);
  }
  return out;
}

Result<std::vector<std::uint8_t>> bytes_of(const listing::ListingModel& model, const What& what) {
  std::vector<std::uint8_t> out;
  for (const auto& [first, last] : ranges_of(model, what)) {
    const std::uint64_t n = last.offset - first.offset + 1;
    if (out.size() + n > what.max_bytes) return fail(Errc::InvalidArgument, "More than " + std::to_string(what.max_bytes) + " bytes are chosen");
    std::vector<std::byte> part(static_cast<std::size_t>(n));
    if (auto r = model.program().read(first, part); !r) return std::unexpected(r.error());
    for (const std::byte b : part) out.push_back(static_cast<std::uint8_t>(b));
  }
  if (out.empty()) return fail(Errc::InvalidArgument, "Nothing is chosen to copy");
  return out;
}

/// The addresses an address format is of: each range's first, or the cursor.
std::vector<Address> places_of(const What& what) {
  std::vector<Address> out;
  if (!what.selection.empty()) {
    for (const auto& r : what.selection.ranges()) out.push_back(r.first);
  } else if (what.cursor.valid()) {
    out.push_back(what.cursor);
  }
  return out;
}

/// The code units starting in what's chosen, each its first address.
std::vector<Address> units_of(const listing::ListingModel& model, const What& what, std::size_t most) {
  std::vector<Address> out;
  for (const auto& [first, last] : ranges_of(model, what)) {
    Address a = model.defined_unit(first) ? model.defined_unit(first)->first : first;
    while (a.space == last.space && a <= last && out.size() < most) {
      out.push_back(a);
      const Address end = model.unit_end(a);
      if (end.offset == ~std::uint64_t{0}) break;
      a = Address{a.space, end.offset + 1};
    }
  }
  return out;
}

std::string file_offset(const program::Program& p, Address a) {
  const program::MemoryBlock* block = p.block_at(a);
  if (block == nullptr) return "<NO_OFFSET>";
  const std::uint64_t in_block = a.offset - block->start.offset;
  for (const program::SubBlock& s : block->subs) {
    if (s.type != program::SubBlock::FileBytes || in_block < s.offset || in_block >= s.offset + s.length) continue;
    const auto fb = std::ranges::find(p.file_bytes(), static_cast<std::int64_t>(s.int_data), &program::FileBytes::id);
    if (fb == p.file_bytes().end()) break;
    return hex_number(static_cast<std::uint64_t>(fb->file_offset) + static_cast<std::uint64_t>(s.long_data) + (in_block - s.offset));
  }
  return "<NO_OFFSET>";
}

std::string lines(const std::vector<std::string>& each) {
  std::string out;
  for (std::size_t i = 0; i < each.size(); ++i) {
    if (i > 0) out += '\n';
    out += each[i];
  }
  return out;
}

Result<search::InstructionPattern> masked_pattern_of(listing::ListingModel& model, const What& what) {
  const auto ranges = ranges_of(model, what);
  if (ranges.empty()) return fail(Errc::InvalidArgument, "Nothing is chosen to copy");
  if (ranges.size() > 1) return fail(Errc::InvalidArgument, "A pattern is of one range");
  auto pattern = search::instruction_pattern(model, ranges.front().first, ranges.front().second, false, std::min<std::size_t>(what.max_bytes, 65536));
  if (!pattern) return std::unexpected(pattern.error());
  for (const std::string& m : what.mask) {
    if (m == "operands") search::mask(*pattern, search::PatternMask::Operands);
    else if (m == "scalars") search::mask(*pattern, search::PatternMask::Scalars);
    else if (m == "addresses") search::mask(*pattern, search::PatternMask::Addresses);
    else if (m == "data") search::mask(*pattern, search::PatternMask::Data);
    else return fail(Errc::InvalidArgument, "A mask is operands, scalars, addresses or data: " + m);
  }
  return pattern;
}

Result<search::BytePattern> pattern_of(listing::ListingModel& model, const What& what) {
  auto pattern = masked_pattern_of(model, what);
  if (!pattern) return std::unexpected(pattern.error());
  return search::combined(*pattern);
}

}  // namespace

/// java.net.URI's quoting in its multi-argument constructors: what's legal in a path (or a query
/// and fragment) kept, characters past ASCII too, the rest %-escaped as UTF-8.
static std::string uri_quote(std::string_view text, bool query) {
  static constexpr std::string_view kPath = "_-!.~'()*,;:$&+=/@";
  static constexpr std::string_view kQuery = "_-!.~'()*,;:$&+=/@?[]";
  std::string out;
  for (const char c : text) {
    const auto u = static_cast<unsigned char>(c);
    if (u >= 0x80 || std::isalnum(u) != 0 || (query ? kQuery : kPath).find(c) != std::string_view::npos) {
      out.push_back(c);
    } else {
      static constexpr char kHex[] = "0123456789ABCDEF";
      out += '%';
      out += kHex[u >> 4];
      out += kHex[u & 15];
    }
  }
  return out;
}

const std::vector<Format>& formats() {
  static const std::vector<Format> all = {
      // Ghidra's Copy Special, in its order.
      {"code", "Formatted Code", "Code", Takes::CodeUnits, true},
      {"assembly", "Assembly Code", "Code", Takes::CodeUnits, true},
      {"labels_comments", "Labels and Comments", "Markup", Takes::CodeUnits, true},
      {"labels", "Labels", "Markup", Takes::CodeUnits, true},
      {"comments", "Comments", "Markup", Takes::CodeUnits, true},
      {"bytes", "Byte String", "Bytes", Takes::Bytes, true},
      {"bytes_no_spaces", "Byte String (No Spaces)", "Bytes", Takes::Bytes, true},
      {"python_bytes", "Python Byte String", "Bytes", Takes::Bytes, true},
      {"python_list", "Python List", "Bytes", Takes::Bytes, true},
      {"c_array", "C Array", "Bytes", Takes::Bytes, true},
      {"address", "Address", "Addresses", Takes::Addresses, true},
      {"address_offset", "Address with Offset", "Addresses", Takes::Addresses, true},
      {"file_offset", "Byte Source Offset", "Addresses", Takes::Addresses, true},
      {"function_offset", "Function Offset", "Addresses", Takes::Addresses, true},
      {"imagebase_offset", "Image Base Offset", "Addresses", Takes::Addresses, true},
      {"block_offset", "Memory Block Offset", "Addresses", Takes::Addresses, true},
      {"ghidra_url", "Local GhidraURL", "Addresses", Takes::Addresses, true},
      // Geryon's.
      {"rust", "Rust Byte String", "Bytes", Takes::Bytes, false},
      {"go", "Go Byte Slice", "Bytes", Takes::Bytes, false},
      {"java", "Java Byte Array", "Bytes", Takes::Bytes, false},
      {"csharp", "C# Byte Array", "Bytes", Takes::Bytes, false},
      {"escaped", "Escaped String (\\x)", "Bytes", Takes::Bytes, false},
      {"base64", "Base64", "Bytes", Takes::Bytes, false},
      {"yara", "YARA Hex String (Masked)", "Bytes", Takes::Bytes, false},
      {"pattern", "Search Pattern (Masked)", "Bytes", Takes::Bytes, false},
      // Selected Instructions (with comments): a line each, its text after it.
      {"pattern_commented", "Search Pattern with Comments (Masked)", "Bytes", Takes::Bytes, false},
  };
  return all;
}

const Format* format(std::string_view id) {
  const auto& all = formats();
  const auto it = std::ranges::find(all, id, &Format::id);
  return it == all.end() ? nullptr : &*it;
}

Result<std::string> copy_as(listing::ListingModel& model, std::string_view id, const What& what) {
  const Format* f = format(id);
  if (f == nullptr) return fail(Errc::NotFound, "No copy format " + std::string(id));
  const program::Program& p = model.program();
  if (id == "ghidra_url") {
    // DomainFile.getLocalProjectURL(the location's address), as java.net.URI quotes it.
    if (what.project_dir.empty() || what.program_path.empty()) return fail(Errc::InvalidArgument, "The program isn't in a project");
    return "ghidra:" + uri_quote(what.project_dir + "/" + what.project_name, false) + "?" + uri_quote(what.program_path, true) + "#" +
           uri_quote(program::ghidra_address_string(what.cursor), true);
  }
  if (id == "labels_comments" || id == "labels" || id == "comments") {
    // copyLabelsComments over getSelectedAddresses: the selection, or the code unit at the cursor.
    program::AddressSet set = what.selection;
    if (set.empty()) {
      const Address unit = model.containing(what.cursor).value_or(what.cursor);
      set.add(unit, model.unit_end(unit));
    }
    const bool labels = id != "comments", comments = id != "labels";
    return markup_json(markup_infos(model, set, labels, comments), labels, comments);
  }
  if (f->takes == Takes::Addresses) {
    const std::vector<Address> places = places_of(what);
    if (places.empty()) return fail(Errc::InvalidArgument, "Nothing is chosen to copy");
    std::vector<std::string> out;
    for (const Address a : places) {
      if (id == "address") {
        out.push_back(program::ghidra_address_string(a));
      } else if (id == "address_offset") {
        // CodeBrowserClipboardProvider.copySymbolString.
        const program::Function* fn = model.function_containing(a);
        if (fn == nullptr || fn->symbol == nullptr) {
          out.push_back(program::ghidra_address_string(a));
          continue;
        }
        const std::string name = model.symbols().path(*fn->symbol);
        if (a == fn->entry) out.push_back(name);
        else if (fn->entry < a) out.push_back(name + " + 0x" + hex_number(a.offset - fn->entry.offset));
        else out.push_back(name + " - 0x" + hex_number(fn->entry.offset - a.offset));
      } else if (id == "file_offset") {
        out.push_back(file_offset(p, a));
      } else if (id == "function_offset") {
        const program::Function* fn = model.function_containing(a);
        out.push_back(fn != nullptr && fn->entry.space == a.space && fn->entry <= a ? hex_number(a.offset - fn->entry.offset) : "<NO_OFFSET>");
      } else if (id == "imagebase_offset") {
        const Address base = p.image_base();
        out.push_back(base.space == a.space && base <= a ? hex_number(a.offset - base.offset) : "<NO_OFFSET>");
      } else if (id == "block_offset") {
        const program::MemoryBlock* b = p.block_at(a);
        out.push_back(b != nullptr ? hex_number(a.offset - b->start.offset) : "<NO_OFFSET>");
      }
    }
    return lines(out);
  }
  if (f->takes == Takes::CodeUnits) {
    const std::vector<Address> units = units_of(model, what, 100000);
    if (units.empty()) return fail(Errc::InvalidArgument, "Nothing is chosen to copy");
    if (id == "assembly") {
      // copyAssembly: each instruction's toString(), a line each, data left out.
      std::string out;
      program::InstructionReader& reader = model.instruction_reader();
      for (const Address a : units) {
        const program::InstructionReader::Stored* stored = reader.find(a);
        if (stored == nullptr) continue;
        auto in = reader.get(*stored);
        if (!in) continue;
        out += in->text() + "\n";
      }
      return out;
    }
    std::vector<std::string> out;
    for (const Address a : units) {
      const program::Symbol* s = model.primary_symbol(a);
      if (s != nullptr) out.push_back(model.symbols().name(*s) + ":");
      const Address end = model.unit_end(a);
      const std::vector<std::uint8_t> bytes = model.bytes(a, static_cast<int>(std::min<std::uint64_t>(end.offset - a.offset + 1, 64)));
      std::string row = program::ghidra_address_string(a) + "  " + joined(bytes, "", " ");
      row.resize(std::max<std::size_t>(row.size(), program::ghidra_address_string(a).size() + 2 + 3 * 8), ' ');
      out.push_back(row + "  " + model.code_unit_text(a));
    }
    return lines(out);
  }
  if (id == "pattern_commented") {
    auto pattern = masked_pattern_of(model, what);
    if (!pattern) return std::unexpected(pattern.error());
    std::vector<std::string> out;
    for (const search::PatternRow& row : pattern->rows) {
      search::InstructionPattern one;
      one.rows.push_back(row);
      out.push_back(search::combined(one).text() + "  // " + model.code_unit_text(row.address));
    }
    return lines(out);
  }
  if (id == "yara" || id == "pattern") {
    auto pattern = pattern_of(model, what);
    if (!pattern) return std::unexpected(pattern.error());
    if (id == "pattern") return pattern->text();
    std::string y = search::yara_string(*pattern);
    while (!y.empty() && y.back() == ' ') y.pop_back();
    return "{ " + y + " }";
  }
  auto got = bytes_of(model, what);
  if (!got) return std::unexpected(got.error());
  const std::vector<std::uint8_t>& b = *got;
  // ByteCopier's, as Ghidra writes them.
  if (id == "bytes") return joined(b, "", " ");
  if (id == "bytes_no_spaces") return joined(b, "", "");
  if (id == "python_bytes") return "b'" + joined(b, "\\x", "") + "'";
  if (id == "python_list") return "[ " + joined(b, "0x", ", ") + " ]";
  if (id == "c_array") return "{ " + joined(b, "0x", ", ") + " }";
  if (id == "rust") return "b\"" + joined(b, "\\x", "") + "\"";
  if (id == "go") return "[]byte{" + joined(b, "0x", ", ") + "}";
  if (id == "csharp") return "new byte[] { " + joined(b, "0x", ", ") + " }";
  if (id == "escaped") return joined(b, "\\x", "");
  if (id == "base64") return base64(b);
  if (id == "java") {
    // Java's bytes are signed: those past 0x7f are cast.
    std::string out = "new byte[] { ";
    for (std::size_t i = 0; i < b.size(); ++i) {
      if (i > 0) out += ", ";
      out += b[i] > 0x7f ? "(byte) 0x" + hex2(b[i]) : "0x" + hex2(b[i]);
    }
    return out + " }";
  }
  return fail(Errc::NotFound, "No copy format " + std::string(id));
}

std::optional<std::vector<std::byte>> parse_bytes(std::string_view given) {
  std::string_view t = given;
  const auto trim = [](std::string_view& s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) s.remove_suffix(1);
  };
  trim(t);
  if (t.empty()) return std::nullopt;
  const auto digit = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::vector<std::byte> out;
  // A string of escapes: b'\x41…', b"\x41…", "\x41…", \x41…, with printable characters between.
  auto strip = [&](std::string_view s, std::string_view open, std::string_view close) -> std::optional<std::string_view> {
    if (s.size() >= open.size() + close.size() && s.starts_with(open) && s.ends_with(close)) return s.substr(open.size(), s.size() - open.size() - close.size());
    return std::nullopt;
  };
  std::optional<std::string_view> escaped;
  for (const auto& [open, close] : std::vector<std::pair<std::string_view, std::string_view>>{{"b'", "'"}, {"b\"", "\""}, {"\"", "\""}, {"'", "'"}}) {
    if (!escaped) escaped = strip(t, open, close);
  }
  if (!escaped && t.starts_with("\\x")) escaped = t;
  if (escaped) {
    const std::string_view s = *escaped;
    for (std::size_t i = 0; i < s.size();) {
      if (s[i] == '\\' && i + 1 < s.size()) {
        const char e = s[i + 1];
        if (e == 'x') {
          if (i + 3 >= s.size()) return std::nullopt;  // two digits after \x
          const int hi = digit(s[i + 2]), lo = digit(s[i + 3]);
          if (hi < 0 || lo < 0) return std::nullopt;
          out.push_back(static_cast<std::byte>(hi * 16 + lo));
          i += 4;
          continue;
        }
        const char plain = e == 'n' ? '\n' : e == 'r' ? '\r' : e == 't' ? '\t' : e == '0' ? '\0' : e == '\\' ? '\\' : e == '\'' ? '\'' : e == '"' ? '"' : '\x01';
        if (plain == '\x01') return std::nullopt;
        out.push_back(static_cast<std::byte>(plain));
        i += 2;
        continue;
      }
      out.push_back(static_cast<std::byte>(static_cast<unsigned char>(s[i])));
      ++i;
    }
    if (out.empty()) return std::nullopt;
    return out;
  }
  // A list of numbers: [ 0x41, 0x42 ], { 0x41 }, []byte{…}, new byte[] { (byte) 0x90 }.
  std::string_view list = t;
  for (const std::string_view lead : {std::string_view("new byte[]"), std::string_view("[]byte")}) {
    if (list.starts_with(lead)) {
      list.remove_prefix(lead.size());
      trim(list);
    }
  }
  if ((list.starts_with('[') && list.ends_with(']')) || (list.starts_with('{') && list.ends_with('}'))) {
    list = list.substr(1, list.size() - 2);
    std::size_t start = 0;
    while (start <= list.size()) {
      std::size_t comma = list.find(',', start);
      if (comma == std::string_view::npos) comma = list.size();
      std::string_view item = list.substr(start, comma - start);
      start = comma + 1;
      trim(item);
      if (item.starts_with("(byte)")) {
        item.remove_prefix(6);
        trim(item);
      }
      if (item.empty()) {
        if (comma == list.size()) break;
        return std::nullopt;
      }
      unsigned value = 0;
      if (item.size() > 2 && item[0] == '0' && (item[1] == 'x' || item[1] == 'X')) {
        item.remove_prefix(2);
        if (item.empty() || item.size() > 2) return std::nullopt;
        for (const char c : item) {
          const int d = digit(c);
          if (d < 0) return std::nullopt;
          value = value * 16 + static_cast<unsigned>(d);
        }
      } else {
        for (const char c : item) {
          if (c < '0' || c > '9') return std::nullopt;
          value = value * 10 + static_cast<unsigned>(c - '0');
          if (value > 255) return std::nullopt;
        }
      }
      out.push_back(static_cast<std::byte>(value));
      if (comma == list.size()) break;
    }
    if (out.empty()) return std::nullopt;
    return out;
  }
  // Hex digits, spaces allowed between bytes.
  std::string digits;
  for (const char c : t) {
    if (std::isspace(static_cast<unsigned char>(c)) != 0) continue;
    if (digit(c) < 0) return std::nullopt;
    digits += c;
  }
  if (digits.empty() || digits.size() % 2 != 0) return std::nullopt;
  for (std::size_t i = 0; i < digits.size(); i += 2) out.push_back(static_cast<std::byte>(digit(digits[i]) * 16 + digit(digits[i + 1])));
  return out;
}

}  // namespace geryon::copy
