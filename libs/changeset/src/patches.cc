#include "geryon/changeset/patches.hh"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>

#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::changeset {

namespace {

using program::Address;

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

/// A .1337 line's number for an address: from the image base, or its offset in the file.
std::optional<std::uint64_t> number_of(const program::Program& p, Address a, bool rva) {
  if (rva) {
    const Address base = p.image_base();
    if (a.space != base.space || a.offset < base.offset) return std::nullopt;
    return a.offset - base.offset;
  }
  const program::MemoryBlock* block = p.block_at(a);
  if (block == nullptr) return std::nullopt;
  const std::uint64_t in_block = a.offset - block->start.offset;
  for (const program::SubBlock& s : block->subs) {
    if (s.type != program::SubBlock::FileBytes || in_block < s.offset || in_block >= s.offset + s.length) continue;
    const auto fb = std::ranges::find(p.file_bytes(), static_cast<std::int64_t>(s.int_data), &program::FileBytes::id);
    if (fb == p.file_bytes().end()) return std::nullopt;
    return static_cast<std::uint64_t>(fb->file_offset) + static_cast<std::uint64_t>(s.long_data) + (in_block - s.offset);
  }
  return std::nullopt;
}

std::optional<Address> address_of(const program::Program& p, std::uint64_t number, bool rva) {
  if (rva) {
    const Address base = p.image_base();
    const Address a{base.space, base.offset + number};
    if (a.offset < base.offset || p.block_at(a) == nullptr) return std::nullopt;
    return a;
  }
  for (const program::MemoryBlock& block : p.blocks()) {
    for (const program::SubBlock& s : block.subs) {
      if (s.type != program::SubBlock::FileBytes) continue;
      const auto fb = std::ranges::find(p.file_bytes(), static_cast<std::int64_t>(s.int_data), &program::FileBytes::id);
      if (fb == p.file_bytes().end()) continue;
      const auto first = static_cast<std::uint64_t>(fb->file_offset) + static_cast<std::uint64_t>(s.long_data);
      if (number >= first && number < first + s.length) return Address{block.start.space, block.start.offset + s.offset + (number - first)};
    }
  }
  return std::nullopt;
}

Item patch_item(Address at, Value::Bytes bytes, const std::string& note) {
  Item item;
  item.op = "patch";
  item.fields.emplace_back("address", Value::text(at.str()));
  item.fields.emplace_back("hex", Value::bytes(std::move(bytes)));
  if (!note.empty()) item.fields.emplace_back("note", Value::text(note));
  return item;
}

}  // namespace

ChangeSet patches_changeset(const std::vector<listing::PatchRow>& rows, std::string label) {
  ChangeSet cs;
  cs.label = std::move(label);
  for (const listing::PatchRow& row : rows) {
    Value::Bytes bytes;
    bytes.reserve(row.current.size());
    for (const std::byte b : row.current) bytes.push_back(static_cast<std::uint8_t>(b));
    cs.items.push_back(patch_item(row.address, std::move(bytes), row.record ? row.record->note : std::string()));
  }
  return cs;
}

std::string patches_1337(const program::Program& p, const std::vector<listing::PatchRow>& rows, bool rva, std::vector<std::string>* left_out) {
  const int width = p.pointer_size() >= 8 ? 16 : 8;
  std::string out = ">" + p.name() + "\n";
  char line[64];
  for (const listing::PatchRow& row : rows) {
    for (std::size_t i = 0; i < row.current.size() && i < row.original.size(); ++i) {
      if (row.current[i] == row.original[i]) continue;
      const Address a{row.address.space, row.address.offset + i};
      const std::optional<std::uint64_t> n = number_of(p, a, rva);
      if (!n) {
        if (left_out != nullptr) left_out->push_back(program::ghidra_address_string(a));
        continue;
      }
      std::snprintf(line, sizeof line, "%0*llX:%02X->%02X\n", width, static_cast<unsigned long long>(*n), static_cast<unsigned>(row.original[i]), static_cast<unsigned>(row.current[i]));
      out += line;
    }
  }
  return out;
}

Result<std::map<std::string, std::vector<Entry1337>>> read_1337(const std::string& text) {
  std::map<std::string, std::vector<Entry1337>> out;
  std::string module;
  std::size_t start = 0, line_number = 0;
  const auto hex_number = [](const std::string& s, std::uint64_t limit) -> std::optional<std::uint64_t> {
    if (s.empty() || s.size() > 16) return std::nullopt;
    std::uint64_t v = 0;
    for (const char c : s) {
      const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
      if (d < 0) return std::nullopt;
      v = v * 16 + static_cast<std::uint64_t>(d);
    }
    if (v > limit) return std::nullopt;
    return v;
  };
  while (start < text.size()) {
    std::size_t end = text.find('\n', start);
    if (end == std::string::npos) end = text.size();
    std::string line = text.substr(start, end - start);
    start = end + 1;
    ++line_number;
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) line.erase(0, 1);
    if (line.empty()) continue;
    if (line.front() == '>') {
      module = line.substr(1);
      continue;
    }
    const std::size_t colon = line.find(':'), arrow = line.find("->");
    std::optional<std::uint64_t> n, was, now;
    if (colon != std::string::npos && arrow != std::string::npos && colon < arrow) {
      n = hex_number(line.substr(0, colon), ~std::uint64_t{0});
      was = hex_number(line.substr(colon + 1, arrow - colon - 1), 0xff);
      now = hex_number(line.substr(arrow + 2), 0xff);
    }
    if (!n || !was || !now) return fail(Errc::Parse, "line " + std::to_string(line_number) + " isn't NUMBER:OLD->NEW in hex: " + line);
    out[module].push_back({*n, static_cast<std::uint8_t>(*was), static_cast<std::uint8_t>(*now)});
  }
  if (out.empty()) return fail(Errc::Parse, "no patches in the file");
  return out;
}

bool looks_like_1337(const std::string& text) {
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
    if (c == '>') return true;
    const std::size_t end = text.find('\n', i);
    const std::string line = text.substr(i, end == std::string::npos ? std::string::npos : end - i);
    return line.find("->") != std::string::npos && line.find(':') != std::string::npos && line.find('{') == std::string::npos;
  }
  return false;
}

Result<ChangeSet> changeset_from_1337(const program::Program& p, const std::string& text, bool rva, bool force, const std::string& note, std::string label) {
  auto read = read_1337(text);
  if (!read) return std::unexpected(read.error());
  const std::vector<Entry1337>* entries = nullptr;
  if (read->size() == 1) entries = &read->begin()->second;
  for (const auto& [module, list] : *read) {
    if (entries == nullptr && lower(module) == lower(p.name())) entries = &list;
  }
  if (entries == nullptr) {
    std::string names;
    for (const auto& [module, list] : *read) names += (names.empty() ? "" : ", ") + module;
    return fail(Errc::NotFound, "the file patches " + names + ", none of them " + p.name());
  }
  std::map<Address, std::uint8_t> bytes;
  for (const Entry1337& e : *entries) {
    const std::optional<Address> a = address_of(p, e.number, rva);
    if (!a) {
      char why[96];
      std::snprintf(why, sizeof why, "no address at %s %llx", rva ? "RVA" : "file offset", static_cast<unsigned long long>(e.number));
      return fail(Errc::NotFound, why);
    }
    std::array<std::byte, 1> now{};
    if (auto r = p.read(*a, now); !r) return std::unexpected(r.error());
    const auto byte = static_cast<std::uint8_t>(now[0]);
    if (!force && byte != e.old_byte && byte != e.new_byte) {
      char why[160];
      std::snprintf(why, sizeof why, "the byte at %s is %02x, not %02x as the patch has it", program::ghidra_address_string(*a).c_str(), static_cast<unsigned>(byte), e.old_byte);
      return fail(Errc::InvalidArgument, why);
    }
    bytes[*a] = e.new_byte;
  }
  ChangeSet cs;
  cs.label = std::move(label);
  std::optional<Address> run_start;
  Value::Bytes run;
  const auto flush = [&] {
    if (!run_start) return;
    cs.items.push_back(patch_item(*run_start, std::move(run), note));
    run_start.reset();
    run.clear();
  };
  for (const auto& [a, b] : bytes) {
    if (run_start && !(a.space == run_start->space && a.offset == run_start->offset + run.size())) flush();
    if (!run_start) run_start = a;
    run.push_back(b);
  }
  flush();
  return cs;
}

}  // namespace geryon::changeset
