#include "geryon/program/provenance_records.hh"

#include <cstdio>

#include <nlohmann/json.hpp>

#include "geryon/program/program.hh"

namespace geryon::program {

namespace {

using json = nlohmann::json;

std::string text_of(const json& j, const char* key) {
  const auto it = j.find(key);
  return it != j.end() && it->is_string() ? it->get<std::string>() : std::string();
}

bool flag_of(const json& j, const char* key) {
  const auto it = j.find(key);
  return it != j.end() && it->is_boolean() && it->get<bool>();
}

json to_object(const ProvenanceRecord& r) {
  json out = json::object();
  if (!r.plain.empty()) {
    out["plain"] = r.plain;
    return out;
  }
  out["ai"] = r.ai;
  out["reviewed"] = r.reviewed;
  out["hash"] = r.hash;
  const auto put = [&](const char* key, const std::string& v) {
    if (!v.empty()) out[key] = v;
  };
  put("model", r.model);
  put("profile", r.profile);
  put("client", r.client);
  put("run", r.run);
  put("reason", r.reason);
  put("previous", r.previous);
  put("previous_source", r.previous_source);
  put("time", r.time);
  put("reviewer", r.reviewer);
  if (r.confidence >= 0) out["confidence"] = r.confidence;
  put("source", r.source);
  put("note", r.note);
  if (r.length >= 0) out["length"] = r.length;
  return out;
}

ProvenanceRecord from_object(const json& j) {
  ProvenanceRecord r;
  r.plain = text_of(j, "plain");
  r.ai = flag_of(j, "ai");
  r.reviewed = flag_of(j, "reviewed");
  r.hash = text_of(j, "hash");
  r.model = text_of(j, "model");
  r.profile = text_of(j, "profile");
  r.client = text_of(j, "client");
  r.run = text_of(j, "run");
  r.reason = text_of(j, "reason");
  r.previous = text_of(j, "previous");
  r.previous_source = text_of(j, "previous_source");
  r.time = text_of(j, "time");
  r.reviewer = text_of(j, "reviewer");
  if (const auto it = j.find("confidence"); it != j.end() && it->is_number_integer()) {
    const auto c = it->get<std::int64_t>();
    r.confidence = c >= 0 && c <= 100 ? static_cast<int>(c) : -1;
  }
  r.source = text_of(j, "source");
  r.note = text_of(j, "note");
  if (const auto it = j.find("length"); it != j.end() && it->is_number_integer() && it->get<std::int64_t>() >= 0) r.length = it->get<std::int64_t>();
  return r;
}

}  // namespace

std::string about_name(std::int64_t symbol) { return "name:" + std::to_string(symbol); }
std::string about_plain(std::int64_t symbol) { return "plain:" + std::to_string(symbol); }
std::string about_variable(std::string_view storage) { return "var:" + std::string(storage); }
std::string about_comment(std::string_view kind) { return "comment:" + std::string(kind); }

std::string ProvenanceRecord::to_json() const { return to_object(*this).dump(); }

std::optional<ProvenanceRecord> ProvenanceRecord::from_json(std::string_view text) {
  const json j = json::parse(text, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return std::nullopt;
  return from_object(j);
}

std::string content_hash(std::string_view content) {
  // FNV-1a, 64 bits: whether an item is as it was applied, not a secret.
  std::uint64_t h = 0xcbf29ce484222325ULL;
  for (const char c : content) {
    h ^= static_cast<unsigned char>(c);
    h *= 0x100000001b3ULL;
  }
  char out[24];
  std::snprintf(out, sizeof out, "f1:%016llx", static_cast<unsigned long long>(h));
  return out;
}

std::string hex_bytes(std::span<const std::byte> bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const std::byte b : bytes) {
    out += kDigits[static_cast<unsigned>(b) >> 4];
    out += kDigits[static_cast<unsigned>(b) & 0xf];
  }
  return out;
}

std::optional<std::vector<std::byte>> bytes_of_hex(std::string_view hex) {
  if (hex.size() % 2 != 0) return std::nullopt;
  const auto digit = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::vector<std::byte> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int hi = digit(hex[i]), lo = digit(hex[i + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    out.push_back(static_cast<std::byte>(hi * 16 + lo));
  }
  return out;
}

std::optional<ProvenanceRecords::AtAddress> ProvenanceRecords::parse_row(std::string_view text) {
  const json j = json::parse(text, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return std::nullopt;
  AtAddress out;
  for (const auto& [about, value] : j.items()) {
    if (value.is_object()) out.emplace(about, from_object(value));
  }
  return out;
}

std::string ProvenanceRecords::write_row(const AtAddress& records) {
  json out = json::object();
  for (const auto& [about, r] : records) out[about] = to_object(r);
  return out.dump();
}

Result<ProvenanceRecords> ProvenanceRecords::load(const Program& program) {
  ProvenanceRecords out;
  const db::TableInfo* table = program.db().find_table(kProvenanceTable);
  if (table == nullptr || table->schema.columns.size() != 1 || table->schema.columns[0].type.kind != db::FieldKind::String) return out;
  auto scanned = program.db().scan(*table, [&](const db::Record& row) {
    if (auto records = parse_row(row.values[0].bytes)) out.records_[program.decode(row.key.integer)] = std::move(*records);
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  return out;
}

void ProvenanceRecords::apply(Address at, const std::string* value) {
  ++generation_;
  if (value == nullptr) {
    records_.erase(at);
    return;
  }
  auto records = parse_row(*value);
  if (!records || records->empty()) {
    records_.erase(at);
    return;
  }
  records_[at] = std::move(*records);
}

const ProvenanceRecord* ProvenanceRecords::find(Address at, std::string_view about) const {
  const auto it = records_.find(at);
  if (it == records_.end()) return nullptr;
  const auto found = it->second.find(about);
  return found == it->second.end() ? nullptr : &found->second;
}

const ProvenanceRecords::AtAddress* ProvenanceRecords::at(Address a) const {
  const auto it = records_.find(a);
  return it == records_.end() ? nullptr : &it->second;
}

}  // namespace geryon::program
