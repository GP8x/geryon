#include "geryon/ai/endpoints.hh"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <format>
#include <fstream>

#include "geryon/base/file.hh"

namespace geryon::ai {

namespace {

[[nodiscard]] std::string lower(std::string_view s) {
  std::string out(s);
  std::ranges::transform(out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

/// The host alone, without its port or an IPv6 address's brackets.
[[nodiscard]] std::string bare_host(std::string_view host_port) {
  if (host_port.starts_with('[')) {
    const std::size_t close = host_port.find(']');
    return std::string(host_port.substr(1, close == std::string_view::npos ? std::string_view::npos : close - 1));
  }
  const std::size_t colon = host_port.rfind(':');
  return std::string(colon == std::string_view::npos ? host_port : host_port.substr(0, colon));
}

[[nodiscard]] bool loopback(std::string_view host) {
  if (host == "localhost" || host.ends_with(".localhost") || host == "::1") return true;
  if (!host.starts_with("127.")) return false;
  // 127.0.0.0/8, dotted.
  int dots = 0;
  for (const char c : host) {
    if (c == '.') {
      ++dots;
    } else if (std::isdigit(static_cast<unsigned char>(c)) == 0) {
      return false;
    }
  }
  return dots == 3;
}

}  // namespace

std::string host_of(std::string_view url) {
  std::string_view rest = url;
  if (const std::size_t scheme = rest.find("://"); scheme != std::string_view::npos) rest.remove_prefix(scheme + 3);
  rest = rest.substr(0, rest.find_first_of("/?#"));
  if (const std::size_t at = rest.rfind('@'); at != std::string_view::npos) rest.remove_prefix(at + 1);  // user:password@
  return lower(rest);
}

bool trusted(std::string_view url, const settings::StringList& trusted_hosts) {
  const std::string host_port = host_of(url);
  const std::string host = bare_host(host_port);
  if (loopback(host)) return true;
  return std::ranges::any_of(trusted_hosts, [&](const std::string& t) {
    const std::string want = lower(t);
    return want == host_port || want == host;
  });
}

bool private_address(std::string_view url) {
  const std::string host = bare_host(host_of(url));
  if (host.empty() || loopback(host)) return false;
  // IPv4, dotted: its four parts.
  int parts[4] = {-1, -1, -1, -1};
  int n = 0;
  bool dotted = true;
  for (std::size_t i = 0; i < host.size() && dotted;) {
    std::size_t j = i;
    while (j < host.size() && std::isdigit(static_cast<unsigned char>(host[j])) != 0) ++j;
    if (j == i || j - i > 3 || n == 4) {
      dotted = false;
      break;
    }
    parts[n++] = std::stoi(host.substr(i, j - i));
    if (j == host.size()) break;
    if (host[j] != '.') dotted = false;
    i = j + 1;
  }
  if (dotted && n == 4) {
    return parts[0] == 10 || (parts[0] == 172 && parts[1] >= 16 && parts[1] <= 31) || (parts[0] == 192 && parts[1] == 168) || (parts[0] == 169 && parts[1] == 254);
  }
  // IPv6: unique local addresses.
  if (host.find(':') != std::string::npos) return host.starts_with("fc") || host.starts_with("fd");
  if (host.find('.') == std::string::npos) return true;
  return std::ranges::any_of(std::initializer_list<std::string_view>{".local", ".lan", ".internal", ".home.arpa"}, [&](std::string_view s) { return host.ends_with(s); });
}

Reach reach(std::string_view url, const settings::StringList& trusted_hosts) {
  if (trusted(url, {})) return Reach::Local;
  return trusted(url, trusted_hosts) ? Reach::Trusted : Reach::Remote;
}

Consent::Consent(std::filesystem::path file) : file_(std::move(file)) {
  if (file_.empty()) return;
  auto text = read_text_file(file_);
  if (!text) return;
  try {
    const nlohmann::json j = nlohmann::json::parse(*text);
    for (const auto& h : j.value("hosts", nlohmann::json::array())) {
      if (h.is_string()) hosts_.insert(h.get<std::string>());
    }
  } catch (const nlohmann::json::exception&) {
    // A file that doesn't read gives no consent: each host is asked again.
  }
}

bool Consent::given(std::string_view host) const {
  std::lock_guard lock(mutex_);
  return hosts_.contains(lower(host));
}

Result<void> Consent::give(std::string_view host) {
  {
    std::lock_guard lock(mutex_);
    hosts_.insert(lower(host));
  }
  return save();
}

Result<void> Consent::withdraw(std::string_view host) {
  {
    std::lock_guard lock(mutex_);
    hosts_.erase(lower(host));
  }
  return save();
}

std::set<std::string> Consent::hosts() const {
  std::lock_guard lock(mutex_);
  return hosts_;
}

Result<void> Consent::save() const {
  if (file_.empty()) return {};
  nlohmann::json j;
  {
    std::lock_guard lock(mutex_);
    j["hosts"] = hosts_;
  }
  std::error_code ec;
  std::filesystem::create_directories(file_.parent_path(), ec);
  return write_file_atomic(file_, j.dump(2) + "\n");
}

AuditLog::AuditLog(std::filesystem::path file, bool bodies) : file_(std::move(file)), bodies_(bodies) {}

Result<void> AuditLog::add(const AuditEntry& e) {
  if (file_.empty()) return {};
  nlohmann::json line = {{"time", std::format("{:%FT%TZ}", std::chrono::floor<std::chrono::milliseconds>(std::chrono::system_clock::now()))},
                         {"kind", e.kind},
                         {"client", e.client},
                         {"profile", e.profile},
                         {"endpoint", e.endpoint},
                         {"model", e.model},
                         {"prompt_tokens", e.prompt_tokens},
                         {"completion_tokens", e.completion_tokens},
                         {"cached_tokens", e.cached_tokens},
                         {"ms", static_cast<std::int64_t>(e.ms)}};
  if (!e.error.empty()) line["error"] = e.error;
  if (bodies_) {
    if (!e.request.is_null()) line["request"] = e.request;
    if (!e.response.is_null()) line["response"] = e.response;
  }
  const std::string text = line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n";
  std::lock_guard lock(mutex_);
  std::error_code ec;
  std::filesystem::create_directories(file_.parent_path(), ec);
  std::FILE* f = std::fopen(file_.c_str(), "a");
  if (f == nullptr) return fail(Errc::Io, "the audit log can't be written: " + file_.string());
  const bool ok = std::fwrite(text.data(), 1, text.size(), f) == text.size();
  std::fclose(f);
  if (!ok) return fail(Errc::Io, "the audit log can't be written: " + file_.string());
  return {};
}

Result<AuditTotals> audit_totals(const std::filesystem::path& file, std::string_view since) {
  AuditTotals totals;
  std::error_code ec;
  if (!std::filesystem::exists(file, ec)) return totals;
  std::ifstream in(file, std::ios::binary);
  if (!in) return fail(Errc::Io, "the audit log can't be read: " + file.string());
  static constexpr std::string_view kTime = "\"time\":\"";
  std::string line;
  while (std::getline(in, line)) {
    // Its time first, without reading the rest (a line with bodies is long).
    const std::size_t at = line.find(kTime);
    if (at == std::string::npos) continue;
    const std::size_t from = at + kTime.size();
    const std::size_t to = line.find('"', from);
    if (to == std::string::npos || std::string_view(line).substr(from, to - from) < since) continue;
    const nlohmann::json j = nlohmann::json::parse(line, nullptr, false);
    if (!j.is_object()) continue;
    ++totals.requests;
    const std::int64_t sent = j.contains("prompt_tokens") && j["prompt_tokens"].is_number_integer() ? j["prompt_tokens"].get<std::int64_t>() : 0;
    const std::int64_t got = j.contains("completion_tokens") && j["completion_tokens"].is_number_integer() ? j["completion_tokens"].get<std::int64_t>() : 0;
    totals.prompt_tokens += sent;
    totals.completion_tokens += got;
    if (const auto p = j.find("profile"); p != j.end() && p->is_string()) {
      auto& by = totals.by_profile[p->get<std::string>()];
      by.first += sent;
      by.second += got;
    }
    if (const auto c = j.find("client"); c != j.end() && c->is_string() && !c->get<std::string>().empty()) {
      auto& by = totals.by_client[c->get<std::string>()];
      ++by.first;
      by.second += sent + got;
    }
  }
  return totals;
}

}  // namespace geryon::ai
