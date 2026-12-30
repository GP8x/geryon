#include "geryon/ai/transcript.hh"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <functional>

#include "geryon/base/file.hh"
#include "geryon/base/json_field.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;

std::string text_of(const json& j, const char* key) { return json_field(j, key, ""); }

bool safe_name(const std::string& chat) {
  return !chat.empty() && chat.size() < 200 && std::ranges::all_of(chat, [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_'; });
}

}  // namespace

std::string utc_now() { return utc_days_ago(0); }

std::string utc_days_ago(int days) {
  const std::time_t when = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now() - std::chrono::hours(24) * days);
  std::tm t{};
  gmtime_r(&when, &t);
  char out[32];
  std::strftime(out, sizeof out, "%Y-%m-%dT%H:%M:%SZ", &t);
  return out;
}

json RunRecord::to_json() const {
  return {{"kind", kind},     {"client", client},
          {"run", run},       {"chat", chat},           {"program", program},       {"title", title},
          {"started", started}, {"time", time},          {"steps", steps},           {"max_steps", max_steps},
          {"tokens", tokens},   {"max_tokens", max_tokens}, {"ended", ended},         {"why", why},
          {"changes", changes}, {"steers", steers},       {"from", from},           {"to", to}};
}

RunRecord RunRecord::from_json(const json& j) {
  RunRecord t;
  t.kind = json_field(j, "kind", "agent");
  t.client = text_of(j, "client");
  t.run = text_of(j, "run");
  t.chat = text_of(j, "chat");
  t.program = text_of(j, "program");
  t.title = text_of(j, "title");
  t.started = text_of(j, "started");
  t.time = text_of(j, "time");
  t.steps = json_field(j, "steps", 0);
  t.max_steps = json_field(j, "max_steps", 0);
  t.tokens = json_field(j, "tokens", std::int64_t{0});
  t.max_tokens = json_field(j, "max_tokens", std::int64_t{0});
  t.ended = text_of(j, "ended");
  t.why = text_of(j, "why");
  t.changes = json_field(j, "changes", 0);
  t.steers = json_field(j, "steers", 0);
  t.from = json_field(j, "from", 0);
  t.to = json_field(j, "to", 0);
  return t;
}

namespace {

std::filesystem::path runs_file(const std::filesystem::path& sidecar) { return sidecar / "ai" / "runs.json"; }

}  // namespace

std::vector<RunRecord> kept_runs(const std::filesystem::path& sidecar, const std::string& since) {
  std::vector<RunRecord> out;
  auto text = read_text_file(runs_file(sidecar));
  if (!text) return out;
  const json all = json::parse(*text, nullptr, false);
  if (!all.is_array()) return out;
  for (const json& j : all) {
    if (!j.is_object()) continue;
    RunRecord t = RunRecord::from_json(j);
    if (!t.run.empty() && t.time >= since) out.push_back(std::move(t));
  }
  std::ranges::stable_sort(out, std::greater<>{}, &RunRecord::time);
  return out;
}

std::vector<PinnedNote> read_pinned(const std::filesystem::path& sidecar) {
  std::vector<PinnedNote> out;
  auto text = read_text_file(sidecar / "ai" / "pinned.json");
  if (!text) return out;
  const json all = json::parse(*text, nullptr, false);
  if (!all.is_array()) return out;
  for (const json& n : all) {
    if (!n.is_object()) continue;
    PinnedNote note{json_field(n, "label", ""), json_field(n, "text", "")};
    if (!note.text.empty()) out.push_back(std::move(note));
  }
  return out;
}

Result<void> keep_pinned(const std::filesystem::path& sidecar, const std::vector<PinnedNote>& notes) {
  const std::filesystem::path file = sidecar / "ai" / "pinned.json";
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  return write_file_atomic(file, pinned_context(notes).dump(1));
}

json pinned_context(const std::vector<PinnedNote>& notes) {
  json out = json::array();
  for (const PinnedNote& n : notes) out.push_back({{"label", n.label}, {"text", n.text}});
  return out;
}

Result<void> keep_run(const std::filesystem::path& sidecar, const RunRecord& turn, const std::string& since) {
  std::vector<RunRecord> kept = kept_runs(sidecar, since);
  std::erase_if(kept, [&](const RunRecord& t) { return t.run == turn.run; });
  kept.insert(kept.begin(), turn);
  json all = json::array();
  for (const RunRecord& t : kept) all.push_back(t.to_json());
  std::error_code ec;
  std::filesystem::create_directories(runs_file(sidecar).parent_path(), ec);
  return write_file_atomic(runs_file(sidecar), all.dump(1));
}

json ChatTranscript::history() const {
  json out = json::array();
  for (const json& m : messages) {
    if (m.is_object() && text_of(m, "role") != "system") out.push_back(m);
  }
  return out;
}

int changes_in(const std::vector<KeptChanges>& kept) {
  int n = 0;
  for (const KeptChanges& k : kept) n += static_cast<int>(json_array(k.changes, "items").size());
  return n;
}

json ChatTranscript::to_json() const {
  json shown = json::array();
  for (const ChatEntry& e : entries) {
    json entry = {{"kind", e.kind}, {"text", e.text}};
    if (!e.reasoning.empty()) entry["reasoning"] = e.reasoning;
    if (!e.arguments.empty()) entry["arguments"] = e.arguments;
    if (!e.result.empty()) entry["result"] = e.result;
    if (e.failed) entry["failed"] = true;
    if (!e.function.empty()) entry["function"] = e.function;
    if (!e.selection.empty()) entry["selection"] = e.selection;
    if (!e.changes.empty()) entry["changes"] = e.changes;
    if (!e.navigate.empty()) entry["navigate"] = e.navigate;
    if (!e.mentions.empty()) entry["mentions"] = e.mentions;
    if (!e.with.empty()) entry["with"] = e.with;
    if (!e.along.empty()) entry["along"] = e.along;
    if (!e.by.empty()) entry["by"] = e.by;
    if (!e.filed.empty()) entry["filed"] = e.filed;
    if (!e.when.empty()) entry["when"] = e.when;
    if (e.earlier) entry["earlier"] = true;
    if (e.steer >= 0) entry["steer"] = e.steer;
    if (e.in > 0) entry["in"] = e.in;
    if (e.out > 0) entry["out"] = e.out;
    if (e.cached > 0) entry["cached"] = e.cached;
    if (e.ms >= 0) entry["ms"] = e.ms;
    if (e.history >= 0) entry["history"] = e.history;
    if (!e.follow_ups.empty()) entry["follow_ups"] = e.follow_ups;
    if (e.writes) entry["writes"] = true;
    if (e.staged >= 0) entry["staged"] = e.staged;
    if (e.agent) entry["agent"] = true;
    if (!e.ended.empty()) {
      entry["ended"] = e.ended;
      entry["of"] = e.of;
      entry["steps"] = e.steps;
    }
    shown.push_back(std::move(entry));
  }
  json kept = json::array();
  for (const KeptChanges& k : changes) {
    json one = {{"run", k.run}, {"title", k.title}, {"time", k.time}, {"model", k.model}, {"profile", k.profile}, {"changes", k.changes}};
    if (!k.again.empty()) one["again"] = k.again;
    kept.push_back(std::move(one));
  }
  json out = {{"chat", chat},
          {"program", program},
          {"profile", profile},
          {"model", model},
          {"started", started},
          {"time", time},
          {"messages", messages},
          {"entries", std::move(shown)},
          {"usage", {{"prompt_tokens", usage.prompt_tokens}, {"completion_tokens", usage.completion_tokens}, {"cached_tokens", usage.cached_tokens}}},
          {"tool_calls", tool_calls},
          {"changes", std::move(kept)}};
  if (!title.empty()) out["title"] = title;
  if (pinned) out["pinned"] = true;
  if (agent) out["agent"] = true;
  if (!scope.empty()) out["scope"] = scope;
  if (context.is_object() && !context.empty()) out["context"] = context;
  if (report) out["report"] = true;
  return out;
}

Result<ChatTranscript> ChatTranscript::from_json(const json& j) {
  if (!j.is_object() || !j.contains("chat")) return fail(Errc::Parse, "it isn't a chat's transcript");
  ChatTranscript t;
  t.chat = text_of(j, "chat");
  t.program = text_of(j, "program");
  t.profile = text_of(j, "profile");
  t.model = text_of(j, "model");
  t.title = text_of(j, "title");
  t.time = text_of(j, "time");
  t.started = text_of(j, "started");
  if (const auto it = j.find("pinned"); it != j.end() && it->is_boolean()) t.pinned = it->get<bool>();
  if (const auto it = j.find("agent"); it != j.end() && it->is_boolean()) t.agent = it->get<bool>();
  t.scope = text_of(j, "scope");
  if (const auto c = j.find("context"); c != j.end() && c->is_object()) t.context = *c;
  t.report = json_field(j, "report", false);
  if (t.started.empty()) t.started = t.time;
  if (const auto it = j.find("messages"); it != j.end() && it->is_array()) t.messages = *it;
  if (const auto it = j.find("entries"); it != j.end() && it->is_array()) {
    for (const json& e : *it) {
      if (!e.is_object()) continue;
      ChatEntry entry;
      entry.kind = text_of(e, "kind");
      entry.text = text_of(e, "text");
      entry.reasoning = text_of(e, "reasoning");
      entry.arguments = text_of(e, "arguments");
      entry.result = text_of(e, "result");
      entry.failed = json_field(e, "failed", false);
      entry.function = text_of(e, "function");
      entry.selection = text_of(e, "selection");
      entry.changes = text_of(e, "changes");
      entry.navigate = text_of(e, "navigate");
      if (const auto w = e.find("with"); w != e.end() && w->is_array()) {
        for (const json& one : *w) {
          if (one.is_string()) entry.with.push_back(one.get<std::string>());
        }
      }
      if (const auto m = e.find("mentions"); m != e.end() && m->is_array()) {
        for (const json& one : *m) {
          if (one.is_string()) entry.mentions.push_back(one.get<std::string>());
        }
      }
      entry.when = text_of(e, "when");
      for (const json& one : json_array(e, "filed")) {
        if (one.is_string()) entry.filed.push_back(one.get<std::string>());
      }
      entry.earlier = json_field(e, "earlier", false);
      entry.steer = json_field(e, "steer", -1);
      entry.in = json_field(e, "in", 0);
      entry.out = json_field(e, "out", 0);
      entry.cached = json_field(e, "cached", 0);
      entry.ms = json_field(e, "ms", -1);
      entry.history = json_field(e, "history", -1);
      for (const json& one : json_array(e, "follow_ups")) {
        if (one.is_string()) entry.follow_ups.push_back(one.get<std::string>());
      }
      entry.writes = json_field(e, "writes", false);
      entry.staged = json_field(e, "staged", -1);
      entry.agent = json_field(e, "agent", false);
      entry.ended = text_of(e, "ended");
      entry.of = json_field(e, "of", std::int64_t{0});
      entry.steps = json_field(e, "steps", 0);
      entry.along = json_field(e, "along", "");
      entry.by = json_field(e, "by", "");
      t.entries.push_back(std::move(entry));
    }
  }
  if (const auto it = j.find("usage"); it != j.end() && it->is_object()) {
    t.usage.prompt_tokens = json_field(*it, "prompt_tokens", 0);
    t.usage.completion_tokens = json_field(*it, "completion_tokens", 0);
    t.usage.cached_tokens = json_field(*it, "cached_tokens", 0);
  }
  t.tool_calls = json_field(j, "tool_calls", 0);
  if (const auto it = j.find("changes"); it != j.end() && it->is_array()) {
    for (const json& k : *it) {
      if (!k.is_object() || !k.contains("changes")) continue;
      t.changes.push_back({text_of(k, "run"), text_of(k, "title"), text_of(k, "time"), text_of(k, "model"), text_of(k, "profile"), k["changes"]});
      for (const json& r : json_array(k, "again")) {
        if (r.is_string()) t.changes.back().again.push_back(r.get<std::string>());
      }
    }
  }
  return t;
}

std::filesystem::path transcripts_dir(const std::filesystem::path& sidecar) { return sidecar / "ai" / "transcripts"; }

Result<std::filesystem::path> keep_chat(const std::filesystem::path& sidecar, const ChatTranscript& transcript) {
  if (!safe_name(transcript.chat)) return fail(Errc::InvalidArgument, "a chat's id is letters, digits, - and _");
  const std::filesystem::path file = transcripts_dir(sidecar) / (transcript.chat + ".json");
  if (auto r = write_file_atomic(file, transcript.to_json().dump(1, ' ', false, json::error_handler_t::replace)); !r) return std::unexpected(r.error());
  return file;
}

Result<void> forget_chat(const std::filesystem::path& sidecar, const std::string& chat) {
  if (!safe_name(chat)) return fail(Errc::InvalidArgument, "there's no chat " + chat);
  std::error_code ec;
  std::filesystem::remove(transcripts_dir(sidecar) / (chat + ".json"), ec);
  if (ec) return fail(Errc::Io, "can't delete the chat " + chat + ": " + ec.message());
  return {};
}

Result<ChatTranscript> read_chat(const std::filesystem::path& sidecar, const std::string& chat) {
  if (!safe_name(chat)) return fail(Errc::InvalidArgument, "there's no chat " + chat);
  auto text = read_text_file(transcripts_dir(sidecar) / (chat + ".json"));
  if (!text) return fail(Errc::NotFound, "there's no chat " + chat + " kept in the project");
  const json j = json::parse(*text, nullptr, false);
  if (j.is_discarded()) return fail(Errc::Parse, "the chat " + chat + "'s transcript can't be read");
  return ChatTranscript::from_json(j);
}

std::vector<ChatSummary> list_chats(const std::filesystem::path& sidecar) {
  std::vector<std::pair<ChatSummary, std::filesystem::file_time_type>> found;
  std::error_code ec;
  for (const auto& file : std::filesystem::directory_iterator(transcripts_dir(sidecar), ec)) {
    const std::string name = file.path().filename().string();
    if (!name.starts_with("chat-") || file.path().extension() != ".json") continue;
    auto text = read_text_file(file.path());
    if (!text) continue;
    const json j = json::parse(*text, nullptr, false);
    if (!j.is_object()) continue;
    ChatSummary s;
    s.chat = text_of(j, "chat");
    if (s.chat.empty()) continue;
    s.program = text_of(j, "program");
    s.title = text_of(j, "title");
    s.time = text_of(j, "time");
    if (const auto it = j.find("pinned"); it != j.end() && it->is_boolean()) s.pinned = it->get<bool>();
    for (const json& e : json_array(j, "entries")) {
      if (!e.is_object() || text_of(e, "kind") != "user") continue;
      if (s.turns++ == 0) s.first = text_of(e, "text");
      if (std::string f = text_of(e, "function"); !f.empty() && std::ranges::find(s.functions, f) == s.functions.end()) s.functions.push_back(std::move(f));
      for (const json& at : json_array(e, "filed")) {
        if (at.is_string() && std::ranges::find(s.entries, at.get<std::string>()) == s.entries.end()) s.entries.push_back(at.get<std::string>());
      }
    }
    for (const json& k : json_array(j, "changes")) s.changes += static_cast<int>(json_array(json_object(k, "changes"), "items").size());
    if (const auto u = j.find("usage"); u != j.end() && u->is_object()) {
      s.tokens = json_field(*u, "prompt_tokens", std::int64_t{0}) + json_field(*u, "completion_tokens", std::int64_t{0});
    }
    std::error_code when;
    found.emplace_back(std::move(s), std::filesystem::last_write_time(file.path(), when));
  }
  // Newest first: by the time written in it, to the second, then by when the file was.
  std::ranges::sort(found, [](const auto& a, const auto& b) { return a.first.time != b.first.time ? a.first.time > b.first.time : a.second > b.second; });
  std::vector<ChatSummary> out;
  for (auto& [summary, when] : found) out.push_back(std::move(summary));
  return out;
}

std::optional<KeptChanges> find_changes(const std::filesystem::path& sidecar, const std::string& run) {
  for (const ChatSummary& s : list_chats(sidecar)) {
    if (s.changes == 0) continue;
    auto t = read_chat(sidecar, s.chat);
    if (!t) continue;
    for (KeptChanges& k : t->changes) {
      if (k.run == run) return std::move(k);
    }
  }
  return std::nullopt;
}

std::filesystem::path incoming_dir(const std::filesystem::path& sidecar) { return sidecar / "ai" / "review-incoming"; }

Result<std::filesystem::path> keep_incoming(const std::filesystem::path& sidecar, const Incoming& in) {
  if (!safe_name(in.run)) return fail(Errc::InvalidArgument, "a run's id is letters, digits, - and _");
  const std::filesystem::path file = incoming_dir(sidecar) / (in.run + ".json");
  const json j = {{"run", in.run}, {"program", in.program}, {"client", in.client}, {"title", in.title}, {"time", in.time}, {"changes", in.changes}};
  if (auto r = write_file_atomic(file, j.dump(1, ' ', false, json::error_handler_t::replace)); !r) return std::unexpected(r.error());
  return file;
}

std::vector<Incoming> read_incoming(const std::filesystem::path& sidecar) {
  std::vector<Incoming> out;
  std::error_code ec;
  for (const auto& file : std::filesystem::directory_iterator(incoming_dir(sidecar), ec)) {
    if (file.path().extension() != ".json") continue;
    auto text = read_text_file(file.path());
    if (!text) continue;
    const json j = json::parse(*text, nullptr, false);
    if (!j.is_object() || !j.contains("changes")) continue;
    out.push_back({text_of(j, "run"), text_of(j, "program"), text_of(j, "client"), text_of(j, "title"), text_of(j, "time"), j["changes"], file.path()});
  }
  std::ranges::sort(out, [](const Incoming& a, const Incoming& b) { return a.time != b.time ? a.time < b.time : a.run < b.run; });
  return out;
}

}  // namespace geryon::ai
