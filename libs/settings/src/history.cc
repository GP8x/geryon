#include "geryon/settings/history.hh"

#include "geryon/base/toml.hh"

#include <algorithm>
#include <array>
#include <chrono>
#include <format>
#include <sstream>

#include "geryon/base/file.hh"
#include "geryon/base/log.hh"
#include "geryon/settings/files.hh"
#include "toml_util.hh"

namespace geryon::settings {

namespace {

/// Changes to one setting this close together are one change.
constexpr std::int64_t kTogether = 30;

std::int64_t system_now() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

/// The scopes whose changes are yours to see again.
bool kept(Scope scope) { return scope == Scope::User || scope == Scope::Project; }

/// A value's text as `spec` takes it; none when it's not a value of its. Earlier versions quoted a
/// time once more with every start ("\"2s\""): the quotes come off until it is one.
std::optional<Value> value_of(const Spec& spec, std::string text) {
  while (true) {
    const std::optional<Value> raw = value_of_toml(text);
    if (!raw) return std::nullopt;
    if (auto value = validate(spec, *raw)) return *std::move(value);
    const auto* quoted = std::get_if<std::string>(&*raw);
    if (quoted == nullptr) return std::nullopt;
    text = *quoted;
  }
}

}  // namespace

History::History(Store& store, std::filesystem::path file, std::size_t keep)
    : store_(store), file_(std::move(file)), keep_(keep), clock_(&system_now) {
  bool mended = false;
  try {
    const toml::table table = toml::parse_file(file_.string());
    if (const toml::array* changes = table["change"].as_array()) {
      for (const toml::node& node : *changes) {
        const toml::table* t = node.as_table();
        if (t == nullptr || lines_.size() >= keep_) continue;
        Line l;
        l.key = (*t)["key"].value_or(std::string());
        const auto scope = parse_scope((*t)["scope"].value_or(std::string("user")));
        if (l.key.empty() || !scope) continue;
        l.scope = *scope;
        l.was = (*t)["was"].value<std::string>();
        l.now = (*t)["now"].value<std::string>();
        l.when = (*t)["when"].value_or(std::int64_t{0});
        const Spec* spec = store_.registry().find(l.key);
        const bool good = spec == nullptr || std::ranges::all_of(std::array{&l.was, &l.now}, [&](std::optional<std::string>* text) {
          if (!*text) return true;
          const std::optional<Value> value = value_of(*spec, **text);
          if (!value) return false;
          if (std::string plain = toml_text(*spec, *value); plain != **text) {
            *text = std::move(plain);
            mended = true;
          }
          return true;
        });
        if (good) {
          lines_.push_back(std::move(l));
        } else {
          mended = true;
        }
      }
    }
  } catch (const toml::parse_error&) {
    // None yet, or not one this can read: a history from now on.
  }
  if (mended) save();
  store_.watch_writes([this](const std::vector<Store::Write>& writes) { heard(writes); });
}

History::~History() { store_.watch_writes({}); }

std::vector<History::Entry> History::entries() const {
  const std::lock_guard lock(mutex_);
  std::vector<Entry> out;
  for (std::size_t i = 0; i < lines_.size() && i < keep_; ++i) {
    const Line& l = lines_[i];
    const Spec* spec = store_.registry().find(l.key);
    if (spec == nullptr) continue;
    const auto value = [spec](const std::optional<std::string>& text) { return text ? value_of(*spec, *text) : std::nullopt; };
    out.push_back({l.key, l.scope, value(l.was), value(l.now), l.when});
  }
  return out;
}

void History::heard(const std::vector<Store::Write>& writes) {
  {
    const std::lock_guard lock(mutex_);
    bool any = false;
    for (const Store::Write& w : writes) {
      // A project opening replaces its layers: not a change of yours. Your file read again is.
      if (!kept(w.scope) || (w.reread && w.scope != Scope::User)) continue;
      // A dialog keeping its last choice changes no preference.
      const Spec* spec = store_.registry().find(w.key);
      if (spec == nullptr || spec->remembered) continue;
      const auto text = [spec](const std::optional<Value>& value) { return value ? std::optional(toml_text(*spec, *value)) : std::nullopt; };
      const std::int64_t now = clock_();
      if (!lines_.empty() && lines_.front().key == w.key && lines_.front().scope == w.scope && now - lines_.front().when <= kTogether) {
        Line& last = lines_.front();
        last.now = text(w.now);
        last.when = now;
        if (last.now == last.was) lines_.pop_front();  // back as it was: no change
      } else {
        // One more than it shows: the newest may yet come to nothing, and the oldest shows again.
        while (lines_.size() > keep_) lines_.pop_back();
        lines_.push_front({w.key, w.scope, text(w.was), text(w.now), now});
      }
      any = true;
    }
    if (!any) return;
  }
  save();
}

void History::save() const {
  std::ostringstream out;
  out << "# The last changes to your settings and the open project's, newest first: Settings shows them.\n";
  {
    const std::lock_guard lock(mutex_);
    for (std::size_t i = 0; i < lines_.size() && i < keep_; ++i) {
      const Line& l = lines_[i];
      out << "\n[[change]]\nkey = " << detail::toml_quote(l.key) << "\nscope = " << detail::toml_quote(scope_name(l.scope)) << '\n';
      if (l.was) out << "was = " << detail::toml_quote(*l.was) << '\n';
      if (l.now) out << "now = " << detail::toml_quote(*l.now) << '\n';
      out << "when = " << l.when << '\n';
    }
  }
  if (auto r = write_file_atomic(file_, out.str()); !r) log_warn("settings", "can't save the history of changes: {}", r.error().message);
}

}  // namespace geryon::settings
