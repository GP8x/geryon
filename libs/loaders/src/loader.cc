#include "geryon/loaders/loader.hh"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <ctime>
#include <optional>
#include <set>

#include "geryon/base/strings.hh"
#include "text.hh"
#include "registry.hh"

namespace geryon::loaders {

namespace {

Option make(std::string name, Option::Kind kind, Option::Value value, std::string argument, std::string description) {
  Option o;
  o.name = std::move(name);
  o.kind = kind;
  o.value = std::move(value);
  o.argument = std::move(argument);
  o.description = std::move(description);
  return o;
}

const Option* named(const std::vector<Option>& options, std::string_view name) {
  const auto found = std::ranges::find(options, name, &Option::name);
  return found == options.end() ? nullptr : &*found;
}

std::optional<std::uint64_t> parse_hex(std::string_view text) {
  if (text.starts_with("0x") || text.starts_with("0X")) text.remove_prefix(2);
  std::uint64_t v = 0;
  const auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), v, 16);
  if (text.empty() || err != std::errc{} || end != text.data() + text.size()) return std::nullopt;
  return v;
}

}  // namespace

std::string LoadRequest::setting(std::string_view key, std::string fallback) const {
  if (settings == nullptr) return fallback;
  const auto it = settings->find(std::string(key));
  return it == settings->end() ? fallback : it->second;
}

void MessageLog::append(std::string message) {
  // StringUtils.isBlank: nothing but whitespace (Character.isWhitespace's ASCII).
  const bool blank = std::ranges::all_of(message, [](unsigned char c) { return c == ' ' || (c >= '\t' && c <= '\r') || (c >= 0x1c && c <= 0x1f); });
  if (blank) return;
  if (count_++ < kMaxCount) lines_.push_back(std::move(message));
}

std::string MessageLog::text() const {
  std::string out;
  if (count_ > kMaxCount) {
    out += "There were too many messages to display.\n";
    out += std::to_string(count_ - kMaxCount) + " messages have been truncated.\n\n";
  }
  for (const std::string& s : lines_) out += s + '\n';
  return out;
}

Option Option::boolean(std::string name, bool value, std::string argument, std::string description) {
  return make(std::move(name), Kind::Boolean, value, std::move(argument), std::move(description));
}
Option Option::string(std::string name, std::string value, std::string argument, std::string description) {
  return make(std::move(name), Kind::String, std::move(value), std::move(argument), std::move(description));
}
Option Option::integer(std::string name, std::int64_t value, std::string argument, std::string description) {
  return make(std::move(name), Kind::Integer, value, std::move(argument), std::move(description));
}
Option Option::hex_long(std::string name, std::int64_t value, std::string argument, std::string description) {
  return make(std::move(name), Kind::HexLong, value, std::move(argument), std::move(description));
}
Option Option::address(std::string name, std::optional<AddressValue> value, std::string argument, std::string description) {
  return make(std::move(name), Kind::Address, std::move(value), std::move(argument), std::move(description));
}
Option Option::address_space(std::string name, std::string space, std::string argument, std::string description) {
  return make(std::move(name), Kind::AddressSpace, std::move(space), std::move(argument), std::move(description));
}
Option Option::domain_folder(std::string name, std::string path, std::string argument, std::string description) {
  return make(std::move(name), Kind::DomainFolder, std::move(path), std::move(argument), std::move(description));
}

Option Option::choice_list(std::string name, std::vector<std::string> choices, std::string argument, std::string description) {
  Option o = make(std::move(name), Kind::Choices, std::string(), std::move(argument), std::move(description));
  o.choices = std::move(choices);
  return o;
}

bool Option::as_bool() const {
  const bool* b = std::get_if<bool>(&value);
  return b != nullptr && *b;
}

const std::string& Option::as_string() const {
  static const std::string none;
  const std::string* s = std::get_if<std::string>(&value);
  return s != nullptr ? *s : none;
}

std::int64_t Option::as_long() const {
  const std::int64_t* v = std::get_if<std::int64_t>(&value);
  return v != nullptr ? *v : 0;
}

std::optional<AddressValue> Option::as_address() const {
  const auto* a = std::get_if<std::optional<AddressValue>>(&value);
  return a != nullptr ? *a : std::nullopt;
}

bool Option::parse(std::string_view text, const Language* language) {
  switch (kind) {
    case Kind::Boolean: {
      // Boolean.parseBoolean: "true" in any case, anything else false.
      value = to_lower(text) == "true";
      return true;
    }
    case Kind::String:
    case Kind::DomainFolder:
      value = std::string(text);
      return true;
    case Kind::Integer: {
      std::int64_t v = 0;
      const auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), v, 10);
      if (err != std::errc{} || end != text.data() + text.size() || v < INT32_MIN || v > INT32_MAX) return false;
      value = v;
      return true;
    }
    case Kind::HexLong: {
      const auto v = parse_hex(text);
      if (!v) return false;
      value = static_cast<std::int64_t>(*v);
      return true;
    }
    case Kind::Address: {
      if (language == nullptr) return false;
      const auto a = language->addresses().parse(text);
      if (!a) return false;
      value = AddressValue{a->space->name, a->offset};
      return true;
    }
    case Kind::AddressSpace: {
      if (language == nullptr || language->addresses().find(text) == nullptr) return false;
      value = std::string(text);
      return true;
    }
    case Kind::Choices: {
      // Names joined by '|', each a choice or (ignoring case) the last part of one's path; "*"
      // for all of them. Kept in the choices' order.
      std::set<std::size_t> chosen;
      for (std::size_t start = 0; start <= text.size();) {
        const std::size_t bar = std::min(text.find('|', start), text.size());
        const std::string_view part = text.substr(start, bar - start);
        start = bar + 1;
        if (part.empty()) continue;
        if (part == "*") {
          for (std::size_t i = 0; i < choices.size(); ++i) chosen.insert(i);
          continue;
        }
        const auto last = [](std::string_view path) { return path.substr(path.find_last_of("/\\") + 1); };
        std::optional<std::size_t> found;
        for (std::size_t i = 0; i < choices.size() && !found; ++i) {
          if (choices[i] == part) found = i;
        }
        for (std::size_t i = 0; i < choices.size() && !found; ++i) {
          if (to_lower(last(choices[i])) == to_lower(last(part))) found = i;
        }
        if (!found) return false;
        chosen.insert(*found);
      }
      std::string joined;
      for (const std::size_t i : chosen) joined += (joined.empty() ? "" : "|") + choices[i];
      value = std::move(joined);
      return true;
    }
  }
  return false;
}

std::string Option::shown() const {
  switch (kind) {
    case Kind::Boolean:
      return as_bool() ? "true" : "false";
    case Kind::String:
    case Kind::AddressSpace:
    case Kind::DomainFolder:
    case Kind::Choices:
      return as_string();
    case Kind::Integer:
      return std::to_string(as_long());
    case Kind::HexLong: {
      char buf[24];
      std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(as_long()));
      return buf;
    }
    case Kind::Address: {
      const auto a = as_address();
      if (!a) return "null";
      char buf[24];
      std::snprintf(buf, sizeof buf, "%08llx", static_cast<unsigned long long>(a->offset));
      return a->space + ":" + buf;
    }
  }
  return {};
}

bool option_bool(const std::vector<Option>& options, std::string_view name, bool fallback) {
  const Option* o = named(options, name);
  return o != nullptr && o->kind == Option::Kind::Boolean ? o->as_bool() : fallback;
}

std::int64_t option_long(const std::vector<Option>& options, std::string_view name, std::int64_t fallback) {
  const Option* o = named(options, name);
  return o != nullptr && (o->kind == Option::Kind::Integer || o->kind == Option::Kind::HexLong) ? o->as_long() : fallback;
}

std::string option_string(const std::vector<Option>& options, std::string_view name, std::string fallback) {
  const Option* o = named(options, name);
  return o != nullptr && (o->kind == Option::Kind::String || o->kind == Option::Kind::AddressSpace || o->kind == Option::Kind::DomainFolder) ? o->as_string()
                                                                                                                                       : std::move(fallback);
}

std::vector<std::string> option_choices(const std::vector<Option>& options, std::string_view name) {
  std::vector<std::string> out;
  const Option* o = named(options, name);
  if (o == nullptr || o->kind != Option::Kind::Choices) return out;
  const std::string& text = o->as_string();
  for (std::size_t start = 0; start < text.size();) {
    const std::size_t bar = std::min(text.find('|', start), text.size());
    if (bar > start) out.push_back(text.substr(start, bar - start));
    start = bar + 1;
  }
  return out;
}

std::optional<AddressValue> option_address(const std::vector<Option>& options, std::string_view name) {
  const Option* o = named(options, name);
  return o != nullptr ? o->as_address() : std::nullopt;
}

void LoadRequest::check_canceled() const {
  if (canceled != nullptr && canceled->load()) throw IoError("Operation cancelled");
}

std::vector<Option> Loader::default_options(const ByteProvider&, const LoadSpec&, const Language*, const ExistingProgram*) const {
  // AbstractProgramLoader.getDefaultOptions.
  std::vector<Option> list;
  list.push_back(Option::boolean(std::string(kApplyLabelsOption), processor_labels_by_default(), argument("applyLabels"),
                                 "Create processor labels at specific addresses as defined by the processor specification."));
  list.push_back(Option::boolean(std::string(kAnchorLabelsOption), true, "-anchorLabels",
                                 "Prevent processor labels from moving on imagebase or memory block change."));
  return list;
}

std::vector<Option> library_options(bool mirror_layout) {
  std::vector<Option> list;
  list.push_back(Option::boolean(std::string(kLinkExistingOption), true, Loader::argument("linkExistingProjectLibraries"),
                                 "Search the project for existing library programs and create external references to them."));
  Option search = Option::domain_folder(std::string(kLinkSearchFolderOption), "", Loader::argument("projectLibrarySearchFolder"),
                                        "The project folder to search for existing libraries to link.");
  search.hidden = mirror_layout;
  search.state_key = "LOADER_OPTIONS";
  list.push_back(std::move(search));
  list.push_back(Option::boolean(std::string(kLoadLibrariesOption), false, Loader::argument("loadLibraries"),
                                 "Load libraries discovered in the specified search paths."));
  list.push_back(Option::string(std::string(kLibrarySearchPathsOption), ""));  // LibrarySearchPathDummyOption: the paths are a setting
  list.push_back(Option::integer(std::string(kLibraryDepthOption), 1, Loader::argument("libraryLoadDepth"),
                                 "How many levels deep the depth-first library dependency tree will be traversed when loading libraries."));
  Option destination = Option::domain_folder(std::string(kLibraryDestinationOption), "", Loader::argument("libraryDestinationFolder"),
                                             "The project folder to save newly loaded libraries to.");
  destination.hidden = mirror_layout;
  destination.state_key = "LOADER_OPTIONS";
  list.push_back(std::move(destination));
  Option mirror = Option::boolean(std::string(kMirrorLayoutOption), mirror_layout, Loader::argument("libraryMirrorLayout"),
                                  "Mirror filesystem layout when saving newly loaded libraries.");
  mirror.hidden = mirror_layout;
  list.push_back(std::move(mirror));
  Option only = Option::boolean(std::string(kLoadOnlyLibrariesOption), false, Loader::argument("loadOnlyLibraries"));
  only.hidden = true;
  list.push_back(std::move(only));
  return list;
}

std::optional<std::string> Loader::validate_options(const ByteProvider&, const LoadSpec&, const std::vector<Option>& options, const Language&,
                                                    const ExistingProgram*) const {
  for (const Option& o : options) {
    if ((o.name == kApplyLabelsOption || o.name == kAnchorLabelsOption) && o.kind != Option::Kind::Boolean) {
      return "Invalid type for option: " + o.name;
    }
  }
  return std::nullopt;
}

int Loader::compare_library_names(std::string_view a, std::string_view b) const { return java_compare(file_name_of(a), file_name_of(b)); }

/// new SimpleDateFormat("EEE MMM dd HH:mm:ss ZZZ yyyy").parse, as Date.toString writes a date:
/// the millisecond, or none where it won't parse. Zones: GMT, UTC, GMT±hh:mm, ±hhmm, and the
/// host's own.
std::optional<std::int64_t> parse_java_date(std::string_view in) {
  const std::string text(in);
  static constexpr std::array<std::string_view, 12> kMonths{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  char day[8]{}, month[8]{}, zone[16]{};
  int dd = 0, hh = 0, mi = 0, ss = 0, yyyy = 0;
  if (std::sscanf(text.c_str(), "%7s %7s %d %d:%d:%d %15s %d", day, month, &dd, &hh, &mi, &ss, zone, &yyyy) != 8) return std::nullopt;
  const auto m = std::ranges::find_if(kMonths, [&](std::string_view n) { return to_lower(std::string_view(month).substr(0, 3)) == to_lower(n); });
  if (m == kMonths.end()) return std::nullopt;
  std::int64_t offset = 0;  // seconds east of UTC
  const std::string z(zone);
  if (z == "GMT" || z == "UTC") {
    offset = 0;
  } else if ((z.size() == 5 && (z[0] == '+' || z[0] == '-'))) {
    offset = (std::stoi(z.substr(1, 2)) * 3600 + std::stoi(z.substr(3, 2)) * 60) * (z[0] == '-' ? -1 : 1);
  } else if (z.size() == 9 && z.starts_with("GMT") && (z[3] == '+' || z[3] == '-')) {
    offset = (std::stoi(z.substr(4, 2)) * 3600 + std::stoi(z.substr(7, 2)) * 60) * (z[3] == '-' ? -1 : 1);
  } else {
    // The host's zone by its abbreviation, standard or daylight: the time as mktime takes it,
    // else with daylight saving the other way (the hour that comes twice as it ends).
    const auto in_zone = [&](int isdst, int* chose) -> std::optional<std::int64_t> {
      std::tm probe{};
      probe.tm_year = yyyy - 1900;
      probe.tm_mon = static_cast<int>(m - kMonths.begin());
      probe.tm_mday = dd;
      probe.tm_hour = hh;
      probe.tm_min = mi;
      probe.tm_sec = ss;
      probe.tm_isdst = isdst;
      const std::time_t local = std::mktime(&probe);
      if (local == -1) return std::nullopt;
      if (chose != nullptr) *chose = probe.tm_isdst;
      char name[16]{};
      std::strftime(name, sizeof name, "%Z", &probe);
      if (z != name) return std::nullopt;
      return static_cast<std::int64_t>(local) * 1000;
    };
    int chose = 0;
    if (const auto first = in_zone(-1, &chose)) return first;
    return in_zone(chose > 0 ? 0 : 1, nullptr);
  }
  // Lenient: out-of-range fields roll over, as timegm's do.
  std::tm t{};
  t.tm_year = yyyy - 1900;
  t.tm_mon = static_cast<int>(m - kMonths.begin());
  t.tm_mday = dd;
  t.tm_hour = hh;
  t.tm_min = mi;
  t.tm_sec = ss;
  return (static_cast<std::int64_t>(timegm(&t)) - offset) * 1000;
}

int java_char_digit(char16_t c, int radix) { return detail::java_digit(c, radix); }

std::string_view file_name_of(std::string_view path) {
  const std::size_t slash = path.find_last_of("/\\");
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

int java_compare(std::string_view a, std::string_view b) {
  const int c = a.compare(b);
  return c < 0 ? -1 : c > 0 ? 1 : 0;
}

int java_compare_ignore_case(std::string_view a, std::string_view b) {
  const auto fold = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
  const std::size_t n = std::min(a.size(), b.size());
  for (std::size_t i = 0; i < n; ++i) {
    const char x = fold(a[i]), y = fold(b[i]);
    if (x != y) return static_cast<unsigned char>(x) < static_cast<unsigned char>(y) ? -1 : 1;
  }
  return a.size() < b.size() ? -1 : a.size() > b.size() ? 1 : 0;
}

std::string Loader::preferred_file_name(std::string_view file_name) const {
  constexpr std::string_view kRun = "\\:|";
  std::string out;
  for (std::size_t i = 0; i < file_name.size(); ++i) {
    if (kRun.find(file_name[i]) == std::string_view::npos) {
      out += file_name[i];
    } else if (i == 0 || kRun.find(file_name[i - 1]) == std::string_view::npos) {
      out += '/';
    }
  }
  return out;
}

Result<void> Loader::load_into(const LoadRequest&, ProgramSink&) const {
  return fail(Errc::Unsupported, std::string(name()) + " can't add to a program");
}

Result<void> apply_all(ProgramSink& sink, const changeset::ChangeSet& changes, std::map<std::string, Attachment> attachments) {
  for (auto& [name, bytes] : attachments) sink.attach(name, std::move(bytes));
  for (const changeset::Item& item : changes.items) {
    if (auto r = sink.apply(item); !r) return std::unexpected(r.error());
  }
  return {};
}

std::span<const Loader* const> all_loaders() {
  static const std::vector<const Loader*> all = [] {
    std::vector<const Loader*> out = detail::make_loaders();
    // LoaderMap's order (Loader.compareTo): tier, then priority, then name.
    std::ranges::sort(out, [](const Loader* a, const Loader* b) {
      if (a->tier() != b->tier()) return a->tier() < b->tier();
      if (a->tier_priority() != b->tier_priority()) return a->tier_priority() < b->tier_priority();
      return a->name() < b->name();
    });
    return out;
  }();
  return all;
}

const Loader* find_loader(std::string_view name) {
  for (const Loader* l : all_loaders()) {
    if (l->name() == name) return l;
  }
  return nullptr;
}

std::vector<SupportedSpecs> supported_load_specs(const ByteProvider& provider, const Environment& environment) {
  const std::span<const Loader* const> loaders = all_loaders();
  std::vector<std::optional<SupportedSpecs>> found(loaders.size());
  const auto ask = [&](std::size_t i) {
    try {
      std::vector<LoadSpec> specs = loaders[i]->find_load_specs(provider, environment);
      if (!specs.empty()) found[i] = SupportedSpecs{loaders[i], std::move(specs)};
    } catch (const IoError&) {
      // LoaderService.tryLoadSpecs: a loader that can't read the file doesn't take it.
    }
  };
  for (std::size_t i = 0; i < loaders.size(); ++i) {
    if (!loaders[i]->is_fallback()) ask(i);
  }
  // LoaderService.getSupportedLoadSpecs: the fallback loaders only if nothing but Raw Binary took
  // it; the LoaderMap keeps them in the loaders' order all the same.
  const bool matched = std::ranges::any_of(found, [](const std::optional<SupportedSpecs>& s) { return s && s->loader->name() != "Raw Binary"; });
  if (!matched) {
    for (std::size_t i = 0; i < loaders.size(); ++i) {
      if (loaders[i]->is_fallback()) ask(i);
    }
  }
  std::vector<SupportedSpecs> out;
  for (std::optional<SupportedSpecs>& s : found) {
    if (s) out.push_back(std::move(*s));
  }
  return out;
}

std::optional<LoadSpec> choose_load_spec(const std::vector<SupportedSpecs>& supported, const lang::LanguageRegistry& languages,
                                         std::string_view language, std::string_view compiler_spec) {
  if (supported.empty()) return std::nullopt;
  if (language.empty()) {
    for (const SupportedSpecs& s : supported) {
      for (const LoadSpec& spec : s.specs) {
        if (spec.preferred) return spec;
      }
    }
    return std::nullopt;
  }
  std::string cspec(compiler_spec);
  if (cspec.empty()) {
    const lang::LanguageDescription* d = languages.find(language);
    if (d == nullptr || d->compiler_specs.empty()) return std::nullopt;
    cspec = d->compiler_specs.front().id;
  }
  const SupportedSpecs& first = supported.front();
  for (const LoadSpec& spec : first.specs) {
    if (spec.language == language && spec.compiler_spec == cspec) return spec;
  }
  LoadSpec custom = first.specs.front();
  custom.language = std::string(language);
  custom.compiler_spec = cspec;
  custom.preferred = false;
  custom.requires_language = true;
  return custom;
}

}  // namespace geryon::loaders
