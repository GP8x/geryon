// IntelHexLoader and MotorolaHexLoader: text files of records, as blocks of their own bytes.

#include <algorithm>
#include <map>
#include <set>

#include "geryon/loaders/loader.hh"
#include "items.hh"
#include "registry.hh"
#include "text.hh"

namespace geryon::loaders {

namespace {

using changeset::Value;

constexpr std::string_view kIntelHex = "Intel Hex", kMotorolaHex = "Motorola Hex";
constexpr std::string_view kBaseAddress = "Base Address", kBlockName = "Block Name", kOverlay = "Overlay";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// An address in a space, as Java's Address does sums on it.
struct Addr {
  const program::AddressSpace* space = nullptr;
  std::uint64_t offset = 0;
  /// Address.addWrap.
  [[nodiscard]] Addr add_wrap(std::int64_t d) const {
    const std::uint64_t max = space->max_offset();
    std::uint64_t o = offset + static_cast<std::uint64_t>(d);
    if (max != ~std::uint64_t{0}) o &= max;  // every space here is a power of two in size
    return {space, o};
  }
  /// Address.add: nothing past the space's end.
  [[nodiscard]] std::optional<Addr> add(std::int64_t d) const {
    const std::uint64_t max = space->max_offset();
    if (d >= 0 ? static_cast<std::uint64_t>(d) > max - offset : static_cast<std::uint64_t>(-d) > offset) return std::nullopt;
    return Addr{space, offset + static_cast<std::uint64_t>(d)};
  }
  friend auto operator<=>(const Addr& a, const Addr& b) {
    if (a.space != b.space) return a.space->space_id() <=> b.space->space_id();
    return a.offset <=> b.offset;
  }
  friend bool operator==(const Addr&, const Addr&) = default;
  [[nodiscard]] std::string str() const { return space->name + ":" + hex(offset); }
};

/// The specs a hex file can load as: every language, none preferred (findSupportedLoadSpecs).
std::vector<LoadSpec> every_language(std::string_view loader, const Environment& environment) {
  std::vector<LoadSpec> specs;
  for (const lang::LanguageDescription* d : environment.languages.in_load_order()) {
    if (d->deprecated) continue;
    for (const lang::CompilerSpecRef& cs : d->compiler_specs) specs.push_back(LoadSpec{std::string(loader), 0, d->id, cs.id, false, true});
  }
  return specs;
}

/// MotorolaHexLoader.isPossibleHexFile: the first line that isn't blank, of the first hundred and
/// one, is a record.
bool possible_hex_file(const ByteProvider& provider) {
  constexpr std::size_t kMaxBlank = 100;
  const auto lines = detail::bounded_lines(detail::java_chars(provider.bytes(), (kMaxBlank + 1) * 8192 * 4), kMaxBlank + 1);
  std::size_t i = 0;
  while (i < lines.size() && i < kMaxBlank && detail::java_blank(lines[i])) ++i;
  if (i >= lines.size()) return false;  // a null line, which Java can't test
  const std::u16string& line = lines[i];
  if (line.size() < 2 || (line[0] != u'S' && line[0] != u':')) return false;
  return std::all_of(line.begin() + 1, line.end(), [](char16_t c) { return (c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F'); });
}

std::vector<Option> hex_options(const Language* language, const ExistingProgram* into) {
  std::vector<Option> list;
  if (into != nullptr) {
    list.push_back(Option::boolean(std::string(kOverlay), false));
    list.push_back(Option::string(std::string(kBlockName), ""));
  }
  std::optional<AddressValue> base;
  if (into != nullptr && language != nullptr) base = AddressValue{language->default_space().name, 0};
  list.push_back(Option::address(std::string(kBaseAddress), base));
  return list;
}

std::optional<std::string> validate_hex_options(const std::vector<Option>& options) {
  for (const Option& o : options) {
    if (o.name == kBaseAddress) {
      if (!o.as_address()) return "Invalid base address";
    } else if (o.name == kBlockName) {
      if (o.kind != Option::Kind::String) return std::string(kBlockName) + " must be a String";
    } else if (o.name == kOverlay) {
      if (o.kind != Option::Kind::Boolean) return std::string(kOverlay) + " must be a boolean";
    } else {
      return "Unknown option: " + o.name;
    }
  }
  return std::nullopt;
}

/// AbstractProgramLoader.generateBlockName.
std::string block_name_for(bool overlay, const program::AddressSpace& space, const ExistingProgram* into) {
  if (!overlay) return space.name;
  for (int count = 1; count <= 1000; ++count) {
    std::string name = "ov" + std::to_string(count);
    if (into == nullptr || std::ranges::find(into->spaces, name) == into->spaces.end()) return name;
  }
  return "ov1000";
}

/// Collects the blocks a hex load makes, as block_from_bytes items over one attachment.
class Blocks {
 public:
  void add(detail::Built& p, const std::string& name, Addr start, std::vector<std::byte> data, const std::string& comment, const std::string& source,
           int flags, bool overlay) {
    const std::size_t offset = bytes_->size();
    bytes_->insert(bytes_->end(), data.begin(), data.end());
    p.changes.items.push_back(detail::item("block_from_bytes", {{"name", Value::text(name)},
                                                                {"address", Value::text(start.str())},
                                                                {"attachment", Value::text("data")},
                                                                {"offset", Value::integer(static_cast<std::int64_t>(offset))},
                                                                {"length", Value::integer(static_cast<std::int64_t>(data.size()))},
                                                                {"overlay", Value::boolean(overlay)},
                                                                {"flags", Value::integer(flags)},
                                                                {"comment", Value::text(comment)},
                                                                {"source", Value::text(source)}}));
  }
  /// The attachment, once every block is in.
  void attach(detail::Built& p) {
    std::shared_ptr<const std::vector<std::byte>> owner = bytes_;
    p.attachments["data"] = Attachment{owner, std::span(*owner)};
  }

 private:
  std::shared_ptr<std::vector<std::byte>> bytes_ = std::make_shared<std::vector<std::byte>>();
};

detail::Built new_program(const LoadRequest& request, std::string_view format) {
  detail::Built p;
  p.identity.name = request.program_name;
  p.identity.language = request.spec.language;
  p.identity.compiler_spec = request.spec.compiler_spec;
  p.identity.format = std::string(format);
  return p;
}

// --- Intel Hex -----------------------------------------------------------------------------

/// IntelHexRecord, as IntelHexRecordReader reads one and checks it.
struct IntelRecord {
  int length = 0, offset = 0, type = 0, checksum = 0, actual = 0;
  std::vector<std::byte> data;
};

constexpr int kData = 0, kEndOfFile = 1, kExtendedSegment = 2, kStartSegment = 3, kExtendedLinear = 4, kStartLinear = 5;

/// IntelHexRecordReader.readRecord: what it reads, or IllegalArgumentException's message.
std::variant<IntelRecord, std::string> read_intel_record(std::u16string_view raw) {
  std::u16string line;
  for (const char16_t c : raw) {
    if (c != u' ' && c != u'\t' && c != u'\n' && c != 0x0b && c != u'\f' && c != u'\r') line.push_back(c);  // \s+
  }
  constexpr std::size_t kDataStart = 9, kChecksumLength = 2;
  if (line.size() < kDataStart + kChecksumLength) return std::string("line too short to contain record");
  if (line[0] != u':') return std::string("line does not start with record mark (:)");
  const auto number = [&](std::size_t from, std::size_t to, std::string_view what) -> std::variant<std::int64_t, std::string> {
    const auto v = detail::java_parse_hex_int(std::u16string_view(line).substr(from, to - from));
    if (!v) return "error parsing " + std::string(what) + ": For input string: \"" + detail::utf8(line.substr(from, to - from)) + "\"";
    return *v;
  };
  IntelRecord r;
  auto length = number(1, 3, "record length");
  if (auto* e = std::get_if<std::string>(&length)) return *e;
  r.length = static_cast<int>(std::get<std::int64_t>(length));
  auto offset = number(3, 7, "load offset");
  if (auto* e = std::get_if<std::string>(&offset)) return *e;
  r.offset = static_cast<int>(std::get<std::int64_t>(offset));
  auto type = number(7, 9, "record type");
  if (auto* e = std::get_if<std::string>(&type)) return *e;
  r.type = static_cast<int>(std::get<std::int64_t>(type));
  const std::int64_t data_end = static_cast<std::int64_t>(kDataStart) + static_cast<std::int64_t>(r.length) * 2;
  if (static_cast<std::int64_t>(line.size()) != data_end + static_cast<std::int64_t>(kChecksumLength)) {
    return "line invalid length to contain record with record length " + std::to_string(r.length);
  }
  for (std::size_t i = kDataStart; i < static_cast<std::size_t>(data_end); i += 2) {
    auto b = number(i, i + 2, "data byte");
    if (auto* e = std::get_if<std::string>(&b)) return *e;
    r.data.push_back(static_cast<std::byte>(std::get<std::int64_t>(b)));
  }
  auto checksum = number(static_cast<std::size_t>(data_end), static_cast<std::size_t>(data_end) + 2, "checksum");
  if (auto* e = std::get_if<std::string>(&checksum)) return *e;
  r.checksum = static_cast<int>(std::get<std::int64_t>(checksum));
  int accum = (r.length & 0xff) + (r.offset & 0xff) + ((r.offset >> 8) & 0xff) + (r.type & 0xff);
  for (const std::byte b : r.data) accum += static_cast<int>(b);
  r.actual = (0x100 - (accum & 0xff)) & 0xff;
  // IntelHexRecord.checkValidity.
  if (r.length != static_cast<int>(r.data.size())) return std::string("recordLength != data.length");
  if (r.length > 255) return std::string("recordLength > 255");
  if (r.offset < 0) return std::string("loadOffset < 0");
  if (r.offset > 0xffff) return std::string("loadOffset > 0xffff");
  const auto fixed = [&](int length, std::string_view what) -> std::optional<std::string> {
    if (r.length != length) return "bad length (" + std::to_string(r.length) + ") for " + std::string(what);
    if (r.offset != 0) return "bad load offset (" + std::to_string(r.offset) + ") for " + std::string(what);
    return std::nullopt;
  };
  std::optional<std::string> bad;
  switch (r.type) {
    case kData:
      break;
    case kEndOfFile:
      bad = fixed(0, "End Of File Record");
      break;
    case kExtendedSegment:
      bad = fixed(2, "Extended Segment Address Record");
      break;
    case kStartSegment:
      bad = fixed(4, "Start Segment Address Record");
      break;
    case kExtendedLinear:
      bad = fixed(2, "Extended Linear Address Record");
      break;
    case kStartLinear:
      bad = fixed(4, "Start Linear Address Record");
      break;
    default:
      bad = "illegal record type - " + std::to_string(r.type);
  }
  if (bad) return *bad;
  return r;
}

/// IntelHexMemImage.
class IntelImage {
 public:
  IntelImage(const program::AddressFactory& factory, Addr base) : factory_(factory), space_(base.space), base_(base) {}

  /// parseLine: what's wrong with the line, if anything.
  std::optional<std::string> parse_line(std::u16string_view line) {
    auto read = read_intel_record(line);
    if (auto* e = std::get_if<std::string>(&read)) return *e;
    const IntelRecord& r = std::get<IntelRecord>(read);
    std::optional<std::string> msg;
    if (r.checksum != r.actual) {
      msg = "WARNING: line checksum (is " + std::to_string(r.checksum) + ") not correct (should be " + std::to_string(r.actual) + ")";
    }
    const auto ub = [&](std::size_t i) { return static_cast<std::int64_t>(r.data[i]); };
    switch (r.type) {
      case kData: {
        const int first = r.offset, last = r.offset + static_cast<int>(r.data.size()) - 1;
        const Addr start = base_.add_wrap(first), end = base_.add_wrap(last);
        if (end < start) {
          // Split where the space wraps.
          int left = first, right = last;
          while (left + 1 < right) {
            const int mid = (left + right) / 2;
            if (base_.add_wrap(mid) < start) {
              right = mid;
            } else {
              left = mid;
            }
          }
          const Addr first_end = base_.add_wrap(left);
          const auto n = static_cast<std::size_t>(left - r.offset + 1);
          // System.arraycopy refuses more than the record holds (an empty one), which the catch
          // in parseLine turns into the line's message.
          if (n > r.data.size()) return "arraycopy: last source index " + std::to_string(n) + " out of bounds for byte[" + std::to_string(r.data.size()) + "]";
          put(start, first_end, std::vector<std::byte>(r.data.begin(), r.data.begin() + static_cast<std::ptrdiff_t>(n)));
          put(first_end.add_wrap(1), end, std::vector<std::byte>(r.data.begin() + static_cast<std::ptrdiff_t>(n), r.data.end()));
        } else if (!r.data.empty()) {
          put(start, end, r.data);
        }
        break;
      }
      case kEndOfFile:
        // What comes after the end goes into the OTHER space.
        if (const program::AddressSpace* other = factory_.find("OTHER")) {
          space_ = other;
          base_ = {other, 0};
        }
        break;
      case kExtendedLinear:
      case kExtendedSegment: {
        const auto v = static_cast<std::uint64_t>(r.type == kExtendedLinear ? ub(0) << 24 | ub(1) << 16 : (ub(0) << 8 | ub(1)) << 4);
        // AddressSpace.getAddress: what's past the end throws, and parseLine gives its message.
        if (v > space_->max_offset()) return "Offset must be between 0x0 and 0x" + hex(space_->max_offset()) + ", got 0x" + hex(v) + " instead!";
        base_ = {space_, v};
        partitions_.insert(base_);
        break;
      }
      case kStartLinear:
        start_eip_ = ub(0) << 24 | ub(1) << 16 | ub(2) << 8 | ub(3);
        break;
      case kStartSegment:
        start_cs_ = static_cast<int>(ub(0) << 8 | ub(1));
        start_ip_ = static_cast<int>(ub(2) << 8 | ub(3));
        break;
      default:
        break;
    }
    return msg;
  }

  /// createMemory: a block for each range of what's defined, split at each new base.
  void create_memory(detail::Built& p, Blocks& blocks, const std::string& source, const std::string& block_name, bool overlay) {
    // AddressSetPartitioner: the address set's ranges, then the bytes' ranges, each split at the
    // next partition point inside it, each point used once.
    std::vector<std::pair<Addr, Addr>> ranges;
    for (const auto& [first, last] : set_) ranges.emplace_back(first, last);
    std::vector<Addr> partitions(partitions_.begin(), partitions_.end());
    std::vector<std::pair<Addr, Addr>> block_ranges;
    std::vector<Addr> parts = partitions;
    while (!ranges.empty()) {
      auto range = ranges.front();
      ranges.erase(ranges.begin());
      bool split = false;
      for (auto it = parts.begin(); it != parts.end(); ++it) {
        if (it->space == range.first.space && range.first < *it && *it <= range.second) {
          block_ranges.emplace_back(range.first, Addr{it->space, it->offset - 1});
          ranges.insert(ranges.begin(), {*it, range.second});
          parts.erase(it);
          split = true;
          break;
        }
      }
      if (!split) block_ranges.push_back(range);
    }
    std::map<std::pair<Addr, Addr>, std::vector<std::byte>> pieces;
    parts = partitions;
    std::map<std::pair<Addr, Addr>, std::vector<std::byte>> original = data_;
    while (!original.empty()) {
      auto node = original.extract(original.begin());
      auto range = node.key();
      std::vector<std::byte>& bytes = node.mapped();
      bool split = false;
      for (auto it = parts.begin(); it != parts.end(); ++it) {
        if (it->space == range.first.space && range.first < *it && *it <= range.second) {
          const auto n = static_cast<std::size_t>(it->offset - range.first.offset);
          pieces[{range.first, Addr{it->space, it->offset - 1}}] = std::vector<std::byte>(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(n));
          original[{*it, range.second}] = std::vector<std::byte>(bytes.begin() + static_cast<std::ptrdiff_t>(n), bytes.end());
          parts.erase(it);
          split = true;
          break;
        }
      }
      if (!split) pieces[range] = std::move(bytes);
    }
    for (const auto& [first, last] : block_ranges) {
      std::vector<std::byte> data(static_cast<std::size_t>(last.offset - first.offset + 1));
      for (auto it = pieces.begin(); it != pieces.end();) {
        const auto& [range, bytes] = *it;
        if (range.first.space != first.space || range.second < first || last < range.first) {
          ++it;
          continue;
        }
        const auto pos = static_cast<std::size_t>(range.first.offset - first.offset);
        std::copy(bytes.begin(), bytes.end(), data.begin() + static_cast<std::ptrdiff_t>(pos));
        it = pieces.erase(it);
      }
      const int flags = detail::kRead | (overlay ? 0 : detail::kWrite | detail::kExecute);
      blocks.add(p, block_name, first, std::move(data), "Generated by " + std::string(kIntelHex), source, flags, overlay);
    }
  }

  [[nodiscard]] std::int64_t start_eip() const { return start_eip_; }
  [[nodiscard]] int start_cs() const { return start_cs_; }
  [[nodiscard]] int start_ip() const { return start_ip_; }

 private:
  void put(Addr first, Addr last, std::vector<std::byte> bytes) {
    data_[{first, last}] = std::move(bytes);
    add_to_set(first, last);
  }
  /// AddressSet.add: ranges that touch or overlap merge.
  void add_to_set(Addr first, Addr last) {
    auto it = set_.lower_bound(first);
    if (it != set_.begin()) {
      auto before = std::prev(it);
      if (before->first.space == first.space && before->second.offset + 1 >= first.offset) {
        first = before->first;
        last = std::max(last, before->second);
        it = set_.erase(before);
      }
    }
    while (it != set_.end() && it->first.space == first.space && it->first.offset <= last.offset + 1) {
      last = std::max(last, it->second);
      it = set_.erase(it);
    }
    set_[first] = last;
  }

  const program::AddressFactory& factory_;
  const program::AddressSpace* space_;
  Addr base_;
  std::map<std::pair<Addr, Addr>, std::vector<std::byte>> data_;
  std::map<Addr, Addr> set_;
  std::set<Addr> partitions_;
  std::int64_t start_eip_ = -1;
  int start_cs_ = -1, start_ip_ = -1;
};

class IntelHexLoader final : public Loader {
 public:
  std::string_view name() const override { return kIntelHex; }
  Tier tier() const override { return Tier::Untargeted; }
  int tier_priority() const override { return 50; }
  bool supports_load_into() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    return possible_hex_file(provider) ? every_language(kIntelHex, environment) : std::vector<LoadSpec>{};
  }
  std::vector<Option> default_options(const ByteProvider&, const LoadSpec&, const Language* language, const ExistingProgram* into) const override {
    return hex_options(language, into);
  }
  std::optional<std::string> validate_options(const ByteProvider&, const LoadSpec&, const std::vector<Option>& options, const Language&,
                                              const ExistingProgram*) const override {
    return validate_hex_options(options);
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    auto p = into(request);
    if (!p) return std::unexpected(p.error());
    p->changes.items.push_back(detail::item("language_blocks", {}));
    return detail::hand_over(std::move(*p), programs);
  }
  Result<void> load_into(const LoadRequest& request, ProgramSink& sink) const override {
    auto p = into(request);
    if (!p) return std::unexpected(p.error());
    return apply_all(sink, p->changes, std::move(p->attachments));
  }

 private:
  Result<detail::Built> into(const LoadRequest& request) const {
    detail::Built p = new_program(request, kIntelHex);
    const program::AddressSpace& space = request.language.default_space();
    const auto base_value = option_address(request.options, kBaseAddress);
    const program::AddressSpace* base_space = base_value ? request.language.addresses().find(base_value->space) : &space;
    if (base_space == nullptr) base_space = &space;
    const Addr base{base_space, base_value ? base_value->offset : 0};
    const bool overlay = option_bool(request.options, kOverlay, false);
    std::string block_name = option_string(request.options, kBlockName, "");
    if (block_name.empty()) block_name = block_name_for(overlay, *base.space, request.into);
    IntelImage image(request.language.addresses(), base);
    const auto lines = detail::java_lines(detail::java_chars(request.provider.bytes()));
    for (std::size_t n = 0; n < lines.size(); ++n) {
      request.check_canceled();
      if (auto msg = image.parse_line(lines[n])) request.log.append("Line: " + std::to_string(n + 1) + " - " + *msg);
    }
    Blocks blocks;
    image.create_memory(p, blocks, request.provider.name(), block_name, overlay);
    blocks.attach(p);
    // The entry the records give, in the default space.
    std::optional<Addr> entry;
    if (image.start_eip() != -1) {
      if (static_cast<std::uint64_t>(image.start_eip()) <= space.max_offset()) {
        entry = Addr{&space, static_cast<std::uint64_t>(image.start_eip())};
      } else {
        request.log.append("Could not create symbol at entry point: ghidra.program.model.address.AddressOutOfBoundsException: Offset must be between 0x0 and 0x" +
                           hex(space.max_offset()) + ", got 0x" + hex(static_cast<std::uint64_t>(image.start_eip())) + " instead!");
      }
    } else if (image.start_cs() != -1 && image.start_ip() != -1 && space.segmented) {
      entry = Addr{&space, program::segmented_flat(space, static_cast<std::uint32_t>(image.start_cs()), static_cast<std::uint64_t>(image.start_ip()))};
    }
    if (entry) {
      p.changes.items.push_back(detail::item("entry_point", {{"address", Value::text(entry->str())}}));
      p.changes.items.push_back(detail::item("create_label", {{"address", Value::text(entry->str())}, {"name", Value::text("entry")}}));
    }
    return p;
  }
};

// --- Motorola Hex --------------------------------------------------------------------------

/// MotorolaHexLoader.getByte: Integer.parseInt of the two characters at `index`.
struct ByteError {
  bool out_of_bounds = false;
};
std::variant<int, ByteError> get_byte(const std::u16string& line, std::size_t index) {
  if (index + 2 > line.size()) return ByteError{true};
  const auto v = detail::java_parse_hex_int(std::u16string_view(line).substr(index, 2));
  if (!v) return ByteError{false};
  return static_cast<int>(*v);
}

/// NumericUtilities.parseHexLong.
std::optional<std::uint64_t> parse_hex_long(std::u16string_view s) {
  std::u16string t = detail::java_trim(s);
  std::u16string_view v = t;
  if (v.empty()) return std::nullopt;
  bool negative = false;
  if (v[0] == u'-' || v[0] == u'+') {
    negative = v[0] == u'-';
    v.remove_prefix(1);
  }
  if (v.starts_with(u"0x") || v.starts_with(u"0X")) v.remove_prefix(2);
  if (v.empty() || v[0] == u'-' || v[0] == u'+') return std::nullopt;
  std::uint64_t out = 0;
  for (const char16_t c : v) {
    int d = -1;
    if (c >= u'0' && c <= u'9') d = c - u'0';
    if (c >= u'a' && c <= u'f') d = c - u'a' + 10;
    if (c >= u'A' && c <= u'F') d = c - u'A' + 10;
    if (d < 0 || out > (~std::uint64_t{0} >> 4)) return std::nullopt;
    out = out * 16 + static_cast<std::uint64_t>(d);
  }
  return negative ? ~out + 1 : out;
}

class MotorolaHexLoader final : public Loader {
 public:
  std::string_view name() const override { return kMotorolaHex; }
  Tier tier() const override { return Tier::Untargeted; }
  int tier_priority() const override { return 50; }
  bool supports_load_into() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    return possible_hex_file(provider) ? every_language(kMotorolaHex, environment) : std::vector<LoadSpec>{};
  }
  std::vector<Option> default_options(const ByteProvider&, const LoadSpec&, const Language* language, const ExistingProgram* into) const override {
    return hex_options(language, into);
  }
  std::optional<std::string> validate_options(const ByteProvider&, const LoadSpec&, const std::vector<Option>& options, const Language&,
                                              const ExistingProgram*) const override {
    return validate_hex_options(options);
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    auto p = into(request);
    if (!p) return std::unexpected(p.error());
    p->changes.items.push_back(detail::item("language_blocks", {}));
    return detail::hand_over(std::move(*p), programs);
  }
  Result<void> load_into(const LoadRequest& request, ProgramSink& sink) const override {
    auto p = into(request);
    if (!p) return std::unexpected(p.error());
    return apply_all(sink, p->changes, std::move(p->attachments));
  }

 private:
  Result<detail::Built> into(const LoadRequest& request) const {
    constexpr int kBufferSize = 64 * 1024;
    detail::Built p = new_program(request, kMotorolaHex);
    const auto base_value = option_address(request.options, kBaseAddress);
    const program::AddressSpace* space = base_value ? request.language.addresses().find(base_value->space) : &request.language.default_space();
    if (space == nullptr) space = &request.language.default_space();
    const Addr base{space, base_value ? base_value->offset : 0};
    const bool overlay = option_bool(request.options, kOverlay, false);
    std::string block_name = option_string(request.options, kBlockName, "");
    if (block_name.empty()) block_name = block_name_for(overlay, *space, request.into);
    const std::string& source = request.provider.name();
    Blocks blocks;
    std::vector<std::byte> buffer(kBufferSize);
    const auto flush = [&](std::int64_t start_address, int size, int flags) -> Result<void> {
      if (size < 0) return fail(Errc::Parse, "java.lang.NegativeArraySizeException: " + std::to_string(size));
      std::vector<std::byte> data(buffer.begin(), buffer.begin() + size);
      const auto start = base.add(start_address);
      if (!start) {
        return fail(Errc::InvalidArgument, "Hex file specifies range greater than allowed address space - Address Overflow in add: " + base.str() +
                                               " + 0x" + hex(static_cast<std::uint64_t>(start_address)));
      }
      blocks.add(p, block_name, *start, std::move(data), "", source, flags, overlay);
      return {};
    };
    std::int64_t start_address = 0, end_address = 0;
    int offset = 0;
    const auto lines = detail::java_lines(detail::java_chars(request.provider.bytes()));
    int line_number = 0;
    for (const std::u16string& raw : lines) {
      request.check_canceled();
      ++line_number;
      const std::u16string line = detail::java_trim(raw);
      if (line.size() < 10) continue;
      std::size_t index = 0;
      // As Java has it: a line not starting with 'S' needs 's' second.
      if (line[index++] != u'S' && line[index++] != u's') continue;
      const char16_t record_type = line[index++];
      auto count = get_byte(line, index);
      if (auto* e = std::get_if<ByteError>(&count)) {
        return fail(Errc::Parse, e->out_of_bounds ? "line " + std::to_string(line_number) + " ends early" : "For input string at line " + std::to_string(line_number));
      }
      index += 2;
      const int num_bytes = std::get<int>(count);
      int address_length = 0;
      bool finished = false, skip = false;
      switch (record_type) {
        case u'9':
        case u'8':
        case u'7':
          finished = true;
          break;
        case u'1':
          address_length = 2;
          break;
        case u'2':
          address_length = 3;
          break;
        case u'3':
          address_length = 4;
          break;
        default:
          skip = true;  // '0' and what isn't a record
          break;
      }
      if (finished) break;
      if (skip) continue;
      for (int i = 0; i < address_length && !skip; ++i) {
        auto b = get_byte(line, index + static_cast<std::size_t>(i) * 2);
        if (auto* e = std::get_if<ByteError>(&b)) {
          if (!e->out_of_bounds) return fail(Errc::Parse, "For input string at line " + std::to_string(line_number));
          skip = true;
        }
      }
      if (skip) continue;
      const std::size_t address_end = 4 + 2 * static_cast<std::size_t>(address_length);
      if (address_end > line.size()) return fail(Errc::Parse, "begin 4, end " + std::to_string(address_end) + ", length " + std::to_string(line.size()));
      const auto parsed = parse_hex_long(std::u16string_view(line).substr(4, 2 * static_cast<std::size_t>(address_length)));
      if (!parsed) return fail(Errc::Parse, "Cannot parse " + detail::utf8(line.substr(4, 2 * static_cast<std::size_t>(address_length))));
      const auto address = static_cast<std::int64_t>(*parsed);
      index += 2 * static_cast<std::size_t>(address_length);
      if (line_number == 1) start_address = address;
      if (address != end_address || offset + num_bytes > kBufferSize) {
        if (offset != 0) {
          // Every block but the last is only readable, unless it's an overlay: as Java has it.
          const int flags = detail::kRead | (overlay ? detail::kWrite | detail::kExecute : 0);
          if (auto r = flush(start_address, offset, flags); !r) return std::unexpected(r.error());
        }
        offset = 0;
        start_address = address;
        end_address = address;
      }
      const int data_count = num_bytes - address_length - 1;
      end_address += data_count;
      for (int i = 0; i < data_count; ++i) {
        auto b = get_byte(line, index);
        if (std::holds_alternative<ByteError>(b)) {
          skip = true;
          continue;
        }
        index += 2;
        if (skip) continue;
        if (i + offset < 0 || i + offset >= kBufferSize) {
          return fail(Errc::Parse, "java.lang.ArrayIndexOutOfBoundsException: Index " + std::to_string(i + offset) + " out of bounds for length 65536");
        }
        buffer[static_cast<std::size_t>(i + offset)] = static_cast<std::byte>(std::get<int>(b));
      }
      if (skip) continue;
      offset += data_count;
    }
    if (offset != 0) {
      if (auto r = flush(start_address, offset, detail::kRead | detail::kWrite | detail::kExecute); !r) {
        return std::unexpected(r.error());
      }
    }
    blocks.attach(p);
    return p;
  }
};

}  // namespace

const Loader& detail::intel_hex_loader() {
  static const IntelHexLoader loader;
  return loader;
}

const Loader& detail::motorola_hex_loader() {
  static const MotorolaHexLoader loader;
  return loader;
}

}  // namespace geryon::loaders
