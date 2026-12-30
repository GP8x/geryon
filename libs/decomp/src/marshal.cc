#include "geryon/decomp/marshal.hh"

#include <cstdio>
#include <cstdlib>

#include "geryon/lang/sleigh.hh"

namespace geryon::decomp {

namespace {

// The packed format (marshal.hh's PackedFormat): a record is a header byte, its top two bits
// the kind and the low bits the id, extended by a following byte for ids over 0x1f. An
// attribute's value starts with a type byte: type code high, length code low.
constexpr int kElementStart = 0x40, kElementEnd = 0x80, kAttribute = 0xc0;
constexpr int kKindMask = 0xc0, kExtend = 0x20, kIdMask = 0x1f;
constexpr int kBitsPerByte = 7, kRawMask = 0x7f, kRawMarker = 0x80;
constexpr int kBoolean = 1, kSignedPositive = 2, kSignedNegative = 3, kUnsigned = 4, kSpace = 5, kSpecialSpace = 6, kString = 7;
constexpr int kSpecialStack = 0, kSpecialJoin = 1;

[[noreturn]] void unknown_id(std::string_view kind, std::string_view name) {
  std::fprintf(stderr, "internal error: the profile has no decompiler %.*s \"%.*s\"\n", static_cast<int>(kind.size()), kind.data(),
               static_cast<int>(name.size()), name.data());
  std::abort();
}

}  // namespace

Ids::Ids(const compat::Profile& profile) {
  for (const compat::IdEntry& e : profile.element_ids) {
    elements_.emplace(e.name, e.id);
    element_names_.emplace(e.id, e.name);
  }
  for (const compat::IdEntry& e : profile.attribute_ids) {
    attributes_.emplace(e.name, e.id);
    attribute_names_.emplace(e.id, e.name);
  }
}

std::string_view Ids::element_name(int id) const {
  auto it = element_names_.find(id);
  return it != element_names_.end() ? it->second : std::string_view();
}

std::string_view Ids::attribute_name(int id) const {
  auto it = attribute_names_.find(id);
  return it != attribute_names_.end() ? it->second : std::string_view();
}

std::string packed_xml(const Ids& ids, const program::AddressFactory& spaces, std::string_view in, bool format, std::uint64_t* root_id) {
  std::string out;
  std::size_t at = 0;
  int depth = 0;
  // Leaving out the root: its element, then its attributes, then its close at the end.
  bool in_root = root_id != nullptr, root_open = false;
  std::string_view element;
  enum class Tag { Stop, Start, Content } tag = Tag::Stop;
  const auto line = [&] {
    if (format) out += '\n' + std::string(static_cast<std::size_t>(depth) * 2, ' ');
  };
  const auto byte = [&]() -> int { return at < in.size() ? static_cast<std::uint8_t>(in[at++]) : 0; };
  const auto integer = [&](int digits) {
    std::uint64_t value = 0;
    for (int i = 0; i < digits; ++i) value = (value << kBitsPerByte) | static_cast<std::uint64_t>(byte() & kRawMask);
    return value;
  };
  const auto escaped = [](std::string_view text) {
    std::string e;
    for (const char c : text) {
      switch (c) {
        case '<': e += "&lt;"; break;
        case '>': e += "&gt;"; break;
        case '&': e += "&amp;"; break;
        case '"': e += "&quot;"; break;
        case '\'': e += "&apos;"; break;
        default: e += c;
      }
    }
    return e;
  };
  const auto hex = [](std::uint64_t value) {
    char text[32];
    std::snprintf(text, sizeof text, "0x%llx", static_cast<unsigned long long>(value));
    return std::string(text);
  };
  while (at < in.size()) {
    const int head = byte();
    int id = head & kIdMask;
    if ((head & kExtend) != 0) id = (id << kBitsPerByte) | (byte() & kRawMask);
    switch (head & kKindMask) {
      case kElementStart:
        if (in_root && !root_open) {
          root_open = true;
          break;
        }
        in_root = false;
        if (tag == Tag::Start) {
          out += '>';
        } else {
          tag = Tag::Start;
        }
        line();
        out += '<';
        element = ids.element_name(id);
        out += element;
        ++depth;
        break;
      case kElementEnd:
        if (root_open && depth == 0) break;
        --depth;
        if (tag == Tag::Start) {
          out += "/>";
          tag = Tag::Stop;
          break;
        }
        if (tag != Tag::Content) {
          line();
        } else {
          tag = Tag::Stop;
        }
        out += "</";
        out += ids.element_name(id);
        out += '>';
        break;
      default: {
        const int type_byte = byte();
        const int type = type_byte >> 4, length = type_byte & 0xf;
        std::string value;
        switch (type) {
          case kBoolean: value = length != 0 ? "true" : "false"; break;
          case kSignedPositive: value = std::to_string(integer(length)); break;
          case kSignedNegative: value = "-" + std::to_string(integer(length)); break;
          case kUnsigned: value = hex(integer(length)); break;
          case kSpace: {
            const auto index = static_cast<int>(integer(length));
            for (const auto& space : spaces.spaces()) {
              if (space->unique == index) {  // the first of those that share it, as they're read
                value = space->name;
                break;
              }
            }
            break;
          }
          case kSpecialSpace: value = length == kSpecialStack ? "stack" : "join"; break;
          default: {
            const auto size = static_cast<std::size_t>(integer(length));
            value = escaped(in.substr(at, size));
            at += size;
          }
        }
        std::string name(ids.attribute_name(id));
        // writeStringIndexed: the ids after piece's have no names of their own.
        if (const int piece = ids.attribute("piece"); id == piece || (name.empty() && id > piece)) name = "piece" + std::to_string(id - piece + 1);
        if (name == "code" && element == "op") value = lang::pcode_op_name(std::atoi(value.c_str()));  // writeOpcode
        if (in_root) {
          if (name == "id") *root_id = std::strtoull(value.c_str(), nullptr, 0);
        } else if (name == "XMLcontent") {
          if (tag == Tag::Start) out += '>';
          out += value;
          tag = Tag::Content;
        } else {
          out += ' ';
          out += name;
          out += "=\"";
          out += value;
          out += '"';
        }
      }
    }
  }
  return out;
}

int Ids::element(std::string_view name) const {
  auto it = elements_.find(name);
  if (it == elements_.end()) unknown_id("element", name);
  return it->second;
}

int Ids::attribute(std::string_view name) const {
  auto it = attributes_.find(name);
  if (it == attributes_.end()) unknown_id("attribute", name);
  return it->second;
}

void Encoder::header(int kind, int id) {
  if (id > kIdMask) {
    out_ += static_cast<char>(kind | kExtend | (id >> kBitsPerByte));
    out_ += static_cast<char>((id & kRawMask) | kRawMarker);
  } else {
    out_ += static_cast<char>(kind | id);
  }
}

void Encoder::integer(int type_byte, std::uint64_t value) {
  // As few 7-bit digits as hold it, most significant first; the length code counts them.
  int digits = 0;
  for (std::uint64_t v = value; v != 0; v >>= kBitsPerByte) ++digits;
  out_ += static_cast<char>(type_byte | digits);
  for (int i = digits - 1; i >= 0; --i) out_ += static_cast<char>(((value >> (i * kBitsPerByte)) & kRawMask) | kRawMarker);
}

void Encoder::open(std::string_view element) { header(kElementStart, ids_->element(element)); }
void Encoder::close(std::string_view element) { header(kElementEnd, ids_->element(element)); }

void Encoder::boolean(std::string_view attribute, bool value) {
  header(kAttribute, ids_->attribute(attribute));
  out_ += static_cast<char>((kBoolean << 4) | (value ? 1 : 0));
}

void Encoder::signed_integer(std::string_view attribute, std::int64_t value) {
  header(kAttribute, ids_->attribute(attribute));
  if (value < 0) {
    integer(kSignedNegative << 4, ~static_cast<std::uint64_t>(value) + 1);
  } else {
    integer(kSignedPositive << 4, static_cast<std::uint64_t>(value));
  }
}

void Encoder::unsigned_integer(std::string_view attribute, std::uint64_t value) {
  header(kAttribute, ids_->attribute(attribute));
  integer(kUnsigned << 4, value);
}

void Encoder::string(std::string_view attribute, std::string_view value) {
  header(kAttribute, ids_->attribute(attribute));
  integer(kString << 4, value.size());
  out_ += value;
}

void Encoder::string_indexed(std::string_view attribute, int index, std::string_view value) {
  header(kAttribute, ids_->attribute(attribute) + index);
  integer(kString << 4, value.size());
  out_ += value;
}

void Encoder::space(std::string_view attribute, const program::AddressSpace& s) {
  header(kAttribute, ids_->attribute(attribute));
  switch (s.type) {
    case program::SpaceType::Stack: out_ += static_cast<char>((kSpecialSpace << 4) | kSpecialStack); break;
    case program::SpaceType::Join:
    case program::SpaceType::Variable: out_ += static_cast<char>((kSpecialSpace << 4) | kSpecialJoin); break;
    default: integer(kSpace << 4, static_cast<std::uint64_t>(s.unique)); break;
  }
}

void Encoder::space_index(std::string_view attribute, int index) {
  header(kAttribute, ids_->attribute(attribute));
  integer(kSpace << 4, static_cast<std::uint64_t>(index));
}

void Encoder::address_attributes(program::Address a) {
  space("space", *a.space);
  unsigned_integer("offset", a.offset & a.space->max_offset());  // getUnsignedOffset
}

void Encoder::address(program::Address a) {
  open("addr");
  if (a.valid()) address_attributes(a);
  close("addr");
}

Decoder::Decoder(const Ids& ids, const program::AddressFactory* spaces, std::string_view bytes) : ids_(&ids), spaces_(spaces), in_(bytes) {}

std::uint8_t Decoder::byte() { return at_ < in_.size() ? static_cast<std::uint8_t>(in_[at_++]) : std::uint8_t{0}; }

std::uint64_t Decoder::integer(std::size_t& at, int length) const {
  std::uint64_t value = 0;
  for (int i = 0; i < length && at < in_.size(); ++i) value = (value << kBitsPerByte) | (static_cast<std::uint8_t>(in_[at++]) & kRawMask);
  return value;
}

std::size_t Decoder::attribute_end(std::size_t at) {
  // Past an attribute's header, type byte and data.
  const auto first = static_cast<std::uint8_t>(in_[at++]);
  if ((first & kExtend) != 0) ++at;
  const auto type_byte = static_cast<std::uint8_t>(in_[at++]);
  const int type = type_byte >> 4, length = type_byte & 0xf;
  if (type == kBoolean || type == kSpecialSpace) return at;
  if (type == kString) {
    const std::uint64_t size = integer(at, length);
    return at + static_cast<std::size_t>(size);
  }
  return at + static_cast<std::size_t>(length);
}

void Decoder::skip_to_body() {
  while (at_ < in_.size() && (static_cast<std::uint8_t>(in_[at_]) & kKindMask) == kAttribute) at_ = attribute_end(at_);
}

int Decoder::peek() {
  skip_to_body();
  if (at_ >= in_.size()) return 0;
  const auto first = static_cast<std::uint8_t>(in_[at_]);
  if ((first & kKindMask) != kElementStart) return 0;
  if ((first & kExtend) == 0) return first & kIdMask;
  return ((first & kIdMask) << kBitsPerByte) | (static_cast<std::uint8_t>(in_[at_ + 1]) & kRawMask);
}

int Decoder::open() {
  const int id = peek();
  if (id == 0) return 0;
  at_ += (static_cast<std::uint8_t>(in_[at_]) & kExtend) != 0 ? 2 : 1;
  attributes_ = next_ = at_;
  in_order_ = false;
  return id;
}

Result<void> Decoder::open(std::string_view element) {
  const int want = ids_->element(element), id = open();
  if (id != want) return fail(Errc::Parse, "decompiler: expected <" + std::string(element) + ">, got element " + std::to_string(id));
  return {};
}

void Decoder::close() {
  // Children first, down to this element's end.
  for (;;) {
    skip_to_body();
    if (at_ >= in_.size()) return;
    const auto first = static_cast<std::uint8_t>(in_[at_]);
    if ((first & kKindMask) == kElementEnd) {
      at_ += (first & kExtend) != 0 ? 2 : 1;
      attributes_ = next_ = at_;
      return;
    }
    (void)open();
    close();
  }
}

bool Decoder::find(int id, std::size_t& at) {
  for (std::size_t p = attributes_; p < in_.size() && (static_cast<std::uint8_t>(in_[p]) & kKindMask) == kAttribute; p = attribute_end(p)) {
    const auto first = static_cast<std::uint8_t>(in_[p]);
    const int here = (first & kExtend) != 0 ? ((first & kIdMask) << kBitsPerByte) | (static_cast<std::uint8_t>(in_[p + 1]) & kRawMask) : (first & kIdMask);
    if (here == id) {
      at = p;
      return true;
    }
  }
  return false;
}

Decoder::Value Decoder::value(std::size_t at) {
  const auto first = static_cast<std::uint8_t>(in_[at++]);
  if ((first & kExtend) != 0) ++at;
  const auto type_byte = static_cast<std::uint8_t>(in_[at++]);
  Value out;
  out.type = type_byte >> 4;
  const int length = type_byte & 0xf;
  if (out.type == kBoolean || out.type == kSpecialSpace) {
    out.number = static_cast<std::uint64_t>(length);
  } else if (out.type == kString) {
    const std::uint64_t size = integer(at, length);
    out.text = in_.substr(at, static_cast<std::size_t>(size));
  } else {
    out.number = integer(at, length);
  }
  return out;
}

bool Decoder::has(std::string_view attribute) {
  std::size_t at = 0;
  return find(ids_->attribute(attribute), at);
}

int Decoder::next_attribute() {
  if (next_ >= in_.size() || (static_cast<std::uint8_t>(in_[next_]) & kKindMask) != kAttribute) return 0;
  const auto first = static_cast<std::uint8_t>(in_[next_]);
  const int id = (first & kExtend) != 0 ? ((first & kIdMask) << kBitsPerByte) | (static_cast<std::uint8_t>(in_[next_ + 1]) & kRawMask) : (first & kIdMask);
  current_ = next_;
  in_order_ = true;
  next_ = attribute_end(next_);
  return id;
}

Result<Decoder::Value> Decoder::attribute(std::string_view name) {
  if (name.empty()) {
    if (!in_order_) return fail(Errc::Parse, "decompiler: no current attribute");
    return value(current_);
  }
  std::size_t at = 0;
  if (!find(ids_->attribute(name), at)) return fail(Errc::Parse, "decompiler: no attribute \"" + std::string(name) + "\"");
  return value(at);
}

Result<std::string> Decoder::read_string(std::string_view name) {
  auto v = attribute(name);
  if (!v) return std::unexpected(v.error());
  if (v->type != kString) return fail(Errc::Parse, "decompiler: \"" + std::string(name) + "\" isn't a string");
  return std::string(v->text);
}

Result<std::int64_t> Decoder::read_signed(std::string_view name) {
  auto v = attribute(name);
  if (!v) return std::unexpected(v.error());
  if (v->type == kSignedNegative) return -static_cast<std::int64_t>(v->number);
  if (v->type == kSignedPositive || v->type == kUnsigned) return static_cast<std::int64_t>(v->number);
  return fail(Errc::Parse, "decompiler: \"" + std::string(name) + "\" isn't an integer");
}

Result<std::uint64_t> Decoder::read_unsigned(std::string_view name) {
  auto v = attribute(name);
  if (!v) return std::unexpected(v.error());
  if (v->type == kSignedNegative) return ~v->number + 1;
  if (v->type == kSignedPositive || v->type == kUnsigned) return v->number;
  return fail(Errc::Parse, "decompiler: \"" + std::string(name) + "\" isn't an integer");
}

Result<bool> Decoder::read_bool(std::string_view name) {
  auto v = attribute(name);
  if (!v) return std::unexpected(v.error());
  if (v->type != kBoolean) return fail(Errc::Parse, "decompiler: \"" + std::string(name) + "\" isn't a boolean");
  return v->number != 0;
}

Result<const program::AddressSpace*> Decoder::read_space(std::string_view name) {
  auto v = attribute(name);
  if (!v) return std::unexpected(v.error());
  if (spaces_ == nullptr) return fail(Errc::Parse, "decompiler: no address spaces to decode with");
  if (v->type == kSpecialSpace) {
    if (v->number == kSpecialStack) return spaces_->stack_space();
    return fail(Errc::Unsupported, "decompiler: a special space that has no address here");
  }
  if (v->type != kSpace) return fail(Errc::Parse, "decompiler: \"" + std::string(name) + "\" isn't a space");
  for (const auto& s : spaces_->spaces()) {
    if (s->unique == static_cast<int>(v->number)) return s.get();
  }
  return fail(Errc::Parse, "decompiler: no space " + std::to_string(v->number));
}

Result<program::Address> Decoder::read_address_attributes() {
  auto space = read_space("space");
  if (!space) return std::unexpected(space.error());
  auto offset = read_unsigned("offset");
  if (!offset) return std::unexpected(offset.error());
  return program::Address{*space, (*space)->normal_offset(*offset)};
}

Result<program::Address> Decoder::read_address() {
  if (open() == 0) return fail(Errc::Parse, "decompiler: expected an address");
  program::Address out;
  if (has("space")) {
    auto a = read_address_attributes();
    if (!a) return a;
    out = *a;
  }
  close();
  return out;
}

}  // namespace geryon::decomp
