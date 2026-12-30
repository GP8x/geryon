// A port of Ghidra's MDMang: the classes keep their names, less the MD, and the order things
// happen in, since a name's text comes from strings inserted at the front as the parse unwinds.

#include "geryon/demangle/microsoft.hh"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace geryon::demangle {

namespace {

constexpr int kDone = 0xFFFF;
/// Back references can double a name each time, and recursion has no bottom in a hostile one.
/// Java runs out of heap or stack, and the analyzer logs that the name didn't demangle.
constexpr std::size_t kMaxOutput = 64UL * 1024 * 1024;
constexpr int kMaxDepth = 1500;

struct MDException : std::runtime_error {
  using std::runtime_error::runtime_error;
};

[[noreturn]] void null_pointer() { throw ParseError("null"); }

void check_size(const std::string& builder, std::string_view string) {
  if (builder.size() + string.size() > kMaxOutput) throw ParseError("Java heap space");
}

void insert_spaced_string(std::string& builder, std::string_view string) {
  check_size(builder, string);
  if (!builder.empty() && !string.empty()) {
    if (builder.front() == ' ') {
      if (string.back() == ' ') builder.erase(0, 1);
    } else if (string.back() != ' ') {
      builder.insert(0, 1, ' ');
    }
  }
  builder.insert(0, string);
}

void insert_string(std::string& builder, std::string_view string) {
  check_size(builder, string);
  if (!builder.empty() && !string.empty() && builder.front() == ' ' && string.back() == ' ') builder.erase(0, 1);
  builder.insert(0, string);
}

/// insertString with a null String: Java's builder takes it as text if it's not looked at first.
void insert_nullable(std::string& builder, const std::optional<std::string>& string) {
  if (string) {
    insert_string(builder, *string);
  } else {
    if (!builder.empty()) null_pointer();
    builder.insert(0, "null");
  }
}

void append_string(std::string& builder, std::string_view string) {
  check_size(builder, string);
  if (!builder.empty() && !string.empty() && builder.back() == ' ' && string.front() == ' ') builder.pop_back();
  builder += string;
}

void clean_output(std::string& builder) {
  if (const std::size_t at = builder.find('\0'); at != std::string::npos) builder.resize(at);
}

bool is_letter(int c) { return c >= 0x80 ? c != kDone : std::isalpha(c) != 0; }
bool is_digit(int c) { return c >= '0' && c <= '9'; }

bool blank(std::string_view s) {
  return std::ranges::all_of(s, [](char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; });
}

std::string trimmed(std::string_view s) {
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ') s.remove_prefix(1);
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= ' ') s.remove_suffix(1);
  return std::string(s);
}

/// MDMangUtils.createStandardAnonymousNamespaceNode.
std::string standard_anonymous_namespace(const std::string& anon) {
  std::string_view text = anon;
  if (text.starts_with("A0x")) {
    text.remove_prefix(3);
  } else if (text.starts_with('`')) {
    text.remove_prefix(1);
  } else {
    return anon;
  }
  bool negative = false;
  if (!text.empty() && (text.front() == '-' || text.front() == '+')) {
    negative = text.front() == '-';
    text.remove_prefix(1);
  }
  std::uint64_t value = 0;
  const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, 16);
  if (text.empty() || error != std::errc{} || end != text.data() + text.size() || value > (1ULL << 63) - (negative ? 0 : 1)) {
    throw ParseError("For input string: \"" + std::string(text) + "\"");
  }
  if (negative) value = ~value + 1;
  std::array<char, 32> out{};
  std::snprintf(out.data(), out.size(), "_anon_%08llX", static_cast<unsigned long long>(value));
  return out.data();
}

void append_code_point(std::string& out, std::uint32_t c) {
  if (c < 0x80) {
    out += static_cast<char>(c);
  } else if (c < 0x800) {
    out += static_cast<char>(0xC0 | (c >> 6));
    out += static_cast<char>(0x80 | (c & 0x3F));
  } else if (c < 0x10000) {
    out += static_cast<char>(0xE0 | (c >> 12));
    out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (c & 0x3F));
  } else {
    out += static_cast<char>(0xF0 | (c >> 18));
    out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
    out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (c & 0x3F));
  }
}

/// new String(bytes, UTF_8), up to the first NUL.
std::string decode_utf8(const std::vector<std::uint8_t>& bytes) {
  std::string out;
  std::size_t i = 0;
  const auto replace = [&](std::size_t count) {
    append_code_point(out, 0xFFFD);
    i += count;
  };
  while (i < bytes.size()) {
    const std::uint8_t b = bytes[i];
    if (b == 0) break;
    if (b < 0x80) {
      out += static_cast<char>(b);
      ++i;
      continue;
    }
    int length = 0;
    std::uint8_t low = 0x80, high = 0xBF;
    if (b >= 0xC2 && b <= 0xDF) {
      length = 2;
    } else if (b >= 0xE0 && b <= 0xEF) {
      length = 3;
      if (b == 0xE0) low = 0xA0;
      if (b == 0xED) high = 0x9F;
    } else if (b >= 0xF0 && b <= 0xF4) {
      length = 4;
      if (b == 0xF0) low = 0x90;
      if (b == 0xF4) high = 0x8F;
    } else {
      replace(1);
      continue;
    }
    std::uint32_t c = b & (0xFFU >> (length + 1));
    int have = 1;
    for (; have < length; ++have) {
      if (i + static_cast<std::size_t>(have) >= bytes.size()) break;
      const std::uint8_t next = bytes[i + static_cast<std::size_t>(have)];
      if (next < low || next > high) break;
      c = (c << 6) | (next & 0x3F);
      low = 0x80;
      high = 0xBF;
    }
    if (have != length) {
      replace(static_cast<std::size_t>(have));
      continue;
    }
    append_code_point(out, c);
    i += static_cast<std::size_t>(length);
  }
  return out;
}

/// new String(bytes, UTF_16): big-endian until a byte-order mark says otherwise, up to the first NUL.
std::string decode_utf16(const std::vector<std::uint8_t>& bytes) {
  std::string out;
  std::size_t i = 0;
  bool little = false;
  if (bytes.size() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF) {
    i = 2;
  } else if (bytes.size() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) {
    i = 2;
    little = true;
  }
  const auto unit = [&](std::size_t at) {
    return static_cast<std::uint32_t>(little ? bytes[at] | (bytes[at + 1] << 8) : (bytes[at] << 8) | bytes[at + 1]);
  };
  while (i + 1 < bytes.size()) {
    std::uint32_t c = unit(i);
    i += 2;
    if (c == 0) return out;
    if (c >= 0xD800 && c <= 0xDBFF) {
      if (i + 1 < bytes.size() && unit(i) >= 0xDC00 && unit(i) <= 0xDFFF) {
        c = 0x10000 + ((c - 0xD800) << 10) + (unit(i) - 0xDC00);
        i += 2;
      } else {
        c = 0xFFFD;
      }
    } else if (c >= 0xDC00 && c <= 0xDFFF) {
      c = 0xFFFD;
    }
    append_code_point(out, c);
  }
  if (i < bytes.size()) append_code_point(out, 0xFFFD);
  return out;
}

class Mang;
struct DataType;
struct ObjectCPP;
struct Qualifier;
struct TypeInfo;
struct FunctionType;

/// MDContext: its lists are shared with the context it was made from, or aren't.
struct Context {
  std::shared_ptr<std::vector<std::string>> names = std::make_shared<std::vector<std::string>>();
  std::shared_ptr<std::vector<DataType*>> parameters = std::make_shared<std::vector<DataType*>>();
  std::shared_ptr<std::vector<DataType*>> template_parameters = std::make_shared<std::vector<DataType*>>();
};

/// MDParsableItem.
struct Item {
  explicit Item(Mang& mang) : m(mang) {}
  Item(const Item&) = delete;
  Item& operator=(const Item&) = delete;
  virtual ~Item() = default;
  void parse();
  virtual void parse_internal() {}
  virtual void insert(std::string& builder) { (void)builder; }
  virtual void append(std::string& builder) { (void)builder; }
  [[nodiscard]] std::string str() {
    std::string builder;
    insert(builder);
    clean_output(builder);
    return builder;
  }

  Mang& m;
};

/// MDMang, with MDMangGhidra's demangle and MDCharacterIterator.
class Mang {
 public:
  Mang(std::string_view mangled, const MicrosoftOptions& options) : mangled_(mangled), options_(options) {}

  [[nodiscard]] const std::string& mangled() const { return mangled_; }
  [[nodiscard]] int architecture_size() const { return options_.architecture_size; }
  [[nodiscard]] bool is_function() const { return options_.interpret_as_function; }
  [[nodiscard]] bool llvm_mode() const { return llvm_; }

  Item* demangle();
  /// demangleType: a data type, '.' first or not (MDDataTypeParser.determineAndParseDataType).
  DataType* demangle_type();

  template <typename T, typename... Args>
  T* make(Args&&... args) {
    auto owned = std::make_unique<T>(*this, std::forward<Args>(args)...);
    T* item = owned.get();
    items_.push_back(std::move(owned));
    return item;
  }

  [[nodiscard]] int index() const { return index_; }
  void set_index(int index) { index_ = index; }
  [[nodiscard]] int remaining() const { return static_cast<int>(mangled_.size()) - index_; }
  [[nodiscard]] bool done() const { return peek() == kDone; }
  [[nodiscard]] int peek(int ahead = 0) const {
    const long at = static_cast<long>(index_) + ahead;
    if (at < 0 || at >= static_cast<long>(mangled_.size())) return kDone;
    return static_cast<unsigned char>(mangled_[static_cast<std::size_t>(at)]);
  }
  int next() {
    ++index_;
    if (index_ >= static_cast<int>(mangled_.size())) {
      index_ = static_cast<int>(mangled_.size());
      return kDone;
    }
    return static_cast<unsigned char>(mangled_[static_cast<std::size_t>(index_)]);
  }
  int get() {
    if (index_ >= static_cast<int>(mangled_.size())) {
      index_ = static_cast<int>(mangled_.size());
      return kDone;
    }
    return static_cast<unsigned char>(mangled_[static_cast<std::size_t>(index_++)]);
  }
  void increment(int count = 1) { index_ += count; }
  [[nodiscard]] bool position_starts_with(std::string_view text) const {
    return index_ <= static_cast<int>(mangled_.size()) && std::string_view(mangled_).substr(static_cast<std::size_t>(index_)).starts_with(text);
  }

  void push_context() { contexts_.emplace_back(); }
  void push_modifier_context() { contexts_.push_back(context()); }
  void push_function_context() { contexts_.push_back(context()); }
  void push_template_context() {
    Context next;
    next.template_parameters = context().template_parameters;
    contexts_.push_back(std::move(next));
  }
  void pop_context() { contexts_.pop_back(); }
  void add_backref_name(std::string name) { context().names->push_back(std::move(name)); }
  [[nodiscard]] std::string backref_name(int index) {
    const auto& names = *context().names;
    if (static_cast<std::size_t>(index) >= names.size()) throw MDException("Backref Names stack violation");
    return names[static_cast<std::size_t>(index)];
  }
  void add_backref_parameter(DataType* type) { context().parameters->push_back(type); }
  void add_backref_template_parameter(DataType* type) { context().template_parameters->push_back(type); }
  [[nodiscard]] DataType* backref_parameter(int index) {
    const auto& list = *context().parameters;
    if (static_cast<std::size_t>(index) >= list.size()) throw MDException("Parameter stack violation");
    return list[static_cast<std::size_t>(index)];
  }
  [[nodiscard]] DataType* backref_template_parameter(int index) {
    const auto& list = *context().template_parameters;
    if (static_cast<std::size_t>(index) >= list.size()) throw MDException("Template parameter stack violation");
    return list[static_cast<std::size_t>(index)];
  }
  void parse_embedded_object_suffix() {
    if (peek() == '@') increment();
  }

  // MDOutputOptions, as they stand when a name's asked for its text.
  bool use_encoded_anonymous_namespace = false;
  bool apply_udt_argument_type_tag = true;
  int depth = 0;

 private:
  /// getContext: with none it's an IndexOutOfBoundsException, not an MDException.
  [[nodiscard]] Context& context() {
    if (contexts_.empty()) throw ParseError("Index -1 out of bounds for length 0");
    return contexts_.back();
  }
  Item* determine_item_and_parse();
  Item* parse_item();
  Item* parse_object_reserved();
  void reset_state() {
    contexts_.clear();
    index_ = 0;
  }

  std::string mangled_;
  MicrosoftOptions options_;
  int index_ = 0;
  bool llvm_ = false;
  std::vector<Context> contexts_;
  std::vector<std::unique_ptr<Item>> items_;
};

struct Deeper {
  explicit Deeper(Mang& mang) : m(mang) {
    if (++m.depth > kMaxDepth) {
      --m.depth;
      throw ParseError("stack overflow");
    }
  }
  Deeper(const Deeper&) = delete;
  Deeper& operator=(const Deeper&) = delete;
  ~Deeper() { --m.depth; }
  Mang& m;
};

void Item::parse() {
  const Deeper deeper(m);
  parse_internal();
}

/// MDEncodedNumber and MDSignedEncodedNumber. Any length: they're BigIntegers.
struct EncodedNumber final : Item {
  EncodedNumber(Mang& mang, bool may_be_signed = false) : Item(mang), may_be_signed_(may_be_signed) {}

  void parse_internal() override {
    if (may_be_signed_ && m.peek() == '?') {
      signed_ = true;
      m.increment();
    }
    if (m.peek() >= '0' && m.peek() <= '9') {
      limbs_ = {static_cast<std::uint32_t>(m.get() - '0' + 1)};
    } else if ((m.peek() >= 'A' && m.peek() <= 'P') || m.peek() == '@') {
      limbs_ = {0};
      while (m.peek() >= 'A' && m.peek() <= 'P') {
        std::uint32_t carry = static_cast<std::uint32_t>(m.get() - 'A');
        for (std::uint32_t& limb : limbs_) {
          const std::uint32_t next = limb >> 28;
          limb = (limb << 4) | carry;
          carry = next;
        }
        if (carry != 0) limbs_.push_back(carry);
      }
      if (m.peek() == '@') m.increment();
    } else {
      throw MDException("Illegal character in MDEncodedNumber");
    }
  }
  void insert(std::string& builder) override {
    insert_spaced_string(builder, decimal());
    if (signed_) insert_string(builder, "-");
  }
  /// getValue().intValue().
  [[nodiscard]] std::int32_t int_value() const { return limbs_.empty() ? 0 : static_cast<std::int32_t>(limbs_[0]); }

 private:
  [[nodiscard]] std::string decimal() const {
    if (limbs_.empty()) null_pointer();
    std::vector<std::uint32_t> left = limbs_;
    std::string out;
    while (true) {
      std::uint64_t remainder = 0;
      bool zero = true;
      for (auto limb = left.rbegin(); limb != left.rend(); ++limb) {
        const std::uint64_t value = (remainder << 32) | *limb;
        *limb = static_cast<std::uint32_t>(value / 10);
        remainder = value % 10;
        zero = zero && *limb == 0;
      }
      out.insert(out.begin(), static_cast<char>('0' + remainder));
      if (zero) return out;
    }
  }

  bool may_be_signed_;
  bool signed_ = false;
  std::vector<std::uint32_t> limbs_;
};

/// MDString.
struct StringItem final : Item {
  using Item::Item;

  void parse_internal() override {
    name = "";
    if (m.get() != '@') throw MDException("MDString parse error: missing @");
    if (m.get() != '_') throw MDException("MDString parse error: missing _");
    char_type = m.get();
    auto* len = m.make<EncodedNumber>();
    len->parse();
    length = len->int_value();
    m.make<EncodedNumber>()->parse();  // its CRC
    type_size = char_type == '1' ? 2 : 1;
    name = "`string'";
    if (length < 0) throw ParseError(std::to_string(length));
    // The CRC check runs off the end of an odd number of wide bytes, if it's short enough to check.
    if (type_size == 2 && length % 2 != 0 && length <= 64) throw ParseError("Index out of bounds");
    // new byte[length]: what's not filled in stays zero, and the string stops at the first.
    while (m.peek() != '@' && static_cast<std::int64_t>(bytes.size()) < length) bytes.push_back(parse_byte());
    m.increment();
    bytes.resize(static_cast<std::size_t>(std::min<std::int64_t>(length, static_cast<std::int64_t>(bytes.size()) + 4)));
    if (m.peek() != kDone) m.make<EncodedNumber>()->parse();  // an address
  }
  void insert(std::string& builder) override { insert_string(builder, type_size == 2 ? decode_utf16(bytes) : decode_utf8(bytes)); }

  [[nodiscard]] bool unicode() const { return char_type == '1'; }

  std::string name;
  int char_type = 0;
  int type_size = 0;
  std::int32_t length = 0;
  std::vector<std::uint8_t> bytes;

 private:
  std::uint8_t parse_byte() {
    int c = m.get();
    if (is_letter(c) || is_digit(c) || c == '_' || c == '$') return static_cast<std::uint8_t>(c);
    if (c != '?') throw MDException("MDString parse error: invalid code1");
    if (m.peek() == kDone) throw MDException("MDString parse error: not enough data");
    c = m.get();
    if (c >= 'a' && c <= 'z') return static_cast<std::uint8_t>(c - 'a' + 0xe1);
    if (c >= 'A' && c <= 'Z') return static_cast<std::uint8_t>(c - 'A' + 0xc1);
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(std::string_view(",/\\:. \n\t'-")[static_cast<std::size_t>(c - '0')]);
    if (c != '$') throw MDException("MDString parse error: invalid code2");
    const auto nibble = [&] {
      if (m.peek() == kDone) throw MDException("MDString parse error: not enough data");
      const int h = m.get();
      if (h < 'A' || h > 'A' + 15) throw MDException("MDString parse error: invalid hex code");
      return h - 'A';
    };
    const int high = nibble();
    return static_cast<std::uint8_t>((high << 4) | nibble());
  }
};

/// MDFragmentName.
struct FragmentName final : Item {
  using Item::Item;

  void insert(std::string& builder) override {
    if (!name) null_pointer();
    if (m.use_encoded_anonymous_namespace) {
      insert_string(builder, standard_anonymous_namespace(*name));
    } else {
      insert_string(builder, *name);
    }
  }
  void parse_internal() override {
    std::string fragment;
    int c = 0;
    while ((c = m.peek()) != kDone) {
      if (!(is_letter(c) || is_digit(c) || c == '_' || c == '$' || c == '<' || c == '>' || c == '-' || c == '.')) break;
      fragment += static_cast<char>(c);
      m.next();
    }
    name = std::move(fragment);
    if (m.peek() == '@' && strip_terminator) m.increment();
  }

  std::optional<std::string> name;
  bool strip_terminator = true;
};

struct TemplateNameAndArguments;

/// MDReusableName.
struct ReusableName final : Item {
  using Item::Item;

  [[nodiscard]] std::optional<std::string> name() const;
  void insert(std::string& builder) override;
  void parse_internal() override;

  FragmentName* fragment = nullptr;
  TemplateNameAndArguments* template_name = nullptr;
  std::optional<std::string> special_name;

 private:
  void process_special_name(const std::string& input);
};

/// MDNumberedNamespace.
struct NumberedNamespace final : Item {
  using Item::Item;
  void parse_internal() override {
    number = m.make<EncodedNumber>();
    number->parse();
  }
  void insert(std::string& builder) override { insert_string(builder, "`" + number->str() + "'"); }

  EncodedNumber* number = nullptr;
};

/// MDNestedName.
struct NestedName final : Item {
  using Item::Item;
  void parse_internal() override;
  void insert(std::string& builder) override;

  ObjectCPP* object = nullptr;
  std::string mangled;
};

struct Qualification;

/// MDQualifier.
struct Qualifier final : Item {
  using Item::Item;
  void insert(std::string& builder) override;
  void parse_internal() override;

  ReusableName* name = nullptr;
  ReusableName* template_name = nullptr;
  ReusableName* name_anonymous = nullptr;
  ReusableName* name_interface = nullptr;
  NestedName* name_nested = nullptr;
  NumberedNamespace* name_numbered = nullptr;
  Qualification* name_q = nullptr;
  FragmentName* name_c = nullptr;
};

/// MDQualification.
struct Qualification final : Item {
  using Item::Item;
  [[nodiscard]] bool has_content() const { return !qualifiers.empty(); }
  void insert(std::string& builder) override {
    bool is_interface = false;
    for (std::size_t i = 0; i < qualifiers.size(); ++i) {
      Qualifier* qualifier = qualifiers[i];
      if (is_interface) insert_string(builder, "[");
      is_interface = qualifier->name_interface != nullptr;
      if (is_interface) insert_string(builder, "]");
      qualifier->insert(builder);
      if (i + 1 != qualifiers.size()) insert_string(builder, "::");
    }
    if (is_interface) insert_string(builder, "[");
  }
  void insert_head_qualifier(std::string& builder) const {
    if (!qualifiers.empty()) qualifiers.front()->insert(builder);
  }
  [[nodiscard]] Qualifier* head() const { return qualifiers.empty() ? nullptr : qualifiers.front(); }
  void parse_internal() override {
    while (m.peek() != kDone && m.peek() != '@') {
      const int at = m.index();
      auto* qualifier = m.make<Qualifier>();
      qualifier->parse();
      if (m.index() == at) break;
      qualifiers.push_back(qualifier);
    }
    if (m.peek() == '@') m.increment();
  }

  std::vector<Qualifier*> qualifiers;
};

/// MDQualifiedName.
struct QualifiedName final : Item {
  explicit QualifiedName(Mang& mang) : Item(mang), name(mang.make<ReusableName>()), qualification(mang.make<Qualification>()) {}
  void insert(std::string& builder) override {
    name->insert(builder);
    if (qualification->has_content()) {
      insert_string(builder, "::");
      qualification->insert(builder);
    }
  }
  void parse_internal() override {
    name->parse();
    qualification->parse();
  }

  ReusableName* name;
  Qualification* qualification;
};

/// MDType.
struct Type : Item {
  using Item::Item;
  std::string type_name_set;  ///< setName
};

/// MDDataType.
struct DataType : Type {
  explicit DataType(Mang& mang, std::optional<std::string> name = std::nullopt) : Type(mang), type_name(std::move(name)) {}

  void set_signed() { sign = Sign::Specified; }
  void set_unsigned() { sign = Sign::Unsigned; }
  [[nodiscard]] bool specified_signed() const { return sign == Sign::Specified; }
  [[nodiscard]] bool is_unsigned() const { return sign == Sign::Unsigned; }
  [[nodiscard]] virtual std::optional<std::string> get_type_name() { return type_name; }

  void insert(std::string& builder) override {
    const std::optional<std::string> name = get_type_name();
    if (!name) null_pointer();
    if (!name->empty()) {
      if (!builder.empty()) insert_string(builder, " ");
      insert_string(builder, *name);
    }
    if (sign == Sign::Specified) insert_spaced_string(builder, "signed ");
    if (sign == Sign::Unsigned) insert_spaced_string(builder, "unsigned ");
  }
  virtual void insert_as_arg(std::string& builder) { insert(builder); }

  enum class Sign { Default, Specified, Unsigned } sign = Sign::Default;
  std::optional<std::string> type_name;
};

/// MDVoidDataType.
struct VoidDataType final : DataType {
  explicit VoidDataType(Mang& mang) : DataType(mang, "void") {}
  bool printable = true;
  [[nodiscard]] std::optional<std::string> get_type_name() override { return printable ? std::string("void") : std::string(); }
};

/// MDVarArgsType.
struct VarArgsType final : DataType {
  explicit VarArgsType(Mang& mang) : DataType(mang, "...") {}
};

/// MDExtendedType, and all of its that only have a name.
struct ExtendedType : DataType {
  explicit ExtendedType(Mang& mang, std::string name = "_UKNOWNEXTENDEDDATATYPE_") : DataType(mang, std::move(name)) {}
};

struct EmptyParameterType final : ExtendedType {
  explicit EmptyParameterType(Mang& mang) : ExtendedType(mang, "_EMPTY_PARAMETER_TYPE_") {}
};
struct EndParameterType final : ExtendedType {
  explicit EndParameterType(Mang& mang) : ExtendedType(mang, "_END_PARAMETER_TYPE_") {}
};
struct StdNullPtrType final : ExtendedType {
  explicit StdNullPtrType(Mang& mang) : ExtendedType(mang, "std::nullptr_t") {}
};

/// MDCustomType and MDNamedUnspecifiedType.
struct CustomType final : ExtendedType {
  using ExtendedType::ExtendedType;
  [[nodiscard]] std::optional<std::string> get_type_name() override {
    if (qualified_name == nullptr) null_pointer();
    return qualified_name->str();
  }
  void parse_internal() override {
    qualified_name = m.make<QualifiedName>();
    qualified_name->parse();
  }
  QualifiedName* qualified_name = nullptr;
};

DataType* parse_data_type(Mang& m, bool highest);
DataType* parse_primary_data_type(Mang& m, bool highest);
DataType* parse_basic_data_type(Mang& m, bool highest);

/// MDW64Type.
struct W64Type final : ExtendedType {
  explicit W64Type(Mang& mang) : ExtendedType(mang, "__w64") {}
  void parse_internal() override {
    datatype = parse_basic_data_type(m, false);
    datatype->parse();
  }
  void insert(std::string& builder) override {
    datatype->insert(builder);
    ExtendedType::insert(builder);
  }
  DataType* datatype = nullptr;
};

/// MDComplexType and the MDxxxType under it, which differ in their word.
struct ComplexType : DataType {
  enum class Tag { Complex, Class, Struct, Union, Coclass, Cointerface, Enum };
  ComplexType(Mang& mang, Tag kind) : DataType(mang, ""), tag(kind), qualified_name(mang.make<QualifiedName>()) {
    static constexpr std::array<std::string_view, 7> kWords = {"", "class", "struct", "union", "coclass", "cointerface", ""};
    type_name = std::string(kWords[static_cast<std::size_t>(tag)]);
  }
  void parse_internal() override { qualified_name->parse(); }
  void insert(std::string& builder) override {
    if (!builder.empty() && builder.front() != ' ') insert_string(builder, " ");
    qualified_name->insert(builder);
    DataType::insert(builder);
  }
  void insert_as_arg(std::string& builder) override {
    if (!builder.empty() && builder.front() != ' ') insert_string(builder, " ");
    qualified_name->insert(builder);
    if (m.apply_udt_argument_type_tag) DataType::insert(builder);
  }

  Tag tag;
  QualifiedName* qualified_name;
};

/// MDEnumType.
struct EnumType final : ComplexType {
  explicit EnumType(Mang& mang) : ComplexType(mang, Tag::Enum) {}
  void parse_internal() override {
    static constexpr std::array<std::string_view, 8> kFull = {"char",  "unsigned char", "short", "unsigned short",
                                                              "int",   "unsigned int",  "long",  "unsigned long"};
    const int code = m.get();
    if (code < '0' || code > '7') throw MDException("Enum code not expected");
    underlying_full = kFull[static_cast<std::size_t>(code - '0')];
    type_name = code == '4' ? "enum" : "enum " + underlying_full;
    ComplexType::parse_internal();
  }
  std::string underlying_full;
};

/// MDBasedAttribute.
struct BasedAttribute final : Item {
  using Item::Item;

  void parse_internal() override {
    parsed = true;
    const int code = m.get();
    if (m.architecture_size() != 16) {
      switch (code) {
        case '0': name = "void"; break;
        case '2': {
          auto* qualified = m.make<QualifiedName>();
          qualified->parse();
          std::string builder;
          qualified->insert(builder);
          name = std::move(builder);
          break;
        }
        case '5':
          ptr_based = true;
          name.reset();
          break;
        case kDone: throw MDException("Missing based value.");
        default: name = ""; return;
      }
      return;
    }
    switch (code) {
      case '0': name = "void"; break;
      case '1': name = "__self"; break;
      case '2': name = "NYI:__near*"; break;
      case '3': name = "NYI:__far*"; break;
      case '4': name = "NYI:__huge*"; break;
      case '5':
        ptr_based = true;
        name.reset();
        break;
      case '6': name = "NYI:__segment"; break;
      case '7': {
        auto* basic = make_basic_name();
        basic->parse();
        std::string builder;
        basic->insert(builder);
        append_string(builder, "\")");
        insert_string(builder, "__segmname(\"");
        name = std::move(builder);
        break;
      }
      case '8': name = "NYI:<segment-address-of-variable>"; break;
      case kDone: throw MDException("Missing based value.");
      default: name = ""; return;
    }
  }
  void insert(std::string& builder) override {
    if (!parsed) return;
    if (ptr_based) {
      builder.assign(1, '\0');
      return;
    }
    insert_spaced_string(builder, ")");
    insert_nullable(builder, name);
    insert_string(builder, "__based(");
  }
  void append(std::string& builder) override {
    if (!parsed) return;
    if (ptr_based) {
      builder.assign(1, '\0');
      return;
    }
    append_string(builder, " ");
    append_string(builder, "__based(");
    append_string(builder, name.value_or("null"));
    append_string(builder, ")");
  }

  std::optional<std::string> name;
  bool ptr_based = false;
  bool parsed = false;

 private:
  Item* make_basic_name();
};

/// MDCVMod.
struct CVMod final : Item {
  using Item::Item;

  enum class ModType { Plain, Pointer, Reference, RightReference, Array, Question, Other };
  enum class Prefix { Ptr64, Unaligned, Restrict };

  [[nodiscard]] bool is_pointer_type() const { return mod_type == ModType::Pointer; }
  [[nodiscard]] bool is_reference_type() const { return mod_type == ModType::Reference; }
  [[nodiscard]] bool is_function_pointer_type() const { return is_function && mod_type == ModType::Pointer; }
  [[nodiscard]] bool is_function_reference_type() const { return is_function && mod_type == ModType::Reference; }
  [[nodiscard]] bool is_array_type() const { return mod_type == ModType::Array; }
  [[nodiscard]] bool is_question_type() const { return mod_type == ModType::Question; }
  [[nodiscard]] std::optional<std::string> based_name() const {
    if (based_type == nullptr) return std::nullopt;
    return based_type->str();
  }
  [[nodiscard]] std::optional<std::string> member_scope() const {
    if (qualified == nullptr) return std::nullopt;
    return qualified->str();
  }

  void parse_internal() override {
    if (has_properties) {
      parse_efghi();
      while (parse_managed_property() && parse_efghi()) {
      }
    }
    if (has_cv) parse_cv();
    if (is_function && (found_managed_property || !prefixes.empty())) {
      throw MDException("EFI and Managed Properies not permitted for function pointer/reference");
    }
    if (is_function && mod_type == ModType::Question) throw MDException("Function refType only permitted on pointer or reference");
  }

  void insert_managed_properties_prefix(std::string& builder) const {
    if (is_cli_array) {
      insert_string(builder, "cli::array<");
    } else if (is_pin_pointer) {
      insert_string(builder, "cli::pin_ptr<");
    }
  }
  void insert_managed_properties_suffix(std::string& builder) const {
    if (is_cli_array) {
      append_string(builder, " ");
      if (array_rank > 1) {
        append_string(builder, ",");
        append_string(builder, std::to_string(static_cast<std::uint32_t>(array_rank)));
      }
      append_string(builder, ">^");
    } else if (is_pin_pointer) {
      append_string(builder, ">");
    }
  }
  void insert(std::string& builder) override {
    if (is_cli_array) return;
    std::string mod;
    if (is_rref) insert_string(mod, "&& ");
    if (is_lref) insert_string(mod, "& ");
    insert_prefix_ei(mod);
    insert_spaced_string(mod, mod_type_annotation());
    for (const Prefix p : prefixes) {
      if (p == Prefix::Unaligned) insert_spaced_string(mod, "__unaligned ");
    }
    insert_cv(mod);
    insert_spaced_string(builder, mod);
  }

  ModType mod_type = ModType::Plain;
  bool is_pointer64 = false, is_unaligned = false, is_restricted = false, is_this_pointer_mod = false;
  bool is_lref = false, is_rref = false, is_const = false, is_volatile = false, is_function = false;
  bool is_based = false, is_member = false, found_managed_property = false, is_gc = false;
  bool is_pin_pointer = false, is_cli_property = false, is_cli_array = false;
  int array_rank = 0;
  bool has_properties = true, has_cv = true;
  QualifiedName* qualified = nullptr;
  CVMod* this_pointer_cv_mod = nullptr;
  BasedAttribute* based_type = nullptr;
  std::vector<Prefix> prefixes;

 private:
  bool parse_efghi() {
    bool found = false;
    while (true) {
      switch (m.peek()) {
        case 'E':
          m.increment();
          is_pointer64 = true;
          found = true;
          prefixes.push_back(Prefix::Ptr64);
          break;
        case 'F':
          m.increment();
          is_unaligned = true;
          found = true;
          prefixes.push_back(Prefix::Unaligned);
          break;
        case 'G':
          if (!is_this_pointer_mod) throw MDException("LRef only permitted on 'this' pointer");
          m.increment();
          is_lref = true;
          found = true;
          break;
        case 'H':
          if (!is_this_pointer_mod) throw MDException("RRef only permitted on 'this' pointer");
          m.increment();
          is_rref = true;
          found = true;
          break;
        case 'I':
          m.increment();
          is_restricted = true;
          found = true;
          prefixes.push_back(Prefix::Restrict);
          break;
        default: return found;
      }
    }
  }
  bool parse_managed_property() {
    if (m.peek() != '$') return false;
    m.increment();
    int code = m.peek();
    switch (code) {
      case 'A':
        m.increment();
        is_gc = true;
        break;
      case 'B':
        m.increment();
        if (mod_type != ModType::Plain && mod_type != ModType::Other) is_pin_pointer = true;
        break;
      case 'C':
        m.increment();
        is_cli_property = true;
        if (mod_type == ModType::Plain) mod_type = ModType::Pointer;
        break;
      case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
        is_cli_array = true;
        m.increment();
        array_rank = code - '0';
        code = m.get();
        array_rank = array_rank * 16 + code - '0';
        break;
      default: throw MDException("unknown managed property");
    }
    found_managed_property = true;
    return true;
  }
  void parse_cv() {
    const int code = m.get();
    const auto set = [&](bool c, bool v, bool based, bool member) {
      is_const = c;
      is_volatile = v;
      is_based = based;
      is_member = member;
    };
    switch (code) {
      case 'A': set(false, false, false, false); break;
      case 'B': case 'J': set(true, false, false, false); break;
      case 'C': case 'G': case 'K': set(false, true, false, false); break;
      case 'D': case 'H': case 'L': set(true, true, false, false); break;
      case 'M': set(false, false, true, false); break;
      case 'N': set(true, false, true, false); break;
      case 'O': set(false, true, true, false); break;
      case 'P': set(true, true, true, false); break;
      case 'Q': case 'U': case 'Y': set(false, false, false, true); break;
      case 'R': case 'V': case 'Z': set(true, false, false, true); break;
      case 'S': case 'W': case '0': set(false, true, false, true); break;
      case 'T': case 'X': case '1': set(true, true, false, true); break;
      case '2': set(false, false, true, true); break;
      case '3': set(true, false, true, true); break;
      case '4': set(false, true, true, true); break;
      case '5': set(true, true, true, true); break;
      case '6': case '7': is_function = true; break;
      case '8': case '9':
        is_function = true;
        is_member = true;
        break;
      case '_': {
        is_function = true;
        const int code1 = m.get();
        if (code1 == 'A' || code1 == 'B') {
          is_based = true;
        } else if (code1 == 'C' || code1 == 'D') {
          is_based = true;
          is_member = true;
        } else {
          throw MDException("CV code not expected");
        }
        break;
      }
      case kDone: break;
      default: throw MDException("CV code not expected");
    }
    if (is_member) {
      qualified = m.make<QualifiedName>();
      qualified->parse();
      if (is_function) {
        this_pointer_cv_mod = m.make<CVMod>();
        this_pointer_cv_mod->is_this_pointer_mod = true;
        this_pointer_cv_mod->parse();
      }
    }
    if (is_based) {
      based_type = m.make<BasedAttribute>();
      based_type->parse();
    }
  }
  [[nodiscard]] std::string mod_type_annotation() const {
    switch (mod_type) {
      case ModType::Pointer: return is_cli_property ? "%" : (is_gc ? "^" : "*");
      case ModType::Reference: return is_cli_property || is_gc ? "%" : "&";
      case ModType::RightReference: return is_cli_property || is_gc ? "%" : "&&";
      case ModType::Array: return "";
      default: return is_cli_property ? "%" : "";
    }
  }
  void insert_prefix_ei(std::string& builder) const {
    std::string ei;
    for (auto p = prefixes.rbegin(); p != prefixes.rend(); ++p) {
      if (*p == Prefix::Ptr64) insert_spaced_string(ei, " __ptr64");
      if (*p == Prefix::Restrict) insert_spaced_string(ei, " __restrict");
    }
    insert_string(builder, ei);
  }
  void insert_cv(std::string& builder) const {
    if (is_member && qualified != nullptr && mod_type != ModType::Plain) {
      std::string text;
      qualified->insert(text);
      if (!text.empty()) {
        text += "::";
        insert_string(builder, text);
      }
    }
    if (is_based) {
      based_type->insert(builder);
      if (based_type->ptr_based) return;
    }
    if (is_volatile) insert_spaced_string(builder, "volatile ");
    if (is_const) insert_spaced_string(builder, "const ");
  }
};

/// MDCallingConvention.
struct CallingConvention final : Item {
  using Item::Item;
  void parse_internal() override {
    static constexpr std::array<std::string_view, 13> kNames = {"__cdecl",    "__pascal",   "__thiscall", "__stdcall",        "__fastcall",
                                                                "",           "__clrcall",  "__eabi",     "__vectorcall",     "__swift_1",
                                                                "__swift_2",  "__swiftasynccall", ""};
    const int ch = m.get();
    if (ch < 'A' || ch > 'Z') throw MDException("Unknown calling convention");
    convention = kNames[static_cast<std::size_t>((ch - 'A') / 2)];
  }
  void insert(std::string& builder) override { insert_string(builder, convention); }
  std::string convention;
};

/// MDArgumentsList.
struct ArgumentsList final : Item {
  using Item::Item;
  void parse_internal() override;
  void insert(std::string& builder) override {
    bool first = true;
    for (DataType* arg : args) {
      if (!first) append_string(builder, ",");
      first = false;
      std::string text;
      arg->insert_as_arg(text);
      append_string(builder, trimmed(text));
    }
  }
  std::vector<DataType*> args;
};

/// MDThrowAttribute.
struct ThrowAttribute final : Item {
  explicit ThrowAttribute(Mang& mang) : Item(mang), args(mang.make<ArgumentsList>()) {}
  void parse_internal() override {
    if (m.peek() == '_' && m.peek(1) == 'E') {
      m.increment(2);
      no_except = true;
      has_throw = false;
    } else if (m.peek() == 'Z') {
      m.increment();
      has_throw = false;
    } else {
      args->parse();
    }
  }
  void insert(std::string& builder) override {
    if (no_except) {
      append_string(builder, "noexcept");
    } else if (has_throw) {
      append_string(builder, "throw(");
      args->insert(builder);
      append_string(builder, ")");
    }
  }
  ArgumentsList* args;
  bool no_except = false, has_throw = true;
};

/// MDFunctionType.
struct FunctionType final : Type {
  explicit FunctionType(Mang& mang, bool args = true, bool ret = true) : Type(mang), has_args(args), has_return(ret) {}

  void parse_internal() override {
    m.push_function_context();
    if (has_cv_modifier) {
      this_pointer_cv_mod = m.make<CVMod>();
      this_pointer_cv_mod->is_this_pointer_mod = true;
      this_pointer_cv_mod->parse();
    }
    convention = m.make<CallingConvention>();
    convention->parse();
    if (has_return) {
      return_type = parse_data_type(m, is_type_cast);
      return_type->parse();
    }
    if (has_args) {
      args = m.make<ArgumentsList>();
      args->parse();
      throw_attribute = m.make<ThrowAttribute>();
      throw_attribute->parse();
    }
    m.pop_context();
  }
  void insert(std::string& builder) override {
    if (!builder.empty() && std::string_view("*&( ").find(builder.front()) == std::string_view::npos) insert_string(builder, " ");
    std::string text;
    if (convention == nullptr) null_pointer();
    convention->insert(text);
    if (based != nullptr) based->append(text);
    clean_output(text);
    insert_string(builder, text);
    if (from_modifier) {
      insert_string(builder, "(");
      append_string(builder, ")");
    }
    if (has_args && args != nullptr) {
      append_string(builder, "(");
      args->insert(builder);
      append_string(builder, ")");
    }
    if (this_pointer_cv_mod != nullptr) {
      std::string cv;
      this_pointer_cv_mod->insert(cv);
      append_string(builder, cv);
    }
    if (has_return && return_type != nullptr && !is_type_cast) return_type->insert(builder);
    if (throw_attribute != nullptr) {
      const std::string attribute = throw_attribute->str();
      if (!attribute.empty()) append_string(builder, " " + attribute);
    }
  }

  bool has_args, has_return;
  CallingConvention* convention = nullptr;
  DataType* return_type = nullptr;
  ArgumentsList* args = nullptr;
  CVMod* this_pointer_cv_mod = nullptr;
  ThrowAttribute* throw_attribute = nullptr;
  bool has_cv_modifier = false, is_type_cast = false, from_modifier = false;
  BasedAttribute* based = nullptr;
};

/// MDArrayReferencedType.
struct ArrayReferencedType final : DataType {
  explicit ArrayReferencedType(Mang& mang) : DataType(mang) {}
  void parse_internal() override {
    if (m.peek() != 'Y') return;
    m.increment();
    auto* n1 = m.make<EncodedNumber>();
    n1->parse();
    int num = n1->int_value();
    array_string.clear();
    while (num-- > 0) {
      auto* n2 = m.make<EncodedNumber>();
      n2->parse();
      array_string += '[' + n2->str() + ']';
    }
    ref_data_type = parse_primary_data_type(m, false);
    ref_data_type->parse();
  }
  void insert(std::string& builder) override {
    if (!builder.empty()) {
      insert_string(builder, "(");
      append_string(builder, ")");
    }
    append_string(builder, array_string);
    if (ref_data_type == nullptr) null_pointer();
    ref_data_type->insert(builder);
  }
  std::string array_string;
  DataType* ref_data_type = nullptr;
};

/// MDModifierType.
struct ModifierType : DataType {
  explicit ModifierType(Mang& mang) : DataType(mang, ""), cv(mang.make<CVMod>()) { cv->mod_type = CVMod::ModType::Question; }

  void set_cv_flags(bool highest, bool c, bool v) {
    is_const_ = highest && c;
    is_volatile_ = highest && v;
  }
  virtual DataType* parse_referenced_type() { return parse_basic_data_type(m, false); }

  void parse_internal() override {
    cv->parse();
    if (cv->is_function) {
      auto* function = m.make<FunctionType>();
      function->this_pointer_cv_mod = cv->this_pointer_cv_mod;
      ref_type = function;
      ref_type->parse();
    } else {
      if (m.peek() == 'Y') {
        ref_type = m.make<ArrayReferencedType>();
      } else {
        ref_type = parse_referenced_type();
      }
      ref_type->parse();
    }
  }
  virtual void insert_cv_mod(std::string& builder) {
    cv->insert(builder);
    clean_output(builder);
  }
  virtual void insert_referred_type(std::string& builder, bool as_arg) {
    if (auto* data = dynamic_cast<DataType*>(ref_type); data != nullptr && as_arg) {
      data->insert_as_arg(builder);
    } else {
      ref_type->insert(builder);
    }
  }
  void insert(std::string& builder) override { insert_internal(builder, false); }
  void insert_as_arg(std::string& builder) override { insert_internal(builder, true); }

  CVMod* cv;
  Type* ref_type = nullptr;
  bool is_const_ = false, is_volatile_ = false;

 private:
  void insert_internal(std::string& builder, bool as_arg) {
    if (ref_type == nullptr) null_pointer();
    if (!cv->is_cli_array) {
      if (is_volatile_) insert_spaced_string(builder, "volatile");
      if (is_const_) insert_spaced_string(builder, "const");
    }
    auto* function = dynamic_cast<FunctionType*>(ref_type);
    if (function != nullptr && (cv->is_pointer_type() || cv->is_function_pointer_type() || cv->is_reference_type() ||
                                cv->is_function_reference_type() || cv->is_array_type() || !builder.empty())) {
      function->from_modifier = true;
    }
    insert_cv_mod(builder);
    if (dynamic_cast<ArrayReferencedType*>(ref_type) != nullptr) {
      insert_referred_type(builder, as_arg);
    } else if (cv->is_pin_pointer) {
      std::string ref;
      insert_referred_type(ref, as_arg);
      append_string(ref, " ");
      if (!(cv->is_question_type() || (cv->is_pointer_type() && dynamic_cast<VoidDataType*>(ref_type) != nullptr))) {
        cv->insert_managed_properties_prefix(ref);
        cv->insert_managed_properties_suffix(ref);
      }
      insert_string(builder, ref);
    } else if (cv->is_cli_array) {
      std::string ref;
      insert_referred_type(ref, as_arg);
      if (dynamic_cast<VoidDataType*>(ref_type) == nullptr) cv->insert_managed_properties_prefix(ref);
      cv->insert_managed_properties_suffix(ref);
      insert_spaced_string(builder, ref);
    } else {
      insert_referred_type(builder, as_arg);
    }
  }
};

/// MDPointerType, MDReferenceType and MDDataRightReferenceType, which print the same way.
struct PointerLikeType : ModifierType {
  PointerLikeType(Mang& mang, bool highest, bool c, bool v, CVMod::ModType type) : ModifierType(mang) {
    set_cv_flags(highest, c, v);
    cv->mod_type = type;
  }
  void insert_cv_mod(std::string& builder) override {
    if (cv->is_function) {
      std::string text;
      cv->insert(text);
      insert_string(builder, text);
    } else {
      cv->insert(builder);
    }
    clean_output(builder);
  }
};
struct PointerType final : PointerLikeType {
  PointerType(Mang& mang, bool highest, bool c, bool v) : PointerLikeType(mang, highest, c, v, CVMod::ModType::Pointer) {}
};
struct ReferenceType final : PointerLikeType {
  ReferenceType(Mang& mang, bool highest, bool c, bool v) : PointerLikeType(mang, highest, c, v, CVMod::ModType::Reference) {}
};
struct DataRightReferenceType final : PointerLikeType {
  DataRightReferenceType(Mang& mang, bool highest, bool c, bool v)
      : PointerLikeType(mang, highest, c, v, CVMod::ModType::RightReference) {}
};

/// MDDataReferenceType.
struct DataReferenceType final : ModifierType {
  using ModifierType::ModifierType;
  void parse_internal() override {
    cv->mod_type = CVMod::ModType::Other;
    ModifierType::parse_internal();
  }
};

/// MDFunctionIndirectType.
struct FunctionIndirectType final : ModifierType {
  using ModifierType::ModifierType;
  void parse_internal() override {
    cv->mod_type = CVMod::ModType::Other;
    cv->has_properties = false;
    cv->is_function = true;
    ModifierType::parse_internal();
  }
};

/// MDPointerRefDataType.
struct PointerRefDataType final : ModifierType {
  explicit PointerRefDataType(Mang& mang) : ModifierType(mang) {
    cv->mod_type = CVMod::ModType::Other;
    cv->has_properties = false;
    cv->has_cv = false;
  }
};

/// MDQuestionModifierType.
struct QuestionModifierType final : ModifierType {
  using ModifierType::ModifierType;
  void parse_internal() override {
    ModifierType::parse_internal();
    if (m.peek() != '`') return;
    const int base = m.index();
    m.get();
    for (int i = 0; i < 8; ++i) {
      if (m.done() || std::isxdigit(m.peek()) == 0) {
        m.set_index(base);
        return;
      }
      m.get();
    }
  }
  DataType* parse_referenced_type() override { return parse_primary_data_type(m, false); }
};

/// MDArrayBasicType.
struct ArrayBasicType final : ModifierType {
  using ModifierType::ModifierType;
  void parse_internal() override {
    cv->mod_type = CVMod::ModType::Array;
    ModifierType::parse_internal();
  }
  void insert_cv_mod(std::string& builder) override { (void)builder; }
  void insert_referred_type(std::string& builder, bool as_arg) override {
    (void)as_arg;
    std::string array = "[]";
    Type* dt = ref_type;
    while (true) {
      if (auto* referenced = dynamic_cast<ArrayReferencedType*>(dt)) {
        array += referenced->array_string;
        dt = referenced->ref_data_type;
      } else if (auto* pointer = dynamic_cast<PointerType*>(dt); pointer != nullptr && !pointer->cv->is_function_pointer_type()) {
        dt = pointer->ref_type;
      } else {
        break;
      }
    }
    if (auto* function = dynamic_cast<FunctionType*>(ref_type); function != nullptr && !builder.empty()) function->from_modifier = true;
    dt->insert(builder);
    clean_output(builder);
    append_string(builder, array);
  }
};

/// MDTypeInfo.
struct TypeInfo : Item {
  enum class Storage { None, Static, Virtual };
  enum class Access { None, Private, Protected, Public };
  using Item::Item;

  [[nodiscard]] virtual std::string modifier() { return ""; }
  void insert(std::string& builder) override {
    if (mdtype != nullptr) mdtype->insert(builder);
    insert_access_modifiers(builder);
  }
  void parse_internal() override {
    if (mdtype != nullptr) mdtype->parse();
  }

  Storage storage = Storage::None;
  Access access = Access::None;
  bool is_thunk = false, is_member = true, is_extern_c = false, is_type_cast = false;
  int special_handling_code = 0;
  Type* mdtype = nullptr;

 private:
  void insert_access_modifiers(std::string& builder) const {
    std::string modifiers;
    if (storage == Storage::Static) insert_string(modifiers, "static ");
    if (storage == Storage::Virtual) insert_string(modifiers, "virtual ");
    if (access == Access::Private) insert_string(modifiers, "private: ");
    if (access == Access::Protected) insert_string(modifiers, "protected: ");
    if (access == Access::Public) insert_string(modifiers, "public: ");
    if (is_thunk) insert_string(modifiers, "[thunk]:");
    if (is_extern_c) insert_string(modifiers, "extern \"C\" ");
    insert_spaced_string(builder, modifiers);
  }
};

/// MDVariableInfo.
struct VariableInfo final : TypeInfo {
  explicit VariableInfo(Mang& mang) : TypeInfo(mang), cv(mang.make<CVMod>()) {}
  void insert(std::string& builder) override {
    insert_spaced_string(builder, " ");
    cv->insert(builder);
    TypeInfo::insert(builder);
  }
  void parse_internal() override {
    mdtype = parse_data_type(m, false);
    TypeInfo::parse_internal();
    cv->parse();
  }
  CVMod* cv;
};

/// MDFunctionInfo.
struct FunctionInfo : TypeInfo {
  explicit FunctionInfo(Mang& mang) : TypeInfo(mang) { mdtype = mang.make<FunctionType>(); }
  [[nodiscard]] FunctionType* function_type() const { return static_cast<FunctionType*>(mdtype); }
  void parse_internal() override {
    if (is_type_cast) function_type()->is_type_cast = true;
    TypeInfo::parse_internal();
  }
};

/// MDMemberFunctionInfo.
struct MemberFunctionInfo : FunctionInfo {
  using FunctionInfo::FunctionInfo;
  void parse_internal() override {
    if (function_type()->has_args && storage != Storage::Static) function_type()->has_cv_modifier = true;
    FunctionInfo::parse_internal();
  }
};

/// MDVCall.
struct VCall final : MemberFunctionInfo {
  explicit VCall(Mang& mang) : MemberFunctionInfo(mang), call_index(mang.make<EncodedNumber>()) {
    mdtype = mang.make<FunctionType>(false, false);
    is_thunk = true;
  }
  [[nodiscard]] std::string modifier() override {
    if (m.architecture_size() == 16) {
      std::string out = "{" + call_index->str() + ",{";
      const auto model = [&](bool far) { return far ? "__far " : "__near "; };
      out += model(this_far);
      out += "this, ";
      out += model(call_far);
      out += "call, ";
      if (vfptr_based == nullptr) {
        out += model(vfptr_far);
      } else if (const std::string base = vfptr_based->str(); !base.empty()) {
        out += base + " ";
      }
      return out + "vfptr}}' }'";
    }
    if (!this_far && !call_far && !vfptr_far && vfptr_based == nullptr) return "{" + call_index->str() + ",{flat}}' }'";
    return "";
  }
  void parse_internal() override {
    call_index->parse();
    const int thunk_type = m.get();
    if (thunk_type < 'A' || thunk_type > 'L') throw MDException("VCall ($B), unexpected thunkType");
    const int code = thunk_type - 'A';
    this_far = (code & 2) != 0;
    call_far = (code & 1) != 0;
    vfptr_far = code >= 4 && code < 8;
    if (code >= 8) {
      vfptr_based = m.make<BasedAttribute>();
      vfptr_based->parse();
    }
    MemberFunctionInfo::parse_internal();
  }
  EncodedNumber* call_index;
  bool this_far = false, call_far = false, vfptr_far = false;
  BasedAttribute* vfptr_based = nullptr;
};

/// MDVFAdjustor.
struct VFAdjustor final : MemberFunctionInfo {
  explicit VFAdjustor(Mang& mang) : MemberFunctionInfo(mang), adjustment(mang.make<EncodedNumber>()) {
    storage = Storage::Virtual;
    is_thunk = true;
  }
  [[nodiscard]] std::string modifier() override { return "`adjustor{" + adjustment->str() + "}' "; }
  void parse_internal() override {
    adjustment->parse();
    MemberFunctionInfo::parse_internal();
  }
  EncodedNumber* adjustment;
};

/// MDVtordisp.
struct Vtordisp final : MemberFunctionInfo {
  explicit Vtordisp(Mang& mang)
      : MemberFunctionInfo(mang), displacement(mang.make<EncodedNumber>()), adjustment(mang.make<EncodedNumber>()) {
    storage = Storage::Virtual;
    is_thunk = true;
  }
  [[nodiscard]] std::string modifier() override { return "`vtordisp{" + displacement->str() + "," + adjustment->str() + "}' "; }
  void parse_internal() override {
    displacement->parse();
    adjustment->parse();
    MemberFunctionInfo::parse_internal();
  }
  EncodedNumber* displacement;
  EncodedNumber* adjustment;
};

/// MDVtordispex.
struct Vtordispex final : MemberFunctionInfo {
  explicit Vtordispex(Mang& mang) : MemberFunctionInfo(mang) {
    for (EncodedNumber*& n : numbers) n = mang.make<EncodedNumber>();
    storage = Storage::Virtual;
    is_thunk = true;
  }
  [[nodiscard]] std::string modifier() override {
    return "`vtordispex{" + numbers[0]->str() + "," + numbers[1]->str() + "," + numbers[2]->str() + "," + numbers[3]->str() + "}' ";
  }
  void parse_internal() override {
    for (EncodedNumber* n : numbers) n->parse();
    MemberFunctionInfo::parse_internal();
  }
  std::array<EncodedNumber*, 4> numbers{};
};

/// MDGuard.
struct Guard final : TypeInfo {
  explicit Guard(Mang& mang) : TypeInfo(mang), number(mang.make<EncodedNumber>()) { mdtype = mang.make<Type>(); }
  [[nodiscard]] std::string modifier() override { return "{" + number->str() + "}'"; }
  void parse_internal() override {
    number->parse();
    TypeInfo::parse_internal();
  }
  EncodedNumber* number;
};

/// MDVxTable, for MDVFTable, MDVBTable and MDRTTI4.
struct VxTable final : TypeInfo {
  explicit VxTable(Mang& mang) : TypeInfo(mang), cv(mang.make<CVMod>()) { mdtype = mang.make<Type>(); }
  [[nodiscard]] std::string modifier() override {
    if (!good_termination) return "{for ??}";
    if (nested.empty()) return "";
    bool first = true;
    std::string out;
    append_string(out, "{for `");
    for (Qualification* qualification : nested) {
      std::string text;
      qualification->insert(text);
      if (first) {
        first = false;
      } else {
        append_string(out, "'s `");
      }
      append_string(out, text);
    }
    append_string(out, "'}");
    return out;
  }
  void insert(std::string& builder) override { cv->insert(builder); }
  void parse_internal() override {
    cv->parse();
    while (m.peek() != '@' && m.peek() != kDone) {
      auto* qualification = m.make<Qualification>();
      qualification->parse();
      nested.push_back(qualification);
    }
    if (m.peek() == '@') {
      m.increment();
      good_termination = true;
    }
  }
  CVMod* cv;
  std::vector<Qualification*> nested;
  bool good_termination = false;
};

/// AbstractMDMetaClass: MDRTTI0 to 3.
struct MetaClass final : TypeInfo {
  using TypeInfo::TypeInfo;
};

/// MDSpecialName.
struct SpecialName final : Item {
  using Item::Item;

  void insert(std::string& builder) override;
  void parse_internal() override;

  std::optional<std::string> name;
  bool is_constructor = false, is_destructor = false, is_type_cast = false;
  int rtti_number = -1;
  StringItem* mstring = nullptr;
  std::optional<std::string> cast_type_string;
  Qualifier* xtor_qual = nullptr;

 private:
  void parse_object_name(std::string_view prefix);
};

/// MDBasicName.
struct BasicName final : Item {
  using Item::Item;

  [[nodiscard]] bool is_constructor() const;
  [[nodiscard]] bool is_destructor() const;
  [[nodiscard]] bool is_type_cast() const;
  [[nodiscard]] bool is_string() const { return special_name != nullptr && special_name->mstring != nullptr; }
  [[nodiscard]] std::optional<std::string> name() const;
  void set_name(const std::string& name);
  void set_xtor_qual(Qualifier* qualifier);
  void set_cast_type_string(const std::string& text);
  void insert(std::string& builder) override;
  void parse_internal() override;

  SpecialName* special_name = nullptr;
  TemplateNameAndArguments* template_name_and_arguments = nullptr;
  ReusableName* reusable_name = nullptr;
  ObjectCPP* embedded_object = nullptr;
  TypeInfo* name_modifier = nullptr;
};

Item* BasedAttribute::make_basic_name() { return m.make<BasicName>(); }

/// MDTemplateArgumentsList.
struct TemplateArgumentsList final : Item {
  using Item::Item;
  void parse_internal() override;
  void insert(std::string& builder) override {
    for (std::size_t i = 0; i < args.size(); ++i) {
      if (comma_delimiter[i]) append_string(builder, ",");
      std::string text;
      args[i]->insert_as_arg(text);
      append_string(builder, text);
    }
  }
  std::vector<DataType*> args;
  std::vector<bool> comma_delimiter;
};

/// MDTemplateNameAndArguments.
struct TemplateNameAndArguments final : Item {
  using Item::Item;
  void insert(std::string& builder) override {
    if (args == nullptr || template_name == nullptr) null_pointer();
    std::string text;
    args->insert(text);
    insert_string(builder, ">");
    if (!text.empty() && text.back() == '>') insert_string(builder, " ");
    insert_string(builder, text);
    insert_string(builder, "<");
    template_name->insert(builder);
  }
  void parse_internal() override {
    if (m.peek() != '?' || m.peek(1) != '$') throw MDException("Invalid TemplateNameandArguments");
    m.increment(2);
    m.push_template_context();
    template_name = m.make<BasicName>();
    template_name->parse();
    args = m.make<TemplateArgumentsList>();
    args->parse();
    m.pop_context();
  }
  BasicName* template_name = nullptr;
  TemplateArgumentsList* args = nullptr;
};

/// MDQualifiedBasicName.
struct QualifiedBasicName final : Item {
  explicit QualifiedBasicName(Mang& mang) : Item(mang), basic_name(mang.make<BasicName>()), qualification(mang.make<Qualification>()) {}
  void insert(std::string& builder) override {
    basic_name->insert(builder);
    if (qualification->has_content()) {
      insert_string(builder, "::");
      qualification->insert(builder);
    }
  }
  void parse_internal() override {
    basic_name->parse();
    qualification->parse();
    if (basic_name->is_constructor()) {
      std::string builder;
      qualification->insert_head_qualifier(builder);
      basic_name->set_name(builder);
      basic_name->set_xtor_qual(qualification->head());
    } else if (basic_name->is_destructor()) {
      std::string builder;
      qualification->insert_head_qualifier(builder);
      insert_string(builder, "~");
      basic_name->set_name(builder);
      basic_name->set_xtor_qual(qualification->head());
    }
  }
  BasicName* basic_name;
  Qualification* qualification;
};

/// MDObjectCPP, with MDHashedObject.
struct ObjectCPP : Item {
  using Item::Item;

  [[nodiscard]] bool is_hash() const { return hashed; }
  [[nodiscard]] std::string name() const {
    if (hashed) return "`" + hash_string + "'";
    return qualified_name->basic_name->str();
  }
  [[nodiscard]] Qualification* qualification() {
    if (hashed) return m.make<Qualification>();
    return qualified_name->qualification;
  }
  [[nodiscard]] bool is_string() const { return qualified_name != nullptr && qualified_name->basic_name->is_string(); }
  void insert(std::string& builder) override {
    if (hashed) {
      builder += "`" + hash_string + "'";
    } else {
      if (qualified_name == nullptr) null_pointer();
      qualified_name->insert(builder);
      if (type_info != nullptr) type_info->insert(builder);
    }
  }
  void parse_internal() override;

  QualifiedBasicName* qualified_name = nullptr;
  TypeInfo* type_info = nullptr;
  bool hashed = false;
  std::string hash_string;
};

TypeInfo* parse_type_info(Mang& m, int rtti);

void ObjectCPP::parse_internal() {
  if (m.peek() != '?') throw MDException("Invalid ObjectCPP");
  m.increment();
  if (m.peek() == '?' && m.peek(1) == '@') {
    m.increment(2);
    std::string text;
    int ch = kDone;
    const int start = m.index();
    while ((ch = m.peek()) != kDone) {
      if (ch == '@' || !(is_letter(ch) || is_digit(ch))) break;
      text += static_cast<char>(ch);
      m.increment();
    }
    if (m.index() - start != 32 || ch != '@') throw MDException("Invalid HashedObject");
    m.increment();
    hash_string = std::move(text);
    hashed = true;
    return;
  }
  qualified_name = m.make<QualifiedBasicName>();
  qualified_name->parse();
  if (qualified_name->basic_name->is_string()) return;
  if (m.peek() == kDone) return;
  BasicName* basic = qualified_name->basic_name;
  type_info = parse_type_info(m, basic->special_name != nullptr ? basic->special_name->rtti_number : -1);
  if (basic->is_type_cast()) type_info->is_type_cast = true;
  type_info->parse();
  basic->name_modifier = type_info;
  if (basic->is_type_cast()) {
    // applyFunctionReturnTypeToTypeCastOperatorName.
    auto* function = dynamic_cast<FunctionType*>(type_info->mdtype);
    if (function != nullptr && function->has_return && function->return_type != nullptr) {
      basic->set_cast_type_string(function->return_type->str());
    }
  }
}

/// MDObjectCodeView.
struct ObjectCodeView final : ObjectCPP {
  using ObjectCPP::ObjectCPP;
  void insert(std::string& builder) override {
    ObjectCPP::insert(builder);
    insert_spaced_string(builder, "CV:");
  }
  void parse_internal() override {
    if (m.peek() != '?' || m.peek(1) != '@') throw MDException("Missing prefix in MDObjectCodeView parsing");
    m.increment(2);
    if (m.peek() == '?' && m.peek(1) == '@') throw MDException("Cannot nest a MDObjectCodeView");
    ObjectCPP::parse_internal();
  }
};

std::optional<std::string> ReusableName::name() const {
  if (special_name) return special_name;
  if (fragment != nullptr) return fragment->name;
  if (template_name != nullptr) return template_name->template_name->name();
  return "";
}

void ReusableName::insert(std::string& builder) {
  if (special_name) {
    insert_string(builder, *special_name);
  } else if (fragment != nullptr) {
    fragment->insert(builder);
  } else {
    if (template_name == nullptr) null_pointer();
    template_name->insert(builder);
  }
}

void ReusableName::parse_internal() {
  const int code = m.peek();
  if (code == '?') {
    template_name = m.make<TemplateNameAndArguments>();
    template_name->parse();
    m.add_backref_name(template_name->str());
  } else if (is_digit(code)) {
    m.increment();
    fragment = m.make<FragmentName>();
    fragment->name = m.backref_name(code - '0');
  } else {
    fragment = m.make<FragmentName>();
    const int at = m.index();
    fragment->parse();
    if (at == 1) process_special_name(*fragment->name);
    m.add_backref_name(*fragment->name);
  }
}

void ReusableName::process_special_name(const std::string& input) {
  const auto number = [](std::string_view text) {
    if (!std::ranges::all_of(text, [](char c) { return is_digit(static_cast<unsigned char>(c)); })) {
      throw MDException("Illegal character in Number");
    }
    return std::string(text);
  };
  if (input.starts_with("$TSS")) {
    special_name = "`thread safe static guard{" + number(std::string_view(input).substr(4)) + "}'";
  } else if (input == "$S1") {
    special_name = "`nonvisible static guard{1}'";
  } else if (input.starts_with("$RT")) {
    special_name = "`reference temporary{" + number(std::string_view(input).substr(3)) + "}'";
  }
}

void NestedName::parse_internal() {
  if (m.peek() != '?') throw MDException("Missing '?' in MDNestedName parsing");
  if (m.peek(1) == '?' && !m.llvm_mode()) m.increment();
  const int begin = m.index();
  object = m.make<ObjectCPP>();
  object->parse();
  if (m.index() > static_cast<int>(m.mangled().size())) throw ParseError("begin 0, end past the name");
  mangled = m.mangled().substr(static_cast<std::size_t>(begin), static_cast<std::size_t>(m.index() - begin));
}

void NestedName::insert(std::string& builder) {
  insert_string(builder, "'");
  insert_string(builder, object->str());
  insert_string(builder, "`");
}

void Qualifier::insert(std::string& builder) {
  if (name != nullptr) {
    name->insert(builder);
  } else if (template_name != nullptr) {
    template_name->insert(builder);
  } else if (name_anonymous != nullptr) {
    if (m.use_encoded_anonymous_namespace) {
      const std::optional<std::string> anon = name_anonymous->name();
      if (!anon) null_pointer();
      insert_string(builder, standard_anonymous_namespace(*anon));
    } else {
      insert_string(builder, "`anonymous namespace'");
    }
  } else if (name_interface != nullptr) {
    name_interface->insert(builder);
  } else if (name_nested != nullptr) {
    name_nested->insert(builder);
  } else if (name_numbered != nullptr) {
    name_numbered->insert(builder);
  } else if (name_q != nullptr) {
    std::string text;
    name_q->insert(text);
    insert_string(text, "[");
    append_string(text, "]");
    insert_string(builder, text);
  } else if (name_c != nullptr) {
    name_c->insert(builder);
  } else {
    insert_string(builder, "MDMANG_UNK_QUALIFICATION");
  }
}

void Qualifier::parse_internal() {
  if (m.peek() != '?') {
    name = m.make<ReusableName>();
    name->parse();
    return;
  }
  const int code = m.peek(1);
  if (code == '?') {
    name_nested = m.make<NestedName>();
    name_nested->parse();
  } else if (code == '$') {
    template_name = m.make<ReusableName>();
    template_name->parse();
  } else if (code == 'A') {
    m.increment();
    name_anonymous = m.make<ReusableName>();
    name_anonymous->parse();
  } else if (code == 'I') {
    m.increment(2);
    name_interface = m.make<ReusableName>();
    name_interface->parse();
  } else if (is_digit(code) || (code >= 'B' && code <= 'P')) {
    m.increment();
    name_numbered = m.make<NumberedNamespace>();
    name_numbered->parse();
  } else if (code == 'Q') {
    m.increment(2);
    name_q = m.make<Qualification>();
    name_q->parse();
  } else {
    if (!m.llvm_mode()) throw MDException("SpecialName not expected in qualification list");
    name_nested = m.make<NestedName>();
    name_nested->parse();
  }
}

void ArgumentsList::parse_internal() {
  bool done = false;
  while (!done) {
    const int code = m.peek();
    if (code == '@') {
      m.increment();
      done = true;
    } else if (code == 'X') {
      m.increment();
      auto* dt = m.make<VoidDataType>();
      dt->parse();
      if (args.empty()) done = true;
      args.push_back(dt);
      if (m.peek() == '@') throw MDException("Void list has '@' terminator");
    } else if (code == 'Z') {
      m.increment();
      auto* dt = m.make<VarArgsType>();
      dt->parse();
      args.push_back(dt);
      done = true;
    } else if (is_digit(code)) {
      m.increment();
      args.push_back(m.backref_parameter(code - '0'));
    } else if (code == kDone) {
      throw MDException("String Terminated");
    } else {
      DataType* dt = parse_primary_data_type(m, true);
      dt->parse();
      args.push_back(dt);
      if (dynamic_cast<ModifierType*>(dt) != nullptr || dynamic_cast<ExtendedType*>(dt) != nullptr ||
          dynamic_cast<ComplexType*>(dt) != nullptr) {
        m.add_backref_parameter(dt);
      }
    }
  }
}

/// MDTemplateConstant.
struct TemplateConstant final : Item {
  using Item::Item;

  void parse_internal() override {
    int code = m.get();
    name.clear();
    const auto number = [&] {
      auto* n = m.make<EncodedNumber>(true);
      n->parse();
      return n->str();
    };
    const auto object_text = [&] {
      auto* object = m.make<ObjectCPP>();
      object->parse();
      std::string builder;
      object->insert(builder);
      return builder;
    };
    if (code != '$') throw MDException("Template Parameter needs work");
    code = m.get();
    switch (code) {
      case '0': name = number(); break;
      case '1': {
        m.push_modifier_context();
        std::string builder = object_text();
        m.pop_context();
        insert_string(builder, "&");
        name = std::move(builder);
        break;
      }
      case '2': {
        const int at = m.index();
        try {
          name = parse_floating_point_constant();
        } catch (const MDException&) {
          m.set_index(at);
          name = parse_initialized_template_constant();
        }
        break;
      }
      case 'D': name = "`template-parameter" + number() + "'"; break;
      case 'E': name = object_text(); break;
      case 'F': {
        const std::string a = number();
        name = "{" + a + "," + number() + "}";
        break;
      }
      case 'G': {
        const std::string a = number();
        const std::string b = number();
        name = "{" + a + "," + b + "," + number() + "}";
        break;
      }
      case 'H': case 'I': case 'J': {
        std::string builder = object_text();
        const int count = code - 'G';
        std::vector<std::string> values;
        for (int i = 0; i < count; ++i) values.push_back(number());
        insert_string(builder, "{");
        for (const std::string& value : values) {
          append_string(builder, ",");
          append_string(builder, value);
        }
        append_string(builder, "}");
        name = std::move(builder);
        break;
      }
      case 'Q': name = "`non-type-template-parameter" + number() + "'"; break;
      case 'R': {
        auto* fragment = m.make<FragmentName>();
        fragment->parse();
        number();  // addressMaybe
        std::string builder;
        fragment->insert(builder);
        name = std::move(builder);
        break;
      }
      case 'S': break;
      default: throw MDException("Unknown Template Constant");
    }
  }
  void insert(std::string& builder) override { insert_string(builder, name); }

  std::string name;

 private:
  std::string parse_floating_point_constant() {
    auto* a = m.make<EncodedNumber>(true);
    a->parse();
    std::string text = a->str();
    auto* b = m.make<EncodedNumber>(true);
    b->parse();
    std::string out;
    if (text.front() == '-') {
      out = "-";
      text.erase(0, 1);
    }
    out += text.front();
    out += '.';
    if (text.size() > 1) out += text.substr(1);
    return out + "e" + b->str();
  }
  std::string parse_initialized_template_constant() {
    DataType* t = parse_data_type(m, true);
    t->parse();
    std::string out = t->str() + "{";
    const int code = m.peek();
    while (code != '@') {
      TypeInfo* info = parse_type_info(m, -1);
      info->parse();
      out += info->str();
    }
    m.next();
    return out + "}";
  }
};

void TemplateArgumentsList::parse_internal() {
  bool done = false;
  bool needs_comma = false;
  const auto add = [&](DataType* dt, bool backref) {
    comma_delimiter.push_back(needs_comma);
    needs_comma = true;
    args.push_back(dt);
    if (backref) m.add_backref_template_parameter(dt);
  };
  const auto is_backref = [](DataType* dt) {
    return dynamic_cast<ModifierType*>(dt) != nullptr || dynamic_cast<ExtendedType*>(dt) != nullptr || dynamic_cast<ComplexType*>(dt) != nullptr;
  };
  while (!done) {
    const int code = m.peek();
    if (code == '@') {
      m.increment();
      done = true;
    } else if (code == kDone) {
      done = true;
    } else if (code == 'X') {
      m.increment();
      auto* dt = m.make<VoidDataType>();
      dt->parse();
      add(dt, false);
    } else if (code == 'Z') {
      throw MDException("Varargs not allowed as template parameter");
    } else if (code == '?') {
      m.increment();
      auto* x = m.make<EncodedNumber>();
      x->parse();
      add(m.make<DataType>("`template-parameter-" + x->str() + "'"), true);
    } else if (code == '$') {
      if (m.peek(1) == '$' && m.peek(2) == '$' && m.peek(3) == 'V') {
        m.increment(4);
        if (args.empty()) needs_comma = false;
        continue;
      }
      if (m.peek(1) == '$' && m.peek(2) == 'V') {
        m.increment(3);
        if (args.empty()) needs_comma = false;
        continue;
      }
      if (m.peek(1) == '$') {
        DataType* dt = parse_primary_data_type(m, true);
        dt->parse();
        if (dynamic_cast<EmptyParameterType*>(dt) != nullptr || dynamic_cast<EndParameterType*>(dt) != nullptr) continue;
        add(dt, is_backref(dt));
      } else {
        auto* constant = m.make<TemplateConstant>();
        constant->parse();
        std::string text;
        constant->insert(text);
        if (!text.empty()) {
          add(m.make<DataType>(std::move(text)), true);
        } else if (args.empty()) {
          needs_comma = false;
        }
      }
    } else if (is_digit(code)) {
      m.increment();
      DataType* dt = m.backref_template_parameter(code - '0');
      comma_delimiter.push_back(true);
      needs_comma = true;
      args.push_back(dt);
    } else {
      DataType* dt = parse_primary_data_type(m, true);
      dt->parse();
      add(dt, is_backref(dt));
    }
  }
}

bool BasicName::is_constructor() const {
  if (special_name != nullptr) return special_name->is_constructor;
  if (template_name_and_arguments != nullptr) return template_name_and_arguments->template_name->is_constructor();
  return false;
}

bool BasicName::is_destructor() const {
  if (special_name != nullptr) return special_name->is_destructor;
  if (template_name_and_arguments != nullptr) return template_name_and_arguments->template_name->is_destructor();
  return false;
}

bool BasicName::is_type_cast() const {
  if (special_name != nullptr) return special_name->is_type_cast;
  if (template_name_and_arguments != nullptr) return template_name_and_arguments->template_name->is_type_cast();
  return false;
}

std::optional<std::string> BasicName::name() const {
  if (special_name != nullptr) return special_name->name;
  if (template_name_and_arguments != nullptr) return template_name_and_arguments->template_name->name();
  if (reusable_name != nullptr) return reusable_name->name();
  return "";
}

void BasicName::set_name(const std::string& name) {
  if (special_name != nullptr) {
    special_name->name = name;
  } else if (template_name_and_arguments != nullptr) {
    template_name_and_arguments->template_name->set_name(name);
  }
}

void BasicName::set_xtor_qual(Qualifier* qualifier) {
  if (special_name != nullptr) {
    special_name->xtor_qual = qualifier;
  } else if (template_name_and_arguments != nullptr) {
    template_name_and_arguments->template_name->set_xtor_qual(qualifier);
  }
}

void BasicName::set_cast_type_string(const std::string& text) {
  if (special_name != nullptr) {
    special_name->cast_type_string = text;
  } else if (template_name_and_arguments != nullptr) {
    template_name_and_arguments->template_name->set_cast_type_string(text);
  }
}

void BasicName::insert(std::string& builder) {
  if (reusable_name != nullptr) {
    reusable_name->insert(builder);
  } else if (special_name != nullptr) {
    special_name->insert(builder);
  } else if (embedded_object != nullptr) {
    embedded_object->insert(builder);
  } else {
    if (template_name_and_arguments == nullptr) null_pointer();
    template_name_and_arguments->insert(builder);
  }
  if (name_modifier != nullptr) builder += name_modifier->modifier();
}

void BasicName::parse_internal() {
  if (m.peek() != '?') {
    reusable_name = m.make<ReusableName>();
    reusable_name->parse();
  } else if (m.peek(1) == '$') {
    template_name_and_arguments = m.make<TemplateNameAndArguments>();
    template_name_and_arguments->parse();
  } else if (m.peek(1) == '?') {
    embedded_object = m.make<ObjectCPP>();
    embedded_object->parse();
    m.make<Qualification>()->parse();
  } else {
    m.increment();
    special_name = m.make<SpecialName>();
    special_name->parse();
  }
}

void SpecialName::insert(std::string& builder) {
  if (is_constructor) {
    if (xtor_qual != nullptr) {
      xtor_qual->insert(builder);
    } else {
      insert_string(builder, "ctor");
    }
  } else if (is_destructor) {
    if (xtor_qual != nullptr) {
      xtor_qual->insert(builder);
    } else {
      insert_string(builder, "dtor");
    }
    insert_string(builder, "~");
  } else {
    insert_nullable(builder, name);
  }
  if (is_type_cast && cast_type_string) {
    append_string(builder, " ");
    append_string(builder, *cast_type_string);
  }
}

void SpecialName::parse_object_name(std::string_view prefix) {
  std::string builder;
  if (m.peek() == '?') {
    auto* object = m.make<ObjectCPP>();
    object->parse();
    object->insert(builder);
    m.parse_embedded_object_suffix();
  } else {
    auto* basic = m.make<BasicName>();
    basic->parse();
    basic->insert(builder);
  }
  append_string(builder, "''");
  insert_string(builder, prefix);
  name = std::move(builder);
}

void SpecialName::parse_internal() {
  static constexpr std::string_view kUnknown = "ERROR UNKNOWN OPERATOR TYPE";
  static constexpr std::array<std::string_view, 8> kDigits = {"operator new", "operator delete", "operator=",  "operator>>",
                                                              "operator<<",   "operator!",       "operator==", "operator!="};
  static constexpr std::array<std::string_view, 26> kLetters = {
      "operator[]", "operator",   "operator->", "operator*",  "operator++", "operator--", "operator-",  "operator+", "operator&",
      "operator->*", "operator/", "operator%",  "operator<",  "operator<=", "operator>",  "operator>=", "operator,", "operator()",
      "operator~",  "operator^",  "operator|",  "operator&&", "operator||", "operator*=", "operator+=", "operator-="};
  static constexpr std::array<std::string_view, 10> kUnderDigits = {"operator/=",  "operator%=", "operator>>=", "operator<<=", "operator&=",
                                                                    "operator|=",  "operator^=", "`vftable'",   "`vbtable'",   "`vcall'"};
  const int code = m.get();
  if (code == '0') {
    is_constructor = true;
    name = "";
  } else if (code == '1') {
    is_destructor = true;
    name = "";
  } else if (code >= '2' && code <= '9') {
    name = std::string(kDigits[static_cast<std::size_t>(code - '2')]);
  } else if (code >= 'A' && code <= 'Z') {
    name = std::string(kLetters[static_cast<std::size_t>(code - 'A')]);
    if (code == 'B') is_type_cast = true;
  } else if (code != '_') {
    name = std::string(kUnknown);
  } else {
    const int under = m.get();
    if (is_digit(under)) {
      name = std::string(kUnderDigits[static_cast<std::size_t>(under - '0')]);
      return;
    }
    switch (under) {
      case 'A': name = "`typeof'"; break;
      case 'B': name = "`local static guard'"; break;
      case 'C':
        mstring = m.make<StringItem>();
        mstring->parse();
        name = mstring->str();
        break;
      case 'D': name = "`vbase destructor'"; break;
      case 'E': name = "`vector deleting destructor'"; break;
      case 'F': name = "`default constructor closure'"; break;
      case 'G': name = "`scalar deleting destructor'"; break;
      case 'H': name = "`vector constructor iterator'"; break;
      case 'I': name = "`vector destructor iterator'"; break;
      case 'J': name = "`vector vbase constructor iterator'"; break;
      case 'K': name = "`virtual displacement map'"; break;
      case 'L': name = "`eh vector constructor iterator'"; break;
      case 'M': name = "`eh vector destructor iterator'"; break;
      case 'N': name = "`eh vector vbase constructor iterator'"; break;
      case 'O': name = "`copy constructor closure'"; break;
      case 'P': {
        auto* nested = m.make<SpecialName>();
        nested->parse();
        std::string builder;
        nested->insert(builder);
        insert_string(builder, "`udt returning'");
        name = std::move(builder);
        break;
      }
      case 'Q': name = ""; break;
      case 'R':
        switch (m.get()) {
          case '0': {
            rtti_number = 0;
            Type* type = parse_data_type(m, false);
            type->parse();
            std::string builder;
            type->insert(builder);
            append_string(builder, " `RTTI Type Descriptor'");
            name = std::move(builder);
            break;
          }
          case '1': {
            rtti_number = 1;
            std::array<std::string, 4> values;
            for (std::size_t i = 0; i < 4; ++i) {
              auto* n = m.make<EncodedNumber>(i < 3);
              n->parse();
              values[i] = n->str();
            }
            name = "`RTTI Base Class Descriptor at (" + values[0] + "," + values[1] + "," + values[2] + "," + values[3] + ")'";
            break;
          }
          case '2':
            rtti_number = 2;
            name = "`RTTI Base Class Array'";
            break;
          case '3':
            rtti_number = 3;
            name = "`RTTI Class Hierarchy Descriptor'";
            break;
          case '4':
            rtti_number = 4;
            name = "`RTTI Complete Object Locator'";
            break;
          default: break;  // no name at all
        }
        break;
      case 'S': name = "`local vftable'"; break;
      case 'T': name = "`local vftable constructor closure'"; break;
      case 'U': name = "operator new[]"; break;
      case 'V': name = "operator delete[]"; break;
      case 'W': name = "`omni callsig'"; break;
      case 'X': name = "`placement delete closure'"; break;
      case 'Y': name = "`placement delete[] closure'"; break;
      case '_':
        switch (m.get()) {
          case 'A': name = "`managed vector constructor iterator'"; break;
          case 'B': name = "`managed vector destructor iterator'"; break;
          case 'C': name = "`eh vector copy constructor iterator'"; break;
          case 'D': name = "`eh vector vbase copy constructor iterator'"; break;
          case 'E': parse_object_name("`dynamic initializer for '"); break;
          case 'F': parse_object_name("`dynamic atexit destructor for '"); break;
          case 'G': name = "`vector copy constructor iterator'"; break;
          case 'H': name = "`vector vbase copy constructor iterator'"; break;
          case 'I': name = "`managed vector copy constructor iterator'"; break;
          case 'J': name = "`local static thread guard'"; break;
          case 'K': {
            auto* fragment = m.make<FragmentName>();
            fragment->parse();
            std::string builder;
            fragment->insert(builder);
            insert_string(builder, "operator \"\" ");
            name = std::move(builder);
            break;
          }
          default: name = std::string(kUnknown); break;
        }
        break;
      default: name = std::string(kUnknown); break;
    }
  }
}

DataType* parse_special_extended_type(Mang& m, bool highest) {
  int code = m.get();
  if (code != '$') throw MDException("ExtendedType invalid character");
  code = m.get();
  switch (code) {
    case 'A': return m.make<FunctionIndirectType>();
    case 'B': return m.make<PointerRefDataType>();
    case 'C': return m.make<DataReferenceType>();
    case 'Q': return m.make<DataRightReferenceType>(highest, false, false);
    case 'R': return m.make<DataRightReferenceType>(highest, false, true);
    case 'T': return m.make<StdNullPtrType>();
    case 'Y': return m.make<CustomType>();
    case 'V': return m.make<EmptyParameterType>();
    case 'Z': return m.make<EndParameterType>();
    default: throw MDException("SpecialDataType: unrecognized code");
  }
}

DataType* parse_basic_data_type(Mang& m, bool highest) {
  const auto simple = [&](std::string name, DataType::Sign sign = DataType::Sign::Default) {
    auto* dt = m.make<DataType>(std::move(name));
    dt->sign = sign;
    return dt;
  };
  const auto extended = [&](std::string name, DataType::Sign sign = DataType::Sign::Default) {
    auto* dt = m.make<ExtendedType>(std::move(name));
    dt->sign = sign;
    return dt;
  };
  constexpr DataType::Sign kUnsigned = DataType::Sign::Unsigned;
  int code = m.get();
  switch (code) {
    case '?': return m.make<CustomType>();
    case '$': return parse_special_extended_type(m, highest);
    case 'C': return simple("char", DataType::Sign::Specified);
    case 'D': return simple("char");
    case 'E': return simple("char", kUnsigned);
    case 'F': return simple("short");
    case 'G': return simple("short", kUnsigned);
    case 'H': return simple("int");
    case 'I': return simple("int", kUnsigned);
    case 'J': return simple("long");
    case 'K': return simple("long", kUnsigned);
    case 'L': return m.make<ComplexType>(ComplexType::Tag::Complex);
    case 'M': return simple("float");
    case 'N': return simple("double");
    case 'O': return simple("long double");
    case 'P': return m.make<PointerType>(highest, false, false);
    case 'Q': return m.make<PointerType>(highest, true, false);
    case 'R': return m.make<PointerType>(highest, false, true);
    case 'S': return m.make<PointerType>(highest, true, true);
    case 'T': return m.make<ComplexType>(ComplexType::Tag::Union);
    case 'U': return m.make<ComplexType>(ComplexType::Tag::Struct);
    case 'V': return m.make<ComplexType>(ComplexType::Tag::Class);
    case 'W': return m.make<EnumType>();
    case 'X': return m.make<VoidDataType>();
    case 'Y': return m.make<ComplexType>(ComplexType::Tag::Cointerface);
    case 'Z': return m.make<VarArgsType>();
    case '_':
      code = m.get();
      switch (code) {
        case '$': return m.make<W64Type>();
        case 'D': return extended("__int8");
        case 'E': return extended("__int8", kUnsigned);
        case 'F': return extended("__int16");
        case 'G': return extended("__int16", kUnsigned);
        case 'H': return extended("__int32");
        case 'I': return extended("__int32", kUnsigned);
        case 'J': return extended("__int64");
        case 'K': return extended("__int64", kUnsigned);
        case 'L': return extended("__int128");
        case 'M': return extended("__int128", kUnsigned);
        case 'N': return extended("bool");
        case 'O': return m.make<ArrayBasicType>();
        case 'P': return extended("auto");
        case 'Q': return extended("char8_t");
        case 'R': return extended("<unknown>");
        case 'S': return extended("char16_t");
        case 'T': return extended("decltype(auto)");
        case 'U': return extended("char32_t");
        case 'V': return extended("UNKNOWN");
        case 'W': return extended("wchar_t");
        case 'X': return m.make<ComplexType>(ComplexType::Tag::Coclass);
        case 'Y': return m.make<ComplexType>(ComplexType::Tag::Cointerface);
        case '_': {
          auto* object = m.make<ObjectCPP>();
          object->parse();
          auto* dt = m.make<DataType>();
          dt->type_name_set = object->str();
          return dt;
        }
        default: throw MDException("Extended BasicDataType: unrecognized code");
      }
    case '@': {
      auto* dt = m.make<VoidDataType>();
      dt->printable = false;
      return dt;
    }
    default: throw MDException("BasicDataType: unrecognized code");
  }
}

DataType* parse_primary_data_type(Mang& m, bool highest) {
  switch (m.peek()) {
    case 'A':
      m.increment();
      return m.make<ReferenceType>(highest, false, false);
    case 'B':
      m.increment();
      return m.make<ReferenceType>(highest, false, true);
    case kDone: throw MDException("PrimaryDataType: no data for type code");
    default: return parse_basic_data_type(m, highest);
  }
}

DataType* parse_data_type(Mang& m, bool highest) {
  switch (m.peek()) {
    case '?':
      m.increment();
      return m.make<QuestionModifierType>();
    case 'X':
      m.increment();
      return m.make<VoidDataType>();
    case kDone: throw MDException("Type code not expected");
    default: return parse_primary_data_type(m, highest);
  }
}

TypeInfo* parse_special_handling_function(Mang& m, int rtti) {
  const int ch = m.get();
  TypeInfo* info = nullptr;
  if (ch >= '0' && ch <= '5') {
    info = m.make<Vtordisp>();
    info->access = ch < '2' ? TypeInfo::Access::Private : (ch < '4' ? TypeInfo::Access::Protected : TypeInfo::Access::Public);
    return info;
  }
  if (ch == '$') {
    const int ch2 = m.get();
    switch (ch2) {
      case 'J': case 'N': case 'O': {
        int c = m.get();
        if (c < '0' || c > '9') throw MDException("Access Level 'extern \"C\"' count is wrong");
        for (int count = c - '0'; count > 0; --count) c = m.get();
        info = parse_type_info(m, rtti);
        info->is_extern_c = true;
        break;
      }
      case 'F': case 'H': case 'L': case 'M': case 'Q': info = parse_type_info(m, rtti); break;
      default: throw MDException("Access Level $$, unknown case");
    }
    info->special_handling_code = ch2;
    return info;
  }
  if (ch == 'B') return m.make<VCall>();
  if (ch == 'R') {
    info = m.make<Vtordispex>();
    const int ch3 = m.get();
    if (ch3 < '0' || ch3 > '5') throw MDException("Access Level $R, unknown case");
    info->access = ch3 < '2' ? TypeInfo::Access::Private : (ch3 < '4' ? TypeInfo::Access::Protected : TypeInfo::Access::Public);
    return info;
  }
  throw MDException("Access Level $, unknown case");
}

TypeInfo* parse_type_info(Mang& m, int rtti) {
  using Access = TypeInfo::Access;
  using Storage = TypeInfo::Storage;
  const Deeper deeper(m);
  bool is_based = false;
  if (m.peek() == '_') {
    is_based = true;
    m.increment();
  }
  const int code = m.peek();
  TypeInfo* info = nullptr;
  const auto member = [&](Access access, Storage storage) {
    auto* made = m.make<MemberFunctionInfo>();
    made->access = access;
    made->storage = storage;
    return made;
  };
  const auto adjustor = [&](Access access) {
    auto* made = m.make<VFAdjustor>();
    made->access = access;
    return made;
  };
  const auto variable = [&](Access access, Storage storage) {
    auto* made = m.make<VariableInfo>();
    made->access = access;
    made->storage = storage;
    return made;
  };
  if (code == kDone) throw MDException("Invalid MDTypeInfo, unknown case");
  m.increment();
  switch (code) {
    case '$': info = parse_special_handling_function(m, rtti); break;
    case '0': info = variable(Access::Private, Storage::Static); break;
    case '1': info = variable(Access::Protected, Storage::Static); break;
    case '2': info = variable(Access::Public, Storage::Static); break;
    case '3': case '4': info = m.make<VariableInfo>(); break;
    case '5': info = m.make<Guard>(); break;
    case '6': case '7': info = m.make<VxTable>(); break;
    case '8':
      if (rtti >= 0 && rtti <= 3) {
        info = m.make<MetaClass>();
      } else {
        info = m.make<TypeInfo>();
      }
      break;
    case '9': info = m.make<TypeInfo>(); break;
    case 'A': case 'B': info = member(Access::Private, Storage::None); break;
    case 'C': case 'D': info = member(Access::Private, Storage::Static); break;
    case 'E': case 'F': info = member(Access::Private, Storage::Virtual); break;
    case 'G': case 'H': info = adjustor(Access::Private); break;
    case 'I': case 'J': info = member(Access::Protected, Storage::None); break;
    case 'K': case 'L': info = member(Access::Protected, Storage::Static); break;
    case 'M': case 'N': info = member(Access::Protected, Storage::Virtual); break;
    case 'O': case 'P': info = adjustor(Access::Protected); break;
    case 'Q': case 'R': info = member(Access::Public, Storage::None); break;
    case 'S': case 'T': info = member(Access::Public, Storage::Static); break;
    case 'U': case 'V': info = member(Access::Public, Storage::Virtual); break;
    case 'W': case 'X': info = adjustor(Access::Public); break;
    case 'Y': case 'Z':
      info = m.make<FunctionInfo>();
      info->is_member = false;
      break;
    default: throw MDException("Invalid MDTypeInfo, unknown case");
  }
  if (is_based) {
    if (auto* function = dynamic_cast<FunctionInfo*>(info)) {
      auto* based = m.make<BasedAttribute>();
      based->parse();
      function->function_type()->based = based;
    }
  }
  return info;
}

/// MDObjectC.
struct ObjectC final : Item {
  explicit ObjectC(Mang& mang) : Item(mang), name(mang.make<FragmentName>()) {}

  [[nodiscard]] std::optional<std::string> calling_convention() const {
    if (convention_index == -1) return std::nullopt;
    return std::string(kConventions[static_cast<std::size_t>(convention_index)]);
  }
  void insert(std::string& builder) override {
    const bool decorated = convention_index >= 1 && convention_index <= 3;
    if (decorated) builder += std::string(kConventions[static_cast<std::size_t>(convention_index)]) + ' ';
    builder += name->str();
    if (decorated) builder += ',' + std::to_string(parameter_bytes);
  }
  void parse_internal() override {
    if (!m.is_function()) {
      name->parse();
      return;
    }
    const int index = m.index();
    int c = m.peek();
    if (c == '@') {
      convention_index = 2;
      m.next();
    } else if (c == '_') {
      convention_index = 0;
      m.next();
    } else {
      convention_index = 3;
    }
    name->parse();
    c = m.peek();
    if (c == '@') {
      if (convention_index != 3) throw MDException("Error parsing C Object calling convention");
      m.next();
    } else if (convention_index == 0 && m.mangled()[static_cast<std::size_t>(m.index()) - 1] == '@') {
      convention_index = 1;
    }
    if (m.architecture_size() != 32 && convention_index != 3) {
      convention_index = -1;
      m.set_index(index);
      name->parse();
      return;
    }
    if (convention_index != 0) parameter_bytes = parse_parameter_bytes();
  }

  FragmentName* name;
  int convention_index = -1;
  std::int32_t parameter_bytes = 0;

 private:
  static constexpr std::array<std::string_view, 4> kConventions = {"__cdecl", "__stdcall", "__fastcall", "__vectorcall"};

  std::int32_t parse_parameter_bytes() {
    std::string_view text = m.mangled();
    text.remove_prefix(static_cast<std::size_t>(m.index()));
    m.set_index(static_cast<int>(m.mangled().size()));
    if (text.starts_with('+') && text.size() > 1 && text[1] != '-') text.remove_prefix(1);  // from_chars won't have it
    std::int32_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || error != std::errc{} || end != text.data() + text.size()) throw MDException("Error parsing C Object calling convention");
    return value;
  }
};

/// MDObjectReserved.
struct ObjectReserved : Item {
  using Item::Item;
  void parse_internal() override { m.increment(static_cast<int>(m.mangled().size()) - m.index()); }

 protected:
  [[nodiscard]] std::string parse_digits() {
    std::string out;
    while (m.peek() >= '0' && m.peek() <= '9') out += static_cast<char>(m.get());
    return out;
  }
};

/// MDObjectCatch, MDObjectUnwindFunclet: an object, a '$', and digits.
struct ObjectDigitsAfter final : ObjectReserved {
  ObjectDigitsAfter(Mang& mang, std::string label) : ObjectReserved(mang), label_(std::move(label)) {}
  void insert(std::string& builder) override { append_string(builder, "[" + label_ + "," + digits_ + "]{" + object_->str() + "}"); }
  void parse_internal() override {
    object_ = m.make<ObjectCPP>();
    object_->parse();
    m.increment();
    digits_ = parse_digits();
  }

 private:
  std::string label_, digits_;
  ObjectCPP* object_ = nullptr;
};

/// MDObjectEHHandler, MDObjectTryBlockTable, MDObjectUnwindTable: an object.
struct ObjectOnly final : ObjectReserved {
  ObjectOnly(Mang& mang, std::string label) : ObjectReserved(mang), label_(std::move(label)) {}
  void insert(std::string& builder) override { append_string(builder, "[" + label_ + "]{" + object_->str() + "}"); }
  void parse_internal() override {
    object_ = m.make<ObjectCPP>();
    object_->parse();
  }

 private:
  std::string label_;
  ObjectCPP* object_ = nullptr;
};

/// MDObjectThrowInfo, MDObjectCatchableTypeArray: digits, then a type.
struct ObjectDigitsType final : ObjectReserved {
  ObjectDigitsType(Mang& mang, std::string label) : ObjectReserved(mang), label_(std::move(label)) {}
  void insert(std::string& builder) override { append_string(builder, "[" + label_ + "," + digits_ + "]{" + type_->str() + "}"); }
  void parse_internal() override {
    digits_ = parse_digits();
    type_ = parse_data_type(m, false);
    type_->parse();
  }

 private:
  std::string label_, digits_;
  DataType* type_ = nullptr;
};

/// MDObjectCatchableType.
struct ObjectCatchableType final : ObjectReserved {
  using ObjectReserved::ObjectReserved;
  void insert(std::string& builder) override {
    append_string(builder, "[CatchableType," + digits_ + "]");
    for (ObjectCPP* object : objects_) append_string(builder, "{" + object->str() + "}");
  }
  void parse_internal() override {
    do {
      auto* object = m.make<ObjectCPP>();
      object->parse();
      objects_.push_back(object);
      digits_ = parse_digits();
    } while (m.peek() != kDone && digits_.empty());
  }

 private:
  std::string digits_;
  std::vector<ObjectCPP*> objects_;
};

/// MDObjectUnknownReserved.
struct ObjectUnknownReserved final : ObjectReserved {
  using ObjectReserved::ObjectReserved;
  void insert(std::string& builder) override { builder += remainder_; }
  void parse_internal() override {
    if (m.index() > static_cast<int>(m.mangled().size())) throw ParseError("begin past the name");
    remainder_ = m.mangled().substr(static_cast<std::size_t>(m.index()));
    m.increment(static_cast<int>(m.mangled().size()) - m.index());
  }

 private:
  std::string remainder_;
};

/// MDObjectBracket.
struct ObjectBracket final : ObjectReserved {
  using ObjectReserved::ObjectReserved;
  [[nodiscard]] std::string prefix() const {
    std::string builder;
    insert_string(builder, "]");
    fragment->insert(builder);
    insert_string(builder, "[");
    return builder;
  }
  void insert(std::string& builder) override {
    object->insert(builder);
    insert_spaced_string(builder, prefix());
  }
  void parse_internal() override {
    if (m.peek() != '_' || m.peek(1) != '_') throw MDException("Missing prefix in MDObjectBracket parsing");
    m.increment(2);
    fragment = m.make<FragmentName>();
    fragment->parse();
    std::string text;
    fragment->insert(text);
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    fragment->name = std::move(text);
    object = m.make<ObjectCPP>();
    object->parse();
  }
  FragmentName* fragment = nullptr;
  ObjectCPP* object = nullptr;
};

Item* Mang::parse_object_reserved() {
  const auto starts = [&](std::string_view text) {
    if (!position_starts_with(text)) return false;
    increment(static_cast<int>(text.size()));
    return true;
  };
  if (starts("__TI") || starts("_TI")) return make<ObjectDigitsType>("ThrowInfo");
  if (starts("__CTA")) return make<ObjectDigitsType>("CatchableTypeArray");
  if (starts("__CT")) return make<ObjectCatchableType>();
  if (starts("_CTA")) return make<ObjectDigitsType>("CatchableTypeArray");
  if (starts("_CT")) return make<ObjectCatchableType>();
  if (starts("__catch$")) return make<ObjectDigitsAfter>("Catch");
  if (starts("__catchsym$")) return make<ObjectDigitsAfter>("CatchSym");
  if (starts("__unwindfunclet$")) return make<ObjectDigitsAfter>("UnwindFunclet");
  if (starts("__tryblocktable$")) return make<ObjectOnly>("TryblockTable");
  if (starts("__unwindtable$")) return make<ObjectOnly>("UnwindTable");
  if (starts("__ehhandler$")) return make<ObjectOnly>("EHHandler");
  if (position_starts_with("__m2mep@") || position_starts_with("__mep@") || position_starts_with("__t2m@") || position_starts_with("__unep@")) {
    return make<ObjectBracket>();
  }
  return make<ObjectUnknownReserved>();
}

Item* Mang::parse_item() {
  const auto parsed = [&](Item* item) {
    push_context();
    item->parse();
    pop_context();
    return item;
  };
  if (peek() == '.' && mangled_.find('.', 1) == std::string::npos) {
    increment();
    return parsed(parse_data_type(*this, false));
  }
  if (peek() == '?') {
    if (peek(1) == '@') return parsed(make<ObjectCodeView>());
    if (peek(1) == '$') {
      Item* item = make<TemplateNameAndArguments>();
      try {
        parsed(item);
        if (remaining() == 0) return item;
      } catch (const MDException&) {
      }
      reset_state();
    }
    return parsed(make<ObjectCPP>());
  }
  if (peek() == '_' && (peek(1) == '_' || (peek(1) >= 'A' && peek(1) <= 'Z'))) return parsed(parse_object_reserved());
  return parsed(make<ObjectC>());
}

Item* Mang::determine_item_and_parse() {
  llvm_ = false;
  try {
    return parse_item();
  } catch (const MDException&) {
    reset_state();
    depth = 0;
    llvm_ = true;
    return parse_item();
  }
}

Item* Mang::demangle() {
  if (blank(mangled_)) throw MDException("MDMang: Mangled string is null or blank.");
  if (options_.only_known_patterns && !mangled_.empty()) {
    // Nothing that's plain text fails this, in the end.
    const auto first = static_cast<unsigned char>(mangled_.front());
    if (!(first == '?' || first == '.' || first == '_' || first < 'a' || (first >= 'a' && first <= 'z'))) return nullptr;
  }
  reset_state();
  Item* item = determine_item_and_parse();
  if (options_.error_on_remaining_chars && remaining() > 0) throw MDException("MDMang: characters remain after demangling");
  return item;
}

/// MicrosoftDemanglerUtil.
class Converter {
 public:
  Converter(std::string_view mangled, std::string source) : mangled_(mangled), source_(std::move(source)) {}

  NodePtr item(Item* item) {
    if (auto* reserved = dynamic_cast<ObjectReserved*>(item)) return object_reserved(reserved);
    if (auto* code_view = dynamic_cast<ObjectCodeView*>(item)) {
      NodePtr result = object_cpp(code_view);
      if (result == nullptr) null_pointer();
      result->special_prefix = "CV:";
      return result;
    }
    if (auto* object = dynamic_cast<ObjectCPP*>(item)) return object_cpp(object);
    if (auto* object = dynamic_cast<ObjectC*>(item)) return object_c(object);
    if (dynamic_cast<DataType*>(item) != nullptr) throw ParseError("DemangledDataType instead of DemangledObject");
    if (auto* template_name = dynamic_cast<TemplateNameAndArguments*>(item)) return make(Kind::Variable, template_name->str());
    return nullptr;
  }

  /// convertToDemangledDataType.
  NodePtr type(DataType* type) { return data_type(nullptr, type); }

 private:
  [[nodiscard]] NodePtr make(Kind kind, std::optional<std::string> name) const { return make_node(kind, mangled_, source_, std::move(name)); }

  NodePtr name_space(Qualification* qualification) {
    if (qualification->qualifiers.empty()) return nullptr;
    NodePtr type;
    Node* current = nullptr;
    for (Qualifier* qualifier : qualification->qualifiers) {
      NodePtr parent = demangled(qualifier);
      if (current == nullptr) {
        type = parent;
      } else {
        current->ns = parent;
      }
      current = parent.get();
    }
    return type;
  }

  NodePtr demangled(Qualifier* qualifier) {
    const std::string text = qualifier->str();
    if (qualifier->name_nested != nullptr) {
      const std::string& sub = qualifier->name_nested->mangled;
      ObjectCPP* object = qualifier->name_nested->object;
      if (!object->is_hash()) {
        if (object->type_info == nullptr) null_pointer();
        if (dynamic_cast<DataType*>(object->type_info->mdtype) != nullptr) return make_node(Kind::Type, sub, text, text);
      }
      return make_node(Kind::NamespaceNode, sub, text, text);
    }
    if (qualifier->name_anonymous != nullptr) {
      return make_node(Kind::NamespaceNode, mangled_, qualifier->name_anonymous->name(), text);
    }
    if (qualifier->name_c != nullptr) return make_node(Kind::Type, mangled_, text, text);
    if (qualifier->name_numbered != nullptr) {
      return make_node(Kind::NamespaceNode, mangled_, text, "__l" + qualifier->name_numbered->number->str());
    }
    return make_node(Kind::NamespaceNode, mangled_, text, text);
  }

  NodePtr object_reserved(ObjectReserved* reserved) {
    if (dynamic_cast<ObjectUnknownReserved*>(reserved) != nullptr) return nullptr;
    if (auto* bracket = dynamic_cast<ObjectBracket*>(reserved)) {
      NodePtr object = object_cpp(bracket->object);
      if (object == nullptr) null_pointer();
      object->special_prefix = bracket->prefix();
      return object;
    }
    return make(Kind::Unknown, reserved->str());
  }

  NodePtr object_c(ObjectC* object) {
    const std::optional<std::string> convention = object->calling_convention();
    if (!convention) return nullptr;
    NodePtr function = make(Kind::Function, object->name->name);
    function->signature_source_default = true;
    function->convention = convention;
    return function;
  }

  NodePtr variable_of(ObjectCPP* object) {
    NodePtr variable = make(Kind::Variable, object->name());
    variable->ns = name_space(object->qualification());
    return variable;
  }

  NodePtr object_cpp(ObjectCPP* object) {
    TypeInfo* info = object->type_info;
    NodePtr result;
    if (info != nullptr) {
      if (auto* variable_info = dynamic_cast<VariableInfo*>(info)) {
        NodePtr type = data_type(nullptr, static_cast<DataType*>(variable_info->mdtype));
        if (type->name() == "std::nullptr_t") {
          result = make(Kind::Variable, "");
        } else {
          result = variable_of(object);
        }
        result->datatype = type;
        result->is_const = variable_info->cv->is_const;
        result->is_volatile = variable_info->cv->is_volatile;
        result->pointer64 = variable_info->cv->is_pointer64;
        if (variable_info->cv->is_restricted) result->restricted = true;
        if (variable_info->cv->is_unaligned) result->unaligned = true;
        result->based_name = variable_info->cv->based_name();
        if (variable_info->is_member) result->member_scope = variable_info->cv->member_scope();
      } else if (auto* function_info = dynamic_cast<FunctionInfo*>(info)) {
        if (info->special_handling_code == 'F') {
          result = make(Kind::Unknown, std::nullopt);
        } else {
          result = make(Kind::Function, object->name());
          result->signature_source_imported = true;
          result->ns = name_space(object->qualification());
          function(function_info, *result);
        }
      } else if (auto* table = dynamic_cast<VxTable*>(info)) {
        result = variable_of(object);
        result->is_const = table->cv->is_const;
        result->is_volatile = table->cv->is_volatile;
        result->pointer64 = table->cv->is_pointer64;
      } else {
        result = variable_of(object);
      }
      if (info->access == TypeInfo::Access::Private) result->visibility = "private";
      if (info->access == TypeInfo::Access::Protected) result->visibility = "protected";
      if (info->access == TypeInfo::Access::Public) result->visibility = "public";
      result->is_static = info->storage == TypeInfo::Storage::Static;
      result->is_virtual = info->storage == TypeInfo::Storage::Virtual;
      result->is_thunk = info->is_thunk;
      if (info->is_extern_c) result->special_prefix = "extern \"C\"";
      return result;
    }
    const std::string base = object->name();
    if (object->is_string()) {
      StringItem* mstring = object->qualified_name->basic_name->special_name->mstring;
      result = make(Kind::String, mstring->name);
      result->text = mstring->str();
      result->length = mstring->length;
      result->unicode = mstring->unicode();
    } else if (!base.empty()) {
      result = variable_of(object);
    }
    return result;
  }

  void function(FunctionInfo* info, Node& out) {
    FunctionType* type = info->function_type();
    if (type->convention == nullptr) null_pointer();
    std::string convention = type->convention->str();
    if (convention == "__cdecl" && info->is_member && info->storage != TypeInfo::Storage::Static) convention = "__thiscall";
    out.convention = std::move(convention);
    if (type->has_return && type->return_type != nullptr && !type->return_type->str().empty()) {
      out.return_type = data_type(nullptr, type->return_type);
    }
    if (type->has_args && type->args != nullptr) {
      for (DataType* arg : type->args->args) out.parameters.push_back(data_type(nullptr, arg));
    }
    out.is_type_cast = type->is_type_cast;
    if (CVMod* cv = type->this_pointer_cv_mod) {
      out.trailing_const = cv->is_const;
      out.trailing_volatile = cv->is_volatile;
      out.trailing_pointer64 = cv->is_pointer64;
      out.trailing_restrict = cv->is_restricted;
      out.trailing_unaligned = cv->is_unaligned;
    }
    if (type->throw_attribute != nullptr) out.throw_attribute = type->throw_attribute->str();
  }

  NodePtr function_definition(Kind kind, ModifierType* type) {
    auto* function = static_cast<FunctionType*>(type->ref_type);
    NodePtr out = make(kind, std::nullopt);
    if (function->convention == nullptr) null_pointer();
    out->convention = function->convention->str();
    out->modifier = type->cv->str();
    if (kind == Kind::FunctionIndirect) ++out->pointer_levels;
    if (function->has_return && function->return_type != nullptr) out->return_type = data_type(nullptr, function->return_type);
    if (function->has_args && function->args != nullptr) {
      for (DataType* arg : function->args->args) out->parameters.push_back(data_type(nullptr, arg));
    }
    if (kind == Kind::FunctionPointer) {
      if (CVMod* cv = function->this_pointer_cv_mod) {
        if (cv->is_const) out->is_const = true;
        if (cv->is_volatile) out->is_volatile = true;
        out->trailing_pointer64 = cv->is_pointer64;
        out->trailing_restrict = cv->is_restricted;
        out->trailing_unaligned = cv->is_unaligned;
      }
    }
    return out;
  }

  static void carry(const Node& from, Node& to, bool levels) {
    if (levels) to.pointer_levels += from.pointer_levels;
    if (from.is_const) to.is_const = true;
    if (from.is_volatile) to.is_volatile = true;
    if (from.pointer64) to.pointer64 = true;
  }

  static void apply_cv(const CVMod& cv, Node& to, bool pointer64) {
    if (cv.is_const) to.is_const = true;
    if (cv.is_volatile) to.is_volatile = true;
    if (pointer64 && cv.is_pointer64) to.pointer64 = true;
  }

  [[nodiscard]] static std::string data_type_name(DataType* type) {
    if (!blank(type->type_name_set)) return type->type_name_set;
    const std::optional<std::string> name = type->get_type_name();
    if (!name) null_pointer();
    if (!blank(*name)) return *name;
    return type->str();
  }

  NodePtr data_type(NodePtr result, DataType* type) {
    if (type == nullptr) throw ParseError("MDFunctionType cannot be cast to MDDataType");
    if (result == nullptr) result = make(Kind::DataType, data_type_name(type));
    if (type->specified_signed()) result->is_signed = true;
    if (type->is_unsigned()) result->is_unsigned = true;
    if (auto* modifier = dynamic_cast<ModifierType*>(type)) {
      if (modifier->is_const_) result->is_const = true;
      if (modifier->is_volatile_) result->is_volatile = true;
      if (modifier->cv->is_pointer64) result->pointer64 = true;
      if (modifier->cv->is_restricted) result->restricted = true;
      if (modifier->cv->is_unaligned) result->unaligned = true;
      result->based_name = modifier->cv->based_name();
      result->member_scope = modifier->cv->member_scope();
      auto* referenced = dynamic_cast<DataType*>(modifier->ref_type);
      const bool to_function = dynamic_cast<FunctionType*>(modifier->ref_type) != nullptr;
      if (dynamic_cast<ArrayBasicType*>(modifier) != nullptr) {
        result->array_dimensions = 1;
        if (!to_function && referenced != nullptr) return data_type(result, referenced);
      } else if (dynamic_cast<PointerType*>(modifier) != nullptr) {
        if (to_function) {
          NodePtr pointer = function_definition(Kind::FunctionPointer, modifier);
          carry(*result, *pointer, true);
          return pointer;
        }
        NodePtr inner = data_type(result, referenced);
        ++inner->pointer_levels;
        apply_cv(*modifier->cv, *inner, true);
        return inner;
      } else if (dynamic_cast<ReferenceType*>(modifier) != nullptr) {
        if (to_function) {
          NodePtr reference = function_definition(Kind::FunctionReference, modifier);
          carry(*result, *reference, true);
          return reference;
        }
        NodePtr inner = data_type(result, referenced);
        inner->lvalue_ref = true;
        inner->rvalue_ref = false;
        apply_cv(*modifier->cv, *inner, true);
        return inner;
      } else if (dynamic_cast<FunctionIndirectType*>(modifier) != nullptr) {
        NodePtr indirect = function_definition(Kind::FunctionIndirect, modifier);
        carry(*result, *indirect, true);
        return indirect;
      } else if (dynamic_cast<PointerRefDataType*>(modifier) != nullptr) {
        result->set_name(data_type_name(type));
        return data_type(result, referenced);
      } else if (dynamic_cast<DataReferenceType*>(modifier) != nullptr) {
        data_type(result, referenced);
        apply_cv(*modifier->cv, *result, false);
        return result;
      } else if (dynamic_cast<DataRightReferenceType*>(modifier) != nullptr) {
        if (to_function) {
          result->set_name(data_type_name(type));
          NodePtr reference = function_definition(Kind::FunctionReference, modifier);
          carry(*result, *reference, true);
          return reference;
        }
        data_type(result, referenced);
        result->rvalue_ref = true;
        result->lvalue_ref = false;
        apply_cv(*modifier->cv, *result, true);
        return result;
      } else {
        if (to_function) {
          NodePtr indirect = function_definition(Kind::FunctionIndirect, modifier);
          carry(*result, *indirect, false);
          return indirect;
        }
        NodePtr inner = data_type(result, referenced);
        apply_cv(*modifier->cv, *result, true);
        return inner;
      }
    } else if (auto* complex = dynamic_cast<ComplexType*>(type)) {
      result->set_name(complex->qualified_name->name->str());
      result->ns = name_space(complex->qualified_name->qualification);
      if (auto* enumeration = dynamic_cast<EnumType*>(type)) {
        result->is_enum = true;
        result->enum_type = enumeration->underlying_full;
      } else if (complex->tag == ComplexType::Tag::Class) {
        result->is_class = true;
      } else if (complex->tag == ComplexType::Tag::Struct) {
        result->is_struct = true;
      } else if (complex->tag == ComplexType::Tag::Union) {
        result->is_union = true;
      } else if (complex->tag == ComplexType::Tag::Coclass) {
        result->is_coclass = true;
      } else if (complex->tag == ComplexType::Tag::Cointerface) {
        result->is_cointerface = true;
      }
    } else if (dynamic_cast<VarArgsType*>(type) != nullptr) {
      result->is_var_args = true;
    } else if (auto* array = dynamic_cast<ArrayReferencedType*>(type)) {
      return data_type(result, array->ref_data_type);
    } else if (dynamic_cast<StdNullPtrType*>(type) != nullptr) {
      result->set_name(type->str());
    } else {
      result->set_name(data_type_name(type));
    }
    return result;
  }

  std::string mangled_;
  std::string source_;
};

DataType* Mang::demangle_type() {
  // initState, then determineAndParseDataType: the standard reading, else LLVM's.
  reset_state();
  depth = 0;
  DataType* dt = nullptr;
  llvm_ = false;
  std::string first_reason;
  try {
    push_context();
    if (peek() == '.') increment();
    dt = parse_data_type(*this, false);
    dt->parse();
    pop_context();
  } catch (const MDException& e1) {
    first_reason = trimmed(e1.what());
    reset_state();
    llvm_ = true;
    try {
      push_context();
      increment();
      dt = parse_data_type(*this, false);
      dt->parse();
      pop_context();
    } catch (const MDException& e2) {
      throw MDException("Reason1: " + first_reason + "; Reason2: " + trimmed(e2.what()));
    }
  }
  if (options_.error_on_remaining_chars && remaining() > 0) {
    throw MDException("MDMang: characters remain after demangling: " + std::to_string(remaining()) + ".");
  }
  return dt;
}

/// StringUtils.replaceEach: one pass, the earliest match first (the first listed on a tie).
std::string replace_each(const std::string& text, std::span<const std::string_view> search, std::span<const std::string_view> replace) {
  std::string out;
  std::size_t start = 0;
  while (true) {
    std::size_t best = std::string::npos;
    std::size_t which = 0;
    for (std::size_t i = 0; i < search.size(); ++i) {
      const std::size_t at = text.find(search[i], start);
      if (at < best) {
        best = at;
        which = i;
      }
    }
    if (best == std::string::npos) break;
    out.append(text, start, best - start);
    out += replace[which];
    start = best + search[which].size();
  }
  out.append(text, start, std::string::npos);
  return out;
}

/// MDMangUtils.stripTags: the class, struct, union and enum keywords and some modifiers dropped.
std::string strip_tags(const std::string& text) {
  static constexpr std::string_view kSearch[] = {
      "<class ", "<struct ", "<union ", "<coclass ", "<cointerface ", "<enum ", "(class ", "(struct ", "(union ", "(coclass ", "(cointerface ", "(enum ",
      "`class ", "`struct ", "`union ", "`coclass ", "`cointerface ", "`enum ", ",class ", ",struct ", ",union ", ",coclass ", ",cointerface ", ",enum ",
      " __ptr64", "__unaligned ", " __restrict"};
  static constexpr std::string_view kReplace[] = {"<", "<", "<", "<", "<", "<", "(", "(", "(", "(", "(", "(", ",", "`",
                                                  "`", "`", "`", "`", ",", ",", ",", ",", ",", ",", "", "", ""};
  return replace_each(text, kSearch, kReplace);
}

/// MDMangUtils.recurseNamespace: a type's or object's namespaces, outermost first, then its name.
void recurse_namespace(std::vector<std::string>& parts, Item* item, bool nested) {
  while (auto* modifier = dynamic_cast<ModifierType*>(item)) item = modifier->ref_type;
  std::string name;
  Qualification* qualification = nullptr;
  if (auto* complex = dynamic_cast<ComplexType*>(item)) {
    name = complex->qualified_name->name->str();
    qualification = complex->qualified_name->qualification;
  } else if (auto* object = dynamic_cast<ObjectCPP*>(item)) {
    ObjectCPP* embedded = object;
    if (object->qualified_name != nullptr && object->qualified_name->basic_name->embedded_object != nullptr) {
      embedded = object->qualified_name->basic_name->embedded_object;
    }
    name = embedded->name();
    qualification = embedded->qualification();
  } else {
    return;
  }
  std::vector<std::string> mine;
  for (Qualifier* qualifier : qualification->qualifiers) {
    if (qualifier->name_nested != nullptr && nested) {
      std::vector<std::string> inner;
      recurse_namespace(inner, qualifier->name_nested->object, nested);
      mine.insert(mine.begin(), inner.begin(), inner.end());
    } else if (qualifier->name_anonymous != nullptr) {
      const std::optional<std::string> anon = qualifier->name_anonymous->name();
      if (!anon) null_pointer();
      mine.insert(mine.begin(), standard_anonymous_namespace(*anon));
    } else {
      mine.insert(mine.begin(), strip_tags(qualifier->str()));
    }
  }
  mine.push_back(strip_tags(name));
  parts.insert(parts.end(), mine.begin(), mine.end());
}

}  // namespace

NodePtr parse_microsoft(std::string_view mangled, const MicrosoftOptions& options) {
  if (mangled.empty()) throw ParseError("Index 0 out of bounds for length 0");
  Mang mang(mangled, options);
  try {
    Item* item = mang.demangle();
    if (item == nullptr) return nullptr;
    // The text as it was, before the output options Ghidra's own names want.
    std::string original = item->str();
    mang.use_encoded_anonymous_namespace = options.use_encoded_anonymous_namespace;
    mang.apply_udt_argument_type_tag = options.apply_udt_argument_type_tag;
    return Converter(mangled, std::move(original)).item(item);
  } catch (const MDException&) {
    return nullptr;
  }
}

MicrosoftResult demangle_microsoft(std::string_view mangled, const MicrosoftOptions& options) {
  if (mangled.empty()) throw ParseError("Index 0 out of bounds for length 0");
  Mang mang(mangled, options);
  try {
    Item* item = mang.demangle();
    if (item == nullptr) return {};
    std::string original = item->str();
    mang.use_encoded_anonymous_namespace = options.use_encoded_anonymous_namespace;
    mang.apply_udt_argument_type_tag = options.apply_udt_argument_type_tag;
    return {Converter(mangled, std::move(original)).item(item), false};
  } catch (const MDException&) {
    return {nullptr, true};
  }
}

MicrosoftResult demangle_microsoft_type(std::string_view mangled, const MicrosoftOptions& options) {
  // initState refuses a blank name before anything is read.
  if (blank(mangled)) return {nullptr, true};
  Mang mang(mangled, options);
  try {
    DataType* type = mang.demangle_type();
    if (type == nullptr) return {};
    std::string original = type->str();
    mang.use_encoded_anonymous_namespace = options.use_encoded_anonymous_namespace;
    mang.apply_udt_argument_type_tag = options.apply_udt_argument_type_tag;
    return {Converter(mangled, std::move(original)).type(type), false};
  } catch (const MDException&) {
    return {nullptr, true};
  }
}

std::optional<std::vector<std::string>> microsoft_type_symbol_path(std::string_view mangled, const std::optional<std::string>& regular) {
  // createMangledContext(mangled, null, null, null), then the encoded anonymous namespaces off.
  const MicrosoftOptions options;
  Mang mang(mangled, options);
  std::vector<std::string> demangled;
  try {
    DataType* type = mang.demangle_type();
    mang.use_encoded_anonymous_namespace = false;
    mang.apply_udt_argument_type_tag = options.apply_udt_argument_type_tag;
    recurse_namespace(demangled, type, true);
  } catch (const MDException&) {
    return std::nullopt;  // "PDB issue dmangling type name", Msg.info
  }
  // consolidateSymbolPath: the demangled names, where the regular path is longer its outer parts.
  if (!regular || regular->empty()) {
    if (demangled.empty()) return std::nullopt;
    return demangled;
  }
  const std::vector<std::string> regular_parts = parse_symbol_path(*regular, true);
  const std::size_t m = std::min(demangled.size(), regular_parts.size());
  std::vector<std::string> parts;
  for (std::size_t i = 1; i <= m; ++i) parts.insert(parts.begin(), demangled[demangled.size() - i]);
  for (std::size_t i = m + 1; i <= regular_parts.size(); ++i) {
    const std::string& r = regular_parts[regular_parts.size() - i];
    parts.insert(parts.begin(), r == "`anonymous-namespace'" ? std::string("`anonymous namespace'") : r);
  }
  for (std::size_t i = m + 1; i <= demangled.size(); ++i) parts.insert(parts.begin(), demangled[demangled.size() - i]);
  if (parts.empty()) return std::nullopt;
  return parts;
}

}  // namespace geryon::demangle
