// Ghidra's XML export: ProgramXmlMgr.write and its section writers, ported so the
// file is the same as Ghidra's byte for byte (tools/oracle/xml-check.py), but for INFO_SOURCE,
// which says Geryon wrote it, and leaves out the user's name unless export.xml.user is on.

#include "xml_export.hh"

#include <algorithm>
#include <array>
#include <charconv>
#include <map>
#include <set>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <functional>

#include "common.hh"
#include "geryon/base/java_char.hh"
#include "geryon/base/version.hh"
#include "geryon/edit/c_header.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::exporting::detail {

namespace {

using program::Address;

#include "program_dtd.inc"  // kProgramDtd: Ghidra's PROGRAM.DTD (third_party/ghidra-xml)

// --- XmlWriter and XmlAttributes ---------------------------------------------------------------

/// XmlUtilities.escapeElementEntities: controls but tab, LF and CR dropped, from U+007F on as
/// character references, and the five markup characters as entities.
std::string escaped(std::string_view utf8) {
  std::string out;
  out.reserve(utf8.size());
  for (std::size_t i = 0; i < utf8.size();) {
    const auto b = static_cast<unsigned char>(utf8[i]);
    char32_t cp = b;
    std::size_t n = 1;
    if (b >= 0x80) {
      n = b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : b >= 0xc0 ? 2 : 1;
      if (n == 1 || i + n > utf8.size()) {
        cp = 0xfffd;
        n = 1;
      } else {
        cp = n == 2 ? (b & 0x1fU) : n == 3 ? (b & 0x0fU) : (b & 0x07U);
        for (std::size_t k = 1; k < n; ++k) cp = (cp << 6) | (static_cast<unsigned char>(utf8[i + k]) & 0x3fU);
      }
    }
    i += n;
    if (cp < 0x20 && cp != 0x09 && cp != 0x0a && cp != 0x0d) continue;
    if (cp >= 0x7f) {
      char buf[16];
      std::snprintf(buf, sizeof buf, "&#x%X;", static_cast<unsigned>(cp));
      out += buf;
      continue;
    }
    switch (cp) {
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '\'': out += "&apos;"; break;
      case '"': out += "&quot;"; break;
      case '&': out += "&amp;"; break;
      default: out += static_cast<char>(cp);
    }
  }
  return out;
}

/// Long.toString(value, 16) with "0x" after any sign, or in decimal.
std::string number(std::int64_t v, bool hex) {
  char buf[40];
  if (!hex) {
    std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(v));
    return buf;
  }
  const bool negative = v < 0;
  const std::uint64_t mag = negative ? 0 - static_cast<std::uint64_t>(v) : static_cast<std::uint64_t>(v);
  std::snprintf(buf, sizeof buf, "%s0x%llx", negative ? "-" : "", static_cast<unsigned long long>(mag));
  return buf;
}

class Attrs {
 public:
  Attrs& add(std::string_view name, std::string_view value) {
    s_ += " ";
    s_ += name;
    s_ += "=\"";
    s_ += escaped(value);
    s_ += "\"";
    return *this;
  }
  Attrs& add_bool(std::string_view name, bool value) { return add(name, value ? "y" : "n"); }
  Attrs& add_num(std::string_view name, std::int64_t value, bool hex = false) {
    s_ += " ";
    s_ += name;
    s_ += "=\"" + number(value, hex) + "\"";
    return *this;
  }
  /// BigInteger, unsigned, as its bytes say.
  Attrs& add_unsigned_hex(std::string_view name, std::uint64_t value) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(value));
    s_ += " ";
    s_ += name;
    s_ += "=\"";
    s_ += buf;
    s_ += "\"";
    return *this;
  }
  void adopt(std::string text) { s_ = std::move(text); }
  /// toString empties it, as XmlAttributes' does.
  std::string take() { return std::exchange(s_, {}); }

 private:
  std::string s_;
};

/// XmlWriter: four spaces an indent, an empty element as " />", text on the element's own line.
class XmlWriter {
 public:
  explicit XmlWriter(AtomicOut& out) : out_(out) {}

  void raw(std::string_view text) { emit(text); }
  void start(std::string_view name, Attrs* attrs = nullptr, const std::string* text = nullptr) {
    if (incomplete_) {
      emit(">\n");
      incomplete_ = false;
    }
    indent();
    ++level_;
    emit("<");
    emit(name);
    incomplete_ = true;
    if (attrs != nullptr) emit(attrs->take());
    if (text != nullptr) {
      emit(">");
      emit(escaped(*text));
      incomplete_ = false;
      added_text_ = true;
    }
  }
  void end(std::string_view name) {
    --level_;
    if (incomplete_) {
      emit(" />\n");
    } else {
      if (!added_text_) indent();
      emit("</");
      emit(name);
      emit(">\n");
    }
    incomplete_ = false;
    added_text_ = false;
  }
  void element(std::string_view name, Attrs* attrs = nullptr, const std::string* text = nullptr) {
    start(name, attrs, text);
    end(name);
  }
  /// An empty element with its attributes' text already made.
  void element_raw(std::string_view name, const std::string& attrs) {
    Attrs a;
    a.adopt(attrs);
    element(name, &a);
  }
  void flush() {
    out_.write(std::as_bytes(std::span(buffer_.data(), buffer_.size())));
    buffer_.clear();
  }

 private:
  void emit(std::string_view s) {
    buffer_ += s;
    if (buffer_.size() >= (1U << 16)) flush();
  }
  void indent() {
    for (int i = 0; i < level_; ++i) emit("    ");
  }

  AtomicOut& out_;
  std::string buffer_;
  int level_ = 0;
  bool incomplete_ = false;
  bool added_text_ = false;
};

/// XmlProgramUtilities.toString: an overlay's address as its space, the space it overlays and the
/// offset; others as Address.toString.
std::string addr(const Address& a) {
  if (a.space != nullptr && a.space->is_overlay()) {
    return a.space->name + "::" + a.space->overlay_base->name + ":" + program::ghidra_address_string(a, {}, false);
  }
  return program::ghidra_address_string(a);
}

const program::StoredOption* option(const program::Program& p, std::string_view list, std::string_view name) {
  for (const program::StoredOption& o : p.options()) {
    if (o.list == list && o.name == name) return &o;
  }
  return nullptr;
}

/// Date.toString, as Java prints it in UTC: "Thu Jan 01 00:00:00 GMT 2026".
std::string java_date_now() {
  const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  std::tm t{};
  gmtime_r(&now, &t);
  char out[64];
  std::strftime(out, sizeof out, "%a %b %d %H:%M:%S GMT %Y", &t);
  return out;
}

struct Ctx {
  const program::Program& p;
  listing::ListingModel& model;
  const Request& r;
  const Options& o;
  XmlWriter& w;
  program::AddressSet set;  ///< what's exported: memory, or a selection of it
};

// --- sections ----------------------------------------------------------------------------------

void processor(Ctx& c) {
  Attrs a;
  a.add("NAME", c.p.language().processor);
  a.add("LANGUAGE_PROVIDER", c.p.language().id + ":" + c.p.compiler_spec_id());
  a.add("ENDIAN", c.p.big_endian() ? "big" : "little");
  c.w.element("PROCESSOR", &a);
}

/// The memory blocks over the set, in address order, each with the part of it that's exported.
std::vector<std::pair<const program::MemoryBlock*, program::AddressSet::Range>> block_ranges(const Ctx& c) {
  std::vector<const program::MemoryBlock*> blocks;
  for (const program::MemoryBlock& b : c.p.blocks()) blocks.push_back(&b);
  std::ranges::sort(blocks, [](const program::MemoryBlock* a, const program::MemoryBlock* b) { return a->start < b->start; });
  std::vector<std::pair<const program::MemoryBlock*, program::AddressSet::Range>> out;
  for (const program::AddressSet::Range& range : c.set.ranges()) {
    for (const program::MemoryBlock* b : blocks) {
      if (b->start.space != range.first.space || b->end() < range.first || range.last < b->start) continue;
      out.emplace_back(b, program::AddressSet::Range{std::max(b->start, range.first), std::min(b->end(), range.last)});
    }
  }
  return out;
}

/// Memory.getBytes: from `at` on through the blocks that follow it without a gap, while they hold
/// bytes; how many it read.
std::size_t memory_bytes(const program::Program& p, Address at, std::span<std::byte> out) {
  std::size_t done = 0;
  while (done < out.size()) {
    const Address a{at.space, at.offset + done};
    if (a.offset < at.offset) break;
    const program::MemoryBlock* b = p.block_at(a);
    if (b == nullptr || !(b->initialized() || b->mapped())) break;
    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(out.size() - done, b->end().offset - a.offset + 1));
    if (!p.read_block(*b, a.offset - b->start.offset, out.subspan(done, n))) break;
    done += n;
  }
  return done;
}

Result<void> memory_map(Ctx& c, const std::filesystem::path& bytes_path, bool contents) {
  c.w.start("MEMORY_MAP");
  std::optional<AtomicOut> bytes_out;
  std::uint64_t offset = 0;
  if (contents) bytes_out.emplace(bytes_path);
  for (const auto& [b, range] : block_ranges(c)) {
    Attrs a;
    a.add("NAME", b->name);
    a.add("START_ADDR", addr(range.first));
    a.add_num("LENGTH", static_cast<std::int64_t>(range.last.offset - range.first.offset + 1), true);
    std::string perms = "r";
    if ((b->flags & program::MemoryBlock::Write) != 0) perms += "w";
    if ((b->flags & program::MemoryBlock::Execute) != 0) perms += "x";
    a.add("PERMISSIONS", perms);
    if (b->comment) a.add("COMMENT", *b->comment);
    if ((b->flags & program::MemoryBlock::Volatile) != 0) a.add_bool("VOLATILE", true);
    if ((b->flags & program::MemoryBlock::Artificial) != 0) a.add_bool("ARTIFICIAL", true);
    c.w.start("MEMORY_SECTION", &a);
    const std::string_view type = b->type_name();
    if (type == "BIT_MAPPED" || type == "BYTE_MAPPED") {
      const program::SubBlock& sub = b->subs.front();
      const Address mapped = c.p.decode(sub.long_data);
      a.add("SOURCE_ADDRESS", program::ghidra_address_string(mapped));
      c.w.element(type, &a);
    } else if (b->initialized() && contents) {
      a.add("FILE_NAME", bytes_path.filename().string());
      a.add_num("FILE_OFFSET", static_cast<std::int64_t>(static_cast<std::int32_t>(offset)), true);
      c.w.element("MEMORY_CONTENTS", &a);
      // BytesFile.writeBytes: a buffer of 32K (less for a smaller range) read whole each time, so
      // the last read of a longer range runs on past it into whatever memory follows.
      std::uint64_t size = range.last.offset - range.first.offset + 1;
      std::vector<std::byte> chunk(static_cast<std::size_t>(std::min<std::uint64_t>(size, 32 * 1024)));
      Address at = range.first;
      std::size_t n = 0;
      while (size > 0) {
        at = Address{at.space, at.offset + n};
        n = memory_bytes(c.p, at, chunk);
        if (n == 0) return fail(Errc::Io, "Unable to read bytes at " + program::ghidra_address_string(at));
        bytes_out->write(std::span(chunk).first(n));
        offset += n;
        size = n >= size ? 0 : size - n;
      }
    }
    c.w.end("MEMORY_SECTION");
    if (auto r = canceled_if(c.r, 0.1); !r) return r;
  }
  c.w.end("MEMORY_MAP");
  if (bytes_out) {
    if (auto done = bytes_out->commit(); !done) return std::unexpected(done.error());
  }
  return {};
}

/// RegisterValuesXmlMgr: for each range of the set, each register (by its minimum byte size,
/// then offset) over each stored range, its value where every bit of it is set.
void register_values(Ctx& c) {
  const program::ProgramContext& context = c.model.register_context();
  std::vector<const program::Register*> regs;
  for (const program::Register& r : c.p.registers().all()) regs.push_back(&r);
  std::ranges::stable_sort(regs, [](const program::Register* x, const program::Register* y) {
    const int sx = (x->bit_length + 7) / 8, sy = (y->bit_length + 7) / 8;
    if (sx != sy) return sx < sy;
    return static_cast<std::int32_t>(x->offset) < static_cast<std::int32_t>(y->offset);
  });
  c.w.start("REGISTER_VALUES");
  for (const program::AddressSet::Range& range : c.set.ranges()) {
    for (const program::Register* reg : regs) {
      for (const auto& [first, last] : context.ranges(*reg)) {
        if (first.space != range.first.space || last < range.first || range.last < first) continue;
        const Address from = std::max(first, range.first), to = std::min(last, range.last);
        const std::optional<program::RegisterValue> v = context.value(*reg, from);
        if (!v || !v->has_value()) continue;
        Attrs a;
        a.add("REGISTER", reg->name);
        a.add("VALUE", "0x" + v->unsigned_hex());
        a.add("START_ADDRESS", addr(from));
        a.add_num("LENGTH", static_cast<std::int64_t>(to.offset - from.offset + 1), true);
        c.w.element("REGISTER_VALUE_RANGE", &a);
      }
    }
  }
  c.w.end("REGISTER_VALUES");
}

/// CodeXmlMgr: the instructions as runs of successive addresses.
void code(Ctx& c) {
  c.w.start("CODE");
  std::optional<Address> start, end;
  const auto block = [&] {
    Attrs a;
    a.add("START", addr(*start));
    a.add("END", addr(*end));
    c.w.element("CODE_BLOCK", &a);
  };
  for (const program::AddressSet::Range& range : c.set.ranges()) {
    for (const listing::ListingModel::DefinedUnit& u : c.model.defined_units(range.first, range.last)) {
      if (!u.instruction) continue;
      if (start && !(end->space == u.first.space && end->offset + 1 == u.first.offset && end->offset + 1 != 0)) {
        block();
        start.reset();
      }
      if (!start) start = u.first;
      end = u.last;
    }
  }
  if (start) block();
  c.w.end("CODE");
}

/// A type's display name, "undefined" for the default type.
std::string type_name(const program::DataTypeManager& types, std::int64_t id) { return id == 0 ? std::string("undefined") : types.display_name(id); }

/// DisplaySettingsHandler.writeSettings: the format, padding, endianness (other than the
/// default) and terminator settings that have values.
void settings(Ctx& c, const std::function<const program::DataSettings::Value*(std::string_view)>& get) {
  Attrs a;
  if (const auto* v = get("format"); v != nullptr && v->number) {
    static constexpr const char* kChoices[] = {"hex", "decimal", "binary", "octal", "char"};
    const std::int64_t f = *v->number;
    a.add("FORMAT", kChoices[f >= 0 && f <= 4 ? f : 0]);
  }
  if (const auto* v = get("padded"); v != nullptr && v->number) a.add("ZERO_PAD", *v->number == 1 ? "y" : "n");
  if (const auto* v = get("endian"); v != nullptr && v->number && *v->number != 0) a.add("ENDIAN", *v->number == 2 ? "big" : "little");
  if (const auto* v = get("Terminated"); v != nullptr && v->number) a.add("SHOW_TERMINATOR", *v->number == 1 ? "y" : "n");
  std::string attrs = a.take();
  if (attrs.empty()) return;
  c.w.element_raw("DISPLAY_SETTINGS", attrs);
}

void regular_comment(Ctx& c, const std::optional<std::string>& comment) {
  if (comment && !comment->empty()) c.w.element("REGULAR_CMT", nullptr, &*comment);
}

void member(Ctx& c, std::int64_t type, int offset, int length, const std::optional<std::string>& name,
            const std::optional<std::string>& comment, std::int64_t key) {
  const program::DataTypeManager& types = c.model.types();
  Attrs a;
  a.add_num("OFFSET", offset, true);
  a.add("DATATYPE", type_name(types, type));
  a.add("DATATYPE_NAMESPACE", types.type_category(type));
  if (name) a.add("NAME", *name);
  a.add_num("SIZE", length, true);
  c.w.start("MEMBER", &a);
  regular_comment(c, comment);
  // The member's default settings (ComponentDBSettings, then its type's): none for a filler.
  if (key != 0) {
    const program::DataSettings& ds = c.model.data_settings();
    settings(c, [&](std::string_view n) { return ds.trace(types, program::DataSettings::Level::Component, {}, key, type, n).value; });
  }
  c.w.end("MEMBER");
}

void composite(Ctx& c, const program::DataTypeRecord& t) {
  const program::DataTypeManager& types = c.model.types();
  Attrs a;
  a.add("NAME", types.display_name(t.id));
  a.add("NAMESPACE", types.type_category(t.id));
  a.add_num("SIZE", types.zero_length(t.id) ? 0 : types.length(t.id), true);
  const char* tag = t.is_union ? "UNION" : "STRUCTURE";
  c.w.start(tag, &a);
  regular_comment(c, t.description);
  std::vector<const program::TypeComponent*> stored;
  for (const program::TypeComponent& m : t.components) stored.push_back(&m);
  std::ranges::stable_sort(stored, {}, &program::TypeComponent::ordinal);
  if (t.is_union || t.packing >= 0) {
    for (const program::TypeComponent* m : stored) member(c, m->type, m->offset, m->length, m->name, m->comment, m->key);
  } else {
    // getComponents of a structure with packing off: an undefined byte for each gap.
    const int size = types.zero_length(t.id) ? 0 : types.length(t.id);
    std::size_t next = 0;
    int at = 0;
    while (at < size || next < stored.size()) {
      if (next < stored.size() && stored[next]->offset <= at) {
        const program::TypeComponent* m = stored[next++];
        member(c, m->type, m->offset, m->length, m->name, m->comment, m->key);
        at = std::max(at, m->offset + m->length);
        continue;
      }
      if (at >= size) break;
      member(c, 0, at, 1, std::nullopt, std::nullopt, 0);
      ++at;
    }
  }
  c.w.end(tag);
}

void data_types(Ctx& c) {
  const program::DataTypeManager& types = c.model.types();
  c.w.start("DATATYPES");
  // getSortedDataTypes: DataTypeComparator, by name then category.
  std::vector<const program::DataTypeRecord*> sorted = types.listed();
  std::vector<std::pair<std::string, std::string>> keys;
  std::ranges::stable_sort(sorted, [&](const program::DataTypeRecord* x, const program::DataTypeRecord* y) {
    const int n = edit::compare_type_names(types.name(x->id), types.name(y->id));
    return n != 0 ? n < 0 : types.type_category(x->id) < types.type_category(y->id);
  });
  for (const program::DataTypeRecord* t : sorted) {
    if (t->kind == program::TypeKind::Builtin && t->builtin != nullptr && t->builtin->kind == "typedef") {
      // A built-in that's a TypeDef (ImageBaseOffset32 …): its base by path.
      const std::string_view base = t->builtin->base;
      const std::size_t slash = base.rfind('/');
      Attrs a;
      a.add("NAME", types.name(t->id));
      a.add("NAMESPACE", types.type_category(t->id));
      a.add("DATATYPE", std::string(slash == std::string_view::npos ? base : base.substr(slash + 1)));
      a.add("DATATYPE_NAMESPACE", slash == std::string_view::npos || slash == 0 ? std::string("/") : std::string(base.substr(0, slash)));
      c.w.element("TYPE_DEF", &a);
      continue;
    }
    switch (t->kind) {
      case program::TypeKind::Composite: composite(c, *t); break;
      case program::TypeKind::Typedef: {
        Attrs a;
        a.add("NAME", types.name(t->id));
        a.add("NAMESPACE", types.type_category(t->id));
        a.add("DATATYPE", type_name(types, t->target));
        a.add("DATATYPE_NAMESPACE", types.type_category(t->target));
        c.w.element("TYPE_DEF", &a);
        break;
      }
      case program::TypeKind::FunctionDef: {
        Attrs a;
        a.add("NAME", types.name(t->id));
        a.add("NAMESPACE", types.type_category(t->id));
        c.w.start("FUNCTION_DEF", &a);
        regular_comment(c, std::string("Function Signature Data Type"));  // FunctionDefinitionDB.getDescription's, always
        if (t->target != 0 && t->target != -1) {
          Attrs r;
          r.add("DATATYPE", type_name(types, t->target));
          r.add("DATATYPE_NAMESPACE", types.type_category(t->target));
          r.add_num("SIZE", types.length(t->target), true);
          c.w.element("RETURN_TYPE", &r);
        }
        for (const program::TypeParameter& param : t->params) {
          Attrs p;
          p.add_num("ORDINAL", param.ordinal, true);
          p.add("DATATYPE", type_name(types, param.type));
          p.add("DATATYPE_NAMESPACE", types.type_category(param.type));
          p.add("NAME", param.name.value_or(""));
          p.add_num("SIZE", param.length, true);
          c.w.start("PARAMETER", &p);
          regular_comment(c, param.comment);
          c.w.end("PARAMETER");
        }
        c.w.end("FUNCTION_DEF");
        break;
      }
      case program::TypeKind::Enum: {
        Attrs a;
        a.add("NAME", types.display_name(t->id));
        a.add("NAMESPACE", types.type_category(t->id));
        a.add_num("SIZE", types.length(t->id), true);
        c.w.start("ENUM", &a);
        regular_comment(c, t->description);
        // EnumValues.getNames: by value, then each value's names in order.
        std::vector<std::size_t> order(t->values.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::ranges::stable_sort(order, [&](std::size_t x, std::size_t y) {
          if (t->values[x].second != t->values[y].second) return t->values[x].second < t->values[y].second;
          return java_char::utf16(t->values[x].first) < java_char::utf16(t->values[y].first);
        });
        for (const std::size_t i : order) {
          Attrs e;
          e.add("NAME", t->values[i].first);
          e.add_num("VALUE", t->values[i].second, true);
          e.add("COMMENT", i < t->value_comments.size() && t->value_comments[i] ? *t->value_comments[i] : "");
          c.w.element("ENUM_ENTRY", &e);
        }
        c.w.end("ENUM");
        break;
      }
      default: break;
    }
  }
  c.w.end("DATATYPES");
}

void defined_data(Ctx& c) {
  c.w.start("DATA");
  const program::DataTypeManager& types = c.model.types();
  for (const auto& [at, d] : c.model.defined_data()) {
    if (!c.set.contains(at)) continue;
    Attrs a;
    a.add("ADDRESS", addr(at));
    a.add("DATATYPE", d.type == 0 ? std::string("undefined") : types.display_name(d.type));
    a.add("DATATYPE_NAMESPACE", types.type_category(d.type));
    a.add_num("SIZE", d.length, true);
    c.w.start("DEFINED_DATA", &a);
    const program::DataSettings& ds = c.model.data_settings();
    settings(c, [&](std::string_view n) { return ds.find(types, d, n); });
    c.w.end("DEFINED_DATA");
  }
  c.w.end("DATA");
}

/// EquatesXmlMgr: one group, each equate used inside the set, in the table's order.
Result<void> equates(Ctx& c) {
  auto all = c.p.equates();
  if (!all) return std::unexpected(all.error());
  c.w.start("EQUATES");
  c.w.start("EQUATE_GROUP");
  for (const program::Equate& e : *all) {
    if (std::ranges::none_of(e.refs, [&](const program::EquateRef& r) { return c.set.contains(r.address); })) continue;
    Attrs a;
    a.add("NAME", e.name);
    a.add_num("VALUE", e.value, true);
    c.w.element("EQUATE", &a);
  }
  c.w.end("EQUATE_GROUP");
  c.w.end("EQUATES");
  return {};
}

/// CommentsXmlMgr: the code units at addresses with comments, in address order, each kind in
/// CommentType's order as the code unit gives it: data at its start answers an end-of-line
/// comment it hasn't got with its first member's definition comment (DataDB.getComment).
Result<void> comments(Ctx& c) {
  auto all = c.p.comments();
  if (!all) return std::unexpected(all.error());
  std::map<Address, std::array<std::optional<std::string>, 5>> by_address;
  for (program::Comment& cm : *all) {
    if (cm.kind >= 0 && cm.kind <= 4) by_address[cm.address][static_cast<std::size_t>(cm.kind)] = std::move(cm.text);
  }
  static constexpr const char* kTags[] = {"end-of-line", "pre", "post", "plate", "repeatable"};
  c.w.start("COMMENTS");
  for (auto& [at, kinds] : by_address) {
    if (!c.set.contains(at)) continue;
    // getCodeUnitIterator(COMMENT_PROPERTY) visits the code unit at the address: not one inside
    // data or an instruction.
    const auto unit = c.model.defined_unit(at);
    if (unit && unit->first != at) continue;
    if (!kinds[0] && unit && !unit->instruction) kinds[0] = c.model.component_comment_at(at);
    for (std::size_t k = 0; k < 5; ++k) {
      if (!kinds[k]) continue;
      Attrs a;
      a.add("ADDRESS", addr(at));
      a.add("TYPE", kTags[k]);
      c.w.element("COMMENT", &a, &*kinds[k]);
    }
  }
  c.w.end("COMMENTS");
  return {};
}

/// BookmarksXmlMgr: by type (its id), then address, then as stored.
Result<void> bookmarks(Ctx& c) {
  auto all = c.p.bookmarks();
  if (!all) return std::unexpected(all.error());
  // program.bookmarks() gives them type by type in id order; within one, by address.
  std::vector<program::Bookmark> list = std::move(*all);
  std::vector<std::string> type_order;
  for (const program::Bookmark& b : list) {
    if (std::ranges::find(type_order, b.type) == type_order.end()) type_order.push_back(b.type);
  }
  std::ranges::stable_sort(list, [&](const program::Bookmark& x, const program::Bookmark& y) {
    const auto tx = std::ranges::find(type_order, x.type) - type_order.begin(), ty = std::ranges::find(type_order, y.type) - type_order.begin();
    return tx != ty ? tx < ty : x.address < y.address;
  });
  c.w.start("BOOKMARKS");
  for (const program::Bookmark& b : list) {
    if (!c.set.contains(b.address)) continue;
    Attrs a;
    a.add("ADDRESS", addr(b.address));
    a.add("TYPE", b.type);
    if (!b.category.empty()) a.add("CATEGORY", b.category);
    if (!b.comment.empty()) a.add("DESCRIPTION", b.comment);
    c.w.element("BOOKMARK", &a);
  }
  c.w.end("BOOKMARKS");
  return {};
}

void entry_points(Ctx& c) {
  std::vector<Address> all = c.model.entry_points();
  std::ranges::sort(all);
  c.w.start("PROGRAM_ENTRY_POINTS");
  for (const Address& a : all) {
    if (!c.set.contains(a)) continue;
    Attrs at;
    at.add("ADDRESS", program::ghidra_address_string(a));  // Address.toString, as written
    c.w.element("PROGRAM_ENTRY_POINT", &at);
  }
  c.w.end("PROGRAM_ENTRY_POINTS");
}

/// Long.toHexString: two's complement for a negative value.
std::string java_hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

Result<void> relocations(Ctx& c) {
  auto all = c.p.relocations();
  if (!all) return std::unexpected(all.error());
  c.w.start("RELOCATION_TABLE");
  for (const program::Relocation& r : *all) {
    Attrs a;
    a.add("ADDRESS", addr(r.address));
    a.add_num("TYPE", r.type, true);
    std::string values;
    if (r.values) {
      for (const std::int64_t v : *r.values) values += (values.empty() ? "0x" : ",0x") + java_hex(static_cast<std::uint64_t>(v));
    }
    a.add("VALUE", values);
    if (r.bytes && !r.bytes->empty()) {
      std::string packed;
      for (const std::byte b : *r.bytes) packed += (packed.empty() ? "0x" : ",0x") + java_hex(static_cast<std::uint8_t>(b));
      a.add("BYTES", packed);
    }
    if (r.symbol && !r.symbol->empty()) a.add("SYMBOL_NAME", *r.symbol);
    c.w.element("RELOCATION", &a);
  }
  c.w.end("RELOCATION_TABLE");
  return {};
}

void external_libraries(Ctx& c) {
  const program::SymbolTable& symbols = c.model.symbols();
  std::vector<const program::Symbol*> libraries;
  for (const program::Symbol& s : symbols.all()) {
    if (s.type == 1) libraries.push_back(&s);  // SymbolType.LIBRARY
  }
  std::ranges::sort(libraries, {}, &program::Symbol::id);
  c.w.start("EXT_LIBRARY_TABLE");
  for (const program::Symbol* s : libraries) {
    Attrs a;
    a.add("NAME", symbols.name(*s));
    a.add("PATH", s->library_path.value_or(""));
    c.w.element("EXT_LIBRARY", &a);
  }
  c.w.end("EXT_LIBRARY_TABLE");
}

/// The namespaces a symbol is in, outermost first, each with "::" after it.
std::string namespace_of(const program::SymbolTable& symbols, const program::Symbol& s) {
  std::string out;
  for (std::int64_t parent = s.parent; parent != 0;) {
    const program::Symbol* ns = symbols.find(parent);
    if (ns == nullptr) break;
    out.insert(0, symbols.name(*ns) + "::");
    parent = ns->parent;
  }
  return out;
}

/// SymbolTableXmlMgr: labels and functions not named by default, by address (the address index,
/// read through key ranges in address order), then id.
void symbol_table(Ctx& c) {
  const program::SymbolTable& symbols = c.model.symbols();
  struct Row {
    Address at;
    std::int64_t id;
    const program::Symbol* s;
  };
  std::vector<Row> rows;
  for (const program::Symbol& s : symbols.all()) {
    if (s.type != 0 && s.type != 5) continue;  // LABEL, FUNCTION
    if (symbols.source_name(s.source) == "DEFAULT" || !s.address.valid() || !c.set.contains(s.address)) continue;
    rows.push_back({s.address, s.id, &s});
  }
  std::ranges::sort(rows, [](const Row& x, const Row& y) { return x.at != y.at ? x.at < y.at : x.id < y.id; });
  c.w.start("SYMBOL_TABLE");
  for (const Row& r : rows) {
    const program::Symbol& s = *r.s;
    const program::Symbol* parent = s.parent != 0 ? symbols.find(s.parent) : nullptr;
    const bool global = parent == nullptr || parent->type != 5;
    Attrs a;
    a.add("ADDRESS", addr(s.address));
    a.add("NAME", symbols.name(s));
    a.add("NAMESPACE", namespace_of(symbols, s));
    a.add("TYPE", global ? "global" : "local");
    a.add("SOURCE_TYPE", symbols.source_name(s.source));
    a.add("PRIMARY", symbols.primary(s) ? "y" : "n");
    c.w.element("SYMBOL", &a);
  }
  c.w.end("SYMBOL_TABLE");
}

/// A variable type's category: its path less its name.
std::string var_category(const program::DataTypeManager& types, const program::VarType& t) {
  const std::string path = program::var_type_path(types, t);
  const std::size_t slash = path.rfind('/');
  return slash == std::string::npos || slash == 0 ? std::string("/") : path.substr(0, slash);
}

/// DataType.getLength of a variable's type.
int var_length(const program::DataTypeManager& types, const program::VarType& t) {
  switch (t.kind) {
    case program::VarType::Kind::Stored: return t.id == 0 ? 1 : types.length(t.id);
    case program::VarType::Kind::Undefined: return t.size;
    case program::VarType::Kind::Void: return 0;
    case program::VarType::Kind::Pointer: return t.size != 0 ? t.size : types.organization().pointer_size;
    case program::VarType::Kind::Placeholder: return 1;
  }
  return 0;
}

/// FunctionsXmlMgr: each function whose entry is in the set, by entry.
Result<void> functions(Ctx& c) {
  const program::FunctionManager& fm = c.model.functions();
  const program::SymbolTable& symbols = c.model.symbols();
  const program::DataTypeManager& types = c.model.types();
  auto comments_all = c.p.comments();
  if (!comments_all) return std::unexpected(comments_all.error());
  std::map<std::pair<Address, int>, std::string> comment_at;
  for (program::Comment& cm : *comments_all) comment_at[{cm.address, cm.kind}] = std::move(cm.text);
  auto marks = c.p.bookmarks();
  if (!marks) return std::unexpected(marks.error());
  std::set<Address> library;
  for (const program::Bookmark& b : *marks) {
    if (b.category == "Library Identification" || b.category == "Function ID Analyzer") library.insert(b.address);
  }
  const program::RegisterModel& registers = c.p.registers();
  const auto comment_of = [&](const program::Variable& v) -> std::optional<std::string> {
    if (v.symbol == 0) return std::nullopt;
    const program::Symbol* s = symbols.find(v.symbol);
    return s != nullptr ? s->comment : std::nullopt;
  };
  c.w.start("FUNCTIONS");
  for (const auto& [entry, fp] : fm.entries()) {
    if (!c.set.contains(entry)) continue;
    const program::Function& f = *fp;
    const program::Function& g = fm.resolved(f);
    Attrs a;
    a.add("ENTRY_POINT", addr(entry));
    a.add("NAME", symbols.path(*f.symbol));
    a.add("LIBRARY_FUNCTION", library.contains(entry) ? "y" : "n");
    c.w.start("FUNCTION", &a);
    // The return type, unless it's the default one.
    // getReturnType: the return's type as used (void for one returned through a pointer); the
    // formal signature has its formal type.
    const program::Variable ret = fm.return_value(f);
    const program::VarType ret_type = fm.data_type(ret, true);
    const program::VarType& formal_ret = ret.type;
    if (!(ret_type.kind == program::VarType::Kind::Stored && ret_type.id == 0)) {
      Attrs r;
      r.add("DATATYPE", program::var_type_display(types, ret_type));
      r.add("DATATYPE_NAMESPACE", var_category(types, ret_type));
      r.add_num("SIZE", var_length(types, ret_type), true);
      c.w.element("RETURN_TYPE", &r);
    }
    for (const auto& [first, last] : f.body) {
      Attrs r;
      r.add("START", addr(first));
      r.add("END", addr(last));
      c.w.element("ADDRESS_RANGE", &r);
    }
    if (const auto it = comment_at.find({entry, 3}); it != comment_at.end() && !it->second.empty()) c.w.element("REGULAR_CMT", nullptr, &it->second);
    if (const auto it = comment_at.find({entry, 4}); it != comment_at.end() && !it->second.empty()) c.w.element("REPEATABLE_CMT", nullptr, &it->second);
    const std::vector<program::Variable> params = fm.parameters(f);
    if (fm.signature_source(f) != symbols.default_source) {
      // getPrototypeString(true, true): the formal types, no auto-parameters, the convention's
      // real name (the default one's for "default").
      std::string cc = fm.convention_name(f);
      if (cc == "default") cc = fm.default_convention_name();
      std::string sig = program::var_type_display(types, formal_ret) + " ";
      if (cc != "unknown" && !cc.empty()) sig += cc + " ";
      sig += symbols.name(*f.symbol) + "(";
      bool none = true;
      for (std::size_t i = 0; i < params.size(); ++i) {
        if (params[i].storage.auto_param != program::VariableStorage::Auto::None) continue;
        sig += program::var_type_display(types, params[i].type) + " " + params[i].name;
        none = false;
        if (i + 1 < params.size() || g.varargs()) sig += ", ";
      }
      if (g.varargs()) {
        sig += "...";
      } else if (none && g.signature_source() != symbols.default_source) {
        sig += "void";
      }
      sig += ")";
      c.w.element("TYPEINFO_CMT", nullptr, &sig);
    }
    // The stack frame: its sizes, then the variables with stack storage, by offset.
    const program::FunctionManager::Frame frame = fm.frame(f);
    Attrs fa;
    fa.add_num("LOCAL_VAR_SIZE", frame.local_size, true);
    fa.add_num("PARAM_OFFSET", frame.param_offset, true);
    fa.add_num("RETURN_ADDR_SIZE", frame.return_offset, true);
    constexpr int kUnknownDepth = 0x7fffffff, kInvalidDepth = 0x7ffffffe;
    if (g.purge != kUnknownDepth && g.purge != kInvalidDepth) fa.add_num("BYTES_PURGED", g.purge);
    c.w.start("STACK_FRAME", &fa);
    std::vector<program::Variable> on_stack;
    const auto stacked = [](const program::Variable& v) {
      return std::ranges::any_of(v.storage.varnodes, [](const program::Varnode& vn) { return vn.address.space != nullptr && vn.address.space->type == program::SpaceType::Stack; });
    };
    for (const program::Variable& v : fm.parameters(g)) {
      if (stacked(v)) on_stack.push_back(v);
    }
    for (const program::Variable& v : fm.local_variables(g)) {
      if (stacked(v)) on_stack.push_back(v);
    }
    // StackVariableComparator: by the last varnode's offset, whatever space it's in.
    std::ranges::stable_sort(on_stack, {}, [](const program::Variable& v) { return static_cast<std::int32_t>(v.storage.varnodes.back().address.offset); });
    for (const program::Variable& v : on_stack) {
      const program::VarType t = fm.data_type(v);
      Attrs va;
      va.add_num("STACK_PTR_OFFSET", v.storage.stack_offset().value_or(0), true);
      va.add("NAME", v.name);
      va.add("DATATYPE", program::var_type_display(types, t));
      va.add("DATATYPE_NAMESPACE", var_category(types, t));
      va.add_num("SIZE", v.storage.size(), true);
      const std::optional<std::string> cmt = comment_of(v);
      c.w.start("STACK_VAR", &va);
      if (cmt && !cmt->empty()) c.w.element("REGULAR_CMT", nullptr, &*cmt);
      c.w.end("STACK_VAR");
    }
    c.w.end("STACK_FRAME");
    // The parameters in a register.
    for (const program::Variable& v : params) {
      if (v.storage.kind != program::VariableStorage::Kind::Varnodes || v.storage.varnodes.size() != 1) continue;
      const program::Varnode& vn = v.storage.varnodes.front();
      if (vn.address.space == nullptr || vn.address.space->type != program::SpaceType::Register) continue;
      const program::Register* reg = registers.at(vn.address.space, vn.address.offset, vn.size);
      if (reg == nullptr) continue;
      const program::VarType t = fm.data_type(v);
      Attrs ra;
      ra.add("NAME", v.name);
      ra.add("REGISTER", reg->name);
      ra.add("DATATYPE", program::var_type_display(types, t));
      ra.add("DATATYPE_NAMESPACE", var_category(types, t));
      const std::optional<std::string> cmt = comment_of(v);
      c.w.start("REGISTER_VAR", &ra);
      if (cmt && !cmt->empty()) c.w.element("REGULAR_CMT", nullptr, &*cmt);
      c.w.end("REGISTER_VAR");
    }
    c.w.end("FUNCTION");
  }
  c.w.end("FUNCTIONS");
  return {};
}

/// ProgramTreeXmlMgr: each tree's modules as folders and fragments with their ranges in the
/// set; a module or fragment met again (one with several parents) is named, not repeated.
Result<void> program_trees(Ctx& c) {
  auto trees = c.p.program_trees();
  if (!trees) return std::unexpected(trees.error());
  c.w.start("PROGRAM_TREES");
  for (program::ProgramTree& t : *trees) {
    Attrs a;
    a.add("NAME", t.name);
    c.w.start("TREE", &a);
    std::set<std::int64_t> modules_done, fragments_done;
    std::function<void(std::int64_t, int)> module = [&](std::int64_t id, int depth) {
      if (depth > 256) return;
      if (id != 0) {
        Attrs f;
        f.add("NAME", t.modules[id]);
        c.w.start("FOLDER", &f);
      }
      if (modules_done.insert(id).second) {
        for (const std::int64_t child : t.children[id]) {
          if (child >= 0) {
            module(child, depth + 1);
            continue;
          }
          const std::int64_t fid = -child;
          program::AddressSet within;
          for (const auto& [first, last] : t.ranges[fid]) within.add(first, last);
          within = within.intersection(c.set);
          if (within.empty()) continue;
          Attrs f;
          f.add("NAME", t.fragments[fid]);
          c.w.start("FRAGMENT", &f);
          if (fragments_done.insert(fid).second) {
            for (const program::AddressSet::Range& r : within.ranges()) {
              Attrs ra;
              ra.add("START", addr(r.first));
              ra.add("END", addr(r.last));
              c.w.element("ADDRESS_RANGE", &ra);
            }
          }
          c.w.end("FRAGMENT");
        }
      }
      if (id != 0) c.w.end("FOLDER");
    };
    module(0, 0);
    c.w.end("TREE");
  }
  c.w.end("PROGRAM_TREES");
  return {};
}

/// PropertiesXmlMgr: the user property maps (by name, then address), then the program's options
/// (by list, then name) that aren't at the default their registration gives them.
Result<void> properties(Ctx& c) {
  c.w.start("PROPERTIES");
  auto values = c.p.property_values();
  if (values) {
    std::vector<program::PropertyValue> list = std::move(*values);
    std::ranges::stable_sort(list, [](const program::PropertyValue& x, const program::PropertyValue& y) {
      return x.map != y.map ? x.map < y.map : x.address < y.address;
    });
    for (const program::PropertyValue& v : list) {
      if (v.kind == program::PropertyValue::Object || !c.set.contains(v.address)) continue;
      Attrs a;
      a.add("NAME", v.map);
      a.add("ADDRESS", addr(v.address));
      switch (v.kind) {
        case program::PropertyValue::Int:
          a.add("TYPE", "int");
          a.add_num("VALUE", static_cast<std::int32_t>(v.number), true);
          break;
        case program::PropertyValue::Long:
          a.add("TYPE", "long");
          a.add_num("VALUE", v.number, true);
          break;
        case program::PropertyValue::String:
          a.add("TYPE", "string");
          a.add("VALUE", v.text);
          break;
        default: a.add("TYPE", "void"); break;
      }
      c.w.element("PROPERTY", &a);
    }
  }
  // ProgramDB.registerProgramInformationOptions: an option at its registered default isn't written.
  static const std::map<std::string, std::string, std::less<>> kDefaults = {
      {"Program Information.Executable Location", "unknown"},
      {"Program Information.Executable Format", "unknown"},
      {"Program Information.Created With Ghidra Version", "3.0 or earlier"},
      {"Program Information.Date Created", "0"},
      {"Program Information.Preferred Root Namespace Category", ""},
      // getSourceLanguageIDs reads it with "" as its default whenever the program is opened.
      {"Program Information.Source Languages", ""},
  };
  std::vector<const program::StoredOption*> options;
  for (const program::StoredOption& o : c.p.options()) options.push_back(&o);
  std::ranges::stable_sort(options, [](const program::StoredOption* x, const program::StoredOption* y) {
    return x->list != y->list ? x->list < y->list : x->name < y->name;
  });
  for (const program::StoredOption* o : options) {
    const std::string full = o->list + "." + o->name;
    if (const auto it = kDefaults.find(full); it != kDefaults.end() && it->second == o->value) continue;
    Attrs a;
    a.add("NAME", full);
    const auto as_long = [&] {
      std::int64_t v = 0;
      std::from_chars(o->value.data(), o->value.data() + o->value.size(), v);
      return v;
    };
    switch (o->type) {
      case 0:
        a.add("TYPE", "int");
        a.add_num("VALUE", static_cast<std::int32_t>(as_long()), true);
        break;
      case 1:
        a.add("TYPE", "long");
        a.add_num("VALUE", as_long(), true);
        break;
      case 2:
        a.add("TYPE", "string");
        a.add("VALUE", o->value);
        break;
      case 3:
        a.add("TYPE", "double");
        a.add("VALUE", o->value);
        break;
      case 4:
        a.add("TYPE", "bool");
        a.add("VALUE", o->value == "true" ? "y" : "n");
        break;
      case 5:
        a.add("TYPE", "date");
        a.add_num("VALUE", as_long(), true);
        break;
      case 7:
        a.add("TYPE", "float");
        a.add("VALUE", o->value);
        break;
      case 8:
        a.add("TYPE", "enum");
        a.add("VALUE", escaped(o->value));
        break;
      case 9:
        a.add("TYPE", "custom");
        a.add("VALUE", escaped(o->value));
        break;
      case 10:
        a.add("TYPE", "bytes");
        a.add("VALUE", escaped(o->value));
        break;
      case 11:
        a.add("TYPE", "file");
        a.add("VALUE", o->value);
        break;
      case 12:
        a.add("TYPE", "color");
        a.add_num("VALUE", static_cast<std::int32_t>(as_long()), true);
        break;
      case 13:
        a.add("TYPE", "font");
        a.add("VALUE", escaped(o->value));
        break;
      case 14:
      case 15:
        a.add("TYPE", "actionTrigger");
        a.add("VALUE", escaped(o->value));
        break;
      default: continue;
    }
    c.w.element("PROPERTY", &a);
  }
  c.w.end("PROPERTIES");
  return {};
}

/// MarkupXmlMgr: the user's memory references, then the user's stack references, then every
/// external reference, each from the set's addresses in order; then the equates' references.
Result<void> markup(Ctx& c) {
  const program::ReferenceTable& refs = c.model.references();
  const program::SymbolTable& symbols = c.model.symbols();
  const int user = symbols.user_source;
  std::map<Address, const program::Symbol*> externals;
  for (const program::Symbol& s : symbols.all()) {
    if ((s.type == 0 || s.type == 5) && s.address.valid() && s.address.space != nullptr && s.address.space->type == program::SpaceType::External) {
      externals.emplace(s.address, &s);
    }
  }
  const auto common = [&](Attrs& a, const program::Reference& r) {
    a.add("ADDRESS", addr(r.from));
    if (r.op != -1) a.add_num("OPERAND_INDEX", r.op, true);
    a.add_bool("USER_DEFINED", r.source == user);
  };
  c.w.start("MARKUP");
  for (int pass = 0; pass < 3; ++pass) {
    for (const auto& [from, list] : refs.from()) {
      if (!c.set.contains(from)) continue;
      for (const program::Reference& r : list) {
        const program::SpaceType to = r.to.space != nullptr ? r.to.space->type : program::SpaceType::Constant;
        const bool external = to == program::SpaceType::External;
        const bool stack = to == program::SpaceType::Stack;
        if (pass == 0 && !external && !stack && r.source == user && r.to.valid()) {
          Attrs a;
          common(a, r);
          a.add("TO_ADDRESS", addr(r.to));
          if (r.offset) a.add("BASE_ADDRESS", addr(Address{r.to.space, r.to.offset - static_cast<std::uint64_t>(r.offset_or_shift)}));
          a.add_bool("PRIMARY", r.primary);
          c.w.element("MEMORY_REFERENCE", &a);
        } else if (pass == 1 && stack && r.source == user) {
          Attrs a;
          common(a, r);
          a.add_num("STACK_PTR_OFFSET", static_cast<std::int64_t>(r.to.offset), true);
          c.w.element("STACK_REFERENCE", &a);
        } else if (pass == 2 && external) {
          Attrs a;
          common(a, r);
          const auto it = externals.find(r.to);
          std::string library = "<UNKNOWN>";
          std::optional<std::string> label;
          std::optional<Address> lib_addr;
          if (it != externals.end()) {
            const program::Symbol& s = *it->second;
            label = symbols.name(s);
            for (std::int64_t parent = s.parent; parent != 0;) {
              const program::Symbol* ns = symbols.find(parent);
              if (ns == nullptr) break;
              if (ns->type == 1) {
                library = symbols.name(*ns);
                break;
              }
              parent = ns->parent;
            }
            if (s.ext_program_address) lib_addr = c.p.addresses().parse(*s.ext_program_address);
          }
          a.add("LIB_PROG_NAME", library);
          if (label) a.add("LIB_LABEL", *label);
          if (lib_addr) a.add("LIB_ADDR", addr(*lib_addr));
          c.w.element("EXT_LIBRARY_REFERENCE", &a);
        }
      }
    }
  }
  auto all = c.p.equates();
  if (!all) return std::unexpected(all.error());
  for (const program::Equate& e : *all) {
    for (const program::EquateRef& r : e.refs) {
      if (!c.set.contains(r.address)) continue;
      Attrs a;
      a.add("ADDRESS", addr(r.address));
      a.add_num("OPERAND_INDEX", r.operand, true);
      a.add("NAME", e.name);
      a.add_num("VALUE", e.value, true);
      c.w.element("EQUATE_REFERENCE", &a);
    }
  }
  c.w.end("MARKUP");
  return {};
}

}  // namespace

Result<Report> xml_export(const Source& s, const Request& r) {
  if (s.model == nullptr) return fail(Errc::InvalidArgument, "XML export needs the program's listing");
  const Options o{r.options};
  AtomicOut out(r.out);
  if (!out.ok()) return fail(Errc::Io, "Can't write " + r.out.string());
  XmlWriter w(out);
  Ctx c{*s.program, *s.model, r, o, w, {}};
  if (r.within) {
    c.set = *r.within;
  } else {
    for (const program::MemoryBlock& b : s.program->blocks()) c.set.add(b.start, b.end());
  }
  w.raw(kProgramDtd);

  // PROGRAM: its name, where it came from, its format and image base.
  Attrs a;
  a.add("NAME", s.program->name());
  const program::StoredOption* path = option(*s.program, "Program Information", "Executable Location");
  const program::StoredOption* format = option(*s.program, "Program Information", "Executable Format");
  a.add("EXE_PATH", path != nullptr ? path->value : "");
  a.add("EXE_FORMAT", format != nullptr ? format->value : "");
  a.add("IMAGE_BASE", program::ghidra_address_string(s.program->image_base()));
  w.start("PROGRAM", &a);

  // INFO_SOURCE: Geryon wrote it; the user's name only when asked.
  Attrs info;
  if (o.flag("user", false)) {
    if (const char* user = std::getenv("USER"); user != nullptr) info.add("USER", user);
  }
  info.add("TOOL", "Geryon " + std::string(geryon_version()));
  info.add("TIMESTAMP", java_date_now());
  w.element("INFO_SOURCE", &info);
  processor(c);
  std::filesystem::path bytes_path = r.out;
  if (bytes_path.extension() == ".xml") bytes_path.replace_extension();
  bytes_path += ".bytes";

  if (o.flag("data", true)) data_types(c);
  if (o.flag("memory_blocks", true)) {
    if (auto done = memory_map(c, bytes_path, o.flag("memory_contents", true)); !done) return std::unexpected(done.error());
  }
  if (o.flag("registers", true)) register_values(c);
  if (o.flag("instructions", true)) code(c);
  if (o.flag("data", true)) defined_data(c);
  if (o.flag("equates", true)) {
    if (auto done = equates(c); !done) return std::unexpected(done.error());
  }
  if (o.flag("comments", true)) {
    if (auto done = comments(c); !done) return std::unexpected(done.error());
  }
  if (o.flag("properties", true)) {
    if (auto done = properties(c); !done) return std::unexpected(done.error());
  }
  if (o.flag("bookmarks", true)) {
    if (auto done = bookmarks(c); !done) return std::unexpected(done.error());
  }
  if (o.flag("trees", true)) {
    if (auto done = program_trees(c); !done) return std::unexpected(done.error());
  }
  if (o.flag("entry_points", true)) entry_points(c);
  if (o.flag("relocations", true)) {
    if (auto done = relocations(c); !done) return std::unexpected(done.error());
  }
  if (o.flag("symbols", true)) symbol_table(c);
  if (o.flag("functions", true)) {
    if (auto done = functions(c); !done) return std::unexpected(done.error());
  }
  if (o.flag("references", true)) {
    if (auto done = markup(c); !done) return std::unexpected(done.error());
  }
  if (o.flag("external_libraries", true)) external_libraries(c);
  w.end("PROGRAM");
  w.flush();
  auto done = out.commit();
  if (!done) return std::unexpected(done.error());
  return Report{*done, {}};
}

}  // namespace geryon::exporting::detail
