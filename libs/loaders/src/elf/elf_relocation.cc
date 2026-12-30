#include "elf_relocation.hh"

#include <algorithm>
#include <functional>
#include <mutex>
#include <set>

#include "../items.hh"
#include "elf_handlers.hh"

namespace geryon::loaders::elf {

using changeset::Value;

namespace {

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

constexpr std::string_view kNoName = "<no name>";  // ElfSymbol.FORMATTED_NO_NAME
constexpr std::string_view kGotSymbol = "_GLOBAL_OFFSET_TABLE_";
constexpr std::string_view kGotBlock = "%got";

}  // namespace

std::string_view status_name(RelocStatus s) {
  switch (s) {
    case RelocStatus::Unknown: return "unknown";
    case RelocStatus::Skipped: return "skipped";
    case RelocStatus::Unsupported: return "unsupported";
    case RelocStatus::Failure: return "failure";
    case RelocStatus::Partial: return "partial";
    case RelocStatus::Applied: return "applied";
    case RelocStatus::AppliedOther: return "applied_other";
  }
  return "unknown";
}

// --- RelocationContext -----------------------------------------------------------------------

RelocationContext::RelocationContext(const RelocationHandler* handler, Builder& builder) : handler_(handler), b_(builder) {
  if (handler_ == nullptr) b_.log("Unable to process ELF relocations: relocation handler not found");
}

void RelocationContext::start_table(const RelocationTable& table) {
  table_ = &table;
  symbols_ = table.symbols;
  null_symbol_ = Symbol{};
}

const Symbol* RelocationContext::symbol(int index) const {
  if (symbols_ == nullptr) return index == 0 ? &null_symbol_ : nullptr;
  return symbols_->symbol(index);
}

std::optional<std::string> RelocationContext::symbol_name(int index) const {
  if (symbols_ == nullptr) return std::nullopt;
  return symbols_->symbol_name(index);
}

std::optional<Addr> RelocationContext::symbol_address(const Symbol* s) const {
  if (s == nullptr) return std::nullopt;
  return b_.symbol_address(*s);
}

std::int64_t RelocationContext::symbol_value(const Symbol* s) {
  const auto at = symbol_address(s);
  return at ? static_cast<std::int64_t>(at->word_offset()) : 0;
}

std::int64_t RelocationContext::got_value() {
  const auto v = b_.got_value();
  if (!v) throw NotFoundError("Failed to identify _GLOBAL_OFFSET_TABLE_");
  return *v;
}

int RelocationContext::relr_type() const { return handler_ != nullptr ? handler_->relr_type() : 0; }

RelocationResult RelocationContext::process(const Relocation& r, const Addr& at) {
  const int index = r.symbol_index();
  const Symbol* s = symbol(index);
  if (handler_ == nullptr) {
    RelocationHandler::bookmark_no_handler(b_, at, r.type(), index, s != nullptr && s->name ? *s->name : std::string());
    return RelocationResult::failure();
  }
  if (s == nullptr) {
    handler_->mark_error_default(b_, at, r.type(), {}, -1, "Invalid symbol index (" + std::to_string(index) + ")");
    return RelocationResult::failure();
  }
  if (s->is_tls()) {
    handler_->mark_warning_default(b_, at, r.type(), s->name.value_or(""), index, "Relocation for TLS Symbol not supported");
    return RelocationResult::unsupported();
  }
  try {
    return relocate(r, *s, at);
  } catch (const MemoryAccessError& e) {
    b_.log(e.what());
    handler_->mark_error_default(b_, at, r.type(), s->name.value_or(""), index, std::string("Processing Failure - ") + e.what());
  } catch (const NotFoundError& e) {
    b_.log(e.what());
    handler_->mark_error_default(b_, at, r.type(), s->name.value_or(""), index, std::string("Processing Failure - ") + e.what());
  }
  return RelocationResult::failure();
}

RelocationResult RelocationContext::relocate(const Relocation& r, const Symbol&, const Addr& at) { return handler_->relocate(*this, r, at); }

void RelocationContext::mark_error(const Addr& at, int type, int symbol_index, const std::string& symbol_name, const std::string& message) {
  if (handler_ != nullptr) {
    handler_->mark_error_default(b_, at, type, symbol_name, -1, message);
  } else {
    RelocationHandler::mark_error_static(b_, at, type, symbol_index, symbol_name, message);
  }
}

void RelocationContext::dispose() {
  // Java also folds an "EXTERNAL.ext" fragment into EXTERNAL's here, which nothing of the ELF
  // loader's makes any more.
}

Addr RelocationContext::relocation_address(const Addr& base, std::int64_t offset) const {
  // Address.addWrap: within the space's offsets.
  const std::uint64_t max = base.base->max_offset();
  std::uint64_t o = base.offset + static_cast<std::uint64_t>(offset);
  if (max != ~std::uint64_t{0}) o &= max;
  return Addr{base.space, o, base.base};
}

std::uint64_t RelocationContext::read(const Addr& at, int size, bool big) const {
  const auto v = b_.read_unsigned(at, size, big);
  if (!v) throw MemoryAccessError("Unable to read bytes at " + at.shown(true));
  return *v;
}

std::int64_t RelocationContext::read_signed(const Addr& at, int size) const {
  const std::uint64_t v = read(at, size);
  if (size >= 8) return static_cast<std::int64_t>(v);
  const int shift = 64 - size * 8;
  return static_cast<std::int64_t>(v << shift) >> shift;
}

void RelocationContext::write(const Addr& at, std::uint64_t value, int size, bool big) {
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  for (int i = 0; i < size; ++i) {
    const auto b = static_cast<std::uint8_t>(value >> (8 * i));
    bytes[static_cast<std::size_t>(big ? size - 1 - i : i)] = b;
  }
  auto r = b_.try_apply("write_bytes", {{"address", Value::text(at.text())}, {"hex", Value::bytes(std::move(bytes))}});
  if (!r) throw MemoryAccessError(r.error().message);
}

// --- GotRelocationContext --------------------------------------------------------------------

std::int64_t GotRelocationContext::symbol_value(const Symbol* s) {
  const std::int64_t v = RelocationContext::symbol_value(s);
  if (v == 0 && s != nullptr && s->name == std::string(kGotSymbol)) {
    std::optional<Addr> got = b_.symbol_address(*s);
    if (!got) got = allocate_got();
    if (got) return static_cast<std::int64_t>(got->offset);
  }
  return v;
}

std::int64_t GotRelocationContext::got_value() {
  try {
    return RelocationContext::got_value();
  } catch (const NotFoundError&) {
    if (const auto got = allocate_got()) return static_cast<std::int64_t>(got->offset);
    throw;
  }
}

const Symbol* GotRelocationContext::find_got_symbol() const {
  for (const auto& table : elf().symbol_tables()) {
    for (const Symbol& s : table->symbols) {
      if (s.name == std::string(kGotSymbol)) return &s;
    }
  }
  return nullptr;
}

int GotRelocationContext::required_got_size() {
  std::set<std::int64_t> values;
  for (const auto& table : elf().relocation_tables()) {
    if (table->symbols == nullptr) continue;
    for (const Relocation& r : table->relocations) {
      const int index = r.symbol_index();
      if (!requires_got_entry(r) || index == 0) continue;
      const Symbol* s = table->symbols->symbol(index);
      if (s == nullptr) continue;
      values.insert(symbol_value(s));
    }
  }
  return std::max(8, static_cast<int>(values.size()) * 8);
}

std::optional<Addr> GotRelocationContext::allocate_got() {
  if (tried_) return got_;
  tried_ = true;
  entries_exhausted_ = true;
  const Symbol* got_symbol = find_got_symbol();
  if (got_symbol == nullptr && !elf().is_relocatable()) {
    b_.log("GOT allocatiom failed. " + std::string(kGotSymbol) + " not defined");
    return std::nullopt;
  }
  if (got_symbol != nullptr && got_symbol->st_value != 0) {
    b_.log("GOT allocatiom failed. " + std::string(kGotSymbol) + " already defined");
    return std::nullopt;
  }
  const int alignment = elf().extension().linkage_block_alignment();
  const int size = required_got_size();
  limits_ = b_.allocate_linkage_block(alignment, size, std::string(kGotBlock));
  if (limits_ && limits_->first.offset < 0x7fffffffULL) {
    // The GOT has to be in the first 32 bits.
    if (got_symbol != nullptr) {
      b_.create_symbol(limits_->first, std::string(kGotSymbol), true, false);
      b_.set_symbol_address(*got_symbol, limits_->first);
    }
    got_ = limits_->first;
    next_entry_ = got_;
    entries_exhausted_ = false;
    map_made_ = true;
    b_.log("Created " + std::string(kGotBlock) + " block required for GOT relocation processing");
    return got_;
  }
  b_.log("Failed to allocate GOT block required for relocation processing");
  return std::nullopt;
}

std::optional<Addr> GotRelocationContext::next_got_entry() {
  if (!tried_ && !allocate_got()) return std::nullopt;
  if (entries_exhausted_ || !next_entry_) return std::nullopt;
  const int pointer = elf().is_64bit() ? 8 : 4;
  const auto last = next_entry_->add_no_wrap(pointer - 1);
  if (last && last->offset <= limits_->last.offset) {
    const Addr at = *next_entry_;
    last_entry_ = last;
    const auto next = last->add_no_wrap(1);
    if (!next || next->offset > limits_->last.offset) {
      entries_exhausted_ = true;
    } else {
      next_entry_ = next;
    }
    return at;
  }
  entries_exhausted_ = true;
  return std::nullopt;
}

std::optional<Addr> GotRelocationContext::got_entry_address(const Symbol& s) {
  const std::int64_t value = symbol_value(&s);
  if (map_made_) {
    if (const auto it = got_map_.find(value); it != got_map_.end() && it->second) return it->second;
  }
  const auto at = next_got_entry();
  if (map_made_) {
    if (!got_map_.contains(value)) got_order_.push_back(value);
    got_map_[value] = at;
  }
  return at;
}

void GotRelocationContext::create_got() {
  if (!last_entry_) return;
  const std::int64_t size = static_cast<std::int64_t>(last_entry_->offset - got_->offset) + 1;
  // MemoryBlockUtils.createInitializedBlock, artificial; then each entry's pointer.
  std::vector<std::byte> bytes(static_cast<std::size_t>(size), std::byte{0});
  const bool big = big_endian();
  for (const std::int64_t value : got_order_) {
    const auto& at = got_map_[value];
    if (!at) continue;
    const std::uint64_t offset = at->offset - got_->offset;
    for (int i = 0; i < 8 && offset + static_cast<std::uint64_t>(i) < bytes.size(); ++i) {
      bytes[offset + static_cast<std::size_t>(big ? 7 - i : i)] = static_cast<std::byte>(static_cast<std::uint64_t>(value) >> (8 * i));
    }
  }
  const auto block = b_.create_artificial_block(std::string(kGotBlock), *got_, std::move(bytes), "NOTE: This block is artificial and allows ELF Relocations to work correctly",
                                                true, false, false);
  if (!block) {
    b_.log("Failed to create GOT at " + got_->shown());
    return;
  }
  // Each entry's pointer; HashMap's order changes nothing, the entries being apart.
  for (const std::int64_t value : got_order_) {
    if (const auto& at = got_map_[value]) b_.create_data(*at, "pointer");
  }
}

void GotRelocationContext::dispose() {
  create_got();
  RelocationContext::dispose();
}

// --- RelocationHandler -----------------------------------------------------------------------

RelocationHandler::RelocationHandler(const compat::Profile& profile, std::string_view handler) {
  for (const compat::ElfRelocationNames& names : profile.elf_relocations) {
    if (names.handler != handler) continue;
    for (const compat::ElfRelocationName& t : names.types) types_.emplace(t.value, t.name);
  }
}

std::unique_ptr<RelocationContext> RelocationHandler::context(Builder& b) const { return std::make_unique<RelocationContext>(this, b); }

std::optional<std::string_view> RelocationHandler::type_name(int type) const {
  const auto it = types_.find(type);
  if (it == types_.end()) return std::nullopt;
  return it->second;
}

RelocationResult RelocationHandler::relocate(RelocationContext& c, const Relocation& r, const Addr& at) const {
  Builder& b = c.builder();
  const int index = r.symbol_index();
  const Symbol* s = c.symbol(index);  // never null here
  const auto symbol_address = c.symbol_address(s);
  const std::int64_t symbol_value = c.symbol_value(s);
  const std::string symbol_name = replace_invalid_chars(c.elf().profile(), c.symbol_name(index).value_or(""));
  const int type = r.type();
  if (type == 0) return RelocationResult::skipped();
  const auto name = type_name(type);
  if (!name) {
    // markAsUndefined.
    markup(b, "Undefined ELF Relocation", {}, at, default_detail(type), index, symbol_name, "Error", true);
    return RelocationResult::unsupported();
  }
  return relocate(Call{c, r, type, *name, at, *s, symbol_address, symbol_value, symbol_name});
}

std::string RelocationHandler::default_detail(int type) {
  return "Type = " + std::to_string(static_cast<std::uint32_t>(type)) + " (0x" + hex(static_cast<std::uint32_t>(type)) + ")";
}

std::string RelocationHandler::detail(const Call& c) const {
  return std::string(c.type_name) + " (" + std::to_string(c.type) + ", 0x" + hex(static_cast<std::uint32_t>(c.type)) + ")";
}

void RelocationHandler::markup(Builder& b, const std::string& main, const std::string& tail, const Addr& at, const std::string& detail, int symbol_index,
                               std::string symbol_name, const std::string& bookmark, bool log) {
  const std::string tail_text = tail.empty() ? std::string() : " - " + tail;
  if (symbol_name.empty()) symbol_name = std::string(kNoName);
  const std::string index = symbol_index < 0 ? std::string() : " (0x" + hex(static_cast<std::uint32_t>(symbol_index)) + ")";
  if (log) b.log(main + ": " + detail + " at " + at.shown() + " (Symbol = " + symbol_name + ")" + tail_text);
  b.apply("bookmark", {{"address", Value::text(at.text())},
                       {"type", Value::text(bookmark)},
                       {"category", Value::text("Relocation")},
                       {"comment", Value::text(main + ": " + detail + " Symbol = " + symbol_name + index + tail_text)}});
}

void RelocationHandler::mark_unhandled(Builder& b, const Call& c) const {
  markup(b, "Unhandled ELF Relocation", {}, c.at, detail(c), c.relocation.symbol_index(), c.symbol_name, "Error", true);
}

void RelocationHandler::mark_warning(Builder& b, const Call& c, const std::string& message) const {
  markup(b, "ELF Relocation Failure", message, c.at, detail(c), c.relocation.symbol_index(), c.symbol_name, "Warning", true);
}

void RelocationHandler::mark_error(Builder& b, const Call& c, const std::string& message) const {
  markup(b, "Elf Relocation Failure", message, c.at, detail(c), c.relocation.symbol_index(), c.symbol_name, "Error", true);
}

void RelocationHandler::mark_unsupported_copy(Builder& b, const Call& c) const {
  mark_warning(b, c, "Runtime copy not supported (" + std::to_string(c.symbol.st_size) + "-bytes)");
}

void RelocationHandler::mark_error_default(Builder& b, const Addr& at, int type, const std::string& symbol_name, int symbol_index, const std::string& message) const {
  markup(b, "ELF Relocation Error", message, at, default_detail(type), symbol_index, symbol_name, "Error", true);
}

void RelocationHandler::mark_warning_default(Builder& b, const Addr& at, int type, const std::string& symbol_name, int symbol_index,
                                             const std::string& message) const {
  markup(b, "ELF Relocation Warning", message, at, default_detail(type), symbol_index, symbol_name, "Warning", true);
}

bool RelocationHandler::handle_unresolved_symbol(RelocationContext& c, const Relocation& r, const Addr& at) const {
  const int index = r.symbol_index();
  const Symbol* s = c.symbol(index);
  if (index == 0 || c.symbol_address(s)) return false;
  const int type = r.type();
  const std::string name = replace_invalid_chars(c.elf().profile(), c.symbol_name(index).value_or(""));
  const Call call{c, r, type, type_name(type).value_or(""), at, *s, std::nullopt, 0, name};
  mark_unhandled(c.builder(), call);
  mark_error(c.builder(), call, "Failed to resolve relocation symbol");
  return true;
}

void RelocationHandler::bookmark_no_handler(Builder& b, const Addr& at, int type, int symbol_index, const std::string& symbol_name) {
  markup(b, "No relocation handler", {}, at, default_detail(type), symbol_index, symbol_name, "Error", false);
}

void RelocationHandler::bookmark_unsupported_relr(Builder& b, const Addr& at, int symbol_index, const std::string& symbol_name) {
  const std::string name = symbol_name.empty() ? std::string(kNoName) : symbol_name;
  const std::string index = symbol_index < 0 ? std::string() : " (0x" + hex(static_cast<std::uint32_t>(symbol_index)) + ")";
  b.apply("bookmark", {{"address", Value::text(at.text())},
                       {"type", Value::text("Error")},
                       {"category", Value::text("Relocation")},
                       {"comment", Value::text("Unsupported RELR Relocation: Symbol = " + name + index + " - ELF Extension does not specify type")}});
}

void RelocationHandler::mark_error_static(Builder& b, const Addr& at, int type, int symbol_index, const std::string& symbol_name, const std::string& message) {
  markup(b, "Elf Relocation Error", message, at, default_detail(type), symbol_index, symbol_name, "Error", true);
}

void RelocationHandler::warn_external_offset(Builder& b, const Addr& at, const std::optional<Addr>& symbol_address, std::string symbol_name,
                                             std::int64_t adjustment) {
  if (!symbol_address || adjustment == 0 || !b.is_external_block_address(*symbol_address)) return;
  const auto block = b.block_at(at);
  std::string sign = "+";
  if (adjustment < 0) {
    adjustment = -adjustment;
    sign = "-";
  }
  const std::string adjusted = sign + "0x" + hex(static_cast<std::uint64_t>(adjustment));
  if (symbol_name.empty()) symbol_name = std::string(kNoName);
  if (block) {
    b.apply("bookmark", {{"address", Value::text(at.text())},
                         {"type", Value::text("Warning")},
                         {"category", Value::text("EXTERNAL Relocation")},
                         {"comment", Value::text("EXTERNAL Data ELF Relocation with offset: External Location = " + symbol_name + adjusted)}});
  }
}

void RelocationHandler::apply_component_offset_pointer(Builder& b, const Addr& at, std::int64_t offset) {
  const auto block = b.block_at(at);
  if (!block || (block->flags & detail::kExecute) != 0) return;  // where instructions may be
  b.create_offset_pointer(at, offset);
}

// --- the handlers ----------------------------------------------------------------------------

const RelocationHandler* find_relocation_handler(const Header& elf) {
  // One of each, made once, in ClassSearcher's order.
  static std::mutex lock;
  static std::map<const compat::Profile*, std::vector<std::unique_ptr<RelocationHandler>>> made;
  std::vector<std::unique_ptr<RelocationHandler>>* handlers = nullptr;
  {
    const std::scoped_lock guard(lock);
    auto [it, fresh] = made.try_emplace(&elf.profile());
    if (fresh) {
      for (const auto& names : elf.profile().elf_relocations) {
        if (auto h = make_relocation_handler(elf.profile(), names.handler)) it->second.push_back(std::move(h));
      }
    }
    handlers = &it->second;
  }
  for (const auto& h : *handlers) {
    if (h->can_relocate(elf)) return h.get();
  }
  return nullptr;
}

}  // namespace geryon::loaders::elf

// --- what the Builder does for relocations ---------------------------------------------------

namespace geryon::loaders::elf {

void Builder::record_relocation(const Addr& at, std::string_view status, int type, const std::optional<std::vector<std::int64_t>>& values, int length,
                                const std::optional<std::string>& symbol) {
  Value::Object fields{{"address", Value::text(at.text())}, {"status", Value::text(std::string(status))}, {"type", Value::integer(type)}};
  if (values) {
    Value::List list;
    for (const std::int64_t v : *values) list.push_back(Value::integer(v));
    fields.emplace_back("values", Value::list(std::move(list)));
  }
  fields.emplace_back("length", Value::integer(length));
  if (symbol) fields.emplace_back("symbol", Value::text(*symbol));
  if (apply("relocation", std::move(fields))) relocation_records_[at.text()].push_back({std::string(status), length, type});
}

void Builder::define_equate(const std::string& name, std::int64_t value) {
  // A name already taken stays as it was (DuplicateNameException, only logged in Java).
  if (equates_.contains(name)) return;
  if (apply("equate_define", {{"name", Value::text(name)}, {"value", Value::integer(value)}})) equates_[name] = value;
}

bool Builder::add_artificial_relocation(const Addr& at, int length) {
  // A conflict with what's there already is only warned of, in Ghidra's own log.
  record_relocation(at, "applied_other", 0, std::nullopt, length, std::nullopt);
  return true;
}

std::int64_t Builder::original_value(const Addr& at, bool sign_extend) {
  const int size = elf_.is_64bit() ? 8 : 4;
  std::optional<std::vector<std::byte>> bytes;
  if (const auto it = relocation_records_.find(at.text()); it != relocation_records_.end()) {
    for (const RecordedRelocation& r : it->second) {
      if (r.length <= 0) continue;
      auto original = sink_.read_original(at.value(), static_cast<std::size_t>(r.length));
      if (!original) continue;
      if (r.length != size) {
        throw IoError("Failed to identify " + std::to_string(size) + " bytes from relocation at " + at.shown() + ", was " + std::to_string(r.length) +
                      " bytes instead");
      }
      bytes = std::move(original);
      break;
    }
  }
  if (!bytes) bytes = sink_.read(at.value(), static_cast<std::size_t>(size));
  if (!bytes) throw IoError("Unable to read bytes at " + at.shown(true));
  std::uint64_t v = 0;
  for (int i = 0; i < size; ++i) v = (v << 8) | static_cast<std::uint64_t>((*bytes)[static_cast<std::size_t>(elf_.big_endian() ? i : size - 1 - i)]);
  if (sign_extend && size < 8) return static_cast<std::int64_t>(v << (64 - size * 8)) >> (64 - size * 8);
  return static_cast<std::int64_t>(v);
}

bool Builder::is_external_block_address(const Addr& a) const {
  const auto block = block_at(a);
  return block && block->name == "EXTERNAL";
}

std::optional<Addr> Builder::create_artificial_block(const std::string& name, const Addr& at, std::vector<std::byte> bytes, const std::string& comment,
                                                     bool r, bool w, bool x) {
  const int flags = (r ? detail::kRead : 0) | (w ? detail::kWrite : 0) | (x ? detail::kExecute : 0) | detail::kArtificial;
  return create_block_of(name, at, std::move(bytes), comment, "Elf Loader", flags);
}

std::optional<Addr> Builder::create_block_of(const std::string& name, const Addr& at, std::vector<std::byte> bytes, const std::string& comment,
                                             const std::string& source, int flags) {
  const std::string attachment = "block:" + name + ":" + at.text();
  const auto length = static_cast<std::int64_t>(bytes.size());
  auto owner = std::make_shared<const std::vector<std::byte>>(std::move(bytes));
  sink_.attach(attachment, Attachment{owner, std::span(*owner)});
  auto made = apply("block_from_bytes", {{"name", Value::text(name)},
                                         {"address", Value::text(at.text())},
                                         {"attachment", Value::text(attachment)},
                                         {"offset", Value::integer(0)},
                                         {"length", Value::integer(length)},
                                         {"flags", Value::integer(flags)},
                                         {"comment", Value::text(comment)},
                                         {"source", Value::text(source)}});
  if (!made || made->as_text() == nullptr) return std::nullopt;
  return at;
}

void Builder::create_offset_pointer(const Addr& at, std::int64_t offset) {
  // PointerTypedef(null, null, -1, dtm, offset): auto-named from the default pointer and its
  // ComponentOffsetSettingsDefinition, in the pointer's category.
  const std::string sign = offset < 0 ? "-" : "";
  const std::uint64_t magnitude = offset < 0 ? static_cast<std::uint64_t>(-offset) : static_cast<std::uint64_t>(offset);
  const std::string path = "/pointer __((offset(" + sign + "0x" + hex(magnitude) + ")))";
  const auto type = define({{"kind", Value::text("typedef")},
                            {"path", Value::text(path)},
                            {"type", Value::text("pointer")},
                            {"auto_named", Value::boolean(true)},
                            {"component_offset", Value::integer(offset)}});
  if (!type) return;
  // DataUtilities.createData, failing only into Ghidra's own log.
  (void)try_apply("create_data", {{"address", Value::text(at.text())}, {"type", Value::text(*type)}, {"clear", Value::text("undefined")}});
}

void Builder::process_relocations() {
  const auto& tables = elf_.relocation_tables();
  if (tables.empty()) return;
  const bool perform = loaders::option_bool(options_, "Perform Symbol Relocations", true);
  const RelocationHandler* handler = find_relocation_handler(elf_);
  if (perform && handler == nullptr) log("ELF relocation handler extension not found!  Unable to process relocations.");
  std::unique_ptr<RelocationContext> context = handler != nullptr ? handler->context(*this) : std::make_unique<RelocationContext>(nullptr, *this);
  for (const auto& table : tables) {
    // processRelocationTable: where the table is, and what its offsets are from.
    const Addr default_base = default_address(elf_.adjust_for_prelink(0));
    const program::AddressSpace* space = default_base.base;
    std::int64_t base_offset = static_cast<std::int64_t>(default_base.word_offset());
    std::optional<Addr> at = table->section != nullptr ? find_load_address(table->section, 0) : find_load_address(table->file_offset, 1);
    std::string relocation_space = default_base.space;
    if (table->relocated_section != nullptr) {
      const auto section_at = find_load_address(table->relocated_section, 0);
      if (!section_at) {
        log("Failed to identify relocation base address for relocation table 0x" + hex(static_cast<std::uint64_t>(table->address_offset)) +
            " [section: " + table->relocated_section->name + "]");
        continue;
      }
      relocation_space = section_at->space;
      space = section_at->base;
      if (elf_.is_relocatable()) {
        base_offset = static_cast<std::int64_t>(section_at->word_offset());
      } else if (section_at->space != default_base.space) {
        base_offset = 0;
      }
    }
    if (at) markup_relocation_table(*at, *table);
    process_relocation_entries(*table, *context, relocation_space, space, base_offset, perform);
  }
  context->dispose();
}

void Builder::process_relocation_entries(const RelocationTable& table, RelocationContext& context, const std::string& space_name,
                                         const program::AddressSpace* space, std::int64_t base_word_offset, bool perform) {
  context.start_table(table);
  const SymbolTable* symbols = table.symbols;
  const bool unable = table.missing_required_symbol_table();
  if (unable) {
    const std::string name = table.section != nullptr ? table.section->name : "dynamic";
    const std::string base = table.relocated_section != nullptr ? table.relocated_section->name : "PT_LOAD";
    log("Unable to apply " + name + " relocations affecting " + base + " due to missing symbol table");
  }
  const bool relr = table.format == RelocationTable::Format::Relr;
  int relr_type = 0;
  bool relr_unknown = false;
  if (relr) {
    relr_type = context.relr_type();
    if (relr_type == 0) {
      relr_unknown = true;
      log("Failed to process RELR relocations - extension does not define RELR type");
    }
  }
  for (Relocation reloc : table.relocations) {
    int type = reloc.type();
    if (type == 0 && !relr) continue;  // ..._NONE
    const int index = reloc.symbol_index();
    std::string symbol_name = symbols != nullptr ? symbols->symbol_name(index).value_or("") : "";
    symbol_name = replace_invalid_chars(elf_.profile(), symbol_name);
    // getTruncatedAddress(baseWordOffset, true), then the offset in bytes.
    Addr base = truncated(*space, static_cast<std::uint64_t>(base_word_offset));
    base.space = space_name;
    const Addr at = context.relocation_address(base, reloc.r_offset);
    const std::vector<std::int64_t> values{index};
    if (relr_type != 0) {
      type = relr_type;
      reloc.set_type(relr_type);
    }
    RelocStatus status = RelocStatus::Skipped;
    int length = 0;
    try {
      if (perform) {
        if (unable) {
          status = RelocStatus::Failure;
          context.mark_error(at, type, index, symbol_name, "Missing symbol table");
        } else {
          const auto block = block_at(at);
          if (!block) throw MemoryAccessError("Block is non-existent");
          bool usable = true;
          if (!block->initialized) {
            if (!apply("block_initialize", {{"address", Value::text(Addr{block->start.space, block->start.offset, at.base}.text())}, {"fill", Value::integer(0)}})) {
              status = RelocStatus::Failure;
              context.mark_error(at, type, index, symbol_name, "Uninitialized memory");
              usable = false;
            }
          }
          if (usable) {
            if (relr_unknown) {
              status = RelocStatus::Unsupported;
              RelocationHandler::bookmark_unsupported_relr(*this, at, index, symbol_name);
            } else {
              const RelocationResult result = context.process(reloc, at);
              length = result.length;
              status = result.status;
            }
          }
        }
      }
    } catch (const MemoryAccessError& e) {
      if (type != 0) {
        status = RelocStatus::Failure;
        log("Unable to perform relocation: Type = " + std::to_string(type) + " (0x" + hex(static_cast<std::uint32_t>(type)) + ") at " + at.shown() +
            " (Symbol = " + symbol_name + ") - " + e.what());
      }
    }
    // Recorded whatever happened, its bytes those of the file.
    record_relocation(at, status_name(status), reloc.type(), values, length, symbol_name);
  }
  context.end_table();
}

}  // namespace geryon::loaders::elf
