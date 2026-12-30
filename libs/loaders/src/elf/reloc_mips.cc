// MIPS_ElfRelocationHandler and its context: HI16 and GOT16 deferred to their LO16, a GOT per
// relocated section, MIPS64's three stacked types, and MIPS16 and microMIPS bit shuffling.

#include <list>

#include "../items.hh"
#include "elf_handlers.hh"

namespace geryon::loaders::elf {

namespace {

using changeset::Value;

// MIPS_ElfRelocationType.
enum : int {
  R_MIPS_NONE = 0, R_MIPS_32 = 2, R_MIPS_REL32 = 3, R_MIPS_26 = 4, R_MIPS_HI16 = 5, R_MIPS_LO16 = 6, R_MIPS_GPREL16 = 7, R_MIPS_LITERAL = 8,
  R_MIPS_GOT16 = 9, R_MIPS_PC16 = 10, R_MIPS_CALL16 = 11, R_MIPS_GPREL32 = 12, R_MIPS_64 = 18, R_MIPS_GOT_DISP = 19, R_MIPS_GOT_PAGE = 20,
  R_MIPS_GOT_OFST = 21, R_MIPS_GOT_HI16 = 22, R_MIPS_SUB = 24, R_MIPS_HIGHER = 28, R_MIPS_HIGHEST = 29, R_MIPS_CALL_HI16 = 30, R_MIPS_JALR = 37,
  R_MIPS_PC21_S2 = 60, R_MIPS_PC26_S2 = 61, R_MIPS16_26 = 100, R_MIPS16_GPREL = 101, R_MIPS16_GOT16 = 102, R_MIPS16_CALL16 = 103,
  R_MIPS16_HI16 = 104, R_MIPS16_LO16 = 105, R_MIPS_COPY = 126, R_MIPS_JUMP_SLOT = 127, R_MICROMIPS_26_S1 = 133, R_MICROMIPS_HI16 = 134,
  R_MICROMIPS_LO16 = 135, R_MICROMIPS_GPREL16 = 136, R_MICROMIPS_LITERAL = 137, R_MICROMIPS_GOT16 = 138, R_MICROMIPS_PC7_S1 = 139,
  R_MICROMIPS_PC10_S1 = 140, R_MICROMIPS_PC16_S1 = 141, R_MICROMIPS_CALL16 = 142, R_MICROMIPS_GOT_DISP = 145, R_MICROMIPS_GOT_PAGE = 146,
  R_MICROMIPS_GOT_OFST = 147, R_MICROMIPS_GOT_HI16 = 148, R_MICROMIPS_SUB = 150, R_MICROMIPS_HIGHER = 151, R_MICROMIPS_HIGHEST = 152,
  R_MICROMIPS_CALL_HI16 = 153, R_MICROMIPS_JALR = 156, R_MICROMIPS_HI0_LO16 = 157, R_MICROMIPS_GPREL7_S2 = 172,
};
// The first and last of each family (R_MIPS16_LO/HI, R_MICROMIPS_LO/HI), whose ids the map of
// types gives to those names rather than to the types that share them.
constexpr int kMips16Lo = 100, kMips16Hi = 112, kMicroLo = 133, kMicroHi = 173;
constexpr std::int64_t kLow26 = 0x03FFFFFF, kLow21 = 0x001FFFFF;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

constexpr std::int32_t sign_extend(std::int32_t v, int bits) {
  const int shift = 32 - bits;
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << shift) >> shift;
}

class MipsHandler;

struct Deferred {
  int type;
  const Symbol* symbol;
  Addr at;
  std::int64_t old_value, addend;
  bool gp_disp;
};

class MipsContext final : public RelocationContext {
 public:
  MipsContext(const RelocationHandler* handler, Builder& b) : RelocationContext(handler, b) {}

  bool save_for_next = false, use_saved = false, saved_has_error = false;
  std::int64_t saved_addend = 0;
  const Symbol* last_symbol = nullptr;
  std::optional<Addr> last_symbol_address;
  std::list<Deferred> hi16, got16;

  [[nodiscard]] bool extract_addend_mips() const { return !table_->addend && !use_saved; }

  /// getAdjustedGPValue, getGP0Value: the symbols the extension made, -1 for none.
  std::int64_t symbol_offset(std::string_view name) {
    const auto named = b_.sink().global_symbols_named(std::string(name));
    if (named.size() > 1) b_.log("MIPS_ELF> Multiple " + std::string(name) + " symbols found!");
    return named.size() == 1 ? static_cast<std::int64_t>(named.front().at.offset) : -1;
  }
  std::int64_t gp0_value() { return symbol_offset("_mips_gp0_value"); }
  /// getGPValue: _mips_gp_value, else 0x7ff0 into this section's GOT.
  std::int64_t gp_value() {
    const std::int64_t gp = symbol_offset("_mips_gp_value");
    if (gp != -1) return gp;
    if (!allocated_) allocate_section_got();
    if (!got_) return -1;
    return static_cast<std::int64_t>(got_->offset) + 0x7ff0;
  }

  [[nodiscard]] std::int64_t symbol_value(const Symbol* s) override {
    if (s != nullptr && s->name == std::string("__gnu_local_gp")) return symbol_offset("_mips_gp_value");
    return RelocationContext::symbol_value(s);
  }

  /// nextRelocationHasSameOffset.
  [[nodiscard]] bool next_has_same_offset(const Relocation& r) const {
    const auto& all = table_->relocations;
    if (r.index < 0 || static_cast<std::size_t>(r.index) + 1 >= all.size()) return false;
    const auto i = static_cast<std::size_t>(r.index);
    return all[i].r_offset == all[i + 1].r_offset && all[i + 1].type() != R_MIPS_NONE;
  }

  /// getSectionGotAddress: one entry per value.
  std::optional<Addr> section_got_address(std::int64_t value) {
    if (const auto it = got_map_.find(value); it != got_map_.end()) return it->second;
    const auto at = next_got_entry();
    if (!at) return std::nullopt;
    got_map_[value] = *at;
    got_order_.push_back(value);
    return at;
  }

  void end_table() override;

 protected:
  RelocationResult relocate(const Relocation& r, const Symbol& s, const Addr& at) override;

 private:
  [[nodiscard]] std::string got_name() const { return "%got" + (table_->relocated_section != nullptr ? table_->relocated_section->name : std::string()); }

  void allocate_section_got() {
    allocated_ = true;
    limits_ = b_.allocate_linkage_block(elf().extension().linkage_block_alignment(), 0x10000, got_name());
    if (!limits_) {
      b_.log("Failed to allocate " + got_name() + " block required for relocation processing");
      exhausted_ = true;
      return;
    }
    got_ = limits_->first;
    next_ = got_;
    b_.log("Created " + got_name() + " block required for relocation processing (gp=0x" + hex(static_cast<std::uint64_t>(gp_value())) + ")");
  }

  std::optional<Addr> next_got_entry() {
    if (!allocated_) allocate_section_got();
    if (exhausted_ || !next_) return std::nullopt;
    const int size = elf().is_64bit() ? 8 : 4;
    const auto last = next_->add_no_wrap(size - 1);
    if (!last || last->offset > limits_->last.offset) {
      exhausted_ = true;
      return std::nullopt;
    }
    const Addr at = *next_;
    last_ = last;
    const auto after = last->add_no_wrap(1);
    if (!after || after->offset > limits_->last.offset) {
      exhausted_ = true;
    } else {
      next_ = after;
    }
    return at;
  }

  void create_got() {
    if (!last_) return;
    const auto size = static_cast<std::size_t>(last_->offset - got_->offset + 1);
    std::vector<std::byte> bytes(size, std::byte{0});
    const int pointer = elf().is_64bit() ? 8 : 4;
    for (const std::int64_t value : got_order_) {
      const std::uint64_t offset = got_map_[value].offset - got_->offset;
      for (int i = 0; i < pointer; ++i) {
        bytes[offset + static_cast<std::size_t>(big_endian() ? pointer - 1 - i : i)] = static_cast<std::byte>(static_cast<std::uint64_t>(value) >> (8 * i));
      }
    }
    if (!b_.create_artificial_block(got_name(), *got_, std::move(bytes), "NOTE: This block is artificial and allows ELF Relocations to work correctly", true, false,
                                    false)) {
      return;
    }
    for (const std::int64_t value : got_order_) b_.create_data(got_map_[value], "pointer");
  }

  void reset_got() {
    allocated_ = exhausted_ = false;
    limits_.reset();
    got_.reset();
    last_.reset();
    next_.reset();
    got_map_.clear();
    got_order_.clear();
  }

  bool allocated_ = false, exhausted_ = false;
  std::optional<LoadRange> limits_;
  std::optional<Addr> got_, last_, next_;
  std::map<std::int64_t, Addr> got_map_;
  std::vector<std::int64_t> got_order_;
};

class MipsHandler final : public RelocationHandler {
 public:
  explicit MipsHandler(const compat::Profile& profile) : RelocationHandler(profile, "MIPS_ElfRelocationHandler") {}
  [[nodiscard]] bool can_relocate(const Header& elf) const override { return elf.e_machine == EM_MIPS; }
  [[nodiscard]] std::unique_ptr<RelocationContext> context(Builder& b) const override { return std::make_unique<MipsContext>(this, b); }

  /// The typed relocate, as the context's doRelocate calls it.
  RelocationResult relocate_mips(MipsContext& ctx, const Relocation& r, int type, const Addr& at, const Symbol* symbol, std::optional<Addr> symbol_address,
                                 std::int64_t symbol_value, std::string symbol_name) const;

  void mark_mips_error(Builder& b, const Addr& at, int type, const std::string& name, int index, const std::string& message) const {
    markup(b, "Elf Relocation Failure", message, at, type_detail(type), index, name, "Error", true);
  }
  void mark_mips_unhandled(Builder& b, const Addr& at, int type, int index, const std::string& name) const {
    markup(b, "Unhandled ELF Relocation", {}, at, type_detail(type), index, name, "Error", true);
  }
  void mark_mips_warning(Builder& b, const Addr& at, int type, const std::string& name, int index, const std::string& message) const {
    markup(b, "ELF Relocation Failure", message, at, type_detail(type), index, name, "Warning", true);
  }
  void mark_mips_undefined(Builder& b, const Addr& at, int type, const std::string& name, int index) const {
    markup(b, "Undefined ELF Relocation", {}, at, default_detail(type), index, name, "Error", true);
  }

 protected:
  RelocationResult relocate(const Call& c) const override {
    // Never reached: the context's relocate calls relocate_mips itself.
    return relocate_mips(static_cast<MipsContext&>(c.context), c.relocation, c.type, c.at, &c.symbol, c.symbol_address, c.symbol_value, c.symbol_name);
  }

 private:
  [[nodiscard]] std::string type_detail(int type) const {
    return std::string(type_name(type).value_or("")) + " (" + std::to_string(type) + ", 0x" + hex(static_cast<std::uint32_t>(type)) + ")";
  }
  static bool mips16(int type) { return type >= kMips16Lo && type <= kMips16Hi; }
  static bool micro(int type) { return type >= kMicroLo && type <= kMicroHi; }
  static bool shuffle_required(int type) { return mips16(type) || (micro(type) && type != R_MICROMIPS_PC7_S1 && type != R_MICROMIPS_PC10_S1); }
  static bool mips16_26_jal(int type, const MipsContext& ctx) { return type == R_MIPS16_26 && ctx.elf().is_relocatable(); }

  static std::int32_t unshuffle(std::int32_t value, int type, const MipsContext& ctx) {
    if (!shuffle_required(type)) return value;
    const auto v = static_cast<std::uint32_t>(value);
    std::uint32_t first = 0, second = 0;
    if (ctx.big_endian()) {
      first = v >> 16;
      second = v & 0xffff;
    } else {
      first = v & 0xffff;
      second = v >> 16;
    }
    std::uint32_t out = 0;
    if (mips16_26_jal(type, ctx)) {
      out = ((first & 0xf800) << 16) | ((second & 0xffe0) << 11) | ((first & 0x1f) << 11) | (first & 0x7e0) | (second & 0x1f);
    } else if (micro(type) || type == R_MIPS16_26) {
      out = first << 16 | second;
    } else {
      out = ((first & 0xfc00) << 16) | ((first & 0x3e0) << 11) | ((first & 0x1f) << 21) | second;
    }
    return static_cast<std::int32_t>(out);
  }

  static std::int32_t shuffle(std::int32_t value, int type, const MipsContext& ctx) {
    if (!shuffle_required(type)) return value;
    std::int16_t first = 0, second = 0;
    if (mips16_26_jal(type, ctx)) {
      first = static_cast<std::int16_t>(((value >> 16) & 0xf800) | ((value >> 11) & 0x1f) | (value & 0x7e0));
      second = static_cast<std::int16_t>(((value >> 11) & 0xffe0) | (value & 0x1f));
    } else if (micro(type) || type == R_MIPS16_26) {
      first = static_cast<std::int16_t>(value >> 16);
      second = static_cast<std::int16_t>(value);
    } else {
      first = static_cast<std::int16_t>(((value >> 16) & 0xfc00) | ((value >> 11) & 0x3e0) | ((value >> 21) & 0x1f));
      second = static_cast<std::int16_t>(value);
    }
    if (ctx.big_endian()) return static_cast<std::int32_t>(static_cast<std::uint32_t>(first) << 16 | (static_cast<std::uint32_t>(second) & 0xffff));
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(second) << 16 | (static_cast<std::uint32_t>(first) & 0xffff));
  }

  static bool matching(int hi, int lo) {
    switch (hi) {
      case R_MIPS_HI16:
      case R_MIPS_GOT16: return lo == R_MIPS_LO16;
      case R_MIPS16_HI16:
      case R_MIPS16_GOT16: return lo == R_MIPS16_LO16;
      case R_MICROMIPS_HI16:
      case R_MICROMIPS_GOT16: return lo == R_MICROMIPS_LO16;
      default: return false;
    }
  }

  static std::int64_t gp_offset(MipsContext& ctx, std::int64_t value) {
    const std::int64_t gp = ctx.gp_value();
    return gp == -1 ? -1 : value - gp;
  }

  void write_int(MipsContext& ctx, const Addr& at, std::int32_t v) const { ctx.write(at, static_cast<std::uint32_t>(v), 4); }

  void process_hi16(MipsContext& ctx, int lo_type, const Symbol* lo_symbol, std::int32_t lo_addend) const {
    for (auto it = ctx.hi16.begin(); it != ctx.hi16.end();) {
      if (matching(it->type, lo_type) && it->symbol == lo_symbol) {
        process_hi16_one(ctx, *it, lo_addend);
        it = ctx.hi16.erase(it);
      } else {
        ++it;
      }
    }
  }

  void process_hi16_one(MipsContext& ctx, const Deferred& d, std::int64_t lo_addend) const {
    std::int64_t value = 0;
    if (d.gp_disp) {
      value = static_cast<std::int32_t>(ctx.gp_value());
      if (value == -1) {
        mark_mips_error(ctx.builder(), d.at, d.type, d.symbol->name.value_or(""), d.symbol->index, "Failed to perform GP-based relocation");
        return;
      }
      if (d.type == R_MIPS16_HI16) {
        value -= static_cast<std::int64_t>((d.at.offset + 4) & ~std::uint64_t{3});
      } else {
        value -= static_cast<std::int64_t>(d.at.offset);
      }
    } else {
      value = static_cast<std::int32_t>(ctx.symbol_value(d.symbol));
    }
    const std::int64_t addend = ctx.extract_addend_mips() ? ((d.old_value & 0xffff) << 16) + lo_addend : d.addend;
    value = (value + addend + 0x8000) >> 16;
    value = (d.old_value & ~std::int64_t{0xffff}) | (value & 0xffff);
    write_int(ctx, d.at, shuffle(static_cast<std::int32_t>(value), d.type, ctx));
  }

  void process_got16(MipsContext& ctx, int lo_type, const Symbol* lo_symbol, std::int32_t lo_addend) const {
    for (auto it = ctx.got16.begin(); it != ctx.got16.end();) {
      if (matching(it->type, lo_type) && it->symbol == lo_symbol) {
        process_got16_one(ctx, *it, lo_addend);
        it = ctx.got16.erase(it);
      } else {
        ++it;
      }
    }
  }

  void process_got16_one(MipsContext& ctx, const Deferred& d, std::int64_t lo_addend) const {
    const std::int64_t addend = ctx.extract_addend_mips() ? ((d.old_value & 0xffff) << 16) + lo_addend : d.addend;
    const std::int64_t s = static_cast<std::int32_t>(ctx.symbol_value(d.symbol));
    const std::string name = d.symbol->name.value_or("");
    std::int64_t value = (s + addend + 0x8000) & ~std::int64_t{0xffff};  // the page
    const auto got = ctx.section_got_address(value);
    if (!got) {
      mark_mips_error(ctx.builder(), d.at, d.type, name, d.symbol->index, "Unable to allocate GOT entry");
      return;
    }
    value = gp_offset(ctx, static_cast<std::int64_t>(got->offset));
    if (value == -1) {
      mark_mips_error(ctx.builder(), d.at, d.type, name, d.symbol->index, "Failed to perform GP-based relocation");
      return;
    }
    const std::int64_t v = (d.old_value & ~std::int64_t{0xffff}) | (static_cast<std::int32_t>(value) & 0xffff);
    write_int(ctx, d.at, shuffle(static_cast<std::int32_t>(v), d.type, ctx));
  }

  friend class MipsContext;
};

RelocationResult MipsHandler::relocate_mips(MipsContext& ctx, const Relocation& r, int type, const Addr& at, const Symbol* symbol, std::optional<Addr> symbol_address,
                                            std::int64_t symbol_value, std::string symbol_name) const {
  Builder& b = ctx.builder();
  const bool save = ctx.save_for_next;
  const std::int64_t offset = static_cast<std::int32_t>(at.offset);
  const int index = symbol != nullptr ? symbol->index : 0;
  if (index != 0) {
    ctx.last_symbol_address = symbol_address;
    ctx.last_symbol = symbol;
  }
  std::int64_t addend = 0;
  if (ctx.use_saved) {
    if (ctx.saved_has_error) {
      mark_mips_error(b, at, type, symbol_name, index, "Stacked relocation failure");
      ctx.use_saved = save;
      ctx.saved_addend = 0;
      return RelocationResult::failure();
    }
    addend = ctx.saved_addend;
  } else if (r.has_addend) {
    addend = r.r_addend;
  }
  if (!symbol->is_local()) {
    if (type == R_MIPS_GOT_PAGE) {
      type = R_MIPS_GOT_DISP;
      addend = 0;  // GOT_OFST has it
    } else if (type == R_MICROMIPS_GOT_PAGE) {
      type = R_MICROMIPS_GOT_DISP;
      addend = 0;
    }
  }
  ctx.saved_has_error = false;
  ctx.saved_addend = 0;
  bool gp_disp = false;
  if (symbol_name == "_gp_disp") {
    gp_disp = true;
  } else if (symbol_name == "__gnu_local_gp") {
    mark_mips_error(b, at, type, symbol_name, index, "__gnu_local_gp relocation not yet supported");
    if (save) ctx.saved_has_error = true;
    return RelocationResult::failure();
  }
  const std::int64_t old = static_cast<std::uint32_t>(unshuffle(static_cast<std::int32_t>(ctx.read(at, 4)), type, ctx));
  std::int64_t value = 0, new_value = 0;
  bool write = false;
  RelocStatus status = RelocStatus::Partial;
  int length = 4;
  const auto fail_gp = [&](const std::string& message) {
    mark_mips_error(b, at, type, symbol_name, index, message);
    if (save) ctx.saved_has_error = true;
    return RelocationResult::failure();
  };
  const std::int64_t s = symbol_value;
  const bool local = symbol->is_local(), section = symbol->is_section();
  // Effective type: the map gives the families' first and last ids to their marker names.
  const std::string_view name = type_name(type).value_or("");
  const int effective = (name == "R_MIPS16_LO" || name == "R_MIPS16_HI" || name == "R_MICROMIPS_LO" || name == "R_MICROMIPS_HI") ? -1 : type;
  switch (effective) {
    case R_MIPS_GOT_OFST:
    case R_MICROMIPS_GOT_OFST: {
      if (ctx.extract_addend_mips()) addend = old & 0xffff;
      const std::int64_t page = (s + addend + 0x8000) & ~std::int64_t{0xffff};
      value = s + addend - page;
      new_value = (old & ~std::int64_t{0xffff}) | (value & 0xffff);
      write = true;
      break;
    }
    case R_MIPS_GOT_PAGE:
    case R_MICROMIPS_GOT_PAGE: {
      if (ctx.extract_addend_mips()) addend = old & 0xffff;
      const std::int64_t page = (s + addend + 0x8000) & ~std::int64_t{0xffff};
      const auto got = ctx.section_got_address(page);
      if (!got) {
        mark_mips_error(b, at, type, symbol_name, index, "Unable to allocate GOT entry");
        return RelocationResult::failure();
      }
      value = gp_offset(ctx, static_cast<std::int64_t>(got->offset));
      if (value == -1) return fail_gp("Failed to perform GP-based relocation");
      new_value = (old & ~std::int64_t{0xffff}) | (value & 0xffff);
      write = true;
      break;
    }
    case R_MIPS_GOT_DISP:
    case R_MICROMIPS_GOT_DISP:
    case R_MIPS_GOT_HI16:
    case R_MICROMIPS_GOT_HI16: {
      const auto got = ctx.section_got_address(s);
      if (!got) {
        mark_mips_error(b, at, type, symbol_name, index, "Unable to allocate GOT entry");
        return RelocationResult::failure();
      }
      value = gp_offset(ctx, static_cast<std::int64_t>(got->offset));
      if (value == -1) return fail_gp("Failed to perform GP-based relocation");
      const std::int64_t applied = type == R_MIPS_GOT_DISP ? value & 0xffff : ((value + 0x8000) >> 16) & 0xffff;
      new_value = (old & ~std::int64_t{0xffff}) | applied;
      write = true;
      break;
    }
    case R_MIPS_GOT16:
    case R_MIPS16_GOT16:
    case R_MICROMIPS_GOT16:
      if (local) {
        ctx.got16.push_back({type, symbol, at, old, addend, gp_disp});
        break;  // 4 bytes, deferred (and may yet fail)
      }
      [[fallthrough]];
    case R_MIPS_CALL16:
    case R_MIPS16_CALL16:
    case R_MICROMIPS_CALL16: {
      const auto got = ctx.section_got_address(s + addend);
      if (!got) {
        mark_mips_error(b, at, type, symbol_name, index, "Unable to allocate GOT entry");
        return RelocationResult::failure();
      }
      value = gp_offset(ctx, static_cast<std::int64_t>(got->offset));
      if (value == -1) return fail_gp("Failed to perform GP-based relocation");
      new_value = (old & ~std::int64_t{0xffff}) | (value & 0xffff);
      write = true;
      break;
    }
    case R_MIPS_CALL_HI16:
    case R_MICROMIPS_CALL_HI16: {
      const auto got = ctx.section_got_address(s + addend);
      if (!got) {
        mark_mips_error(b, at, type, symbol_name, index, "Unable to allocate GOT entry");
        return RelocationResult::failure();
      }
      value = gp_offset(ctx, static_cast<std::int64_t>(got->offset));
      if (value == -1) return fail_gp("Failed to perform GP-based relocation");
      new_value = (old & ~std::int64_t{0xffff}) | (((value + 0x8000) >> 16) & 0xffff);
      write = true;
      break;
    }
    case R_MIPS_HI16:
    case R_MIPS16_HI16:
    case R_MICROMIPS_HI16:
      if (ctx.gp_value() == -1) {
        mark_mips_error(b, at, type, symbol_name, index, "Failed to perform GP-based relocation");
        return RelocationResult::failure();
      }
      ctx.hi16.push_back({type, symbol, at, old, static_cast<std::int32_t>(addend), gp_disp});
      break;  // 4 bytes, deferred
    case R_MIPS_LO16:
    case R_MIPS16_LO16:
    case R_MICROMIPS_LO16:
    case R_MICROMIPS_HI0_LO16:
      if (ctx.extract_addend_mips()) addend = static_cast<std::int16_t>(old & 0xffff);
      process_hi16(ctx, type, symbol, static_cast<std::int32_t>(addend));
      process_got16(ctx, type, symbol, static_cast<std::int32_t>(addend));
      if (gp_disp) {
        value = ctx.gp_value();
        if (value == -1) return fail_gp("Failed to perform GP-based relocation");
        if (type == R_MIPS16_LO16) {
          value -= offset & ~std::int64_t{3};
        } else {
          value -= offset - 4;
        }
      } else {
        value = static_cast<std::int32_t>(s);
      }
      value += addend;
      new_value = (old & ~std::int64_t{0xffff}) | (value & 0xffff);
      write = true;
      break;
    case R_MIPS_REL32: {
      std::int64_t sv = s;
      if (index == 0) sv = ctx.image_base_adjustment();
      value = sv;
      if (ctx.extract_addend_mips()) addend = save && b.elf().is_64bit() ? ctx.read_signed(at, 8) : ctx.read_signed(at, 4);
      new_value = value + addend;
      if (save) {
        ctx.saved_addend = new_value;
      } else {
        write_int(ctx, at, static_cast<std::int32_t>(new_value));
        status = RelocStatus::Applied;
        if (index != 0 && addend != 0 && !section) {
          warn_external_offset(b, at, symbol_address, symbol_name, addend);
          apply_component_offset_pointer(b, at, addend);
        }
      }
      break;
    }
    case R_MIPS_32:
      value = s;
      if (ctx.extract_addend_mips()) addend = ctx.read_signed(at, 4);
      new_value = value + addend;
      if (save) {
        ctx.saved_addend = new_value;
      } else {
        write_int(ctx, at, static_cast<std::int32_t>(new_value));
        status = RelocStatus::Applied;
      }
      break;
    case R_MIPS_26:
    case R_MIPS16_26:
    case R_MICROMIPS_26_S1: {
      const int shift = type == R_MICROMIPS_26_S1 ? 1 : 2;
      if (ctx.extract_addend_mips()) addend = (old & kLow26) << shift;
      if (!local && !section) addend = sign_extend(static_cast<std::int32_t>(addend), 26 + shift);
      value = (addend + s) >> shift;
      new_value = (old & ~kLow26) | (value & kLow26);
      write = true;
      break;
    }
    case R_MIPS_PC21_S2:
      if (ctx.extract_addend_mips()) addend = (old & kLow21) << 2;
      if (!local && !section) addend = sign_extend(static_cast<std::int32_t>(addend), 21 + 2);
      value = (addend + s - offset) >> 2;
      new_value = (old & ~kLow21) | (value & kLow21);
      write = true;
      break;
    case R_MIPS_PC26_S2:
      if (ctx.extract_addend_mips()) addend = (old & kLow26) << 2;
      if (!local && !section) addend = sign_extend(static_cast<std::int32_t>(addend), 26 + 2);
      value = (addend + s - offset) >> 2;
      new_value = (old & ~kLow26) | (value & kLow26);
      write = true;
      break;
    case R_MIPS_PC16:
      if (ctx.extract_addend_mips()) addend = (old & 0xffff) << 2;
      value = s - offset + sign_extend(static_cast<std::int32_t>(addend), 18);
      new_value = (old & ~std::int64_t{0xffff}) | ((value >> 2) & 0xffff);
      write = true;
      break;
    case R_MIPS_64:
      if (ctx.extract_addend_mips()) addend = ctx.read_signed(at, 8);
      new_value = s + addend;
      if (save) {
        ctx.saved_addend = new_value;
      } else {
        ctx.write(at, static_cast<std::uint64_t>(new_value), 8);
        length = 8;
        status = RelocStatus::Applied;
        bool section_based = section;
        std::optional<Addr> base = symbol_address;
        std::string base_name = symbol_name;
        if (index == 0 && ctx.last_symbol_address) {
          base = ctx.last_symbol_address;
          base_name = ctx.last_symbol->name.value_or("");
          section_based = ctx.last_symbol->is_section();
        }
        if (base && !section_based) {
          if (index == 0) addend -= static_cast<std::int64_t>(base->offset);
          if (addend != 0) {
            warn_external_offset(b, at, base, base_name, addend);
            if (b.elf().is_64bit()) apply_component_offset_pointer(b, at, addend);
          }
        }
      }
      break;
    case R_MIPS_HIGHER:
    case R_MICROMIPS_HIGHER:
      if (ctx.extract_addend_mips()) addend = old;
      addend &= 0xffff;
      value = s + 0x080008000LL + addend;
      value = (value >> 32) & 0xffff;
      new_value = (old & ~std::int64_t{0xffff}) | value;
      write = true;
      break;
    case R_MIPS_HIGHEST:
    case R_MICROMIPS_HIGHEST:
      if (ctx.extract_addend_mips()) addend = old;
      addend &= 0xffff;
      value = s + 0x080008000LL + addend;
      value = (value >> 48) & 0xffff;
      new_value = (old & ~std::int64_t{0xffff}) | value;
      write = true;
      break;
    case R_MICROMIPS_PC7_S1:
      if (ctx.extract_addend_mips()) addend = (old & 0x7f0000) >> 15;
      value = (((s + addend) - offset) >> 1) & 0x7f;
      new_value = (old & ~std::int64_t{0x7f0000}) | (value << 16);
      write = true;
      break;
    case R_MICROMIPS_PC10_S1:
      if (ctx.extract_addend_mips()) addend = (old & 0x3ff0000) >> 15;
      value = (((s + addend) - offset) >> 1) & 0x3ff;
      new_value = (old & ~std::int64_t{0x3ff0000}) | (value << 16);
      write = true;
      break;
    case R_MICROMIPS_PC16_S1:
      if (ctx.extract_addend_mips()) addend = (old & 0xffff) << 1;
      value = (((s + addend) - offset) >> 1) & 0xffff;
      new_value = (old & ~std::int64_t{0xffff}) | value;
      write = true;
      break;
    case R_MIPS_GPREL16:
    case R_MIPS_GPREL32:
    case R_MIPS16_GPREL:
    case R_MICROMIPS_GPREL16:
    case R_MICROMIPS_GPREL7_S2:
    case R_MIPS_LITERAL:
    case R_MICROMIPS_LITERAL: {
      if (ctx.extract_addend_mips()) {
        if (type == R_MIPS_GPREL32) {
          addend = old;
        } else {
          addend = old & 0xffff;
          if (type == R_MICROMIPS_GPREL7_S2) addend <<= 2;
          addend = sign_extend(static_cast<std::int32_t>(addend), 16);
        }
      }
      std::int64_t gp0 = 0;
      if (local && (type == R_MIPS_GPREL16 || type == R_MIPS_GPREL32)) {
        gp0 = ctx.gp0_value();
        if (gp0 == -1) return fail_gp("Failed to perform GP0-based relocation (requires .reginfo data)");
        if (gp0 == 0) gp0 = ctx.image_base_adjustment();
      }
      const std::int64_t gp = ctx.gp_value();
      if (gp == -1) return fail_gp("Failed to perform GP-based relocation");
      value = s + addend - gp + gp0;
      const std::int64_t mask = type == R_MIPS_GPREL32 ? 0xffffffffLL : 0xffff;
      new_value = (old & ~mask) | (value & mask);
      write = true;
      break;
    }
    case R_MIPS_SUB:
    case R_MICROMIPS_SUB:
      if (ctx.extract_addend_mips()) addend = old;
      new_value = s - addend;
      if (save) {
        ctx.saved_addend = new_value;
      } else {
        ctx.write(at, static_cast<std::uint64_t>(new_value), 8);
        length = 8;
        status = RelocStatus::Applied;
      }
      break;
    case R_MIPS_COPY:
      mark_mips_warning(b, at, type, symbol_name, index, "Runtime copy not supported (" + std::to_string(symbol->st_size) + "-bytes)");
      if (save) ctx.saved_has_error = true;
      return RelocationResult::unsupported();
    case R_MIPS_JUMP_SLOT:
      if (save) {
        ctx.saved_addend = s;
      } else if (b.elf().is_64bit()) {
        ctx.write(at, static_cast<std::uint64_t>(s), 8);
        length = 8;
      } else {
        write_int(ctx, at, static_cast<std::int32_t>(s));
      }
      status = RelocStatus::Applied;
      break;
    case R_MIPS_JALR:
    case R_MICROMIPS_JALR: {
      bool success = false;
      if (symbol_address) {
        if (const auto block = b.block_at(*symbol_address)) {
          if (block->name != "EXTERNAL") return RelocationResult::skipped();
          success = b.create_external_function_linkage(symbol_name, *symbol_address, std::nullopt);
          if (success) {
            if (type == R_MICROMIPS_JALR) {
              const std::int32_t bits = static_cast<std::int32_t>(0xf4000000U | (static_cast<std::uint32_t>(s >> 1) & 0x3ffffff));
              ctx.write(at, static_cast<std::uint16_t>(static_cast<std::uint32_t>(bits) >> 16), 2);
              ctx.write(at.add(2), static_cast<std::uint16_t>(bits), 2);
            } else {
              write_int(ctx, at, static_cast<std::int32_t>(0x0c000000U | (static_cast<std::uint32_t>(s >> 2) & 0x3ffffff)));
            }
            status = RelocStatus::Applied;
          }
        }
      }
      if (!success) {
        mark_mips_error(b, at, type, symbol_name, index, "Failed to establish external linkage");
        return RelocationResult::failure();
      }
      break;
    }
    default:
      mark_mips_unhandled(b, at, type, index, symbol_name);
      if (save) ctx.saved_has_error = true;
      return RelocationResult::unsupported();
  }
  if (write) {
    if (save) {
      ctx.saved_addend = value;
    } else {
      write_int(ctx, at, shuffle(static_cast<std::int32_t>(new_value), type, ctx));
      status = RelocStatus::Applied;
    }
  }
  ctx.use_saved = save;
  return {status, length};
}

RelocationResult MipsContext::relocate(const Relocation& r, const Symbol&, const Addr& at) {
  last_symbol_address.reset();
  last_symbol = nullptr;
  const auto& handler = static_cast<const MipsHandler&>(*handler_);
  // doRelocate: one type with its symbol.
  const auto one = [&](int type, int index) -> RelocationResult {
    if (type == 0) return RelocationResult::skipped();
    const Symbol* s = symbol(index);
    const auto address = symbol_address(s);
    const std::int64_t value = symbol_value(s);
    const std::string name = s != nullptr ? s->name.value_or("") : std::string();
    if (!handler.type_name(type)) {
      handler.mark_mips_undefined(b_, at, type, name, index);
      return RelocationResult::unsupported();
    }
    return handler.relocate_mips(*this, r, type, at, s, address, value, name);
  };
  int type = r.type();
  int index = r.symbol_index();
  if (elf().is_64bit()) {
    RelocationResult last = RelocationResult::failure();
    for (int n = 0; n < 3; ++n) {
      if (n == 1) {
        index = r.mips_special_symbol;
      } else if (n == 2) {
        index = 0;
      }
      const int this_type = type & 0xff;
      type >>= 8;
      const int next = n < 2 ? (type & 0xff) : 0;
      save_for_next = next == R_MIPS_NONE ? next_has_same_offset(r) : true;
      const RelocationResult result = one(this_type, index);
      if (result.status == RelocStatus::Failure || result.status == RelocStatus::Unsupported) return result;
      last = result;
      if (next == R_MIPS_NONE) break;
    }
    return last;
  }
  save_for_next = next_has_same_offset(r);
  return one(type, index);
}

void MipsContext::end_table() {
  const auto& handler = static_cast<const MipsHandler&>(*handler_);
  // markUnprocessed: what never met its LO16.
  for (const Deferred& d : hi16) handler.mark_mips_error(b_, d.at, d.type, d.symbol->name.value_or(""), d.symbol->index, "Relocation missing required LO16 Relocation");
  hi16.clear();
  for (const Deferred& d : got16) handler.mark_mips_error(b_, d.at, d.type, d.symbol->name.value_or(""), d.symbol->index, "Relocation missing required LO16 Relocation");
  got16.clear();
  create_got();
  reset_got();
  use_saved = false;
  saved_has_error = false;
  last_symbol_address.reset();
  last_symbol = nullptr;
  RelocationContext::end_table();
}

}  // namespace

std::unique_ptr<RelocationHandler> make_mips_handler(const compat::Profile& profile) { return std::make_unique<MipsHandler>(profile); }

}  // namespace geryon::loaders::elf
