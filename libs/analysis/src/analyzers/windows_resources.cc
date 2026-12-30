// WindowsResourceReferenceAnalyzer and the WindowsResourceReference script it runs: at the calls of
// the Windows API routines that load a resource by its id, the id is followed back through the
// decompiler's syntax tree to constants, and the resource the PE loader labeled for each constant
// is referenced from where the constant was found, with a bookmark.

#include "windows_resources.hh"

#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <utility>
#include <vector>

#include "analyzers.hh"
#include "geryon/analysis/blocks.hh"
#include "geryon/base/java_char.hh"
#include "geryon/base/strings.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace winres {

namespace {

/// Whether `s` holds one of Java's line terminators.
bool has_line_terminator(std::string_view s) {
  for (std::size_t i = 0; i < s.size(); ++i) {
    const auto b = static_cast<unsigned char>(s[i]);
    if (b == '\n' || b == '\r') return true;
    const auto next = [&](std::size_t k) { return i + k < s.size() ? static_cast<unsigned char>(s[i + k]) : 0U; };
    if (b == 0xc2 && next(1) == 0x85) return true;                                     // U+0085
    if (b == 0xe2 && next(1) == 0x80 && (next(2) == 0xa8 || next(2) == 0xa9)) return true;  // U+2028, U+2029
  }
  return false;
}

/// String.replaceAll of a regex that's only literal characters, with "": every copy taken out, left
/// to right, in one pass.
std::string remove_all(std::string_view s, std::string_view literal) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size();) {
    if (!literal.empty() && s.substr(i, literal.size()) == literal) {
      i += literal.size();
    } else {
      out += s[i++];
    }
  }
  return out;
}

/// Java regex's [0-9]: ASCII only.
bool ascii_digit(char c) { return c >= '0' && c <= '9'; }

}  // namespace

bool name_matches(std::string_view pattern, std::string_view name) {
  // The patterns' own characters are ASCII and none a terminator, so only a wildcard could take one.
  return !has_line_terminator(name) && glob_match(pattern, name);
}

std::optional<std::int32_t> table_number(std::string_view name, std::string_view table) {
  const std::string rest = remove_all(name, std::string(table) + "_");
  // Matcher.find of "_+[0-9]+": the first run of underscores that digits follow, with its digits.
  std::string hex;
  for (std::size_t i = 0; i < rest.size(); ++i) {
    if (rest[i] != '_') continue;
    std::size_t digits = i;
    while (digits < rest.size() && rest[digits] == '_') ++digits;
    if (digits == rest.size() || !ascii_digit(rest[digits])) {
      i = digits - 1;
      continue;
    }
    std::size_t end = digits;
    while (end < rest.size() && ascii_digit(rest[end])) ++end;
    // The match is itself used as a regex, which digits and underscores are as they are.
    hex = remove_all(rest, std::string_view(rest).substr(i, end - i));
    break;
  }
  const auto value = java_char::parse_integer(java_char::utf16(hex), 16, false);
  if (!value) return std::nullopt;
  return static_cast<std::int32_t>(*value);
}

std::optional<std::int64_t> table_entry(std::int64_t id, std::int32_t table) {
  const std::int64_t before = (static_cast<std::int64_t>(table) - 1) * 0x10;
  const auto entry = static_cast<std::int64_t>(static_cast<std::uint64_t>(id) - static_cast<std::uint64_t>(before));
  if (entry > 0x10 || entry < 0) return std::nullopt;
  return entry;
}

std::string java_hex(std::int64_t value) {
  static constexpr std::string_view kDigits = "0123456789abcdef";
  auto v = static_cast<std::uint64_t>(value);
  std::string out;
  do {
    out.insert(out.begin(), kDigits[v & 0xf]);
    v >>= 4;
  } while (v != 0);
  return out;
}

}  // namespace winres

namespace {

using program::Address;
using program::AddressSet;

constexpr std::string_view kName = "WindowsResourceReference";
constexpr std::string_view kBookmarks = "Create Analysis Bookmarks";
constexpr std::string_view kCheckedMap = "WindowsResourceChecked";

// PcodeOp's opcodes.
constexpr int kCopy = 1, kCall = 7, kIntZext = 17, kIntAdd = 19, kIntAnd = 27, kMultiequal = 60, kIndirect = 61, kCast = 64;

/// How a routine's ids find their resources: addResourceReferences, by a symbol of the id's own,
/// or addResourceTableReferences, as an item of a table of 16.
enum class Kind : std::uint8_t { Resource, Table };

struct Routine {
  std::string_view name;
  int param;  ///< the id's input of the CALL, the first argument being 1
  Kind kind;
  std::string_view resource;  ///< what the resources' symbols start with; "Rsrc_*" is any type
};

/// run()'s routines, in its order. LoadMenuA's menus are looked for as a table and LoadMenuW's as
/// a resource, as Java has them.
constexpr std::array<Routine, 27> kRoutines = {{
    {"AfxMessageBox", 1, Kind::Table, "Rsrc_StringTable"},
    {"CreateDialogParamA", 2, Kind::Resource, "Rsrc_Dialog"},
    {"CreateDialogParamW", 2, Kind::Resource, "Rsrc_Dialog"},
    {"DialogBoxParamA", 2, Kind::Resource, "Rsrc_Dialog"},
    {"DialogBoxParamW", 2, Kind::Resource, "Rsrc_Dialog"},
    {"FindResourceA", 2, Kind::Resource, "Rsrc_*"},
    {"FindResourceW", 2, Kind::Resource, "Rsrc_*"},
    {"FindResourceHandle", 2, Kind::Resource, "Rsrc_*"},
    {"LoadAcceleratorsA", 2, Kind::Resource, "Rsrc_Accelerator"},
    {"LoadAcceleratorsW", 2, Kind::Resource, "Rsrc_Accelerator"},
    {"LoadBitmapA", 2, Kind::Resource, "Rsrc_Bitmap"},
    {"LoadBitmapW", 2, Kind::Resource, "Rsrc_Bitmap"},
    {"LoadCursorA", 2, Kind::Resource, "Rsrc_*"},
    {"LoadCursorW", 2, Kind::Resource, "Rsrc_*"},
    {"LoadIconA", 2, Kind::Resource, "Rsrc_GroupIcon"},
    {"LoadIconW", 2, Kind::Resource, "Rsrc_GroupIcon"},
    {"LoadImageA", 2, Kind::Resource, "Rsrc_*"},
    {"LoadImageW", 2, Kind::Resource, "Rsrc_*"},
    {"RegLoadMUIStringW", 6, Kind::Resource, "Rsrc_MUI"},
    {"LoadMenuA", 2, Kind::Table, "Rsrc_Menu"},
    {"LoadMenuW", 2, Kind::Resource, "Rsrc_Menu"},
    {"LoadRegTypeLib", 2, Kind::Resource, "Rsrc_*"},
    {"LoadStringA", 2, Kind::Table, "Rsrc_StringTable"},
    {"LoadStringW", 2, Kind::Table, "Rsrc_StringTable"},
    {"LoadTypeLib", 2, Kind::Resource, "Rsrc_*"},
    {"LoadTypeLibEx", 2, Kind::Resource, "Rsrc_*"},
    {"PlaySoundW", 1, Kind::Resource, "Rsrc_WAVE"},
}};

/// An INT_AND or INT_ADD with a constant that a value passed through on its way to the call, as
/// applyDefUseList reads it.
struct DefUse {
  int code = 0;
  bool constant0 = false, constant1 = false;
  std::uint64_t offset0 = 0, offset1 = 0;
};
/// The script's ArrayList<PcodeOp>: one list object, wherever Java shares it.
using DefUseList = std::shared_ptr<std::vector<DefUse>>;

/// applyDefUseList: the masks applied, first to last. None where it throws InvalidInputException,
/// which is anything but an INT_AND with a constant: an INT_ADD followed on the way always drops
/// the constant.
std::optional<std::int64_t> apply(std::int64_t value, const std::vector<DefUse>& list) {
  for (const DefUse& op : list) {
    if (op.code != kIntAnd || (!op.constant0 && !op.constant1)) return std::nullopt;
    value &= static_cast<std::int64_t>(op.constant0 ? op.offset0 : op.offset1);
  }
  return value;
}

/// The HashMap<Address, Long> of constants found, by where each was found: Java's order for its
/// keys, and the last id put for each.
class ConstUse {
 public:
  void put(Address at, std::int64_t id) {
    if (ids_.insert_or_assign(at, id).second) added_.push_back(at);
  }
  [[nodiscard]] std::vector<Address> keys() const { return program::java_hash_order(added_); }
  [[nodiscard]] std::int64_t id(Address at) const { return ids_.at(at); }

 private:
  std::vector<Address> added_;
  std::map<Address, std::int64_t> ids_;
};

bool is_constant(const decomp::HighTree& tree, int varnode) {
  const program::AddressSpace* space = tree.varnodes[static_cast<std::size_t>(varnode)].space;
  return space != nullptr && space->type == program::SpaceType::Constant;
}

/// HighFunction.getPcodeOps(address): the ops at an address, by their sequence numbers' times.
/// The submap Java takes runs from time 0 up to, not including, Integer.MAX_VALUE.
std::vector<int> ops_at(const decomp::HighTree& tree, Address at) {
  std::vector<int> out;
  for (std::size_t i = 0; i < tree.ops.size(); ++i) {
    const auto time = static_cast<std::int32_t>(tree.ops[i].uniq);
    if (tree.ops[i].address == at && time >= 0 && time < std::numeric_limits<std::int32_t>::max()) out.push_back(static_cast<int>(i));
  }
  std::ranges::sort(out, {}, [&](int i) { return static_cast<std::int32_t>(tree.ops[static_cast<std::size_t>(i)].uniq); });
  return out;
}

DefUse def_use(const decomp::HighTree& tree, const decomp::HighOp& op) {
  DefUse out{op.code};
  const auto input = [&](std::size_t slot, bool& constant, std::uint64_t& offset) {
    if (slot >= op.inputs.size() || op.inputs[slot] < 0) return;
    constant = is_constant(tree, op.inputs[slot]);
    offset = tree.varnodes[static_cast<std::size_t>(op.inputs[slot])].offset;
  };
  input(0, out.constant0, out.offset0);
  input(1, out.constant1, out.offset1);
  return out;
}

/// The WindowsResourceReference script, run once over what the analyzer is given. The analyzer
/// passes it "false" (no messages printed) and its bookmark option.
class Script {
 public:
  Script(Manager& manager, const AddressSet* restricted, bool bookmarks)
      : manager_(manager),
        model_(manager.model()),
        restricted_(restricted),
        bookmarks_(bookmarks),
        checked_(manager.address_map(std::string(kCheckedMap))),
        ids_(manager.program().profile()),
        memory_(model_.memory()),
        memory_ranges_(memory_.ranges()) {
    // setUpDecompiler: DecompilerUtils.getDecompileOptions with no tool is new DecompileOptions()
    // with grabFromProgram's prototype model and output language.
    setup_->options = decomp::analysis_decompile_options(true);
    setup_->syntax_tree = true;
    setup_->c_code = true;
    setup_->style = "decompile";
    setup_->timeout = std::chrono::seconds(30);  // getDefaultTimeout: SUGGESTED_DECOMPILE_TIMEOUT_SECS
  }

  /// run(): false where Java throws, ending the script there, which the analyzer catches: a
  /// NullPointerException, a NumberFormatException or the monitor's CancelledException.
  Result<bool> run() {
    for (const Routine& routine : kRoutines) {
      const ConstUse uses = associate(routine);
      auto done = routine.kind == Kind::Table ? add_table_references(uses, routine.resource) : add_references(uses, routine.resource);
      if (!done || !*done) return done;
    }
    return true;
  }

 private:
  /// A routine waiting to have the references to it looked at, with the id's input and what the
  /// id passed through on its way.
  struct Pending {
    Address address;
    int param = 0;
    DefUseList list;
  };
  /// A function to decompile: one of the program's, or an UndefinedFunction at an entry.
  struct Target {
    Address entry;
    bool undefined = false;
  };
  /// A Data the listing gives: defined, or an undefined byte.
  struct Data {
    Address address;
    bool defined = false;
  };
  struct Named {
    const program::Symbol* symbol = nullptr;
    std::string name;
  };
  using Seq = std::pair<Address, std::int32_t>;  ///< a SequenceNumber: the op's address and time

  /// associateResource: the ids the routine's calls are given, by where each was found. A call
  /// whose id is a parameter of its function puts that function on the list in its place.
  ConstUse associate(const Routine& routine) {
    ConstUse uses;
    const program::Symbol* symbol = lookup_routine(routine.name);
    if (symbol == nullptr) return uses;
    routines_.push_back({symbol->address, routine.param, std::make_shared<std::vector<DefUse>>()});
    std::set<Address> done;
    while (!routines_.empty()) {
      const Pending next = std::move(routines_.front());
      routines_.pop_front();
      if (!done.insert(next.address).second) continue;
      const auto& to = model_.references().to();
      const auto sources = to.find(next.address);
      if (sources == to.end()) continue;
      const bool external = next.address.space != nullptr && next.address.space->type == program::SpaceType::External;
      for (const program::ReferenceTable::Source& source : sources->second) {
        if (manager_.monitor().canceled()) break;
        const Address from = source.from;
        // An entry point's reference comes from no address: never in a set, and in no function.
        if (!from.valid()) continue;
        if (restricted_ != nullptr && !restricted_->contains(from)) continue;
        // The checked set is the run's, as Ghidra keeps it in the program.
        if (checked_.contains(from)) continue;
        checked_.add(from);
        std::optional<Target> function = function_for(from);
        // A pointer to an external routine (an import's address table entry): what refers to it.
        if (!function && external) {
          routines_.push_back({from, next.param, std::make_shared<std::vector<DefUse>>()});
          continue;
        }
        if (!function) continue;
        analyze_function(uses, *function, from, next.param, std::make_shared<std::vector<DefUse>>(*next.list));
      }
    }
    return uses;
  }

  /// lookupRoutine: the first symbol of that name a function is at, else the last of that name.
  /// getSymbols(name) reads the name index, so by stored name, in id order.
  [[nodiscard]] const program::Symbol* lookup_routine(std::string_view name) const {
    const program::Symbol* found = nullptr;
    for (const program::Symbol& s : model_.symbols().all()) {
      if (s.stored_name != name) continue;
      found = &s;
      if (s.address.valid() && model_.function_at(s.address) != nullptr) return found;
    }
    return found;
  }

  /// getFunctionContaining, else UndefinedFunction.findFunction.
  [[nodiscard]] std::optional<Target> function_for(Address at) const {
    if (const program::Function* f = model_.function_containing(at)) return Target{f->entry};
    if (const auto entry = undefined_function_entry(model_, at)) return Target{*entry, true};
    return std::nullopt;
  }

  /// analyzeFunction: the CALLs at the reference, their id input followed back to constants.
  void analyze_function(ConstUse& uses, const Target& function, Address at, int param, const DefUseList& list) {
    if (bad_.contains(function.entry)) return;
    if (!model_.is_instruction(at)) return;
    decompile(function);
    if (high_ == nullptr) {
      bad_.insert(function.entry);
      return;
    }
    const std::shared_ptr<const decomp::DecodedFunction> high = high_;
    const decomp::HighTree& tree = *high->tree;
    for (const int index : ops_at(tree, at)) {
      if (manager_.monitor().canceled()) break;
      const decomp::HighOp& op = tree.ops[static_cast<std::size_t>(index)];
      if (op.code != kCall) continue;
      // getInput's null, past the inputs: the rest of the ops go unlooked at.
      if (static_cast<std::size_t>(param) >= op.inputs.size() || op.inputs[static_cast<std::size_t>(param)] < 0) return;
      const int input = op.inputs[static_cast<std::size_t>(param)];
      if (is_constant(tree, input)) {
        if (const auto id = analysis::apply(static_cast<std::int64_t>(tree.varnodes[static_cast<std::size_t>(input)].offset), *list)) uses.put(at, *id);
      } else {
        std::set<Seq> done;
        follow(uses, list, function.entry, *high, input, done);
      }
    }
  }

  /// followToParam: back from the varnode through copies, extensions, joins, casts, indirect
  /// effects on the same storage and an AND or ADD with a constant. A constant copied is an id
  /// found where it's copied; a parameter puts the function on the list with that parameter's
  /// input. `list` is the caller's: what's found on the way goes on its front.
  void follow(ConstUse& uses, const DefUseList& list, Address entry, const decomp::DecodedFunction& high, int varnode, std::set<Seq>& done) {
    const decomp::HighTree& tree = *high.tree;
    const decomp::HighVarnode& v = tree.varnodes[static_cast<std::size_t>(varnode)];
    if (v.high >= 0) {
      const decomp::HighVariable& variable = tree.variables[static_cast<std::size_t>(v.high)];
      if (variable.kind == decomp::HighVariable::Kind::Param) {
        // HighParam.getSlot: its symbol's category index. The decompiler gives every parameter a
        // symbol; without one Java couldn't have read the function.
        const decomp::HighSymbol* symbol = high.locals.find(variable.symbol);
        if (symbol == nullptr) return;
        routines_.push_back({entry, symbol->index + 1, list});
        return;
      }
    }
    if (v.def < 0) return;
    const decomp::HighOp& def = tree.ops[static_cast<std::size_t>(v.def)];
    if (!done.insert(Seq{def.address, static_cast<std::int32_t>(def.uniq)}).second) return;
    const auto input = [&](std::size_t slot) { return slot < def.inputs.size() ? def.inputs[slot] : -1; };
    if (input(0) < 0) return;
    switch (def.code) {
      case kCopy:
        if (is_constant(tree, input(0))) {
          // The id's found where it's copied, not at the call.
          if (const auto id = analysis::apply(static_cast<std::int64_t>(tree.varnodes[static_cast<std::size_t>(input(0))].offset), *list)) uses.put(def.address, *id);
          return;
        }
        follow(uses, list, entry, high, input(0), done);
        return;
      case kIntZext:
        follow(uses, list, entry, high, input(0), done);
        return;
      case kMultiequal:
        for (const int in : def.inputs) {
          if (in < 0) continue;
          follow(uses, std::make_shared<std::vector<DefUse>>(*list), entry, high, in, done);
        }
        return;
      case kCast:
        // Java takes the varnode's address out of its set of sequence numbers here, which never
        // holds an address, so a cast is like any other op.
        follow(uses, list, entry, high, input(0), done);
        return;
      case kIndirect: {
        const decomp::HighVarnode& out = tree.varnodes[static_cast<std::size_t>(def.output)];
        const decomp::HighVarnode& in = tree.varnodes[static_cast<std::size_t>(input(0))];
        if (out.space == in.space && out.offset == in.offset) follow(uses, list, entry, high, input(0), done);
        return;
      }
      case kIntAnd:
      case kIntAdd:
        if (input(1) >= 0 && is_constant(tree, input(1))) {
          list->insert(list->begin(), def_use(tree, def));
          follow(uses, list, entry, high, input(0), done);
        }
        return;
      default:
        return;
    }
  }

  /// decompileFunction: the function last decompiled isn't again, by its entry, though what's kept
  /// is whatever the latest decompile gave, which a failure since has made none.
  void decompile(const Target& function) {
    if (last_ == function.entry) return;
    high_ = run_decompiler(function);
    if (high_ == nullptr) return;
    last_ = function.entry;
  }

  /// DecompInterface.decompileFunction's HighFunction, or none if it failed or timed out.
  std::shared_ptr<const decomp::DecodedFunction> run_decompiler(const Target& target) {
    if (pool_ == nullptr) {
      if (pool_failed_) return nullptr;
      auto pool = decomp::DecompilerPool::open(model_, analysis_pool_options(manager_));
      if (!pool) {
        pool_failed_ = true;
        manager_.log(kName, pool.error().message);
        return nullptr;
      }
      pool_ = std::move(*pool);
    }
    program::Function made_up;
    const program::Function* f = nullptr;
    if (target.undefined) {
      made_up = undefined_function(model_, target.entry);
      f = &made_up;
    } else {
      f = model_.function_at(target.entry);
      if (f == nullptr) return nullptr;
    }
    std::mutex mutex;
    std::optional<Result<decomp::Decompiled>> result;
    pool_->submit(*f, decomp::DecompilerPool::Priority::Batch,
                  [&](const program::Function&, Result<decomp::Decompiled> done) {
                    const std::lock_guard<std::mutex> lock(mutex);
                    result = std::move(done);
                  },
                  setup_);
    pool_->wait();
    const std::lock_guard<std::mutex> lock(mutex);
    if (!result || !*result || (*result)->status != decomp::Decompiled::Status::Ok) return nullptr;
    auto decoded = decomp::decode_function(ids_, manager_.program().addresses(), (*result)->output);
    if (!decoded) {
      manager_.log(kName, decoded.error().message);
      return nullptr;
    }
    if (!decoded->tree) return nullptr;
    return std::make_shared<const decomp::DecodedFunction>(std::move(*decoded));
  }

  /// addResourceReferences: each id's resource by a symbol "<resource>_<id in hex>...".
  Result<bool> add_references(const ConstUse& uses, std::string_view resource) {
    for (const Address& at : uses.keys()) {
      if (manager_.monitor().canceled()) return false;
      std::optional<Address> found;
      if (!find_resource(std::string(resource) + "_" + winres::java_hex(uses.id(at)), 0, found)) return false;
      if (!found) continue;
      // The symbol there, and a regex over its name, only name what's printed, which the analyzer
      // turns off. Where the constant was found may be no instruction: a NullPointerException.
      if (!model_.is_instruction(at)) return false;
      if (auto r = mark(at, *found, "Added Resource Reference"); !r) return std::unexpected(r.error());
    }
    return true;
  }

  /// addResourceTableReferences: each id as an item of the tables "<table>...".
  Result<bool> add_table_references(const ConstUse& uses, std::string_view table) {
    for (const Address& at : uses.keys()) {
      if (manager_.monitor().canceled()) return false;
      std::optional<Address> found;
      if (!find_resource(table, uses.id(at), found)) return false;
      if (!found) continue;
      if (!model_.is_instruction(at)) return false;
      if (auto r = mark(at, *found, "Added Resource Table Reference"); !r) return std::unexpected(r.error());
    }
    return true;
  }

  /// Instruction.addMnemonicReference(DATA, ANALYSIS), and the bookmark if they're wanted.
  Result<void> mark(Address at, Address resource, std::string_view comment) {
    return manager_.step("Add Resource Reference", [&]() -> Result<void> {
      edit::Editor& editor = manager_.editor();
      if (auto r = editor.add_memory_reference(at, resource, editor.ref_type("DATA"), model_.symbols().analysis_source, -1); !r) return r;
      if (!bookmarks_) return {};
      return editor.set_bookmark(at, "Analysis", kName, comment);
    });
  }

  /// findResource: the first symbol "<table>..." (by id) with data at it that, for an id, has the
  /// id's item that far on; `found` is where. With id 0 that's the symbol's own data, the table
  /// arithmetic left out. False where Java throws.
  bool find_resource(std::string_view table, std::int64_t id, std::optional<Address>& found) {
    found.reset();
    const std::string pattern = std::string(table) + "*";
    for (const Named& s : resource_symbols()) {
      if (manager_.monitor().canceled()) return false;
      if (!winres::name_matches(pattern, s.name)) continue;
      std::int64_t entry = id;
      if (id != 0) {
        const auto number = winres::table_number(s.name, table);
        if (!number) return false;
        const auto item = winres::table_entry(id, *number);
        if (!item) continue;
        entry = *item;
      }
      std::optional<Data> data = data_at(s.symbol->address);
      while (entry > 0) {
        if (!data) return false;  // data.getAddress() of none
        data = data_after(data->address);
        if (!data || !data->defined) break;
        --entry;
      }
      if (!data) continue;
      if (entry == 0) {
        found = data->address;
        return true;
      }
    }
    return true;
  }

  /// getSymbolIterator(pattern, true)'s symbols, by id, default thunks left out: only those whose
  /// names start "Rsrc_", as every pattern the script makes does.
  const std::vector<Named>& resource_symbols() {
    if (!resources_) {
      resources_.emplace();
      const program::SymbolTable& symbols = model_.symbols();
      for (const program::Symbol& s : symbols.all()) {
        if (s.type == symbols.function_type && s.source == symbols.default_source && symbols.thunked(s.id)) continue;
        std::string name = symbols.name(s);
        if (name.starts_with("Rsrc_")) resources_->push_back({&s, std::move(name)});
      }
    }
    return *resources_;
  }

  /// Listing.getDataAt: defined data starting at `a`, or an undefined byte where nothing's defined;
  /// none at or in an instruction, inside data, or outside memory. (An external address, which
  /// Java would give its external data, never has a resource's name.)
  [[nodiscard]] std::optional<Data> data_at(Address a) const {
    if (!a.valid() || !memory_.contains(a)) return std::nullopt;
    if (const auto unit = model_.defined_unit(a)) {
      if (unit->instruction || unit->first != a) return std::nullopt;
      return Data{a, true};
    }
    return Data{a, false};
  }

  /// Listing.getDataAfter: the first code unit starting after `a` that isn't an instruction.
  [[nodiscard]] std::optional<Data> data_after(Address a) const {
    for (std::optional<Address> at = memory_after(a); at; at = memory_after(*at)) {
      const auto unit = model_.defined_unit(*at);
      if (!unit) return Data{*at, false};
      if (!unit->instruction && unit->first == *at) return Data{*at, true};
      at = unit->last;
    }
    return std::nullopt;
  }

  /// The next address of memory after `a`.
  [[nodiscard]] std::optional<Address> memory_after(Address a) const {
    if (a.offset < a.space->max_offset()) {
      const Address next{a.space, a.offset + 1};
      if (memory_.contains(next)) return next;
    }
    const auto later = std::ranges::upper_bound(memory_ranges_, a, {}, &AddressSet::Range::first);
    if (later == memory_ranges_.end()) return std::nullopt;
    return later->first;
  }

  Manager& manager_;
  listing::ListingModel& model_;
  const AddressSet* restricted_;  ///< none: everything
  bool bookmarks_;
  AddressSet& checked_;  ///< the "WindowsResourceChecked" AddressSetPropertyMap
  const decomp::Ids ids_;
  const AddressSet memory_;
  const std::vector<AddressSet::Range> memory_ranges_;
  std::deque<Pending> routines_;  ///< routines, paramIndexes and defUseLists
  std::set<Address> bad_;         ///< badDecompFunctions
  std::optional<Address> last_;   ///< lastDecompiledFuncAddr
  std::shared_ptr<const decomp::DecodedFunction> high_;  ///< hfunction
  std::unique_ptr<decomp::DecompilerPool> pool_;
  bool pool_failed_ = false;
  std::shared_ptr<decomp::DecompileSetup> setup_ = std::make_shared<decomp::DecompileSetup>();
  std::optional<std::vector<Named>> resources_;
};

/// WindowsResourceReferenceAnalyzer.
class WindowsResourceReference final : public Analyzer {
 public:
  WindowsResourceReference()
      : Analyzer(std::string(kName), "Given certain Key windows API calls, tries to create references at the use of windows Resources.", AnalyzerType::Instruction) {
    set_priority(priority::kDataTypePropagation);
    set_default_enabled(true);
    set_one_time();
    add_option({std::string(kBookmarks), true,
                "Select this check box if you want this analyzer to create analysis bookmarks when items of interest are created/identified by the analyzer.",
                {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override {
    return program.option("Program Information", "Executable Format") == "Portable Executable (PE)";
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    // All of memory (or nothing) is everything again: what was checked before counts for nothing.
    const AddressSet* restricted = &set;
    if (set.empty() || set == manager.model().memory()) {
      restricted = nullptr;
      manager.address_map(std::string(kCheckedMap)).clear();
    }
    if (manager.decompiler().binary.empty()) return false;
    Script script(manager, restricted, option_bool(kBookmarks));
    return script.run();
  }
};

}  // namespace

void add_windows_resource_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<WindowsResourceReference>()); }

}  // namespace geryon::analysis
