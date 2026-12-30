// The Go analyzers of Ghidra 12.2: GolangSymbolAnalyzer ("Golang Symbols") recovers a Go
// binary's types from its RTTI and the API snapshot, marks up its type, module and function
// records, names and types its functions, and schedules the RTTI propagation, closure, duff and
// gcWriteBarrier fixups; GolangStringAnalyzer ("Golang Strings") finds Go's string structures, and
// the strings they point to, from functions' references and in the data segments. Both share the
// program's GoRttiMapper for the analysis run (getSharedGoBinary). The Go RTTI reading, types and
// markup are in libs/analysis/src/golang.

#include <algorithm>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "analyzers.hh"
#include "../golang/golang.hh"
#include "geryon/analysis/blocks.hh"
#include "geryon/analysis/decision_tree.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/types.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

namespace go = golang;
using program::Address;
using program::AddressSet;
using K = edit::DataType::Kind;

constexpr int kGolangPriority = priority::kFormat + 2;          // FORMAT_ANALYSIS.after().after()
constexpr int kPropRttiPriority = priority::kReference + 1;     // REFERENCE_ANALYSIS.after()
constexpr int kFixClosuresPriority = kPropRttiPriority + 1;
constexpr int kStringsPriority = kFixClosuresPriority + 1;
constexpr int kFixGcWriteBarrierPriority = kStringsPriority + 1;
constexpr std::string_view kAnalyzedOption = "Golang Analyzed";
constexpr std::string_view kSymbolsAnalyzer = "Golang Symbols";

int option_type(const program::Program& p, std::string_view name) {
  const auto id = compat::Profile::lookup(p.profile().option_types, name);
  if (!id) throw go::EditFailure(Error{Errc::Unsupported, "the profile has no option type " + std::string(name)});
  return *id;
}

/// Java's (code point) view of a UTF-8 string, for the string checks.
std::u32string code_points(const std::string& s) {
  std::u32string out;
  for (std::size_t i = 0; i < s.size();) {
    const auto c = static_cast<unsigned char>(s[i]);
    char32_t cp = c;
    std::size_t n = 1;
    if (c >= 0xf0 && i + 3 < s.size()) {
      cp = ((c & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3fu) << 12) | ((static_cast<unsigned char>(s[i + 2]) & 0x3fu) << 6) |
           (static_cast<unsigned char>(s[i + 3]) & 0x3fu);
      n = 4;
    } else if (c >= 0xe0 && i + 2 < s.size()) {
      cp = ((c & 0x0fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3fu) << 6) | (static_cast<unsigned char>(s[i + 2]) & 0x3fu);
      n = 3;
    } else if (c >= 0xc0 && i + 1 < s.size()) {
      cp = ((c & 0x1fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3fu);
      n = 2;
    }
    out.push_back(cp);
    i += n;
  }
  return out;
}

/// DWARFUtil.convertRegisterListToVarnodeStorage.
std::vector<program::Varnode> register_varnodes(const std::vector<const program::Register*>& regs, int size) {
  std::vector<program::Varnode> out;
  int remaining = size;
  for (const program::Register* r : regs) {
    const int reg_size = r->min_bytes();
    const int used = std::min(remaining, reg_size);
    Address a{r->space, r->offset};
    if (r->big_endian && used < reg_size) a.offset += static_cast<std::uint64_t>(reg_size - used);
    out.push_back({a, used});
    remaining -= used;
  }
  return out;
}

// GolangSymbolAnalyzer's background commands.

/// What the analyzer's commands write as while they run: the analyzer's own row, which is debug
/// information's.
class SymbolsRow {
 public:
  explicit SymbolsRow(Manager& m) : m_(m), was_(m.use_row(edit::OverwriteWriter::DebugInfo, std::string(kSymbolsAnalyzer))) {}
  ~SymbolsRow() { m_.restore_row(std::move(was_)); }
  SymbolsRow(const SymbolsRow&) = delete;
  SymbolsRow& operator=(const SymbolsRow&) = delete;

 private:
  Manager& m_;
  std::pair<const edit::OverwriteRow*, std::string> was_;
};

/// FixupDuffAlternateEntryPointsBackgroundCommand.
class FixupDuffCommand final : public Command {
 public:
  FixupDuffCommand(std::shared_ptr<go::Mapper> g, Address duff) : g_(std::move(g)), duff_(duff) {}
  [[nodiscard]] std::string_view name() const override { return "Golang duffzero/duffcopy fixups (deferred)"; }
  [[nodiscard]] Result<void> apply(Manager& m) override;

 private:
  std::shared_ptr<go::Mapper> g_;
  Address duff_;
};

Result<void> FixupDuffCommand::apply(Manager& m) {
  const SymbolsRow row(m);
  const program::Function* duff = m.model().function_at(duff_);
  if (duff == nullptr) return {};
  edit::Editor& ed = m.editor();
  // getDuffBody: the MultEntSubModel block at the entry.
  AddressSet body;
  AddressSet entry;
  entry.add(duff_, duff_);
  if (const std::vector<Subroutine> subs = subroutines_containing(m.model(), entry); !subs.empty()) {
    body = subs.front().body;  // getCodeBlockAt
  } else {
    for (const auto& [first, last] : duff->body) body.add(first, last);
  }
  const std::optional<std::string> plate = m.model().comment_at(duff_, static_cast<int>(edit::CommentKind::Plate));
  auto edit = ed.function_edit(duff->id);
  if (!edit) return std::unexpected(edit.error());
  const std::string duff_name = m.model().symbols().name(*duff->symbol);
  std::vector<Address> entries;
  for (const program::Function& f : m.model().functions().all()) {
    if (!f.external && body.contains(f.entry) && f.symbol != nullptr && f.symbol->source == ed.default_source()) entries.push_back(f.entry);
  }
  for (const Address a : entries) {
    auto r = m.step(std::string(name()), [&]() -> Result<void> {
      const auto id = ed.function_at(a);
      if (!id || !*id) return {};
      if (auto rn = ed.rename_and_move_symbol(**id, duff_name + "_" + program::ghidra_address_string(a, {}, false), duff->symbol->parent, ed.imported_source()); !rn) return rn;
      edit::FunctionEdit copy = *edit;
      copy.name = duff_name + "_" + program::ghidra_address_string(a, {}, false);
      copy.parent = duff->symbol->parent;
      if (auto ap = ed.apply_function_edit(**id, copy); !ap) return ap;
      if (plate && plate->find_first_not_of(" \t\r\n") != std::string::npos) return ed.set_comment(a, edit::CommentKind::Plate, *plate);
      return {};
    });
    if (!r) m.log(name(), "Error updating duff functions: " + r.error().message);
  }
  return {};
}

/// FixGcWriteBarrierFlagBackgroundCommand.
class FixGcWriteBarrierFlagCommand final : public Command {
 public:
  FixGcWriteBarrierFlagCommand(std::shared_ptr<go::Mapper> g, std::shared_ptr<go::MarkupSession> s) : g_(std::move(g)), s_(std::move(s)) {}
  [[nodiscard]] std::string_view name() const override { return "Golang writeBarrier flag fixup (deferred)"; }
  [[nodiscard]] Result<void> apply(Manager& m) override;

 private:
  std::optional<Address> flag_address(Manager& m);
  std::shared_ptr<go::Mapper> g_;
  std::shared_ptr<go::MarkupSession> s_;
};

std::optional<Address> FixGcWriteBarrierFlagCommand::flag_address(Manager& m) {
  if (auto a = g_->go_symbol("runtime.writeBarrier")) return a;
  // The global most often read, then tested, shortly before a call to a gcWriteBarrier function.
  const AddressSet search = g_->uninitialized_noptr_data_range();
  const program::ReferenceTable& refs = m.model().references();
  std::map<Address, int> candidates;
  std::vector<Address> order;
  for (const go::GoFuncDataPtr& f : g_->functions_matching([](const std::string& n) { return n.starts_with("runtime.gcWriteBarrier"); })) {
    const auto to = refs.to().find(*f->func_address);
    if (to == refs.to().end()) continue;
    for (const program::ReferenceTable::Source& src : to->second) {
      if (!program::flow_type_info(m.model().ref_type_name(src.type)).call) continue;
      const Address site = src.from;
      const Address min{site.space, site.offset >= 50 ? site.offset - 50 : 0};
      // getReferenceSourceIterator(site, false): from addresses at or before the call, backwards.
      for (auto it = refs.from().upper_bound(site); it != refs.from().begin();) {
        --it;
        if (it->first < min) break;
        for (const program::Reference& r : it->second) {
          const std::string type = m.model().ref_type_name(r.type);
          if (!(program::is_data_ref_type(type) && program::is_read_ref_type(type)) || !r.to.space->is_loaded() || !search.contains(r.to)) continue;
          // hasTrailingConditionalRef: a conditional jump between it and the call.
          bool conditional = false;
          for (auto jt = refs.from().lower_bound(it->first); jt != refs.from().end() && jt->first <= site && !conditional; ++jt) {
            for (const program::Reference& j : jt->second) {
              const program::FlowTypeInfo info = program::flow_type_info(m.model().ref_type_name(j.type));
              if (info.conditional && info.jump) conditional = true;
            }
          }
          if (conditional) {
            if (!candidates.contains(r.to)) order.push_back(r.to);
            ++candidates[r.to];
          }
        }
      }
    }
  }
  // sorted by count, descending, of a HashMap's entries: the first of the most counted.
  std::optional<Address> best;
  int most = -1;
  for (const Address& a : program::java_hash_order(order)) {
    if (candidates[a] > most) {
      most = candidates[a];
      best = a;
    }
  }
  return best;
}

Result<void> FixGcWriteBarrierFlagCommand::apply(Manager& m) {
  const SymbolsRow row(m);
  try {
    const std::optional<Address> flag = flag_address(m);
    if (!flag) {
      m.log(name(), "WARN Could not find runtime.writeBarrier, unable to fixup");
      return {};
    }
    edit::Editor& ed = m.editor();
    const program::MemoryBlock* block = m.program().block_at(*flag);
    if (block == nullptr) throw go::JavaError("NullPointerException", "");
    if (!block->initialized()) {
      // The uninitialized block split around the four bytes, which are made zeros: a step each, as
      // the editor finds a block split off only once its step is done, and Java keeps what it
      // did before a failure.
      const Address after{flag->space, flag->offset + 4};
      auto r = m.step(std::string(name()), [&] { return ed.split_block_at(*flag); });
      if (r) r = m.step(std::string(name()), [&] { return ed.split_block_at(after); });
      if (r) r = m.step(std::string(name()), [&] { return ed.convert_to_initialized(*flag, 0); });
      if (!r) {
        m.log(name(), "Failed to fixup runtime.writeBarrier flag " + r.error().message);
      } else {
        // setName: ".split" to ".writeBarrierFlag", the trailing splits to ".part2".
        const program::MemoryBlock* mid = m.program().block_at(*flag);
        const program::MemoryBlock* tail = m.program().block_at(Address{flag->space, flag->offset + 4});
        const auto rename = [](const std::string& n, bool many, const std::string& to) {
          std::string out = n;
          if (!many) {
            if (out.ends_with(".split")) out = out.substr(0, out.size() - 6) + to;
            return out;
          }
          std::size_t end = out.size();
          while (end >= 6 && out.compare(end - 6, 6, ".split") == 0) end -= 6;
          return end != out.size() ? out.substr(0, end) + to : out;
        };
        (void)m.step(std::string(name()), [&]() -> Result<void> {
          if (mid != nullptr) {
            if (auto s = ed.set_block_record(*mid, rename(mid->name, false, ".writeBarrierFlag"), std::nullopt, std::nullopt, std::nullopt); !s) return s;
          }
          if (tail != nullptr) return ed.set_block_record(*tail, rename(tail->name, true, ".part2"), std::nullopt, std::nullopt, std::nullopt);
          return {};
        });
      }
    } else {
      const std::vector<std::byte> zeros(4);
      if (auto r = m.step(std::string(name()), [&] { return ed.write_bytes(*flag, zeros, m.model()); }); !r) m.log(name(), "Failed to set runtime.writeBarrier flag bytes to 0");
    }
    // A 4-byte unsigned integer there, constant, labeled.
    auto r = m.step(std::string(name()), [&]() -> Result<void> {
      auto t = g_->maker().unsigned_integer(4, false);
      if (!t) return std::unexpected(t.error());
      auto resolved = g_->maker().resolve(*t, edit::ConflictHandler::Default);
      if (!resolved) return std::unexpected(resolved.error());
      if (auto d = ed.apply_data(*flag, edit::TypeSpec::stored(*(*resolved)->program_id), m.model(), edit::ClearData::All, 4); !d) return d;
      return ed.set_data_setting(*flag, "mutability", 1);  // MutabilitySettingsDefinition.CONSTANT
    });
    if (!r) {
      m.log(name(), "Failed to markup runtime.writeBarrier flag " + r.error().message);
      return {};
    }
    s_->label_address(*flag, "runtime.writeBarrier.discovered");
  } catch (const go::IoError& e) {
    m.log(name(), std::string("Failed to markup runtime.writeBarrier flag ") + e.what());
  }
  return {};
}

/// FixClosureFuncArgsBackgroundCommand.
class FixClosuresCommand final : public Command {
 public:
  explicit FixClosuresCommand(std::shared_ptr<go::Mapper> g) : g_(std::move(g)) {}
  [[nodiscard]] std::string_view name() const override { return "Golang closure func arg (deferred)"; }
  [[nodiscard]] Result<void> apply(Manager& m) override;

 private:
  void fixup(Manager& m, const go::GoTypePtr& closure, bool method_wrapper);
  go::GoFuncDataPtr next_closure_func(Manager& m, Address start, bool method_wrapper);
  bool set_closure_param(Manager& m, const program::Function& f, const go::GoTypePtr& closure, const std::vector<edit::NewVariable>* rest,
                         const std::optional<edit::NewVariable>& ret, int& fixed);
  bool is_pointer(const program::VarType& t);
  std::shared_ptr<go::Mapper> g_;
  int closures_ = 0, wrappers_ = 0, closures_fixed_ = 0, wrappers_fixed_ = 0;
};

Result<void> FixClosuresCommand::apply(Manager& m) {
  const SymbolsRow row(m);
  for (const go::GoTypePtr& t : g_->types().closure_types()) {
    if (m.monitor().canceled()) return {};
    fixup(m, t, false);
    ++closures_;
  }
  for (const go::GoTypePtr& t : g_->types().method_wrapper_closure_types()) {
    if (m.monitor().canceled()) return {};
    fixup(m, t, true);
    ++wrappers_;
  }
  m.log(name(), "Go closure/method wrapper types found: " + std::to_string(closures_) + "/" + std::to_string(wrappers_));
  m.log(name(), "Go closure/method wrapper funcs fixed: " + std::to_string(closures_fixed_) + "/" + std::to_string(wrappers_fixed_));
  return {};
}

go::GoFuncDataPtr FixClosuresCommand::next_closure_func(Manager& m, Address start, bool method_wrapper) {
  if (!start.space->is_loaded()) return nullptr;
  const Address max{start.space, start.offset + 50};
  const program::ReferenceTable& refs = m.model().references();
  for (auto it = refs.from().lower_bound(start); it != refs.from().end() && it->first <= max; ++it) {
    for (const program::Reference& r : it->second) {
      if (!program::is_data_ref_type(m.model().ref_type_name(r.type))) continue;
      go::GoFuncDataPtr f = g_->function_data(r.to);
      if (f == nullptr) continue;
      const go::SymbolName n = f->symbol_name();
      if (!n.type) continue;
      if (method_wrapper && *n.type == formats::golang::SymbolNameType::MethodWrapper) return f;
      if (!method_wrapper && formats::golang::is_closure(*n.type)) return f;
    }
  }
  return nullptr;
}

bool FixClosuresCommand::is_pointer(const program::VarType& t) {
  if (t.kind == program::VarType::Kind::Pointer) return true;
  if (t.kind != program::VarType::Kind::Stored) return false;
  auto dt = g_->maker().stored(t.id);
  return dt && *dt != nullptr && (*dt)->kind == K::Pointer;
}

bool FixClosuresCommand::set_closure_param(Manager& m, const program::Function& f, const go::GoTypePtr& closure, const std::vector<edit::NewVariable>* rest,
                                           const std::optional<edit::NewVariable>& ret, int& fixed) {
  edit::Editor& ed = m.editor();
  // goTypes.getDataType's IOException is caught with the update's exceptions.
  go::DataTypePtr dt;
  try {
    dt = g_->types().data_type(closure);
  } catch (const go::IoError&) {
    m.log(name(), "ERROR Failed to update closure func signature " + m.model().symbols().name(*f.symbol) + "@" + program::ghidra_address_string(f.entry, {}, false));
    return false;
  }
  auto r = m.step(std::string(name()), [&]() -> Result<void> {
    auto ptr = g_->maker().pointer(dt);
    if (!ptr) return std::unexpected(ptr.error());
    auto stored = g_->maker().resolve(*ptr, edit::ConflictHandler::Default);
    if (!stored) return std::unexpected(stored.error());
    const program::Register* reg = g_->reg_info().closure_context;
    edit::NewVariable ctx;
    ctx.name = std::string(go::kClosureContext);
    ctx.type = edit::TypeSpec::stored(*(*stored)->program_id);
    if (reg != nullptr) {
      ctx.storage.kind = program::VariableStorage::Kind::Varnodes;
      ctx.storage.varnodes = register_varnodes({reg}, g_->ptr_size());
    }
    ctx.source = ed.imported_source();
    std::vector<edit::NewVariable> params = {ctx};
    if (rest != nullptr) params.insert(params.end(), rest->begin(), rest->end());
    return ed.update_function(f.id, std::nullopt, ret, params, edit::FunctionUpdate::CustomStorage, true, ed.imported_source());
  });
  if (r) {
    ++fixed;
    return true;
  }
  m.log(name(), "ERROR Failed to update closure func signature " + m.model().symbols().name(*f.symbol) + "@" + program::ghidra_address_string(f.entry, {}, false));
  return false;
}

void FixClosuresCommand::fixup(Manager& m, const go::GoTypePtr& closure, bool method_wrapper) {
  const Address type_address = closure->address();
  std::set<Address> processed;
  const program::ReferenceTable& refs = m.model().references();
  const auto to = refs.to().find(type_address);
  if (to == refs.to().end()) return;
  const std::vector<program::ReferenceTable::Source> sources = to->second;
  for (const program::ReferenceTable::Source& src : sources) {
    if (m.monitor().canceled()) return;
    if (!src.from.valid() || !program::is_data_ref_type(m.model().ref_type_name(src.type))) continue;
    go::GoFuncDataPtr fd = next_closure_func(m, src.from, method_wrapper);
    if (fd == nullptr || processed.contains(*fd->func_address)) continue;
    processed.insert(*fd->func_address);
    const program::Function* f = m.model().function_at(*fd->func_address);
    if (f == nullptr) continue;
    // isOverwriteableClosureFunc: no parameters (getParameters counts the auto-parameters), or
    // only a closure context, a pointer.
    const std::size_t count = f->auto_params.size() + f->params.size();
    if (!(count == 0 || (count == 1 && f->auto_params.empty() && f->params.front().name == go::kClosureContext && is_pointer(f->params.front().type)))) continue;
    if (!method_wrapper) {
      set_closure_param(m, *f, closure, nullptr, std::nullopt, closures_fixed_);
      continue;
    }
    std::string method = m.model().symbols().name(*f->symbol);
    method = method.substr(0, method.size() >= 3 ? method.size() - 3 : 0);
    go::GoFuncDataPtr method_data = g_->function_by_name(method);
    if (method_data == nullptr) {
      // A failure falls through to the method's (null) function data.
      if (!set_closure_param(m, *f, closure, nullptr, std::nullopt, wrappers_fixed_)) throw go::JavaError("NullPointerException", "");
      continue;
    }
    const program::Function* method_func = m.model().function_at(*method_data->func_address);
    if (method_func == nullptr) continue;
    // getParameters (the auto-parameters first), the first replaced by the closure context, and
    // getReturn; each parameter with its own source.
    auto edit = m.editor().function_edit(method_func->id);
    if (!edit) continue;
    if (edit->params.empty()) throw go::JavaError("ArrayIndexOutOfBoundsException", "Index 0 out of bounds for length 0");
    std::vector<int> param_sources;
    for (const program::Variable& a : method_func->auto_params) param_sources.push_back(a.source);
    for (const program::Variable& p : method_func->params) param_sources.push_back(p.source);
    std::vector<edit::NewVariable> rest;
    for (std::size_t i = 1; i < edit->params.size(); ++i) {
      const int source = i < param_sources.size() ? param_sources[i] : m.editor().imported_source();
      rest.push_back({edit->params[i].name, edit->params[i].type, edit->params[i].storage, 0, std::nullopt, source});
    }
    const edit::NewVariable ret{"", edit->result.type, edit->result.storage, 0, std::nullopt, m.editor().imported_source()};
    set_closure_param(m, *f, closure, &rest, ret, wrappers_fixed_);
  }
}

/// PropagateRttiBackgroundCommand.
class PropagateRttiCommand final : public Command {
 public:
  PropagateRttiCommand(std::shared_ptr<go::Mapper> g, std::shared_ptr<go::MarkupSession> s) : g_(std::move(g)), s_(std::move(s)) {}
  [[nodiscard]] std::string_view name() const override { return "Golang RTTI Propagation (deferred)"; }
  [[nodiscard]] Result<void> apply(Manager& m) override;

 private:
  struct Callsite {
    Address from;
    const program::Function* calling = nullptr;
    const program::Function* called = nullptr;
    const program::Register* reg = nullptr;
    int mapper = 0;  ///< 0 newobject, 1 a slice
  };
  std::shared_ptr<go::Mapper> g_;
  std::shared_ptr<go::MarkupSession> s_;
};

Result<void> PropagateRttiCommand::apply(Manager& m) {
  const SymbolsRow row(m);
  if (!g_->reg_info().has_abi_internal_param_registers()) return {};
  try {
    const go::DataTypePtr base_struct = g_->require_mapping("GoBaseType").structure;
    struct Func {
      const char* name;
      int param;
      int mapper;
    };
    const Func funcs[] = {{"runtime.newobject", 0, 0}, {"runtime.makeslice", 0, 1}, {"runtime.growslice", -1, 1}, {"runtime.makeslicecopy", 0, 1}};
    std::vector<Callsite> sites;
    const program::ReferenceTable& refs = m.model().references();
    for (const Func& rf : funcs) {
      const go::SymbolName n = go::SymbolName::parse(rf.name);
      // GoSymbolName.getFunction: the unique symbol of the name in its package's namespace.
      const program::Function* func = nullptr;
      for (const program::Function& f : m.model().functions().all()) {
        if (!f.external && f.symbol != nullptr && m.model().symbols().name(*f.symbol) == n.str()) {
          const program::Symbol* ns = m.model().symbols().find(f.symbol->parent);
          if (ns != nullptr && m.model().symbols().name(*ns) == n.package_path.value_or("")) func = &f;
        }
      }
      if (func == nullptr) continue;
      // getRegistersForTypeParameter.
      go::StorageAllocator alloc = g_->new_storage_allocator();
      std::optional<std::vector<const program::Register*>> regs;
      if (func->params.empty() && rf.param == 0) {
        regs = alloc.registers_for(g_->maker(), g_->types().void_ptr());
      } else {
        auto edit = m.editor().function_edit(func->id);
        if (!edit) continue;
        int index = 0;
        for (const edit::EditedVariable& p : edit->params) {
          if (p.automatic) continue;
          auto dt = g_->maker().stored(p.type.kind == edit::TypeSpec::Kind::Stored ? p.type.id : 0);
          const go::DataTypePtr pdt = dt ? *dt : nullptr;
          auto got = alloc.registers_for(g_->maker(), pdt);
          bool is_go_type = false;
          if (pdt != nullptr && pdt->kind == K::Pointer && pdt->target != nullptr) {
            go::DataTypePtr e = pdt->target->kind == K::Typedef ? edit::TypeMaker::typedef_base(pdt->target) : pdt->target;
            is_go_type = e != nullptr && base_struct != nullptr && e->name == base_struct->name && e->category == base_struct->category;
          }
          if (index == rf.param || (rf.param == -1 && is_go_type)) {
            regs = got;
            break;
          }
          ++index;
        }
      }
      if (!regs || regs->size() != 1) continue;
      const auto to = refs.to().find(func->entry);
      if (to == refs.to().end()) continue;
      for (const program::ReferenceTable::Source& src : to->second) {
        if (!src.from.valid() || !program::flow_type_info(m.model().ref_type_name(src.type)).call) continue;
        sites.push_back({src.from, m.model().function_containing(src.from), func, regs->front(), rf.mapper});
      }
    }
    int total = static_cast<int>(sites.size()), fixed = 0, unfixed = 0;
    // groupingBy(callingFunc): a HashMap of the calling functions, whose hash is FunctionDB's
    // identity, so Java's order isn't repeatable; here it's by entry. A call from outside any
    // function is a null key, which groupingBy refuses with a NullPointerException.
    std::map<Address, std::pair<const program::Function*, std::vector<Callsite>>> by_func;
    for (const Callsite& c : sites) {
      if (c.calling == nullptr) throw go::JavaError("NullPointerException", "element cannot be mapped to a null key");
      auto& [f, calls] = by_func[c.calling->entry];
      f = c.calling;
      calls.push_back(c);
    }
    for (const auto& [entry, group] : by_func) {
      const auto& [calling, calls] = group;
      if (m.monitor().canceled()) return {};
      // new SymbolicPropogator(program, true): the start state of each instruction is kept, of
      // which the call sites' are what's read.
      ConstantEvaluator eval(m, ConstantEvaluator::Settings{});
      SymbolicPropagator prop(m, &eval);
      eval.attach(prop);
      std::set<Address> sites_here;
      for (const Callsite& c : calls) sites_here.insert(c.from);
      prop.context().record_start_states(std::move(sites_here));
      AddressSet body;
      for (const auto& [first, last] : calling->body) body.add(first, last);
      if (auto r = prop.flow_constants(calling->entry, &body); !r) continue;
      for (const Callsite& c : calls) {
        // getRegisterValue: a constant, else (relative to a register, or unknown) skipped.
        const OptVn held = prop.context().start_register_varnode_value(*c.reg, c.from, true);
        const std::optional<std::uint64_t> value = held && prop.context().is_constant(*held) ? std::optional<std::uint64_t>(held->offset) : std::nullopt;
        if (!value) {
          ++unfixed;
          continue;
        }
        go::DataTypePtr ret;
        try {
          go::GoTypePtr t = g_->types().type(*value, true);
          if (t == nullptr) {
            // Not discovered before (an anonymous closure type, usually): marked up too.
            t = g_->types().type(*value);
            s_->markup(t, false);
          }
          if (t != nullptr) {
            // getReturnTypeForNewObjectFunc and getReturnTypeForSliceFunc: an IOException is none.
            try {
              if (c.mapper == 0) {
                // dtm.getPointer: the pointer is the program's there and then, whatever comes of
                // the override.
                ret = g_->resolve(*g_->maker().pointer(g_->types().data_type(t)));
              } else {
                // The slice's structure as it was recovered, which the override's definition takes
                // into the program as addDataType(KEEP_HANDLER) takes what a definition holds.
                const go::GoTypePtr slice = g_->types().find_go_type("[]" + g_->types().type_name(*t));
                ret = slice != nullptr ? g_->types().data_type(slice) : nullptr;
                if (ret != nullptr) ret = g_->resolve(ret, edit::ConflictHandler::Keep);
              }
            } catch (const go::IoError&) {
              ret = nullptr;
            }
          }
        } catch (const go::IoError& e) {
          s_->log_warning(c.from, std::string("Failed to override with RTTI: ") + e.what());
          ++unfixed;
          continue;
        }
        if (ret == nullptr) continue;
        auto r = m.step(std::string(name()), [&]() -> Result<void> {
          // FunctionDefinitionDataType(calledFunc, true) with the return type set: the override's
          // prototype is hashed by its types' names, which the return's has by now.
          auto sig = m.editor().function_edit(c.called->id);
          if (!sig) return std::unexpected(sig.error());
          sig->result.type = edit::TypeSpec::stored(*ret->program_id);
          return m.editor().write_call_override(calling->id, c.from, *sig);
        });
        if (r) {
          ++fixed;
        } else {
          s_->log_warning(c.from, "Failed to override with RTTI: " + r.error().message);
          ++unfixed;
        }
      }
    }
    m.log(name(), "Go RTTI callsite fixup info (total/updated/skipped): " + std::to_string(total) + "/" + std::to_string(fixed) + "/" + std::to_string(unfixed));
  } catch (const go::Canceled&) {
  }
  return {};
}

// GolangSymbolAnalyzer.

class GolangSymbolAnalyzer final : public Analyzer {
 public:
  GolangSymbolAnalyzer()
      : Analyzer(std::string(kSymbolsAnalyzer),
                 "Analyze Go binaries for RTTI and function symbols.\n"
                 "'Apply Data Archives' and 'Shared Return Calls' analyzers should be disabled for best results.",
                 AnalyzerType::Byte) {
    set_priority(kGolangPriority);
    set_default_enabled(true);
    add_option({"Output Source Info", true, "Add \"source_file_name:line_number\" information to functions."});
    add_option({"Fixup Duff Functions", true,
                "Copies information from the runtime.duffzero and runtime.duffcopy functions to the alternate duff entry points that are discovered during later analysis."});
    add_option({"Propagate RTTI", true,
                "Override the function signature of calls to some built-in Go allocator functions (runtime.newobject(), runtime.makeslice(), etc) that have a constant reference to a Go type record to have a return type of that specific Go type."});
    add_option({"Fixup gcWriteBarrier Functions", true, "Fixup gcWriteBarrier functions (requires gcwrite calling convention defined for the program's arch)"});
    add_option({"Fixup gcWriteBarrier Flag", true,
                "Fixup global writeBarrier flag so decompiler can eliminate some code paths.\nThe un-initialized memory block the flag is located in will be split to enable\ninitializing the flag byte to 0."});
    add_option({"Fallback Go Version", std::string(), "Go version to use if the Go metadata has been obfuscated.\n"});
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return go::is_golang_program(p); }
  // What the pclntab and the type records say is the toolchain's word, as debug information is.
  [[nodiscard]] edit::OverwriteWriter writer() const override { return edit::OverwriteWriter::DebugInfo; }
  void analysis_ended(Manager& m) override {
    ran_ = false;
    go::forget_shared_go_binary(m);
  }

  [[nodiscard]] Result<bool> added(Manager& m, const AddressSet&) override;

 private:
  void markup_wellknown_symbols();
  void setup_program_context();
  void markup_go_functions();
  void markup_each_go_function();
  void fix_duff_functions();
  void fix_gc_write_barrier_functions();
  void apply_fixup(const program::Function& f, std::int64_t id, const go::DataTypePtr& def);

  bool ran_ = false;
  Manager* m_ = nullptr;
  std::shared_ptr<go::Mapper> g_;
  std::shared_ptr<go::MarkupSession> s_;
};

Result<bool> GolangSymbolAnalyzer::added(Manager& m, const AddressSet&) {
  // Once an analysis run, as the transaction id tells in Java.
  if (ran_) return true;
  ran_ = true;
  m_ = &m;
  const program::Program& p = m.program();
  if (p.option("Program Information", kAnalyzedOption).value_or("false") == "true") {
    m.log(name(), "Go analysis already performed, skipping.");
    return false;
  }
  const std::string fallback = option_text("Fallback Go Version");
  if (!fallback.empty()) {
    // GoBuildInfo.setFallbackVersion.
    const int type = option_type(p, "STRING_TYPE");
    if (auto r = m.step(name(), [&] { return m.editor().set_option("Program Information", formats::golang::kFallbackVersionOption, type, fallback); }); !r) return std::unexpected(r.error());
  }
  g_ = go::shared_go_binary(m, name());
  if (g_ == nullptr) {
    m.log(name(), "ERROR Go symbol analyzer error: unable to get GoRttiMapper");
    return false;
  }
  m.log(name(), "Go version " + g_->ver().str());
  s_ = std::make_shared<go::MarkupSession>(*g_);
  try {
    g_->types().recover_ghidra_data_types();
    g_->types().markup_go_types(*s_);
    if (go::GoModuledataPtr first = g_->first_module()) {
      s_->label_structure(*first, "firstmoduledata", std::nullopt);
      s_->markup(first, false);
    }
    markup_wellknown_symbols();
    setup_program_context();
    markup_go_functions();
    if (option_bool("Fixup Duff Functions")) fix_duff_functions();
    if (option_bool("Fixup gcWriteBarrier Functions")) fix_gc_write_barrier_functions();
    if (option_bool("Propagate RTTI")) {
      m.log(name(), "Go symbol analyzer: scheduling RTTI propagation after reference analysis");
      m.schedule(std::make_unique<PropagateRttiCommand>(g_, s_), kPropRttiPriority);
      m.log(name(), "Go symbol analyzer: scheduling closure function fixup");
      m.schedule(std::make_unique<FixClosuresCommand>(g_), kFixClosuresPriority);
    }
    if (option_bool("Fixup gcWriteBarrier Flag")) {
      m.log(name(), "Go symbol analyzer: scheduling gcWriteBarrier flag fixup");
      m.schedule(std::make_unique<FixGcWriteBarrierFlagCommand>(g_, s_), kFixGcWriteBarrierPriority);
    }
    const int type = option_type(p, "BOOLEAN_TYPE");
    if (auto r = m.step(name(), [&] { return m.editor().set_option("Program Information", kAnalyzedOption, type, "true"); }); !r) return std::unexpected(r.error());
    for (const std::string& line : g_->log) m.log(name(), line);
    g_->log.clear();
    return true;
  } catch (const go::IoError& e) {
    m.log(name(), std::string("ERROR Go analysis failure ") + e.what());
  } catch (const go::Canceled&) {
    return false;
  } catch (const go::EditFailure& e) {
    return std::unexpected(e.error);
  }
  for (const std::string& line : g_->log) m.log(name(), line);
  g_->log.clear();
  return false;
}

void GolangSymbolAnalyzer::markup_wellknown_symbols() {
  const go::DataTypePtr g_struct = g_->types().find_data_type("runtime.g");
  if (auto g0 = g_->go_symbol("runtime.g0"); g0 && g_struct != nullptr && g_struct->kind == K::Structure) s_->markup_address_if_undefined(*g0, g_struct);
  const go::DataTypePtr m_struct = g_->types().find_data_type("runtime.m");
  if (auto m0 = g_->go_symbol("runtime.m0"); m0 && m_struct != nullptr && m_struct->kind == K::Structure) s_->markup_address_if_undefined(*m0, m_struct);
}

void GolangSymbolAnalyzer::setup_program_context() {
  Manager& m = *m_;
  edit::Editor& ed = m.editor();
  const go::RegisterInfo& regs = g_->reg_info();
  if (regs.zero != nullptr && !regs.zero_builtin) {
    for (const AddressSet::Range& r : g_->text_addresses().ranges()) {
      (void)m.step(name(), [&] { return ed.set_register_value(regs.zero->name, r.first, r.last, 0); });
    }
  }
  const int align = g_->ptr_size();
  const auto aligned = [&](std::int64_t v) { return v % align == 0 ? v : v + (align - v % align); };
  std::int64_t needed = 0;
  const std::optional<Address> zerobase = g_->go_symbol("runtime.zerobase");
  const std::int64_t zerobase_offset = needed;
  needed += zerobase ? 0 : aligned(1);
  const std::int64_t g_offset = needed;
  go::DataTypePtr g_struct = g_->types().find_data_type("runtime.g");
  if (g_struct != nullptr && g_struct->kind != K::Structure) g_struct = nullptr;
  needed += g_struct != nullptr ? aligned(g_->maker().length(*g_struct)) : 0;
  const std::int64_t m_offset = needed;
  go::DataTypePtr m_struct = g_->types().find_data_type("runtime.m");
  if (m_struct != nullptr && m_struct->kind != K::Structure) m_struct = nullptr;
  needed += m_struct != nullptr ? aligned(g_->maker().length(*m_struct)) : 0;
  std::optional<Address> context;
  if (needed > 0) {
    // createFakeContextMemory: an artificial uninitialized block a MB below the space's top.
    const program::AddressSpace* space = m.program().addresses().default_space();
    const Address start{space, space->max_offset() - static_cast<std::uint64_t>(0x100000 + needed - 1)};
    g_->edit([&]() -> Result<void> {
      if (auto b = ed.create_block("ARTIFICAL_GOLANG_CONTEXT", start, static_cast<std::uint64_t>(needed), std::nullopt); !b) return b;
      return ed.set_block_attributes(start, "Artifical memory block created to hold Go context data types", std::nullopt,
                                     program::MemoryBlock::Read | program::MemoryBlock::Write | program::MemoryBlock::Artificial);
    });
    context = start;
  }
  if (!zerobase && context) s_->label_address(Address{context->space, context->offset + static_cast<std::uint64_t>(zerobase_offset)}, std::string(go::kArtificialZerobase));
  if (g_struct != nullptr && context) {
    const Address g_addr{context->space, context->offset + static_cast<std::uint64_t>(g_offset)};
    s_->markup_address_if_undefined(g_addr, g_struct);
    s_->label_address(g_addr, "CURRENT_G");
    if (regs.current_goroutine != nullptr) {
      for (const AddressSet::Range& r : g_->text_addresses().ranges()) {
        (void)m.step(name(), [&] { return ed.set_register_value(regs.current_goroutine->name, r.first, r.last, g_addr.offset); });
      }
    }
  }
  if (m_struct != nullptr && context) s_->markup_address_if_undefined(Address{context->space, context->offset + static_cast<std::uint64_t>(m_offset)}, m_struct);
}

void GolangSymbolAnalyzer::apply_fixup(const program::Function& f, std::int64_t id, const go::DataTypePtr& def) {
  // GoFunctionFixup.apply: each parameter in registers or on the stack as Go's ABI puts it, the
  // return likewise, then the function updated where its storage differs.
  Manager& m = *m_;
  edit::Editor& ed = m.editor();
  edit::TypeMaker& mk = g_->maker();
  go::StorageAllocator alloc = g_->new_storage_allocator();
  std::optional<std::string> cc = g_->default_cc();
  for (const program::Symbol* s : m.model().symbols_by_address().contains(f.entry) ? m.model().symbols_by_address().at(f.entry) : std::vector<const program::Symbol*>{}) {
    // GoRttiMapper.isAbi0Func: a label at the entry whose name ends in "abi0".
    if (s->type == m.model().symbols().label_type && m.model().symbols().name(*s).ends_with("abi0")) {
      alloc.set_abi0();
      cc = std::string(go::kAbi0);
    }
  }
  const auto stored = [&](const go::DataTypePtr& t) -> edit::TypeSpec {
    go::DataTypePtr r = g_->resolve(t);
    return edit::TypeSpec::stored(*r->program_id);
  };
  // makeEmptyArrayDataType: a zero-length structure named for the array, in its category.
  const auto empty_array_type = [&](const go::DataTypePtr& t) {
    go::DataTypePtr e = t;
    while (e != nullptr && e->kind == K::Array) e = e->target;
    go::DataTypePtr made = mk.structure(e != nullptr ? e->category : edit::TypeMaker::Path{}, ".empty_" + edit::TypeMaker::name_of(*t), 0);
    mk.set_default_packing(*made);
    return made;
  };
  // The types are stored only where they're used, as Java's are: a ParameterImpl clones its type,
  // updateFunction and addLocalVariable resolve it. A signature whose storage is already the
  // function's leaves nothing behind (no /golang-recovered/multireturn{…} of a DWARF function).
  std::vector<edit::NewVariable> params;
  std::vector<go::DataTypePtr> param_types;  ///< each new parameter's type, as isEquivalent compares it
  std::vector<std::size_t> spills;
  for (const edit::DataType::Parameter& p : def->parameters) {
    const go::DataTypePtr dt = p.type;
    const bool closure = p.name == go::kClosureContext && dt != nullptr && dt->kind == K::Pointer && alloc.closure_context_register() != nullptr;
    std::optional<std::vector<const program::Register*>> regs = closure ? std::optional(std::vector<const program::Register*>{alloc.closure_context_register()})
                                                                        : alloc.registers_for(mk, dt);
    edit::NewVariable v;
    v.name = p.name.value_or("");
    go::DataTypePtr set_type = dt;
    v.source = ed.imported_source();
    v.storage.kind = program::VariableStorage::Kind::Varnodes;
    if (regs && !regs->empty()) {
      v.storage.varnodes = register_varnodes(*regs, mk.length(*dt));
      if (!closure) spills.push_back(params.size());
      if (dt->kind == K::Structure && v.storage.size() != mk.length(*dt)) {
        // The parameter's toString: "[type name@storage]".
        const std::string shown = "[" + edit::TypeMaker::name_of(*dt) + " " + p.name.value_or("null") + "@" + program::storage_string(v.storage, m.program().registers()) + "]";
        go::log_warning_at(*g_, f.entry, "Known storage allocation problem: param " + shown + " register allocation for structs missing inter-field padding.");
      }
    } else if (!go::zero_byte_type(mk, dt)) {
      // new ParameterImpl(name, dt, stackOffset, program): no source given, so USER_DEFINED.
      const std::int64_t offset = alloc.stack_allocation(mk, dt);
      v.storage.varnodes = {{Address{m.program().addresses().stack_space(), static_cast<std::uint64_t>(offset)}, mk.length(*dt)}};
      v.source = ed.user_source();
    } else {
      const std::optional<Address> zero = g_->zerobase_address();
      v.storage.varnodes = {{*zero, std::max(1, mk.length(*dt))}};
      if (go::empty_array(dt)) set_type = empty_array_type(dt);
    }
    param_types.push_back(set_type);
    params.push_back(std::move(v));
  }
  alloc.align_stack();
  alloc.reset();
  std::optional<edit::NewVariable> ret;
  go::DataTypePtr ret_type;  ///< the return's type, stored with the update
  std::vector<edit::NewVariable> aliases;
  std::vector<go::DataTypePtr> alias_types;  ///< each alias local's, stored as it's added
  const go::DataTypePtr ret_dt = def->target;
  if (ret_dt != nullptr && ret_dt->kind != K::Default && !(ret_dt->kind == K::BuiltIn && ret_dt->builtin != nullptr && ret_dt->builtin->class_name.find("Undefined") != std::string_view::npos)) {
    edit::NewVariable r;
    r.source = ed.imported_source();
    if (go::is_void(ret_dt)) {
      ret_type = ret_dt;
      r.storage.kind = program::VariableStorage::Kind::Void;
      ret = r;
    } else {
      std::vector<program::Varnode> varnodes;
      go::DataTypePtr type = ret_dt;
      const auto allocate = [&](const std::string& alias, const go::DataTypePtr& dt, bool fixups) {
        if (go::zero_byte_type(mk, dt)) return;
        if (auto regs = alloc.registers_for(mk, dt, fixups); regs && !regs->empty()) {
          for (const program::Varnode& vn : register_varnodes(*regs, mk.length(*dt))) varnodes.push_back(vn);
          return;
        }
        const std::int64_t offset = alloc.stack_allocation(mk, dt);
        edit::NewVariable local;
        local.name = alias;
        alias_types.push_back(dt);
        local.storage.kind = program::VariableStorage::Kind::Varnodes;
        local.storage.varnodes = {{Address{m.program().addresses().stack_space(), static_cast<std::uint64_t>(offset)}, mk.length(*dt)}};
        local.source = ed.user_source();
        aliases.push_back(local);
        if (!varnodes.empty()) {
          const std::size_t prev = alloc.big_endian() ? varnodes.size() - 1 : 0;
          if (varnodes[prev].address.space->is_stack()) {
            varnodes[prev].size += mk.length(*dt);
            return;
          }
        }
        varnodes.insert(alloc.big_endian() ? varnodes.end() : varnodes.begin(), {Address{m.program().addresses().stack_space(), static_cast<std::uint64_t>(offset)}, mk.length(*dt)});
      };
      if (go::MultiReturn::is_multi_return(ret_dt)) {
        const go::MultiReturn multi = go::regenerate_multi_return(*g_, ret_dt, alloc);
        type = multi.structure;
        for (const edit::DataType::Component& c : go::MultiReturn::original_order(*multi.structure)) allocate(c.name.value_or("") + "_return_result_alias", c.type, false);
        if (!m.program().big_endian()) {
          std::size_t regs = 0;
          while (regs < varnodes.size() && !varnodes[regs].address.space->is_stack()) ++regs;
          std::reverse(varnodes.begin(), varnodes.begin() + static_cast<std::ptrdiff_t>(regs));
        }
      } else if (go::zero_byte_type(mk, ret_dt)) {
        if (go::empty_array(ret_dt)) type = empty_array_type(ret_dt);
        varnodes.push_back({*g_->zerobase_address(), 1});
      } else {
        allocate("return_value_alias_variable", ret_dt, true);
      }
      if (!varnodes.empty()) {
        ret_type = type;
        r.storage.kind = program::VariableStorage::Kind::Varnodes;
        r.storage.varnodes = varnodes;
        ret = r;
      }
    }
  }
  alloc.align_stack();
  // isEquivStorage, then DYNAMIC_STORAGE_ALL_PARAMS, then CUSTOM_STORAGE.
  // VariableStorage.equals: the same kind, auto and forced-indirect flags, and varnodes.
  const auto storage_equal = [](const program::VariableStorage& a, const program::VariableStorage& b) {
    if (a.kind != b.kind || a.auto_param != b.auto_param || a.forced_indirect != b.forced_indirect || a.varnodes.size() != b.varnodes.size()) return false;
    for (std::size_t j = 0; j < a.varnodes.size(); ++j) {
      if (a.varnodes[j].address != b.varnodes[j].address || a.varnodes[j].size != b.varnodes[j].size) return false;
    }
    return true;
  };
  // isEquivStorage: each of the function's parameters (auto-parameters first, as
  // getParameter(i) counts them) of an equivalent type in the same storage, and its return's
  // storage (the convention's, without custom storage) the same.
  const auto same = [&]() {
    const program::Function* now = m.model().function_at(f.entry);
    if (now == nullptr) return false;
    std::vector<const program::Variable*> current;
    for (const program::Variable& a : now->auto_params) current.push_back(&a);
    for (const program::Variable& p : now->params) current.push_back(&p);
    if (current.size() != params.size()) return false;
    for (std::size_t i = 0; i < params.size(); ++i) {
      // getDataType().isEquivalent: the same type, or one equivalent to it (DWARF's type of the
      // same Go type, say).
      const program::VarType& t = current[i]->type;
      if (t.kind != program::VarType::Kind::Stored || param_types[i] == nullptr) return false;
      if (!param_types[i]->program_id || t.id != *param_types[i]->program_id) {
        auto same_type = ed.equivalent(t.id, param_types[i]);
        if (!same_type || !*same_type) return false;
      }
      if (!storage_equal(current[i]->storage, params[i].storage)) return false;
    }
    return ret && storage_equal(m.model().functions().return_value(*now).storage, ret->storage);
  };
  if (!same()) {
    for (std::size_t i = 0; i < params.size(); ++i) params[i].type = stored(param_types[i]);
    if (ret && ret_type != nullptr) ret->type = stored(ret_type);
    auto r = m.step(name(), [&] { return ed.update_function(id, cc, ret, params, edit::FunctionUpdate::DynamicAllParams, true, ed.imported_source()); });
    if (!r) throw go::JavaError("InvalidInputException", r.error().message);
    if (!same()) {
      auto c = m.step(name(), [&] { return ed.update_function(id, cc, ret, params, edit::FunctionUpdate::CustomStorage, true, ed.imported_source()); });
      if (!c) throw go::JavaError("InvalidInputException", c.error().message);
    }
  }
  // Old stack locals in the caller's frame go; each register parameter gets a spill local.
  if (const program::Function* now = m.model().function_at(f.entry)) {
    // Which first: each removal changes the function the list is part of.
    std::vector<std::int64_t> gone;
    for (const program::Variable& v : now->locals) {
      const auto off = v.storage.is_stack() ? v.storage.stack_offset() : std::nullopt;
      if (!off) continue;
      const bool local_area = m.program().stack_grows_negative() ? *off < 0 : *off >= 0;
      if (!local_area) gone.push_back(v.symbol);
    }
    for (const std::int64_t symbol : gone) (void)m.step(name(), [&] { return ed.remove_variable(symbol); });
  }
  // Each spill named for and typed as the function's parameter now (getParameter, its formal
  // type): what the update put there, or what was there already if it was equivalent.
  const program::Function* after = m.model().function_at(f.entry);
  for (const std::size_t i : spills) {
    const edit::NewVariable& p = params[i];
    go::DataTypePtr dt = def->parameters[i].type;
    std::string param_name = p.name;
    edit::TypeSpec param_type = p.type ? *p.type : stored(param_types[i]);
    if (after != nullptr && i < after->params.size() && after->params[i].type.kind == program::VarType::Kind::Stored && after->params[i].type.id != 0) {
      const program::Variable& now = after->params[i];
      param_name = now.name;
      param_type = edit::TypeSpec::stored(now.type.id);
      if (auto t = mk.stored(now.type.id); t && *t != nullptr) dt = *t;
    }
    const std::int64_t offset = alloc.stack_allocation(mk, dt);
    edit::NewVariable local;
    local.name = (param_name.empty() ? "param_" + std::to_string(i + 1) : param_name) + "_spill";
    local.type = param_type;
    local.storage.kind = program::VariableStorage::Kind::Varnodes;
    local.storage.varnodes = {{Address{m.program().addresses().stack_space(), static_cast<std::uint64_t>(offset)}, mk.length(*dt)}};
    (void)m.step(name(), [&]() -> Result<void> {
      auto made = ed.add_local(id, local, ed.imported_source());
      if (!made) return std::unexpected(made.error());
      return {};
    });
  }
  for (std::size_t k = 0; k < aliases.size(); ++k) {
    edit::NewVariable& a = aliases[k];
    a.type = stored(alias_types[k]);
    (void)m.step(name(), [&]() -> Result<void> {
      auto made = ed.add_local(id, a, ed.imported_source());
      if (!made) return std::unexpected(made.error());
      return {};
    });
  }
  if (def->noreturn) (void)m.step(name(), [&] { return ed.set_noreturn(id, true); });
}

void GolangSymbolAnalyzer::markup_go_functions() {
  // The functions' source lines are one change (Mapper::write_source_lines says why), made when
  // the functions are done with or left.
  try {
    markup_each_go_function();
  } catch (...) {
    g_->write_source_lines();
    throw;
  }
  g_->write_source_lines();
}

void GolangSymbolAnalyzer::markup_each_go_function() {
  Manager& m = *m_;
  edit::Editor& ed = m.editor();
  // readNoReturnFuncNames: the trimmed lines of the language's non-returning names files.
  std::set<std::string> noreturn_names;
  {
    const std::vector<std::filesystem::path> dirs = module_data_dirs(m.install());
    DecisionTree tree;
    for (const std::filesystem::path& dir : dirs) {
      if (std::filesystem::exists(dir / "noReturnFunctionConstraints.xml")) (void)tree.load(dir / "noReturnFunctionConstraints.xml", {"functionNamesFile"});
    }
    for (const std::string& file : tree.decisions(m.program(), "functionNamesFile")) {
      const std::filesystem::path path = find_data_file(dirs, file);
      if (path.empty()) continue;
      std::ifstream in(path);
      std::string line;
      while (std::getline(in, line)) {
        const auto first = line.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) continue;
        line = line.substr(first, line.find_last_not_of(" \t\r\n") - first + 1);
        if (!line.starts_with('#')) noreturn_names.insert(line);
      }
    }
  }
  int noreturn_count = 0, from_snapshot = 0, from_method = 0;
  const bool source_info = option_bool("Output Source Info");
  for (const go::GoFuncDataPtr& fd : g_->all_functions()) {
    g_->check_canceled();
    const Address entry = *fd->func_address;
    const go::SymbolName sym = fd->symbol_name();
    const std::string funcname = m.program().profile().replace_invalid_symbol_chars(sym.str());
    if (sym.str() == "go:buildid" || sym.str() == "go.buildid") continue;
    // getSymbolNamespace: the package path's namespace (made), else the global one.
    std::int64_t ns = 0;
    if (sym.package_path && sym.package_path->find_first_not_of(" \t\r\n") != std::string::npos) {
      auto found = ed.find_namespace(0, *sym.package_path, true);
      if (found && *found) {
        ns = **found;
      } else {
        std::int64_t made = 0;
        if (m.step(name(), [&]() -> Result<void> {
              auto c = ed.create_namespace(0, *sym.package_path, ed.imported_source());
              if (!c) return std::unexpected(c.error());
              made = *c;
              return {};
            })) {
          ns = made;
        }
      }
    }
    // createFunctionIfMissing.
    std::optional<std::int64_t> id;
    if (const program::Function* f = m.model().function_at(entry)) {
      id = f->id;
      bool has_name = false;
      if (m.model().symbols_by_address().contains(entry)) {
        for (const program::Symbol* s : m.model().symbols_by_address().at(entry)) has_name = has_name || m.model().symbols().name(*s) == funcname;
      }
      // setName, then setParentNamespace, each taking effect as it's made; a failure of either
      // is logged, and one of the first leaves the second undone.
      const std::int64_t symbol_id = f->symbol->id;
      Result<void> r;
      if (!has_name) r = m.step(name(), [&] { return ed.rename_symbol(symbol_id, funcname, ed.imported_source()); });
      if (r) r = m.step(name(), [&] { return ed.move_symbol(symbol_id, ns); });
      if (!r) m.log(name(), "ERROR " + r.error().message);
    } else {
      if (!m.program().loaded_and_initialized().contains(entry)) {
        m.log(name(), "WARN Unable to create function not contained within loaded memory: " + funcname + "@" + program::ghidra_address_string(entry, {}, false));
        continue;
      }
      auto r = m.step(name(), [&]() -> Result<void> {
        auto c = ed.create_function(entry, {{entry, entry}}, funcname, ns, ed.imported_source());
        if (!c) return std::unexpected(c.error());
        id = *c;
        return {};
      });
      if (!r) {
        m.log(name(), "ERROR " + r.error().message);
        continue;
      }
    }
    const program::Function* func = m.model().function_at(entry);
    if (func == nullptr || !id) continue;
    // isHigherPriorityThan(IMPORTED), of getSignatureSource: a thunk's is its thunked function's.
    if (ed.source_priority(m.model().functions().signature_source(*func)) > ed.source_priority(ed.imported_source())) continue;
    const bool prev_noreturn = func->noreturn();
    // The plate comment's appends, made as one change (append_comments says why), when the
    // function is done with or left.
    std::vector<std::pair<std::string, std::string>> plate;
    const auto append = [&](const std::string& prefix, const std::string& text) { plate.emplace_back(prefix, text); };
    const auto flush = [&] {
      if (!plate.empty()) go::append_comments(*g_, entry, edit::CommentKind::Plate, plate, "\n");
      plate.clear();
    };
    try {
      append("Golang function info: ", "{@address " + program::ghidra_address_string(fd->address(), {}, false) + " \"Flags: " + fd->flags_string() + "\"}");
      if (sym.str() != funcname) append("Golang original name: ", sym.str());
      if (source_info) {
        if (const auto sfi = fd->source_file_info()) {
          append("Golang source: ", sfi->first + ":" + std::to_string(sfi->second));
          fd->markup_source_file_info();
        }
      }
      if (fd->flags_empty()) append("", "Golang stacktrace signature: " + fd->recover_function_signature());
      const std::optional<go::FuncDefResult> result = g_->func_def_for(*fd);
      if (result) {
        const std::string flags = result->flags.empty() ? "" : " " + result->flags_string();
        if (!flags.empty() || !result->func_def_str.empty()) append("", "Golang signature" + flags + ": " + result->func_def_str);
        if (result->flags.contains(go::FuncDefFlag::FromSnapshot)) ++from_snapshot;
        if (result->flags.contains(go::FuncDefFlag::FromRttiMethod)) ++from_method;
        if (fd->flags_empty()) {
          try {
            apply_fixup(*func, *id, result->func_def);
          } catch (const go::JavaError& e) {
            // DuplicateNameException | InvalidInputException | IllegalArgumentException only.
            if (e.type != "IllegalArgumentException" && e.type != "DuplicateNameException" && e.type != "InvalidInputException") throw;
            flush();
            go::log_warning_at(*g_, entry, std::string("Failed to update function signature: ") + e.what());
            continue;
          }
        }
        if (result->symbol_name.has_receiver()) {
          const go::GoTypePtr recv = result->recv_type;
          const std::string type = recv != nullptr && !recv->is_bridge() ? "{@address " + program::ghidra_address_string(recv->address(), {}, false) + " " + recv->name() + "}"
                                                                        : result->symbol_name.receiver.value_or("null");
          append("", "Golang method in type " + type);
        }
      }
      if (noreturn_names.contains(funcname)) {
        if (const program::Function* now = m.model().function_at(entry); now != nullptr && !now->noreturn()) (void)m.step(name(), [&] { return ed.set_noreturn(*id, true); });
      }
      if (const program::Function* now = m.model().function_at(entry); now != nullptr && now->noreturn() && now->noreturn() != prev_noreturn) ++noreturn_count;
      flush();
    } catch (...) {
      flush();
      throw;
    }
  }
  m.log(name(), "Marked " + std::to_string(noreturn_count) + " Go funcs as NoReturn");
  m.log(name(), "Fixed " + std::to_string(from_snapshot) + " Go function signatures from runtime snapshot signatures");
  m.log(name(), "Fixed " + std::to_string(from_method) + " Go function signatures from method info");
}

void GolangSymbolAnalyzer::fix_gc_write_barrier_functions() {
  Manager& m = *m_;
  edit::Editor& ed = m.editor();
  static const formats::golang::GoVerRange kBuffered = formats::golang::GoVerRange::parse("-1.20");
  static const formats::golang::GoVerRange kBatch = formats::golang::GoVerRange::parse("1.21-");
  const auto update = [&](const go::GoFuncDataPtr& fd, const std::string& cc, const std::optional<edit::NewVariable>& ret, const std::vector<edit::NewVariable>& params,
                          edit::FunctionUpdate how) {
    const program::Function* f = fd != nullptr ? m.model().function_at(*fd->func_address) : nullptr;
    if (f == nullptr) return;
    auto r = m.step(name(), [&] { return ed.update_function(f->id, cc, ret, params, how, true, ed.imported_source()); });
    if (!r) m.log(name(), "ERROR Failed to update gcwrite function " + r.error().message);
  };
  const auto spec = [&](const go::DataTypePtr& t) { return edit::TypeSpec::stored(*g_->resolve(t)->program_id); };
  if (kBuffered.contains(g_->ver())) {
    const std::string cc(go::kGcwriteBuffered);
    if (!g_->has_calling_convention(cc)) {
      m.log(name(), "WARN Missing " + cc + " from this arch's .cspec");
      return;
    }
    const go::DataTypePtr void_ptr = g_->types().void_ptr();
    edit::NewVariable ret{"", spec(g_->maker().builtin("VoidDataType")), {}, 0, std::nullopt, ed.imported_source()};
    std::vector<edit::NewVariable> params = {{"value", spec(void_ptr), {}, 0, std::nullopt, ed.imported_source()}, {"dest", spec(void_ptr), {}, 0, std::nullopt, ed.imported_source()}};
    update(g_->function_by_name("runtime.gcWriteBarrier"), cc, ret, params, edit::FunctionUpdate::DynamicAllParams);
    if (g_->build_info().setting("GOARCH").value_or("") == "amd64") {
      const program::Register* dest = m.program().registers().find("RDI");
      for (const char* reg : {"CX", "DX", "BX", "BP", "SI", "R8", "R9"}) {
        const std::string greg = std::string_view(reg).starts_with('R') ? reg : "R" + std::string(reg);
        const program::Register* r = m.program().registers().find(greg);
        go::GoFuncDataPtr fd = g_->function_by_name("runtime.gcWriteBarrier" + std::string(reg));
        if (fd == nullptr || r == nullptr || dest == nullptr) continue;
        std::vector<edit::NewVariable> custom = params;
        custom[0].storage.kind = custom[1].storage.kind = program::VariableStorage::Kind::Varnodes;
        custom[0].storage.varnodes = {{Address{r->space, r->offset}, r->num_bytes}};
        custom[1].storage.varnodes = {{Address{dest->space, dest->offset}, dest->num_bytes}};
        update(fd, cc, ret, custom, edit::FunctionUpdate::CustomStorage);
      }
    }
  } else if (kBatch.contains(g_->ver())) {
    const std::string cc(go::kGcwriteBatch);
    if (!g_->has_calling_convention(cc)) {
      m.log(name(), "WARN Missing " + cc + " from this arch's .cspec");
      return;
    }
    try {
      edit::NewVariable ret{"", spec(*g_->maker().pointer(nullptr)), {}, 0, std::nullopt, ed.imported_source()};
      std::vector<edit::NewVariable> params = {{"numbytes", spec(g_->types().find_data_type("uint")), {}, 0, std::nullopt, ed.imported_source()}};
      update(g_->function_by_name("gcWriteBarrier"), cc, ret, params, edit::FunctionUpdate::DynamicAllParams);
      for (int i = 1; i <= 8; ++i) update(g_->function_by_name("runtime.gcWriteBarrier" + std::to_string(i)), cc, ret, {}, edit::FunctionUpdate::DynamicAllParams);
    } catch (const go::IoError& e) {
      m.log(name(), std::string("ERROR Failed to update gcwrite function ") + e.what());
    }
  }
}

void GolangSymbolAnalyzer::fix_duff_functions() {
  Manager& m = *m_;
  edit::Editor& ed = m.editor();
  const go::RegisterInfo& regs = g_->reg_info();
  go::GoFuncDataPtr zero_data = g_->function_by_name("runtime.duffzero");
  const program::Function* zero = zero_data != nullptr ? m.model().function_at(*zero_data->func_address) : nullptr;
  if (zero == nullptr || regs.duffzero_dest == nullptr) return;
  const auto spec = [&](const go::DataTypePtr& t) { return edit::TypeSpec::stored(*g_->resolve(t)->program_id); };
  // getDuffzeroParams: dest, and a zero value where the arch passes one.
  std::vector<edit::NewVariable> params;
  edit::NewVariable dest{"dest", spec(g_->types().void_ptr()), {}, 0, std::nullopt, ed.imported_source()};
  dest.storage.kind = program::VariableStorage::Kind::Varnodes;
  dest.storage.varnodes = register_varnodes({regs.duffzero_dest}, g_->ptr_size());
  params.push_back(dest);
  if (regs.duffzero_zero != nullptr) {
    const int size = regs.duffzero_zero->min_bytes();
    auto t = regs.duffzero_zero_float ? g_->maker().float_type(size, true) : g_->maker().unsigned_integer(size, true);
    if (t) {
      edit::NewVariable z{"zeroValue", spec(*t), {}, 0, std::nullopt, ed.imported_source()};
      z.storage.kind = program::VariableStorage::Kind::Varnodes;
      z.storage.varnodes = register_varnodes({regs.duffzero_zero}, size);
      params.push_back(z);
    }
  }
  edit::NewVariable void_ret{"", spec(g_->maker().builtin("VoidDataType")), {}, 0, std::nullopt, ed.imported_source()};
  void_ret.storage.kind = program::VariableStorage::Kind::Void;
  auto r = m.step(name(), [&] { return ed.update_function(zero->id, std::string(go::kDuffzero), void_ret, params, edit::FunctionUpdate::CustomStorage, true, ed.imported_source()); });
  if (!r) {
    m.log(name(), "ERROR Failed to update main duffzero function " + r.error().message);
  } else {
    go::append_comment(*g_, zero->entry, edit::CommentKind::Plate, "", "Golang special function: duffzero", "\n");
    m.schedule(std::make_unique<FixupDuffCommand>(g_, zero->entry), kPropRttiPriority);
  }
  go::GoFuncDataPtr copy_data = g_->function_by_name("runtime.duffcopy");
  const program::Function* copy = copy_data != nullptr ? m.model().function_at(*copy_data->func_address) : nullptr;
  if (copy_data != nullptr && g_->has_calling_convention(go::kDuffcopy)) {
    if (copy == nullptr) throw go::JavaError("NullPointerException", "");
    std::vector<edit::NewVariable> cp = {{"dest", spec(g_->types().void_ptr()), {}, 0, std::nullopt, ed.imported_source()},
                                         {"src", spec(g_->types().void_ptr()), {}, 0, std::nullopt, ed.imported_source()}};
    edit::NewVariable ret{"", spec(g_->maker().builtin("VoidDataType")), {}, 0, std::nullopt, ed.imported_source()};
    auto c = m.step(name(), [&] { return ed.update_function(copy->id, std::string(go::kDuffcopy), ret, cp, edit::FunctionUpdate::DynamicAllParams, true, ed.imported_source()); });
    if (!c) {
      m.log(name(), "ERROR Failed to update main duffcopy function " + c.error().message);
    } else {
      go::append_comment(*g_, copy->entry, edit::CommentKind::Plate, "", "Golang special function: duffcopy", "\n");
      m.schedule(std::make_unique<FixupDuffCommand>(g_, copy->entry), priority::kFunction + 1);
    }
  }
}

// GolangStringAnalyzer.

class GolangStringAnalyzer final : public Analyzer {
 public:
  GolangStringAnalyzer() : Analyzer("Golang Strings", "Finds and labels Go string structures.", AnalyzerType::Byte) {
    set_priority(kStringsPriority);
    set_default_enabled(true);
    add_option({"Markup slices", true, "Markup things that look like slices."});
    add_option({"Search data segments", true, "Search for strings and slices in data segments."});
  }
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return go::is_golang_program(p); }
  void analysis_ended(Manager& m) override { go::forget_shared_go_binary(m); }
  [[nodiscard]] Result<bool> added(Manager& m, const AddressSet& set) override;

 private:
  int markup_function(const program::Function& f);
  int markup_data_segments();
  /// tryCreateStruct: a slice, else a string, there; marked up unless slices are left alone.
  go::MappedPtr try_create(AddressSet& string_data, Address a);
  std::shared_ptr<go::GoString> try_inline(const AddressSet& body, AddressSet& string_data, Address at, Address insn);
  bool undefined_range(Address start, Address end);
  bool default_pointer(Address a);
  bool can_create_at(Address a);
  static bool valid_string(const std::string& s);
  Address plus(Address a, std::int64_t n) const { return Address{a.space, a.offset + static_cast<std::uint64_t>(n)}; }

  Manager* m_ = nullptr;
  std::shared_ptr<go::Mapper> g_;
  std::unique_ptr<go::MarkupSession> s_;
  std::optional<go::StorageAllocator> alloc_;
  int slice_len_ = 0, string_len_ = 0;
};

Result<bool> GolangStringAnalyzer::added(Manager& m, const AddressSet& set) {
  m_ = &m;
  g_ = go::shared_go_binary(m, name());
  if (g_ == nullptr) {
    m.log(name(), "ERROR Go string analyzer error: unable to get GoRttiMapper");
    return false;
  }
  int count = 0;
  try {
    slice_len_ = g_->require_mapping("GoSlice").length(g_->maker());
    string_len_ = g_->require_mapping("GoString").length(g_->maker());
    s_ = std::make_unique<go::MarkupSession>(*g_);
    alloc_.emplace(g_->new_storage_allocator());
    try {
      // markupStaticStructRefsInFunctions: the functions starting in the set.
      std::vector<const program::Function*> funcs;
      for (const program::Function& f : m.model().functions().all()) {
        if (!f.external && set.contains(f.entry)) funcs.push_back(&f);
      }
      for (const program::Function* f : funcs) {
        g_->check_canceled();
        count += markup_function(*f);
      }
      if (option_bool("Search data segments")) count += markup_data_segments();
    } catch (const go::IoError& e) {
      m.log(name(), std::string("ERROR Go analysis failure ") + e.what());
    }
  } catch (const go::Canceled&) {
    return false;
  } catch (const go::EditFailure& e) {
    return std::unexpected(e.error);
  }
  for (const std::string& line : g_->log) m.log(name(), line);
  g_->log.clear();
  m.log(name(), "Go strings found: " + std::to_string(count));
  return true;
}

bool GolangStringAnalyzer::undefined_range(Address start, Address end) {
  // DataUtilities.isUndefinedRange.
  const program::Program& p = m_->program();
  const program::MemoryBlock* block = p.block_at(start);
  if (block == nullptr || p.block_at(end) != block || start > end) return false;
  listing::ListingModel& model = m_->model();
  const auto undefined = [&](const listing::ListingModel::DefinedUnit& unit) {
    if (unit.instruction) return false;
    const program::DefinedData* data = model.defined_data_containing(unit.first);
    return data == nullptr || program::is_undefined_type(model.types(), data->type);
  };
  if (const auto here = model.defined_unit(start); here && !undefined(*here)) return false;
  for (const auto& unit : model.defined_units(start, end)) {
    if (!undefined(unit)) return false;
  }
  return true;
}

bool GolangStringAnalyzer::default_pointer(Address a) {
  // isDefaultPointer: getDataAt's type a pointer to nothing or undefined (an undefined code unit's
  // DEFAULT too).
  listing::ListingModel& model = m_->model();
  if (model.is_instruction(a) || model.instruction_over(a)) return false;
  const program::DefinedData* d = model.defined_data_containing(a);
  if (d == nullptr) return m_->program().block_at(a) != nullptr;
  if (d->address != a) return false;
  if (program::is_undefined_type(model.types(), d->type)) return true;
  auto t = g_->maker().stored(d->type);
  return t && *t != nullptr && (*t)->kind == K::Pointer && (*t)->target == nullptr;
}

bool GolangStringAnalyzer::can_create_at(Address a) {
  // canCreateStructAt: getDataContaining gives none for an instruction or outside memory, which
  // counts as room too.
  listing::ListingModel& model = m_->model();
  if (model.is_instruction(a) || model.instruction_over(a)) return true;
  const program::DefinedData* d = model.defined_data_containing(a);
  if (d == nullptr) return true;
  if (program::is_undefined_type(model.types(), d->type)) return true;
  auto t = g_->maker().stored(d->type);
  return t && *t != nullptr && (*t)->kind == K::Pointer && (*t)->target == nullptr;
}

bool GolangStringAnalyzer::valid_string(const std::string& s) {
  for (const char32_t cp : code_points(s)) {
    if (cp == 0xfffd || (cp < 32 && cp != '\n' && cp != '\t')) return false;
  }
  return true;
}

go::MappedPtr GolangStringAnalyzer::try_create(AddressSet& string_data, Address a) {
  const int ptr = g_->ptr_size();
  const bool def_ptr = default_pointer(a);
  const bool undefined3 = (def_ptr && undefined_range(plus(a, ptr), plus(a, slice_len_ - 1))) || undefined_range(a, plus(a, slice_len_ - 1));
  const bool undefined2 = undefined3 || (def_ptr && undefined_range(plus(a, ptr), plus(a, string_len_ - 1))) || undefined_range(a, plus(a, string_len_ - 1));
  go::MappedPtr made;
  if (undefined3) {
    try {
      auto slice = g_->read<go::GoSlice>(a.offset);
      if (slice->len != 0 && slice->is_full() && slice->is_valid()) made = slice;
    } catch (const go::IoError&) {
    }
  }
  if (made == nullptr && undefined2) {
    try {
      auto str = g_->read<go::GoString>(a.offset);
      if (str->is_valid(string_data, valid_string)) made = str;
    } catch (const go::IoError&) {
    }
  }
  if (made != nullptr) {
    const bool is_slice = std::dynamic_pointer_cast<go::GoSlice>(made) != nullptr;
    if (option_bool("Markup slices") || !is_slice) {
      s_->markup(made, false);
      if (auto str = std::dynamic_pointer_cast<go::GoString>(made)) {
        if (const auto range = str->data_range()) string_data.remove(range->first, range->second);
      }
    }
  }
  return made;
}

std::shared_ptr<go::GoString> GolangStringAnalyzer::try_inline(const AddressSet& body, AddressSet& string_data, Address at, Address insn) {
  listing::ListingModel& model = m_->model();
  program::InstructionReader& reader = model.instruction_reader();
  const auto next = model.next_instruction(insn);
  if (!next || !body.contains(*next)) return nullptr;
  const auto get = [&](Address a) -> std::shared_ptr<const program::Instruction> {
    const program::InstructionReader::Stored* s = reader.find(a);
    if (s == nullptr) return nullptr;
    auto v = reader.view(*s);
    return v ? *v : nullptr;
  };
  const auto i1 = get(insn);
  const auto i2 = get(*next);
  if (i1 == nullptr || i2 == nullptr) return nullptr;
  // getRegisterFromInstr: a two operand instruction whose first is a register.
  const auto reg_of = [](const program::Instruction& i) -> const program::Register* {
    if (i.operands.size() != 2 || i.op_register.empty() || i.op_register[0] == nullptr || (i.op_dynamic.size() > 0 && i.op_dynamic[0])) return nullptr;
    return i.op_register[0];
  };
  const program::Register* addr_reg = reg_of(*i1);
  const program::Register* len_reg = alloc_->next_int_param_register(addr_reg);
  const program::Register* second = reg_of(*i2);
  if (len_reg == nullptr || second == nullptr) return nullptr;
  // Register.contains: it or one of its children.
  bool contains = second == len_reg;
  for (const program::Register* r = second; !contains && r != nullptr && r->parent >= 0;) {
    r = &m_->program().registers().all()[static_cast<std::size_t>(r->parent)];
    contains = r == len_reg;
  }
  if (!contains) return nullptr;
  // getScalarFromInstr: the second operand's scalar, unsigned; -1 for none.
  std::int64_t len = -1;
  if (i2->operands.size() == 2 && !i2->operands[1].empty() && i2->operands[1].front().kind == program::OpObject::Kind::Scalar && i2->op_register[1] == nullptr &&
      !(i2->op_address.size() > 1 && i2->op_address[1]) && !(i2->op_dynamic.size() > 1 && i2->op_dynamic[1])) {
    len = static_cast<std::int64_t>(i2->operands[1].front().scalar.value);
  }
  try {
    auto str = std::make_shared<go::GoString>();
    str->mapper = g_.get();
    str->mapping = &g_->require_mapping("GoString");
    str->structure = str->mapping->structure;
    str->artificial = true;
    str->start = static_cast<std::uint64_t>(-1);
    str->str = static_cast<std::int64_t>(at.offset);
    str->len = len;
    if (str->is_valid_inline(string_data, valid_string)) return str;
  } catch (const go::IoError&) {
  }
  return nullptr;
}

int GolangStringAnalyzer::markup_function(const program::Function& f) {
  listing::ListingModel& model = m_->model();
  int count = 0;
  AddressSet string_data = g_->string_data_range();
  const AddressSet valid = g_->string_struct_range();
  AddressSet body;
  for (const auto& [first, last] : f.body) body.add(first, last);
  // getReferenceIterator(entry): references from the entry on, until one isn't in the body.
  std::vector<program::Reference> refs;
  for (auto it = model.references().from().lower_bound(f.entry); it != model.references().from().end(); ++it) {
    if (!body.contains(it->first)) break;
    for (const program::Reference& r : it->second) refs.push_back(r);
  }
  for (const program::Reference& r : refs) {
    if (model.ref_type_name(r.type) != "DATA") continue;
    const Address a = r.to;
    if (!valid.contains(a) || !can_create_at(a)) continue;
    if (try_create(string_data, a) != nullptr) {
      ++count;
      continue;
    }
    if (!string_data.contains(a)) continue;
    const auto insn = model.instruction_over(r.from);
    if (!insn) continue;
    if (auto str = try_inline(body, string_data, a, *insn)) {
      str->additional_markup(*s_);
      ++count;
    }
  }
  return count;
}

int GolangStringAnalyzer::markup_data_segments() {
  AddressSet structs = g_->string_struct_range();
  structs.remove(s_->marked_up());
  AddressSet string_data = g_->string_data_range();
  const int align = g_->ptr_size();
  int strings = 0;
  const auto delete_from_min = [](AddressSet& s, Address to) {
    if (s.empty()) return;
    const Address min = s.first();
    if (to < min) return;
    s.remove(min, to);
  };
  while (true) {
    g_->check_canceled();
    // alignStartOfSet.
    bool aligned = false;
    while (!structs.empty()) {
      const Address min = structs.first();
      const int mod = static_cast<int>(min.offset % static_cast<std::uint64_t>(align));
      if (mod == 0) {
        aligned = true;
        break;
      }
      const auto range = structs.ranges().front();
      const Address target{min.space, min.offset + static_cast<std::uint64_t>(align - mod - 1)};
      delete_from_min(structs, target <= range.last ? target : range.last);
    }
    if (!aligned) break;
    const Address a = structs.first();
    delete_from_min(structs, a);
    go::MappedPtr made = try_create(string_data, a);
    if (made != nullptr) {
      delete_from_min(structs, Address{a.space, a.offset + static_cast<std::uint64_t>(made->length() - 1)});
      if (std::dynamic_pointer_cast<go::GoString>(made)) ++strings;
    } else {
      const program::DefinedData* d = m_->model().defined_data_containing(a);
      if (d != nullptr) delete_from_min(structs, Address{d->address.space, d->address.offset + static_cast<std::uint64_t>(d->length - 1)});
    }
  }
  return strings;
}

}  // namespace

void add_golang_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<GolangSymbolAnalyzer>());
  out.push_back(std::make_unique<GolangStringAnalyzer>());
}

}  // namespace geryon::analysis
