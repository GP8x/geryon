// RecoveredClassHelper's constructor and destructor identification, as
// RTTIWindowsClassRecoverer.processConstructorAndDestructors runs it. The sets the reference keys
// by function keep insertion order; Function.getCalledFunctions and getCallingFunctions, which the
// reference doesn't patch, iterate by identity hash, so only their membership is used here.

#include <algorithm>
#include <cstdio>
#include <cstdlib>

#include "analyzers/analyzers.hh"
#include "classes/recovery.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/auto_structure.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/code_units.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::classes {

namespace {

constexpr std::string_view kBookmarkCategory = "RECOVERED CLASS";  // BOOKMARK_CATEGORY

[[nodiscard]] bool contains(const std::vector<Address>& list, Address a) { return std::ranges::find(list, a) != list.end(); }
[[nodiscard]] bool contains(const std::vector<ClassRef>& list, ClassRef c) { return std::ranges::find(list, c) != list.end(); }
void add_unique(std::vector<Address>& list, Address a) {
  if (!contains(list, a)) list.push_back(a);
}

/// containsString: a bookmark comment's "+"-separated pieces, a trailing space taking the
/// character before it with it (Java's substring(0, len - 2)), a leading one dropped.
[[nodiscard]] bool contains_string(const std::string& comment, const std::string& s) {
  std::size_t start = 0;
  while (start <= comment.size()) {
    std::size_t end = comment.find('+', start);
    if (end == std::string::npos) end = comment.size();
    std::string piece = comment.substr(start, end - start);
    if (!piece.empty() && piece.back() == ' ') piece = piece.size() >= 2 ? piece.substr(0, piece.size() - 2) : std::string();
    if (!piece.empty() && piece.front() == ' ') piece = piece.substr(1);
    if (piece == s) return true;
    start = end + 1;
  }
  return false;
}

}  // namespace

// Program access.

Recovery::~Recovery() {
  if (maker_) maker_->release();
}

Result<void> Recovery::write(const std::string& name, const std::function<Result<void>()>& body) {
  ++writes_;
  return m_.step(name, body);
}

std::shared_ptr<const decomp::DecodedFunction> Recovery::decompile(Address function) {
  // DecompilerScriptUtils: new DecompileOptions() from the program, the "decompile" style, a syntax
  // tree; one function at a time, between what's written.
  constexpr std::size_t kDecompileCache = 256;
  if (decompiled_at_ != writes_) {
    decompiled_.clear();
    decompiled_order_.clear();
    decompiled_at_ = writes_;
  }
  if (auto it = decompiled_.find(function); it != decompiled_.end()) {
    decompiled_order_.splice(decompiled_order_.begin(), decompiled_order_, it->second.second);
    return it->second.first;
  }
  const auto keep = [&](std::shared_ptr<const decomp::DecodedFunction> d) {
    decompiled_order_.push_front(function);
    decompiled_[function] = {d, decompiled_order_.begin()};
    if (decompiled_order_.size() > kDecompileCache) {
      decompiled_.erase(decompiled_order_.back());
      decompiled_order_.pop_back();
    }
    return d;
  };
  const program::Function* f = function_record(function);
  if (f == nullptr || m_.decompiler().binary.empty()) return keep(nullptr);
  if (!pool_) {
    decomp::DecompilerPool::Options options = analysis_pool_options(m_);
    options.processes = 1;
    options.hold_pcode = true;  // the same functions, decompiled again after each write
    auto pool = decomp::DecompilerPool::open(m_.model(), options);
    if (!pool) throw JavaException("java.lang.RuntimeException", pool.error().message);
    pool_ = std::move(*pool);
  }
  auto setup = std::make_shared<decomp::DecompileSetup>();
  setup->options = decomp::analysis_decompile_options(true);
  setup->syntax_tree = true;
  // Java asks for the C too (toggleCCode). Without it a decompile can come back different (a
  // vfunction's prototype on decompile.exe), so it's asked for though nothing here reads it.
  setup->c_code = true;
  std::optional<Result<decomp::Decompiled>> result;
  pool_->submit(*f, decomp::DecompilerPool::Priority::Batch, [&](const program::Function&, Result<decomp::Decompiled> done) { result = std::move(done); }, setup);
  pool_->wait();
  std::shared_ptr<const decomp::DecodedFunction> decoded;
  if (result && *result && (*result)->status == decomp::Decompiled::Status::Ok) {
    if (!ids_) ids_ = std::make_unique<decomp::Ids>(m_.program().profile());
    // Nothing here reads the C.
    if (auto d = decomp::decode_function(*ids_, m_.program().addresses(), (*result)->output, false)) decoded = std::make_shared<const decomp::DecodedFunction>(std::move(*d));
  }
  return keep(std::move(decoded));
}

namespace {

/// DataType.getDisplayName of a type the decompiler gives.
[[nodiscard]] std::string display_name(const decomp::HighType& t) {
  switch (t.kind) {
    case decomp::HighType::Kind::Void: return "void";
    case decomp::HighType::Kind::Pointer: return (t.target ? display_name(*t.target) : std::string("void")) + " *";
    case decomp::HighType::Kind::Array: return (t.target ? display_name(*t.target) : std::string("undefined")) + "[" + std::to_string(t.count) + "]";
    case decomp::HighType::Kind::Base: return t.name;
  }
  return t.name;
}

}  // namespace

std::optional<std::string> Recovery::decompiler_return_type(Address function) {
  const std::shared_ptr<const decomp::DecodedFunction> d = decompile(function);
  if (d == nullptr) return std::nullopt;
  return display_name(d->locals.return_type);
}

bool Recovery::is_fid_function(Address function) {
  if (!analysis_bookmarks_) bookmark_address_cache();
  return analysis_bookmarks_->contains({function, "Function ID Analyzer"});
}

const program::Function* Recovery::function_record(Address entry) { return m_.model().function_at(entry); }

bool Recovery::is_thunk(Address function) {
  const program::Function* f = function_record(function);
  return f != nullptr && f->thunked.has_value();
}

Address Recovery::thunked_function(Address function) {
  const program::FunctionManager& functions = m_.model().functions();
  const program::SymbolTable& table = m_.model().symbols();
  Address at = function;
  for (int depth = 0; depth < 64; ++depth) {
    const program::Function* f = m_.model().function_at(at);
    if (f == nullptr || !f->thunked) break;
    if (const program::Function* next = functions.find(*f->thunked)) {
      at = next->entry;
    } else if (const program::Symbol* s = table.find(*f->thunked)) {
      at = s->address;
      break;
    } else {
      break;
    }
  }
  return at;
}

std::vector<Recovery::Instruction> Recovery::instructions_in(Address function) {
  std::vector<Instruction> out;
  const program::Function* f = function_record(function);
  if (f == nullptr) return out;
  std::vector<std::pair<Address, Address>> body = f->body;
  std::ranges::sort(body);
  const auto& units = m_.model().code_units();
  for (const auto& [first, last] : body) {
    for (auto it = units.lower_bound(first); it != units.end() && it->first.space == first.space && it->first.offset <= last.offset; ++it) {
      const program::CodeUnit& cu = it->second;
      if (!cu.is_instruction()) continue;
      Instruction ins;
      ins.address = cu.address;
      if (const std::optional<std::string> flow = m_.model().flow_type_at(cu.address)) {
        const program::FlowTypeInfo info = program::flow_type_info(*flow);
        ins.call = info.call;
        ins.terminal = info.terminal;
      }
      if (cu.stored != nullptr) {
        if (auto view = m_.model().instruction_reader().view(*cu.stored)) ins.flow_override = (*view)->flow_override();
      }
      out.push_back(ins);
    }
  }
  return out;
}

std::optional<Address> Recovery::referenced_function(Address a, bool thunked) {
  const auto& from = m_.model().references().from();
  auto it = from.find(a);
  if (it == from.end() || it->second.empty()) return std::nullopt;
  const bool low_bit = m_.program().registers().find("LowBitCodeMode") != nullptr;
  for (const program::Reference& r : it->second) {
    check_canceled();
    Address to = r.to;
    if (to.space == nullptr) continue;
    if (low_bit) to = {to.space, to.offset & ~std::uint64_t{1}};
    if (defined_data_at(to) != nullptr) continue;
    if (function_record(to) == nullptr) continue;
    if (!thunked) return to;
    return is_thunk(to) ? thunked_function(to) : to;
  }
  return std::nullopt;
}

const AddressHashMap<Address>& Recovery::function_call_map(Address function, bool follow_thunks) {
  LinkedMap<Address, AddressHashMap<Address>>& cache = follow_thunks ? call_map_follow_ : call_map_dont_follow_;
  if (const AddressHashMap<Address>* found = cache.get(function)) return *found;
  AddressHashMap<Address> map;
  const auto& from = m_.model().references().from();
  for (const Instruction& ins : instructions_in(function)) {
    check_canceled();
    if (ins.call) {
      if (const std::optional<Address> called = referenced_function(ins.address, follow_thunks)) map.put(ins.address, *called);
      continue;
    }
    if (ins.flow_override == 3) {  // CALL_RETURN: what the jump goes on to is the rest of this function
      // getPrimaryReference(0)'s from address, the instruction itself.
      std::optional<Address> primary_from;
      if (auto it = from.find(ins.address); it != from.end()) {
        for (const program::Reference& r : it->second) {
          if (r.op == 0 && r.primary) primary_from = r.from;
        }
      }
      if (!primary_from) continue;
      if (const std::optional<Address> second = Recovery::referenced_function(*primary_from)) {
        const AddressHashMap<Address> rest = function_call_map(*second, false);
        for (const Address k : rest.keys()) map.put(k, *rest.get(k));
      }
    }
  }
  cache.put(function, std::move(map));
  return *cache.get(function);
}

bool Recovery::has_n_calls(Address function, int n) {
  int calls = 0;
  for (const Instruction& ins : instructions_in(function)) {
    check_canceled();
    if (ins.call && ++calls > n) return false;
  }
  return calls == n;
}

std::optional<Address> Recovery::called_function_by_call_order(Address function, int index, bool thunked) {
  int number = 0;
  for (const Instruction& ins : instructions_in(function)) {
    check_canceled();
    if (!ins.call) continue;
    if (++number == index) return referenced_function(ins.address, thunked);
  }
  return std::nullopt;
}

std::set<Address> Recovery::called_functions(Address function) {
  std::set<Address> out;
  const program::Function* f = function_record(function);
  if (f == nullptr) return out;
  const auto& from = m_.model().references().from();
  for (const auto& [first, last] : f->body) {
    for (auto it = from.lower_bound(first); it != from.end() && it->first.space == first.space && it->first.offset <= last.offset; ++it) {
      for (const program::Reference& r : it->second) {
        if (!program::flow_type_info(m_.model().ref_type_name(r.type)).call) continue;
        if (function_record(r.to) != nullptr) out.insert(r.to);
      }
    }
  }
  return out;
}

std::vector<Address> Recovery::calling_functions(Address function) {
  std::vector<Address> out;
  const auto& to = m_.model().references().to();
  auto it = to.find(function);
  if (it == to.end()) return out;
  for (const program::ReferenceTable::Source& s : it->second) {
    if (!program::flow_type_info(m_.model().ref_type_name(s.type)).call) continue;
    if (const std::optional<Address> caller = function_containing(s.from)) add_unique(out, *caller);
  }
  return out;
}

bool Recovery::does_function_a_call_function_b(Address a, Address b) {
  const std::set<Address> called = called_functions(a);
  if (called.contains(b)) return true;
  for (const Address f : called) {
    check_canceled();
    if (is_thunk(f) && thunked_function(f) == b) return true;
  }
  return false;
}

std::vector<Address> Recovery::function_thunk_addresses(Address function) {
  // FunctionManagerDB.getFunctionThunkAddresses(key, true): the thunks of the function, then the
  // thunks of each of those in turn.
  std::vector<Address> out;
  const program::Function* f = function_record(function);
  if (f == nullptr) return out;
  const program::SymbolTable& table = m_.model().symbols();
  std::vector<std::int64_t> pending{f->id};
  for (std::size_t i = 0; i < pending.size(); ++i) {
    const std::vector<std::int64_t>* thunks = table.thunks_to(pending[i]);
    if (thunks == nullptr) continue;
    for (const std::int64_t t : *thunks) {
      const program::Symbol* s = table.find(t);
      if (s == nullptr) continue;
      if (contains(out, s->address)) continue;
      out.push_back(s->address);
      pending.push_back(t);
    }
  }
  return out;
}

std::vector<Address> Recovery::vfunctions(Address vftable) {
  // getVfunctions: a set of the functions its slots point to, in slot order.
  std::vector<Address> out;
  const program::DefinedData* data = defined_data_at(vftable);
  const program::DataTypeManager& types = m_.model().types();
  if (data == nullptr) return out;
  const program::DataTypeRecord* t = types.find(types.typedef_base(data->type));
  if (t == nullptr) return out;
  std::vector<Address> slots;
  if (t->kind == program::TypeKind::Array) {
    const program::DataTypeRecord* e = types.find(types.typedef_base(t->target));
    if (t->count > 0 && (e == nullptr || e->kind != program::TypeKind::Pointer)) return out;
    const int el = std::max(types.length(t->target), t->length > 0 ? t->length : 1);
    for (int i = 0; i < t->count; ++i) slots.push_back({vftable.space, vftable.offset + static_cast<std::uint64_t>(i * el)});
  } else if (t->kind == program::TypeKind::Composite && !t->is_union) {
    for (const program::TypeComponent& c : t->components) {
      const program::DataTypeRecord* ct = types.find(types.typedef_base(c.type));
      if (ct == nullptr || ct->kind != program::TypeKind::Pointer) return out;
      slots.push_back({vftable.space, vftable.offset + static_cast<std::uint64_t>(c.offset)});
    }
  } else {
    return out;
  }
  for (const Address slot : slots) {
    check_canceled();
    if (const std::optional<Address> f = Recovery::referenced_function(slot)) add_unique(out, *f);
  }
  return out;
}

std::vector<Address> Recovery::all_vfunctions(const std::vector<Address>& vftables) {
  std::vector<Address> out;
  std::set<Address> seen;  // add_unique's, without searching the list each time
  for (const Address v : vftables) {
    check_canceled();
    auto it = all_vfunctions_.find(v);
    if (it == all_vfunctions_.end()) it = all_vfunctions_.emplace(v, vfunctions(v)).first;
    for (const Address f : it->second) {
      if (seen.insert(f).second) out.push_back(f);
    }
  }
  return out;
}

std::vector<Address> Recovery::functions_that_reference_address(Address a) {
  std::vector<Address> out;
  for (const Address from : references_to(a)) {
    check_canceled();
    std::optional<Address> f = function_containing(from);
    if (!f) continue;
    if (is_thunk(*f)) f = thunked_function(*f);
    add_unique(out, *f);
  }
  return out;
}

std::vector<Address> Recovery::all_possible_constructor_destructors(const std::vector<Address>& vftables) {
  std::vector<Address> out;
  if (vftables.empty()) return out;
  const std::vector<Address> all = all_vfunctions(vftables);
  const std::set<Address> vfs(all.begin(), all.end());
  std::set<Address> seen;
  for (const Address v : vftables) {
    check_canceled();
    for (const Address f : functions_that_reference_address(v)) {
      if (vfs.contains(f)) continue;
      if (!seen.insert(f).second) continue;
      out.push_back(f);
    }
  }
  return out;
}

std::vector<Address> Recovery::all_class_functions_with_vtable_ref(const std::vector<Address>& vftables) {
  std::vector<Address> out;
  for (const Address v : vftables) {
    check_canceled();
    for (const Address f : functions_that_reference_address(v)) add_unique(out, f);
  }
  return out;
}

std::optional<Address> Recovery::vftable_address(Address reference) const {
  const Address* v = vftable_ref_to_vftable_.get(reference);
  return v == nullptr ? std::nullopt : std::optional<Address>(*v);
}

ClassRef Recovery::vftable_class(Address vftable) const {
  const ClassRef* c = vftable_to_class_.get(vftable);
  return c == nullptr ? nullptr : *c;
}

std::vector<ClassRef> Recovery::classes_of(Address function) const {
  const std::vector<ClassRef>* list = function_to_classes_.get(function);
  return list == nullptr ? std::vector<ClassRef>{} : *list;
}

void Recovery::bookmark_address(Address a, const std::string& comment, const std::string& category) {
  // BookmarkManager.getBookmark(address, ANALYSIS, category): the program's, read once, then what
  // this run set.
  if (!analysis_bookmarks_) bookmark_address_cache();
  const auto found = analysis_bookmarks_->find({a, category});
  std::string text = comment;
  if (found != analysis_bookmarks_->end() && found->second != comment && !contains_string(found->second, comment)) text = found->second + " + " + comment;
  auto r = write("Set Bookmark", [&]() -> Result<void> { return m_.editor().set_bookmark(a, "Analysis", category, text); });
  if (!r) throw JavaException("java.lang.RuntimeException", r.error().message);
  (*analysis_bookmarks_)[{a, category}] = text;
}

void Recovery::bookmark_address_cache() {
  analysis_bookmarks_.emplace();
  auto all = m_.program().bookmarks();
  if (!all) throw JavaException("java.io.IOException", all.error().message);
  for (const program::Bookmark& b : *all) {
    if (b.type == "Analysis") (*analysis_bookmarks_)[{b.address, b.category}] = b.comment;
  }
}

void Recovery::add_destructor_to_class(ClassRef c, Address f) {
  RecoveredClass::add_unique(c->destructor_list, f);
  all_destructors_.push_back(f);
}

void Recovery::add_inlined_destructor_to_class(ClassRef c, Address f) {
  RecoveredClass::add_unique(c->inlined_destructor_list, f);
  all_inlined_destructors_.push_back(f);
}

void Recovery::add_inlined_constructor_to_class(ClassRef c, Address f) {
  RecoveredClass::add_unique(c->inlined_constructor_list, f);
  all_inlined_constructors_.push_back(f);
}

void Recovery::create_vftable_order_mapping(ClassRef c) {
  if (!c->has_vftable || c->class_offset_to_vftable.empty()) return;
  std::vector<std::pair<int, Address>> sorted = c->class_offset_to_vftable;
  std::ranges::sort(sorted, {}, &std::pair<int, Address>::first);
  int order = 0;
  for (const auto& [offset, vftable] : sorted) {
    // addOrderToVftableMapping: HashMap.put.
    bool replaced = false;
    for (auto& [o, a] : c->order_to_vftable) {
      if (o == order) {
        a = vftable;
        replaced = true;
      }
    }
    if (!replaced) c->order_to_vftable.emplace_back(order, vftable);
    ++order;
  }
}

void Recovery::add_constructor_to_class(ClassRef c, Address f) {
  if (contains(c->constructor_list, f)) return;
  if (c->order_to_vftable.empty()) create_vftable_order_mapping(c);
  c->constructor_list.push_back(f);
  all_constructors_.push_back(f);
}

// The steps.

void Recovery::trim_constructor_destructor_lists(const std::vector<ClassRef>& classes, const std::vector<Address>& vftables) {
  if (classes.empty()) return;
  const std::vector<Address> all = all_vfunctions(vftables);
  const std::set<Address> vfunctions_of_all(all.begin(), all.end());
  for (const ClassRef c : classes) {
    check_canceled();
    std::vector<Address>& list = c->constructor_and_destructor_list;
    for (auto it = list.begin(); it != list.end();) {
      check_canceled();
      if (!vfunctions_of_all.contains(*it)) {
        ++it;
        continue;
      }
      RecoveredClass::remove(c->indeterminate_list, *it);
      it = list.erase(it);
    }
  }
}

std::vector<Address> Recovery::functions_using_symbol_name(const std::string& name) {
  // getSymbolIterator(): every symbol by id; a function at each one so named.
  std::vector<Address> out;
  for (const program::Symbol& s : m_.model().symbols().all()) {
    if (symbol_name(s) != name) continue;
    if (function_record(s.address) != nullptr) add_unique(out, s.address);
  }
  return out;
}

std::vector<Address> Recovery::thunks_to(Address function) {
  std::vector<Address> out;
  const auto& from = m_.model().references().from();
  for (const Address ref_from : references_to(function)) {
    check_canceled();
    if (!m_.model().is_instruction(ref_from)) continue;
    const std::optional<Address> thunk = function_containing(ref_from);
    if (!thunk) continue;
    bool is = false;
    const std::optional<std::string> flow = m_.model().flow_type_at(ref_from);
    if (flow && *flow == "UNCONDITIONAL_JUMP" && is_thunk(*thunk)) is = true;
    if (!is) {
      int override = 0;
      const auto& units = m_.model().code_units();
      if (auto u = units.find(ref_from); u != units.end() && u->second.stored != nullptr) {
        if (auto view = m_.model().instruction_reader().view(*u->second.stored)) override = (*view)->flow_override();
      }
      if (override == 2 || override == 3) {  // CALL, CALL_RETURN
        if (called_functions(*thunk).size() > 1) continue;
        is = true;
      }
    }
    (void)from;
    if (is) {
      add_unique(out, *thunk);
      for (const Address t : thunks_to(*thunk)) add_unique(out, t);
    }
  }
  return out;
}

std::vector<Address> Recovery::all_thunk_functions(Address function) {
  std::vector<Address> out;
  for (const Address a : function_thunk_addresses(function)) {
    check_canceled();
    if (function_record(a) != nullptr) add_unique(out, a);
  }
  return out;
}

void Recovery::determine_operator_delete_and_new_functions(const std::vector<Address>& vftables) {
  // getTwoCallCommonFunctionsUsingVftables.
  std::vector<Address> two_call;
  for (const Address v : vftables) {
    check_canceled();
    const std::vector<Address> cds = functions_that_reference_address(v);
    const std::vector<Address> vfs = vfunctions(v);
    for (const Address f : cds) {
      check_canceled();
      if (!contains(vfs, f)) continue;
      if (!has_n_calls(f, 2)) continue;
      add_unique(two_call, f);
    }
  }
  std::optional<std::vector<Address>> possible;
  // findOperatorDeletes.
  std::vector<Address> deletes = functions_using_symbol_name("operator_delete");
  if (deletes.empty()) {
    std::vector<Address> frees = functions_using_symbol_name("_free");
    for (const Address f : functions_using_symbol_name("_free_base")) add_unique(frees, f);
    for (const Address f : frees) {
      check_canceled();
      for (const Address t : thunks_to(f)) add_unique(deletes, t);
    }
  }
  if (deletes.empty()) {
    for (const Address external_free : functions_using_symbol_name("free")) {
      const program::Function* ef = function_record(external_free);
      if (ef == nullptr || !ef->external) continue;
      for (const Address a : function_thunk_addresses(external_free)) {
        check_canceled();
        add_unique(deletes, a);
        for (const Address t : thunks_to(a)) {
          check_canceled();
          if (is_thunk(t)) add_unique(deletes, t);
        }
      }
    }
  }
  if (deletes.empty()) {
    // findOperatorDeletesUsingCalledCommonFunction. Java counts the first called function but
    // records the second as the most common (a slip it keeps: the count picks which).
    possible = all_possible_constructor_destructors(vftables);
    if (!two_call.empty()) {
      int numbered = 0, highest = 0;
      std::optional<Address> most;
      LinkedMap<Address, int> counts;
      for (const Address f : two_call) {
        check_canceled();
        const std::optional<Address> first = called_function_by_call_order(f, 1, true);
        if (!first) continue;
        const std::optional<Address> second = called_function_by_call_order(f, 2, false);
        if (!second) continue;
        if (contains(*possible, *first)) {
          ++numbered;
          int* c = counts.get(*first);
          const int count = c == nullptr ? 1 : *c + 1;
          counts.put(*first, count);
          if (highest < count) {
            highest = count;
            most = *second;
          }
        }
      }
      if (highest > numbered / 2 && most) {
        add_unique(deletes, *most);
        for (const Address t : all_thunk_functions(*most)) add_unique(deletes, t);
      }
    }
  }
  operator_deletes_ = deletes;
  for (const Address f : deletes) {
    check_canceled();
    bookmark_address(f, "operator_delete function", "operator_delete identification");
  }
  // findOperatorNews.
  std::vector<Address> news = functions_using_symbol_name("operator_new");
  if (news.empty()) {
    std::vector<Address> callnewh = functions_using_symbol_name("__callnewh");
    for (const Address f : functions_using_symbol_name("_callnewh")) add_unique(callnewh, f);
    const std::vector<Address> mallocs = functions_using_symbol_name("malloc");
    if (!callnewh.empty() && !mallocs.empty()) {
      std::vector<Address> callers_of_callnewh;
      for (const Address f : callnewh) {
        check_canceled();
        for (const Address c : calling_functions(f)) add_unique(callers_of_callnewh, c);
      }
      for (const Address m : mallocs) {
        check_canceled();
        for (const Address c : calling_functions(m)) {
          if (contains(callers_of_callnewh, c)) add_unique(news, c);
        }
      }
    }
  }
  if (news.empty()) {
    if (!possible) possible = all_possible_constructor_destructors(vftables);
    if (!two_call.empty()) {
      int numbered = 0, highest = 0;
      std::optional<Address> most;
      LinkedMap<Address, int> counts;
      for (const Address f : two_call) {
        check_canceled();
        const std::optional<Address> first = called_function_by_call_order(f, 1, false);
        if (!first) continue;
        const std::optional<Address> second = called_function_by_call_order(f, 2, true);
        if (!second) continue;
        if (contains(*possible, *second)) {
          ++numbered;
          int* c = counts.get(*first);
          const int count = c == nullptr ? 1 : *c + 1;
          counts.put(*first, count);
          if (highest < count) {
            highest = count;
            most = *first;
          }
        }
      }
      if (highest > numbered / 2 && most) {
        add_unique(news, *most);
        for (const Address t : all_thunk_functions(*most)) add_unique(news, t);
      }
    }
  }
  operator_news_ = news;
  for (const Address f : news) {
    check_canceled();
    bookmark_address(f, "operator_new function", "operator_new identification");
  }
}

void Recovery::process_found_destructor(Address destructor, Address) {
  const std::vector<ClassRef> classes = classes_of(destructor);
  if (classes.size() == 1) {
    add_destructor_to_class(classes[0], destructor);
    RecoveredClass::remove(classes[0]->indeterminate_list, destructor);
  }
}

bool Recovery::process_deleting_destructor(ClassRef c, Address vfunction, const std::vector<Address>& with_vftable_refs) {
  bool deleting = false;
  if (contains(with_vftable_refs, vfunction)) {
    RecoveredClass::add_unique(c->deleting_destructors, vfunction);
    RecoveredClass::remove(c->constructor_and_destructor_list, vfunction);
    RecoveredClass::remove(c->indeterminate_list, vfunction);
    const std::vector<Address>* refs = vftable_references(vfunction);
    if (refs == nullptr) return false;
    for (const Address r : std::vector<Address>(*refs)) {
      check_canceled();
      const std::optional<Address> v = vftable_address(r);
      if (!v) continue;
      if (contains(c->vftable_addresses, *v)) {
        RecoveredClass::add_unique(c->inlined_destructor_list, vfunction);
        deleting = true;
      } else {
        const ClassRef parent = vftable_class(*v);
        if (parent == nullptr) throw JavaException("java.lang.NullPointerException", "no class for vftable " + program::ghidra_address_string(*v));
        RecoveredClass::add_unique(parent->inlined_destructor_list, vfunction);
        RecoveredClass::remove(parent->constructor_and_destructor_list, vfunction);
        RecoveredClass::remove(parent->indeterminate_list, vfunction);
        deleting = true;
      }
    }
  } else {
    for (const Address f : std::vector<Address>(c->constructor_and_destructor_list)) {
      check_canceled();
      if (does_function_a_call_function_b(vfunction, f)) {
        RecoveredClass::add_unique(c->deleting_destructors, vfunction);
        add_destructor_to_class(c, f);
        RecoveredClass::remove(c->indeterminate_list, f);
        deleting = true;
      }
    }
  }
  return deleting;
}

void Recovery::find_deleting_destructors(const std::vector<ClassRef>& classes, const std::vector<Address>& vftables) {
  if (classes.empty()) return;
  const std::vector<Address> possible = all_possible_constructor_destructors(vftables);
  const std::vector<Address> with_refs = all_class_functions_with_vtable_ref(vftables);
  const std::vector<Address> deletes = operator_deletes_.value_or(std::vector<Address>{});
  for (const ClassRef c : classes) {
    check_canceled();
    const std::vector<std::optional<Address>> vfunctions = c->all_virtual_functions;
    for (const std::optional<Address>& vf : vfunctions) {
      check_canceled();
      if (!vf) continue;  // a null slot (a fix to Ghidra's script)
      const AddressHashMap<Address> calls = function_call_map(*vf, false);
      if (calls.size() == 0) continue;
      // getAddressesOfListedFunctionsInMap.
      std::vector<Address> delete_calls;
      const std::vector<Address> call_sites = calls.keys();
      for (const Address site : call_sites) {
        if (contains(deletes, *calls.get(site))) delete_calls.push_back(site);
      }
      if (delete_calls.empty()) continue;
      std::ranges::sort(delete_calls);
      std::optional<Address> first_vftable_ref;
      if (std::vector<Address>* refs = vftable_references_mut(*vf)) {
        std::ranges::sort(*refs);  // Collections.sort on the stored list
        if (!refs->empty()) first_vftable_ref = (*refs)[0];
      }
      // getPossibleCalledDestructors: the calls before the first to operator delete and not
      // before the first vftable reference, by address; their functions, thunks followed.
      std::vector<Address> called_destructors;
      {
        std::vector<Address> sites;
        for (const Address s : call_sites) {
          if (!contains(delete_calls, s)) sites.push_back(s);
        }
        std::ranges::sort(sites);
        for (const Address s : sites) {
          check_canceled();
          if (s.offset > delete_calls[0].offset) continue;
          if (first_vftable_ref && first_vftable_ref->offset > s.offset) continue;
          Address f = *calls.get(s);
          if (is_thunk(f)) f = thunked_function(f);
          add_unique(called_destructors, f);
        }
      }
      if (process_deleting_destructor(c, *vf, with_refs)) {
        for (const Address d : called_destructors) {
          check_canceled();
          if (contains(possible, d)) process_found_destructor(d, *vf);
        }
        continue;
      }
      if (!contains(with_refs, *vf) && delete_calls.size() == 1 && calls.size() == 2 && called_destructors.size() == 1) {
        RecoveredClass::add_unique(c->deleting_destructors, *vf);
        const Address destructor = called_destructors[0];
        if (!first_vftable_ref && !contains(possible, destructor)) {
          c->vbase_destructor = destructor;
          continue;
        }
        if (contains(possible, destructor)) process_found_destructor(destructor, *vf);
      }
    }
  }
}

void Recovery::find_destructors_using_atexit_called_functions(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    for (auto it = c->indeterminate_list.begin(); it != c->indeterminate_list.end();) {
      if (contains(atexit_called_functions_, *it)) {
        RecoveredClass::add_unique(c->non_this_destructors, *it);
        it = c->indeterminate_list.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = c->indeterminate_inline_list.begin(); it != c->indeterminate_inline_list.end();) {
      if (contains(atexit_called_functions_, *it)) {
        add_inlined_destructor_to_class(c, *it);
        it = c->indeterminate_inline_list.erase(it);
      } else {
        ++it;
      }
    }
  }
}

std::vector<Address> Recovery::called_functions_in_order(Address function) {
  // getCalledFunctions(callingFunction): each call's function, thunks followed, as a set.
  std::vector<Address> out;
  for (const Instruction& ins : instructions_in(function)) {
    check_canceled();
    if (!ins.call) continue;
    if (const std::optional<Address> f = referenced_function(ins.address, true)) add_unique(out, *f);
  }
  return out;
}

bool Recovery::calls_own_constructor_or_destructor(ClassRef c, Address function) {
  const std::vector<Address> called = called_functions_in_order(function);
  for (const Address f : c->constructor_and_destructor_list) {
    check_canceled();
    if (contains(called, f)) return true;
  }
  return false;
}

bool Recovery::are_vftables_in_same_class(const std::vector<Address>& references) const {
  std::vector<ClassRef> classes;
  for (const Address r : references) {
    const std::optional<Address> v = vftable_address(r);
    const ClassRef c = v ? vftable_class(*v) : nullptr;
    if (!contains(classes, c)) classes.push_back(c);
  }
  return classes.size() <= 1;
}

void Recovery::separate_inlined_constructor_destructors(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    for (auto it = c->indeterminate_list.begin(); it != c->indeterminate_list.end();) {
      check_canceled();
      const Address f = *it;
      const std::vector<Address>* refs = vftable_references(f);
      if (refs == nullptr) {
        ++it;
        continue;
      }
      if (calls_own_constructor_or_destructor(c, f)) {
        RecoveredClass::add_unique(c->indeterminate_inline_list, f);
        it = c->indeterminate_list.erase(it);
        continue;
      }
      if (refs->size() > 1 && !are_vftables_in_same_class(*refs)) {
        RecoveredClass::add_unique(c->indeterminate_inline_list, f);
        it = c->indeterminate_list.erase(it);
        continue;
      }
      if (const std::optional<std::string> ret = decompiler_return_type(f)) {
        if (ret->find('*') != std::string::npos && !is_fid_function(f)) {
          ++it;
          continue;
        }
        if (*ret == "void") {
          ++it;
          continue;
        }
        RecoveredClass::add_unique(c->indeterminate_inline_list, f);
        it = c->indeterminate_list.erase(it);
        continue;
      }
      ++it;
    }
  }
}

std::vector<Address> Recovery::all_class_constructors(const RecoveredClass& c) {
  std::vector<Address> out = c.constructor_list;
  out.insert(out.end(), c.inlined_constructor_list.begin(), c.inlined_constructor_list.end());
  return out;
}

std::vector<Address> Recovery::all_class_destructors(const RecoveredClass& c) {
  std::vector<Address> out = c.destructor_list;
  out.insert(out.end(), c.non_this_destructors.begin(), c.non_this_destructors.end());
  out.insert(out.end(), c.inlined_destructor_list.begin(), c.inlined_destructor_list.end());
  return out;
}

std::vector<Address> Recovery::possible_parent_constructors(Address function) {
  std::vector<Address> out;
  std::vector<Address>* refs = vftable_references_mut(function);
  if (refs == nullptr) return out;
  std::ranges::sort(*refs);
  const Address min = (*refs)[0];
  for (const Instruction& ins : instructions_in(function)) {
    check_canceled();
    if (!(ins.address < min)) return out;
    if (!ins.call) continue;
    const std::optional<Address> called = referenced_function(ins.address, true);
    if (!called || vftable_references(*called) == nullptr) continue;
    out.push_back(*called);
  }
  return out;
}

std::vector<Address> Recovery::possible_parent_destructors(Address function) {
  std::vector<Address> out;
  std::vector<Address>* refs = vftable_references_mut(function);
  if (refs == nullptr) return out;
  std::ranges::sort(*refs, std::greater<>());
  const Address max = (*refs)[0];
  for (const Instruction& ins : instructions_in(function)) {
    check_canceled();
    if (!(max < ins.address)) continue;
    if (!ins.call) continue;
    const std::optional<Address> called = referenced_function(ins.address, true);
    if (!called || vftable_references(*called) == nullptr) continue;
    out.push_back(*called);
  }
  return out;
}

bool Recovery::process_constructors_and_destructors_using_parent(ClassRef c, ClassRef parent) {
  if (parent == nullptr) return false;
  LinkedMap<Address, Address> child_parent_constructors, child_parent_destructors;
  std::vector<Address> functions = c->constructor_and_destructor_list;
  std::erase_if(functions, [&](Address f) { return contains(c->indeterminate_inline_list, f); });
  const std::vector<Address> parent_functions = parent->constructor_and_destructor_list;
  const std::vector<Address> parent_constructors = all_class_constructors(*parent);
  const std::vector<Address> parent_destructors = all_class_destructors(*parent);
  const std::vector<Address> child_constructors = all_class_constructors(*c);
  const std::vector<Address> child_destructors = all_class_destructors(*c);
  // getFunctionOnBothLists: the one function, of the distinct ones in the first, also in the second.
  const auto on_both = [&](const std::vector<Address>& a, const std::vector<Address>& b) -> std::optional<Address> {
    std::vector<Address> common;
    for (const Address f : a) {
      if (contains(b, f) && !contains(common, f)) common.push_back(f);
    }
    return common.size() == 1 ? std::optional<Address>(common[0]) : std::nullopt;
  };
  for (const Address f : functions) {
    check_canceled();
    std::vector<Address> possible = possible_parent_constructors(f);
    std::erase_if(possible, [&](Address x) { return contains(parent_destructors, x); });
    if (const std::optional<Address> pc = on_both(possible, parent_functions); pc && !contains(child_destructors, f)) {
      child_parent_constructors.put(f, *pc);
      continue;
    }
    std::vector<Address> possible_d = possible_parent_destructors(f);
    std::erase_if(possible_d, [&](Address x) { return contains(parent_constructors, x); });
    if (const std::optional<Address> pd = on_both(possible_d, parent_functions); pd && !contains(child_constructors, f)) {
      child_parent_destructors.put(f, *pd);
      continue;
    }
  }
  for (const auto& [child, parent_constructor] : child_parent_constructors.entries()) {
    check_canceled();
    add_constructor_to_class(c, child);
    RecoveredClass::remove(c->indeterminate_list, child);
    add_constructor_to_class(parent, parent_constructor);
    RecoveredClass::remove(parent->indeterminate_list, parent_constructor);
  }
  for (const auto& [child, parent_destructor] : child_parent_destructors.entries()) {
    check_canceled();
    add_destructor_to_class(c, child);
    RecoveredClass::remove(c->indeterminate_list, child);
    add_destructor_to_class(parent, parent_destructor);
    RecoveredClass::remove(parent->indeterminate_list, parent_destructor);
  }
  return true;
}

void Recovery::process_regular_constructors_and_destructors_using_call_order(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    const std::vector<ClassRef> parents = c->parent_list;
    for (const ClassRef parent : parents) {
      check_canceled();
      process_constructors_and_destructors_using_parent(c, parent);
    }
  }
}

int Recovery::num_instructions_apart(Address a, Address b) {
  // getInstructionAfter(ref1), counted until one holds ref2.
  int apart = 0;
  std::optional<Address> ins = m_.model().next_instruction(a);
  while (ins) {
    check_canceled();
    const int length = m_.model().instruction_length(*ins);
    const Address last{ins->space, ins->offset + static_cast<std::uint64_t>(std::max(length, 1) - 1)};
    if (b.space == ins->space && b.offset >= ins->offset && b.offset <= last.offset) break;
    ++apart;
    ins = m_.model().next_instruction(last);
  }
  return apart;
}

ClassRef Recovery::ancestor_class_with_given_function(ClassRef c, Address function) {
  // Java removes the class from the function's stored list of classes: later readers see that.
  std::vector<ClassRef>* list = function_to_classes_.get(function);
  if (list == nullptr) return nullptr;
  if (auto it = std::ranges::find(*list, c); it != list->end()) list->erase(it);
  if (list->empty()) return nullptr;
  if (list->size() == 1) return (*list)[0];
  std::vector<ClassRef> parents;
  for (const auto& [parent, _] : c->class_hierarchy_map.entries()) parents.push_back(parent);
  for (const ClassRef parent : parents) {
    check_canceled();
    if (contains(parent->constructor_list, function) || contains(parent->destructor_list, function)) return parent;
  }
  const std::vector<ClassRef>& ancestors = c->class_hierarchy;
  if (ancestors.size() <= 1) return c;
  for (std::size_t i = 1; i < ancestors.size(); ++i) {
    check_canceled();
    const ClassRef ancestor = ancestors[i];
    if (contains(parents, ancestor)) continue;
    if (contains(ancestor->constructor_list, function) || contains(ancestor->destructor_list, function)) return ancestor;
  }
  return nullptr;
}

AddressHashMap<Recovery::ReferencedClassObject> Recovery::reference_to_referenced_objects_map(ClassRef c, Address function) {
  AddressHashMap<ReferencedClassObject> map;
  const std::vector<Address>* refs = vftable_references(function);
  if (refs == nullptr) return map;
  for (const Address r : std::vector<Address>(*refs)) {
    check_canceled();
    const std::optional<Address> vftable = single_referenced_address(r);
    if (!vftable) continue;
    map.put(r, {r, vftable_class(*vftable), std::nullopt, *vftable});
  }
  // dedupeMap: a reference to the same class's vftable within three instructions of the last.
  {
    std::vector<Address> sorted = map.keys();
    std::ranges::sort(sorted);
    ClassRef last_class = nullptr;
    std::optional<Address> last_ref;
    for (const Address r : sorted) {
      check_canceled();
      const ReferencedClassObject* o = map.get(r);
      const ClassRef current = o->containing;
      if (last_class != nullptr && last_class == current && num_instructions_apart(*last_ref, r) <= 3) map.remove(r);
      last_class = current;
      last_ref = r;
    }
  }
  const AddressHashMap<Address> calls = function_call_map(function, true);
  if (calls.empty()) return map;
  for (const Address site : calls.keys()) {
    check_canceled();
    const Address called = *calls.get(site);
    if (vftable_references(called) == nullptr) continue;
    const ClassRef ancestor = ancestor_class_with_given_function(c, called);
    if (ancestor == nullptr) continue;
    map.put(site, {site, ancestor, called, called});
  }
  return map;
}

void Recovery::process_inline_constructor(ClassRef, Address function, const AddressHashMap<ReferencedClassObject>& map) {
  if (map.empty()) return;
  std::vector<Address> to_vftables;
  for (const Address r : map.keys()) {
    check_canceled();
    if (vftable_address(r)) to_vftables.push_back(r);
  }
  if (to_vftables.empty()) return;
  std::ranges::sort(to_vftables);
  const Address last = to_vftables.back();
  for (const Address r : to_vftables) {
    check_canceled();
    const ClassRef referenced = map.get(r)->containing;
    if (referenced == nullptr) throw JavaException("java.lang.NullPointerException", "no class for a vftable reference");
    if (r == last) {
      add_constructor_to_class(referenced, function);
    } else {
      add_inlined_constructor_to_class(referenced, function);
    }
    RecoveredClass::remove(referenced->indeterminate_inline_list, function);
  }
}

void Recovery::process_inline_destructor(ClassRef, Address function, const AddressHashMap<ReferencedClassObject>& map) {
  if (map.empty()) return;
  std::vector<Address> to_vftables;
  for (const Address r : map.keys()) {
    check_canceled();
    if (vftable_address(r)) to_vftables.push_back(r);
  }
  if (to_vftables.empty()) return;
  std::ranges::sort(to_vftables, std::greater<>());
  const Address last = to_vftables.back();
  for (const Address r : to_vftables) {
    check_canceled();
    const ClassRef referenced = map.get(r)->containing;
    if (referenced == nullptr) throw JavaException("java.lang.NullPointerException", "no class for a vftable reference");
    if (r == last) {
      add_destructor_to_class(referenced, function);
    } else {
      add_inlined_destructor_to_class(referenced, function);
    }
    RecoveredClass::remove(referenced->indeterminate_inline_list, function);
  }
}

void Recovery::create_listed_constructor_functions(const AddressHashMap<ReferencedClassObject>& map, const std::vector<Address>& references) {
  for (const Address r : references) {
    check_canceled();
    const ReferencedClassObject* o = map.get(r);
    const ClassRef c = o->containing;
    if (!o->function) continue;
    const Address constructor = *o->function;
    if (contains(c->indeterminate_list, constructor)) {
      add_constructor_to_class(c, constructor);
      RecoveredClass::remove(c->indeterminate_list, constructor);
      continue;
    }
    if (contains(c->indeterminate_inline_list, constructor)) process_inline_constructor(c, constructor, map);
  }
}

void Recovery::create_listed_destructor_functions(const AddressHashMap<ReferencedClassObject>& map, const std::vector<Address>& references) {
  for (const Address r : references) {
    check_canceled();
    const ReferencedClassObject* o = map.get(r);
    const ClassRef c = o->containing;
    if (!o->function) continue;
    const Address destructor = *o->function;
    if (contains(c->indeterminate_list, destructor)) {
      add_destructor_to_class(c, destructor);
      RecoveredClass::remove(c->indeterminate_list, destructor);
      continue;
    }
    if (contains(c->indeterminate_inline_list, destructor)) process_inline_destructor(c, destructor, map);
  }
}

std::optional<Address> Recovery::first_vftable_reference_in_function(Address function) {
  std::vector<Address>* refs = vftable_references_mut(function);
  if (refs == nullptr) throw JavaException("java.lang.NullPointerException", "no vftable references");
  std::ranges::sort(*refs);
  return (*refs)[0];
}

namespace {

constexpr int kCopyOp = 1, kStoreOp = 3, kCastOp = 64, kPtrsubOp = 66;

}  // namespace

std::optional<Recovery::LoadsStores> Recovery::run_fill_out_structure_helper(Address function, Address first_vftable_reference) {
  const std::optional<Address> vftable = vftable_address(first_vftable_reference);
  if (!vftable) return std::nullopt;
  const std::shared_ptr<const decomp::DecodedFunction> high_ptr = decompile(function);
  if (high_ptr == nullptr || !high_ptr->tree) return std::nullopt;
  const decomp::DecodedFunction high = *high_ptr;  // later decompiles replace the cache's
  const decomp::HighTree& tree = *high.tree;
  std::vector<int> variables;
  // getFunctionPrototype().getParam(0).getHighVariable(): the first parameter's symbol's variable.
  if (!high.locals.params.empty()) {
    const int sym = high.locals.params[0];
    if (sym >= 0 && static_cast<std::size_t>(sym) < high.locals.symbols.size()) {
      const int v = decomp::symbol_variable(tree, high.locals.symbols[static_cast<std::size_t>(sym)].id);
      if (v >= 0) variables.push_back(v);
    }
  }
  // getVariableThatStoresVftablePointer: each STORE at the reference, its pointer (a CAST's input).
  for (const decomp::HighOp& op : tree.ops) {
    check_canceled();
    if (op.code != kStoreOp || op.address != first_vftable_reference || op.inputs.size() < 2) continue;
    int input = op.inputs[1];
    const decomp::HighVarnode& vn = tree.varnodes[static_cast<std::size_t>(input)];
    if (vn.def >= 0 && tree.ops[static_cast<std::size_t>(vn.def)].code == kCastOp && !tree.ops[static_cast<std::size_t>(vn.def)].inputs.empty()) {
      input = tree.ops[static_cast<std::size_t>(vn.def)].inputs[0];
    }
    const int h = tree.varnodes[static_cast<std::size_t>(input)].high;
    if (h >= 0) variables.push_back(h);
  }
  const program::Function* f = function_record(function);
  if (f == nullptr) return std::nullopt;
  edit::AutoStructureOptions options;
  options.class_for_this = false;
  const edit::DecompileFor callee = [&](const program::Function& g) -> Result<decomp::DecodedFunction> {
    const std::shared_ptr<const decomp::DecodedFunction> d = decompile(g.entry);
    if (d == nullptr) return fail(Errc::Internal, "the decompiler failed");
    return *d;
  };
  // getAssignedAddressFromPcode: a constant, or what a CAST or COPY or a PTRSUB's offset gives.
  const auto assigned = [&](int vn) -> std::optional<Address> {
    for (int depth = 0; depth < 64 && vn >= 0; ++depth) {
      const decomp::HighVarnode& v = tree.varnodes[static_cast<std::size_t>(vn)];
      const auto to_addr = [&](std::uint64_t offset) -> std::optional<Address> {
        const program::AddressSpace* space = m_.program().default_data_space();
        if (space == nullptr || offset > space->max_offset()) return std::nullopt;
        const Address a{space, offset};
        return m_.program().block_at(a) != nullptr ? std::optional<Address>(a) : std::nullopt;
      };
      if (v.space != nullptr && v.space->type == program::SpaceType::Constant) return to_addr(v.offset);
      if (v.def < 0) return std::nullopt;
      const decomp::HighOp& def = tree.ops[static_cast<std::size_t>(v.def)];
      if (def.code == kCastOp || def.code == kCopyOp) {
        vn = def.inputs.empty() ? -1 : def.inputs[0];
        continue;
      }
      if (def.code != kPtrsubOp || def.inputs.size() < 2) return std::nullopt;
      return to_addr(tree.varnodes[static_cast<std::size_t>(def.inputs[1])].offset);
    }
    return std::nullopt;
  };
  for (const int h : variables) {
    check_canceled();
    const decomp::HighVariable& hv = tree.variables[static_cast<std::size_t>(h)];
    edit::TracedVariable var{h, hv.representative, hv.instances};
    auto plan = edit::trace_structure(m_.editor(), m_.model().functions(), *f, high, var, callee, options, true);
    if (!plan) continue;
    LoadsStores out;
    std::optional<Address> stored;
    for (const edit::StructurePlan::Access& s : plan->stores) {
      if (!op_in_body(tree, *f, s.root, s.op)) continue;  // removePcodeOpsNotInFunction
      out.stores.push_back(s.offset);
      if (stored) continue;
      // getStoredVftableAddress: the first stored value that's a known vftable.
      for (const decomp::HighOp& op : tree.ops) {
        if (op.uniq != s.op || op.code != kStoreOp || op.inputs.size() < 3) continue;
        if (const std::optional<Address> a = assigned(op.inputs[2]); a && vftable_to_class_.contains(*a)) stored = *a;
      }
    }
    for (const edit::StructurePlan::Access& l : plan->loads) {
      if (op_in_body(tree, *f, l.root, l.op)) out.loads.push_back(l.offset);
    }
    if (!stored) continue;
    if (*stored == *vftable) return out;
  }
  return std::nullopt;
}

bool Recovery::op_in_body(const decomp::HighTree& tree, const program::Function& f, bool root, std::uint32_t uniq) const {
  // removePcodeOpsNotInFunction: the op's target address in the function's body. An op in a callee
  // followed isn't; nor is one the decompiler reached past the function's end (flowing on after a
  // call it doesn't know won't return).
  if (!root) return false;
  for (const decomp::HighOp& op : tree.ops) {
    if (op.uniq != uniq) continue;
    for (const auto& [first, last] : f.body) {
      if (op.address.space == first.space && op.address.offset >= first.offset && op.address.offset <= last.offset) return true;
    }
    return false;
  }
  return false;
}

void Recovery::process_inlined_constructors_and_destructors(const std::vector<ClassRef>& classes) {
  std::vector<Address> processed;
  for (const ClassRef c : classes) {
    check_canceled();
    const std::vector<Address> inlines = c->indeterminate_inline_list;
    for (const Address f : inlines) {
      check_canceled();
      if (contains(processed, f)) continue;
      const AddressHashMap<ReferencedClassObject> map = reference_to_referenced_objects_map(c, f);
      bool is_constructor = false, is_destructor = false;
      std::vector<Address> to_indeterminates;
      for (const Address r : map.keys()) {
        check_canceled();
        const ReferencedClassObject* o = map.get(r);
        if (!o->function) continue;
        const Address g = *o->function;
        if (contains(all_constructors_, g) || contains(all_inlined_constructors_, g)) {
          is_constructor = true;
          continue;
        }
        if (contains(all_destructors_, g) || contains(all_inlined_destructors_, g)) {
          is_destructor = true;
          continue;
        }
        to_indeterminates.push_back(r);
      }
      if (is_constructor && !is_destructor) {
        process_inline_constructor(c, f, map);
        processed.push_back(f);
      } else if (!is_constructor && is_destructor) {
        process_inline_destructor(c, f, map);
        processed.push_back(f);
      } else {
        const std::vector<std::int64_t>* loads = function_to_load_ops_.get(f);
        const std::vector<std::int64_t>* stores = function_to_store_ops_.get(f);
        std::optional<LoadsStores> traced;
        if (loads == nullptr || stores == nullptr) {
          const std::optional<Address> first = first_vftable_reference_in_function(f);
          if (!first) continue;
          traced = run_fill_out_structure_helper(f, *first);
          if (!traced) continue;
          if (!function_to_store_ops_.contains(f)) function_to_store_ops_.put(f, traced->stores);
          if (!function_to_load_ops_.contains(f)) function_to_load_ops_.put(f, traced->loads);
          loads = &traced->loads;
          stores = &traced->stores;
        }
        if (stores->size() > 1 && loads->empty()) {
          process_inline_constructor(c, f, map);
          is_constructor = true;
          processed.push_back(f);
        } else if (stores->size() == 1 && !loads->empty()) {
          process_inline_destructor(c, f, map);
          is_destructor = true;
          processed.push_back(f);
        }
      }
      if (!to_indeterminates.empty()) {
        if (is_constructor && !is_destructor) {
          create_listed_constructor_functions(map, to_indeterminates);
          continue;
        }
        if (!is_constructor && is_destructor) {
          create_listed_destructor_functions(map, to_indeterminates);
          continue;
        }
      }
    }
  }
}

std::vector<Address> Recovery::all_ancestor_constructors(const RecoveredClass& c) {
  std::vector<Address> out;
  for (std::size_t i = 1; i < c.class_hierarchy.size(); ++i) {
    const RecoveredClass& a = *c.class_hierarchy[i];
    for (const Address f : a.constructor_list) add_unique(out, f);
    for (const Address f : a.inlined_constructor_list) add_unique(out, f);
  }
  return out;
}

std::vector<Address> Recovery::ancestor_destructors(const RecoveredClass& c) {
  std::vector<Address> out;
  for (std::size_t i = 1; i < c.class_hierarchy.size(); ++i) {
    const RecoveredClass& a = *c.class_hierarchy[i];
    for (const Address f : a.destructor_list) add_unique(out, f);
    for (const Address f : a.inlined_destructor_list) add_unique(out, f);
  }
  return out;
}

std::vector<Address> Recovery::all_descendant_constructors(const RecoveredClass& c) {
  // Each child's distinct ones, then all of its descendants' (addAll: repeats kept).
  std::vector<Address> out;
  for (const ClassRef child : c.child_classes) {
    for (const Address f : child->constructor_list) add_unique(out, f);
    for (const Address f : child->inlined_constructor_list) add_unique(out, f);
    const std::vector<Address> below = all_descendant_constructors(*child);
    out.insert(out.end(), below.begin(), below.end());
  }
  return out;
}

std::vector<Address> Recovery::all_descendant_destructors(const RecoveredClass& c) {
  std::vector<Address> out;
  for (const ClassRef child : c.child_classes) {
    for (const Address f : child->destructor_list) add_unique(out, f);
    for (const Address f : child->inlined_destructor_list) add_unique(out, f);
    const std::vector<Address> below = all_descendant_destructors(*child);
    out.insert(out.end(), below.begin(), below.end());
  }
  return out;
}

namespace {

/// getFunctionOnBothLists.
[[nodiscard]] std::optional<Address> on_both_lists(const std::vector<Address>& a, const std::vector<Address>& b) {
  std::vector<Address> common;
  for (const Address f : a) {
    if (contains(b, f) && !contains(common, f)) common.push_back(f);
  }
  return common.size() == 1 ? std::optional<Address>(common[0]) : std::nullopt;
}

}  // namespace

void Recovery::find_constructors_and_destructors_using_ancestor_class_functions(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    if (c->indeterminate_list.empty()) continue;
    const std::vector<Address> ancestor_constructors = all_ancestor_constructors(*c);
    const std::vector<Address> ancestor_dtors = ancestor_destructors(*c);
    for (auto it = c->indeterminate_list.begin(); it != c->indeterminate_list.end();) {
      check_canceled();
      const Address f = *it;
      const std::optional<Address> constructor = on_both_lists(possible_parent_constructors(f), ancestor_constructors);
      const std::optional<Address> destructor = on_both_lists(possible_parent_destructors(f), ancestor_dtors);
      if ((!constructor && !destructor) || (constructor && destructor)) {
        ++it;
        continue;
      }
      if (constructor) {
        add_constructor_to_class(c, f);
      } else {
        add_destructor_to_class(c, f);
      }
      it = c->indeterminate_list.erase(it);
    }
  }
}

void Recovery::find_inline_constructors_and_destructors_using_related_class_functions(const std::vector<ClassRef>& classes) {
  std::vector<Address> processed;
  for (const ClassRef c : classes) {
    check_canceled();
    const std::vector<Address> inlines = c->indeterminate_inline_list;
    if (inlines.empty()) continue;
    const std::vector<Address> related_constructors = all_ancestor_constructors(*c);
    const std::vector<Address> related_destructors = ancestor_destructors(*c);
    for (const Address f : inlines) {
      check_canceled();
      if (contains(processed, f)) continue;
      const AddressHashMap<ReferencedClassObject> map = reference_to_referenced_objects_map(c, f);
      if (contains(all_descendant_constructors(*c), f)) {
        process_inline_constructor(c, f, map);
        processed.push_back(f);
        continue;
      }
      if (contains(all_descendant_destructors(*c), f)) {
        process_inline_destructor(c, f, map);
        processed.push_back(f);
        continue;
      }
      const std::optional<Address> constructor = on_both_lists(possible_parent_constructors(f), related_constructors);
      const std::optional<Address> destructor = on_both_lists(possible_parent_destructors(f), related_destructors);
      if ((!constructor && !destructor) || (constructor && destructor)) continue;
      if (constructor) {
        process_inline_constructor(c, f, map);
      } else {
        process_inline_destructor(c, f, map);
      }
      processed.push_back(f);
    }
  }
}

void Recovery::process_remaining_indeterminate_constructors_and_destructors(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    for (auto it = c->indeterminate_list.begin(); it != c->indeterminate_list.end();) {
      check_canceled();
      const Address f = *it;
      const std::vector<Address> called = called_functions_in_order(f);
      // callsOwnFunction.
      bool own = false;
      for (const Address g : called) {
        if (contains(c->constructor_and_destructor_list, g)) own = true;
      }
      bool known_constructor = false, known_destructor = false;
      for (const Address g : called) {
        if (contains(all_constructors_, g) || contains(all_inlined_constructors_, g)) known_constructor = true;
        if (contains(all_destructors_, g) || contains(all_inlined_destructors_, g)) known_destructor = true;
      }
      if (own) {
        ++it;
        continue;
      }
      const bool calls_atexit = atexit_ && does_function_a_call_function_b(f, *atexit_);
      if (known_constructor && !known_destructor) {
        add_constructor_to_class(c, f);
        it = c->indeterminate_list.erase(it);
        continue;
      }
      if (!known_constructor && known_destructor) {
        add_destructor_to_class(c, f);
        it = c->indeterminate_list.erase(it);
        continue;
      }
      if (!known_constructor && calls_atexit) {
        add_destructor_to_class(c, f);
        it = c->indeterminate_list.erase(it);
        continue;
      }
      if (const std::optional<std::string> ret = decompiler_return_type(f); ret && ret->find('*') != std::string::npos && !is_fid_function(f)) {
        add_constructor_to_class(c, f);
        it = c->indeterminate_list.erase(it);
        continue;
      }
      const std::vector<std::int64_t>* loads = function_to_load_ops_.get(f);
      const std::vector<std::int64_t>* stores = function_to_store_ops_.get(f);
      std::optional<LoadsStores> traced;
      if (loads == nullptr || stores == nullptr) {
        const std::optional<Address> first = first_vftable_reference_in_function(f);
        if (!first) {
          ++it;
          continue;
        }
        traced = run_fill_out_structure_helper(f, *first);
        if (!traced) {
          ++it;
          continue;
        }
        if (!function_to_store_ops_.contains(f)) function_to_store_ops_.put(f, traced->stores);
        if (!function_to_load_ops_.contains(f)) function_to_load_ops_.put(f, traced->loads);
        loads = &traced->loads;
        stores = &traced->stores;
      }
      if (stores->size() > 1 && loads->empty()) {
        add_constructor_to_class(c, f);
        it = c->indeterminate_list.erase(it);
      } else if (stores->size() == 1) {  // loads.size() >= 0: always
        add_destructor_to_class(c, f);
        it = c->indeterminate_list.erase(it);
      } else {
        ++it;
      }
    }
  }
}

void Recovery::find_basic_clone_functions(const std::vector<ClassRef>& classes) {
  const std::vector<Address> news = operator_news_.value_or(std::vector<Address>{});
  for (const ClassRef c : classes) {
    check_canceled();
    if (c->all_virtual_functions.empty()) continue;
    for (const std::optional<Address>& vf : std::vector<std::optional<Address>>(c->all_virtual_functions)) {
      check_canceled();
      if (!vf) continue;  // a null slot (a fix to Ghidra's script)
      if (!has_n_calls(*vf, 2)) continue;
      const std::optional<Address> first = called_function_by_call_order(*vf, 1, false);
      if (!first || !contains(news, *first)) continue;
      const std::optional<Address> second = called_function_by_call_order(*vf, 2, true);
      if (!second || !contains(c->constructor_list, *second)) continue;
      RecoveredClass::add_unique(c->clone_functions, *vf);
    }
  }
}

std::optional<Address> Recovery::end_of_first_block_address(Address function) {
  // The first instruction that isn't a call and doesn't fall through: Instruction.isFallthrough is
  // a FALL_THROUGH flow type (RefType.isFallthrough) with a fall-through, so a conditional jump
  // ends the block too.
  for (const Instruction& ins : instructions_in(function)) {
    check_canceled();
    const std::optional<std::string> flow = m_.model().flow_type_at(ins.address);
    const bool falls = flow && *flow == "FALL_THROUGH" && m_.model().fall_through(ins.address).has_value();
    if (!falls && !ins.call) return ins.address;
  }
  return std::nullopt;
}

bool Recovery::does_function_call_any_non_constructors_before_vtable_reference(ClassRef, Address constructor, Address reference) {
  for (const Instruction& ins : instructions_in(constructor)) {
    check_canceled();
    if (!(ins.address < reference)) return false;
    if (!ins.call) continue;
    const std::optional<Address> called = referenced_function(ins.address, true);
    if (!called) return true;
    const program::Function* g = function_record(*called);
    if (g != nullptr && g->symbol != nullptr && symbol_name(*g->symbol).find("prolog") != std::string::npos) continue;
    if (!contains(all_constructors_, *called)) return true;
  }
  return false;
}

void Recovery::find_more_inlined_constructors(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    for (auto it = c->constructor_list.begin(); it != c->constructor_list.end();) {
      check_canceled();
      const Address constructor = *it;
      std::vector<Address>* refs = vftable_references_mut(constructor);
      if (refs == nullptr) {
        ++it;
        continue;
      }
      std::ranges::sort(*refs);
      const Address first_ref = (*refs)[0];
      const std::optional<Address> end_of_block = end_of_first_block_address(constructor);
      if (end_of_block) {
        if (c->inherits_virtual_ancestor || c->multiple_virtual_inheritance) {
          ++it;
          continue;
        }
        if (*end_of_block < first_ref && does_function_call_any_non_constructors_before_vtable_reference(c, constructor, first_ref)) {
          add_inlined_constructor_to_class(c, constructor);
          non_class_inlines_.push_back(constructor);
          it = c->constructor_list.erase(it);
          if (auto all = std::ranges::find(all_constructors_, constructor); all != all_constructors_.end()) all_constructors_.erase(all);
          continue;
        }
      }
      ++it;
    }
  }
}

void Recovery::find_destructors_with_no_params_or_return(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    for (auto it = c->indeterminate_list.begin(); it != c->indeterminate_list.end();) {
      check_canceled();
      const Address f = *it;
      const std::shared_ptr<const decomp::DecodedFunction> d = decompile(f);
      if (d == nullptr) {
        ++it;
        continue;
      }
      const std::string ret = display_name(d->locals.return_type);
      const std::size_t params = d->locals.params.size();
      if (params == 0 && ret == "void") {
        const std::optional<Address> first = first_vftable_reference_in_function(f);
        const std::optional<LoadsStores> traced = first ? run_fill_out_structure_helper(f, *first) : std::nullopt;
        if (traced && traced->stores.size() == 1 && traced->loads.empty()) {
          RecoveredClass::add_unique(c->non_this_destructors, f);
          it = c->indeterminate_list.erase(it);
          continue;
        }
      }
      ++it;
    }
  }
}

void Recovery::identify_pure_virtual_function(const std::vector<ClassRef>& classes) {
  std::optional<Address> possible;
  for (const ClassRef c : classes) {
    check_canceled();
    if (!c->has_child_class) continue;
    if (c->all_virtual_functions.size() < 3) continue;
    std::optional<Address> same;
    bool differs = false;
    for (const std::optional<Address>& vf : c->all_virtual_functions) {
      check_canceled();
      if (vf && contains(c->deleting_destructors, *vf)) continue;
      if (!same) {
        same = vf;  // a null slot leaves Java's sameFunction null: the next function is the first
      } else if (!vf || *same != *vf) {
        differs = true;
        break;
      }
    }
    if (differs || !same) continue;
    if (!possible) {
      possible = same;
    } else if (*possible != *same) {
      return;
    }
  }
  if (!possible) return;
  purecall_ = possible;
  const program::Function* f = function_record(*possible);
  if (f != nullptr && f->symbol != nullptr && f->symbol->source == m_.model().symbols().default_source) {
    // FlatProgramAPI.createLabel(entry, "purecall", true): USER_DEFINED, made primary.
    auto r = write("Create Label", [&]() -> Result<void> {
      auto id = m_.editor().create_label(*possible, "purecall", 0, m_.editor().user_source());
      if (!id) return std::unexpected(id.error());
      return m_.editor().set_label_primary(*id);
    });
    if (!r) throw JavaException("java.lang.RuntimeException", r.error().message);
  }
}

void Recovery::find_real_vbase_functions(const std::vector<ClassRef>& classes) {
  for (const ClassRef c : classes) {
    check_canceled();
    if (!c->vbase_destructor) continue;
    // hasValidVbaseDestructor.
    bool valid = false;
    if (c->destructor_list.size() == 1) {
      bool non_virtual_ancestor = false;
      for (const ClassRef a : c->class_hierarchy) {
        if (!a->has_vftable) non_virtual_ancestor = true;
      }
      if (non_virtual_ancestor) {
        bool child_with_vbase = false;
        if (c->has_child_class) {
          for (const ClassRef child : c->child_classes) {
            if (child->destructor_list.size() == 1 && child->vbase_destructor) child_with_vbase = true;
          }
        }
        valid = !c->has_child_class || child_with_vbase;
      }
    }
    if (!valid) {
      add_destructor_to_class(c, *c->vbase_destructor);
      c->vbase_destructor.reset();
    }
  }
}

std::optional<edit::TypeSpec> Recovery::spec_of_var(const program::VarType& t) const {
  // A variable's type as a TypeSpec of the same program: none for an undefined one (sized from
  // its storage) or a placeholder.
  switch (t.kind) {
    case program::VarType::Kind::Stored: return edit::TypeSpec::stored(t.id);
    case program::VarType::Kind::Void:
      for (const compat::BuiltinType& b : m_.program().profile().builtins) {
        if (b.class_name == "ghidra.program.model.data.VoidDataType") return edit::TypeSpec::of(b);
      }
      return std::nullopt;
    case program::VarType::Kind::Pointer: {
      edit::TypeSpec p;
      p.kind = edit::TypeSpec::Kind::Pointer;
      p.count = t.size;
      if (t.target) {
        if (std::optional<edit::TypeSpec> target = spec_of_var(*t.target)) p.target = std::make_shared<edit::TypeSpec>(*target);
      }
      return p;
    }
    case program::VarType::Kind::Undefined:
    case program::VarType::Kind::Placeholder: return std::nullopt;
  }
  return std::nullopt;
}

void Recovery::make_function_thiscall(Address function) {
  const program::Function* f = function_record(function);
  if (f == nullptr) return;
  const program::FunctionManager& functions = m_.model().functions();
  if (functions.convention_name(*f) == "__thiscall") return;
  edit::NewVariable result;
  result.type = spec_of_var(functions.return_value(*f).type);
  std::vector<edit::NewVariable> params;
  std::vector<program::Variable> all = f->auto_params;
  all.insert(all.end(), f->params.begin(), f->params.end());
  for (const program::Variable& v : all) {
    edit::NewVariable p;
    p.name = v.name;
    p.type = spec_of_var(v.type);
    p.storage = v.storage;
    p.first_use = v.first_use;
    p.source = v.source;
    if (v.symbol != 0) {
      if (const program::Symbol* s = m_.model().symbols().find(v.symbol)) p.comment = s->comment;
    }
    params.push_back(std::move(p));
  }
  const int source = functions.signature_source(*f);
  // Java swallows InvalidInputException and DuplicateNameException: a failed update is no change.
  (void)write("Make Thiscall",
              [&]() -> Result<void> { return m_.editor().update_function(f->id, "__thiscall", result, params, edit::FunctionUpdate::DynamicAllParams, true, source); });
}

void Recovery::make_constructors_and_destructors_thiscalls(const std::vector<ClassRef>& classes) {
  if (classes.empty()) return;
  std::vector<Address> all;
  for (const ClassRef c : classes) {
    check_canceled();
    all.insert(all.end(), c->constructor_list.begin(), c->constructor_list.end());
    all.insert(all.end(), c->destructor_list.begin(), c->destructor_list.end());
    all.insert(all.end(), c->inlined_constructor_list.begin(), c->inlined_constructor_list.end());
    all.insert(all.end(), c->inlined_destructor_list.begin(), c->inlined_destructor_list.end());
  }
  std::erase_if(all, [&](Address f) { return contains(non_class_inlines_, f); });
  for (const Address f : all) {
    check_canceled();
    make_function_thiscall(f);
  }
}

void Recovery::trace_step(const std::vector<ClassRef>& classes, const char* step) const {
  // GeryonTrace.step: with GERYON_CLASS_TRACE_STEPS, the model after each step, to FILE.<step>.
  if (options_.trace_file.empty() || std::getenv("GERYON_CLASS_TRACE_STEPS") == nullptr) return;
  if (std::FILE* f = std::fopen((options_.trace_file + "." + step).c_str(), "w")) {
    const std::string text = trace(classes);
    std::fwrite(text.data(), 1, text.size(), f);
    std::fclose(f);
  }
}

void Recovery::record_evidence(const std::vector<ClassRef>& classes, std::string_view step) {
  for (const ClassRef c : classes) {
    const auto note = [&](std::string_view role, const std::vector<Address>& list) {
      for (const Address f : list) {
        if (std::ranges::any_of(c->evidence, [&](const RecoveredClass::RoleEvidence& e) { return e.function == f && e.role == role; })) continue;
        c->evidence.push_back({std::string(role), f, std::string(step)});
      }
    };
    note("constructor", c->constructor_list);
    note("inlined_constructor", c->inlined_constructor_list);
    note("destructor", c->destructor_list);
    note("inlined_destructor", c->inlined_destructor_list);
    note("nonthis_destructor", c->non_this_destructors);
    note("deleting_destructor", c->deleting_destructors);
    note("clone", c->clone_functions);
    note("indeterminate", c->indeterminate_list);
    note("indeterminate_inline", c->indeterminate_inline_list);
    if (c->vbase_destructor) note("vbase_destructor", {*c->vbase_destructor});
  }
}

void Recovery::process_constructors_and_destructors(const std::vector<ClassRef>& classes) {
  const std::vector<Address> vftables = all_vftables();
  record_evidence(classes, "00-discovery");
  trim_constructor_destructor_lists(classes, vftables);
  trace_step(classes, "01-trimConstructorDestructorLists");
  record_evidence(classes, "01-trimConstructorDestructorLists");
  determine_operator_delete_and_new_functions(vftables);
  trace_step(classes, "02-determineOperatorDeleteAndNewFunctions");
  record_evidence(classes, "02-determineOperatorDeleteAndNewFunctions");
  find_deleting_destructors(classes, vftables);
  trace_step(classes, "03-findDeletingDestructors");
  record_evidence(classes, "03-findDeletingDestructors");
  find_destructors_using_atexit_called_functions(classes);
  trace_step(classes, "04-findDestructorsUsingAtexitCalledFunctions");
  record_evidence(classes, "04-findDestructorsUsingAtexitCalledFunctions");
  separate_inlined_constructor_destructors(classes);
  trace_step(classes, "05-separateInlinedConstructorDestructors");
  record_evidence(classes, "05-separateInlinedConstructorDestructors");
  process_regular_constructors_and_destructors_using_call_order(classes);
  trace_step(classes, "06-processRegularConstructorsAndDestructorsUsingCallOrder");
  record_evidence(classes, "06-processRegularConstructorsAndDestructorsUsingCallOrder");
  process_inlined_constructors_and_destructors(classes);
  trace_step(classes, "07-processInlinedConstructorsAndDestructors");
  record_evidence(classes, "07-processInlinedConstructorsAndDestructors");
  find_constructors_and_destructors_using_ancestor_class_functions(classes);
  trace_step(classes, "08-findConstructorsAndDestructorsUsingAncestorClassFunctions");
  record_evidence(classes, "08-findConstructorsAndDestructorsUsingAncestorClassFunctions");
  find_inline_constructors_and_destructors_using_related_class_functions(classes);
  trace_step(classes, "09-findInlineConstructorsAndDestructorsUsingRelatedClassFunctions");
  record_evidence(classes, "09-findInlineConstructorsAndDestructorsUsingRelatedClassFunctions");
  process_remaining_indeterminate_constructors_and_destructors(classes);
  trace_step(classes, "10-processRemainingIndeterminateConstructorsAndDestructors");
  record_evidence(classes, "10-processRemainingIndeterminateConstructorsAndDestructors");
  find_basic_clone_functions(classes);
  trace_step(classes, "11-findBasicCloneFunctions");
  record_evidence(classes, "11-findBasicCloneFunctions");
  find_more_inlined_constructors(classes);
  trace_step(classes, "12-findMoreInlinedConstructors");
  record_evidence(classes, "12-findMoreInlinedConstructors");
  find_destructors_with_no_params_or_return(classes);
  trace_step(classes, "13-findDestructorsWithNoParamsOrReturn");
  record_evidence(classes, "13-findDestructorsWithNoParamsOrReturn");
  identify_pure_virtual_function(classes);
  trace_step(classes, "14-identifyPureVirtualFunction");
  record_evidence(classes, "14-identifyPureVirtualFunction");
  find_real_vbase_functions(classes);
  trace_step(classes, "15-findRealVBaseFunctions");
  record_evidence(classes, "15-findRealVBaseFunctions");
  make_constructors_and_destructors_thiscalls(classes);
  trace_step(classes, "16-makeConstructorsAndDestructorsThiscalls");
  record_evidence(classes, "16-makeConstructorsAndDestructorsThiscalls");
}

}  // namespace geryon::analysis::classes
