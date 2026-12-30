#include "pdb/applicator.hh"

#include <list>

#include "geryon/formats/pdb/dbi.hh"
#include "geryon/program/symbols.hh"
#include "pdb/applicator_internal.hh"
#include "pdb/cpp_composite.hh"

namespace geryon::analysis::pdb {

namespace {

constexpr const char* kPdbLoaded = "PDB Loaded";  // PdbParserConstants.PDB_LOADED
constexpr int kImported = 3;                      // SourceType.IMPORTED's storage id

}  // namespace

void raise(const Error& e) {
  switch (e.code) {
    case Errc::InvalidArgument: throw JavaError("java.lang.IllegalArgumentException", e.message);
    case Errc::Internal: throw JavaError("ghidra.util.exception.AssertException", e.message);
    case Errc::Unsupported: throw JavaError("ghidra.program.model.data.InvalidDataTypeException", e.message);
    default: throw ApplyError(e);
  }
}

bool SymbolPathLess::operator()(const SymbolPath& a, const SymbolPath& b) const {
  // compareTo: a path with no namespace before one with; the namespaces, then the names.
  const std::size_t na = a.parts.size(), nb = b.parts.size();
  const auto compare = [&](auto&& self, std::size_t la, std::size_t lb) -> int {
    const bool pa = la > 1, pb = lb > 1;
    int r = 0;
    if (!pa) {
      if (pb) return -1;
    } else if (!pb) {
      return 1;
    } else {
      r = self(self, la - 1, lb - 1);
    }
    if (r == 0) {
      // String.compareTo: by UTF-16 units; byte order agrees for what the BMP holds.
      const int c = a.parts[la - 1].compare(b.parts[lb - 1]);
      r = c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    return r;
  };
  return compare(compare, na, nb) < 0;
}

/// MultiphaseDataTypeResolver.RecordStack: a stack where pushing what's in it moves it to the top.
struct Applicator::Stack {
  std::list<fp::RecordNumber> items;  ///< the top at the back
  std::map<fp::RecordNumber, std::list<fp::RecordNumber>::iterator> where;

  void push(const fp::RecordNumber& n) {
    if (auto it = where.find(n); it != where.end()) {
      if (std::next(it->second) == items.end()) return;  // already on top
      items.erase(it->second);
    }
    where[n] = items.insert(items.end(), n);
  }
  [[nodiscard]] std::optional<fp::RecordNumber> peek() const {
    if (items.empty()) return std::nullopt;
    return items.back();
  }
  std::optional<fp::RecordNumber> pop() {
    if (items.empty()) return std::nullopt;
    const fp::RecordNumber n = items.back();
    items.pop_back();
    where.erase(n);
    return n;
  }
};

AnalysisState::AnalysisState() = default;
AnalysisState::~AnalysisState() = default;

Applicator::Applicator(Manager& m, const fp::Pdb& p, std::string path, const ApplicatorOptions& o, AnalysisState& state)
    : manager(m),
      pdb(p),
      profile(m.program().profile()),
      maker(m.editor()),
      options(o),
      pdb_path(std::move(path)),
      state_(state),
      complex_map_(state.complex_map),
      data_types_(state.data_types),
      class_types_(state.class_types),
      classes_(state.classes),
      todo_(std::make_unique<Stack>()),
      to_resolve_(std::make_unique<Stack>()) {}

Applicator::~Applicator() { maker.release(); }

fp::RecordNumber Applicator::mapped(const fp::RecordNumber& n) const {
  const auto it = complex_map_.find(n);
  return it != complex_map_.end() ? it->second : n;
}

DataTypePtr Applicator::data_type(const fp::RecordNumber& n) const {
  const auto it = data_types_.find(mapped(n));
  return it != data_types_.end() ? it->second : nullptr;
}

void Applicator::put_data_type(const fp::RecordNumber& n, DataTypePtr type) {
  data_types_[mapped(n)] = std::move(type);
  ++changes_;
}

DataTypePtr Applicator::data_type_or_schedule(const fp::RecordNumber& n) {
  const fp::RecordNumber m = mapped(n);
  if (const auto it = data_types_.find(m); it != data_types_.end() && it->second) return it->second;
  schedule(m);
  return nullptr;
}

DataTypePtr Applicator::base_class_data_type_or_schedule(const fp::RecordNumber& n) {
  const fp::RecordNumber m = mapped(n);
  const auto it = data_types_.find(m);
  if (it != data_types_.end() && it->second && filled_in_.contains(m)) return it->second;
  schedule(m);
  return nullptr;
}

void Applicator::schedule(const fp::RecordNumber& n) {
  // scheduleTodo: only what an MsDataTypeApplier makes.
  if (!makes_data_type(applier(n))) return;
  todo_->push(n);
}

DataTypePtr Applicator::resolve(const DataTypePtr& type) {
  if (type == nullptr || type->program_id) return type;  // not a DataTypeImpl
  DataTypePtr resolved = must(maker.resolve(type, edit::ConflictHandler::Default));
  ++resolve_count_;
  if (resolved && resolved->name.find(".conflict") != std::string::npos) ++conflict_count_;
  return resolved;
}

DataTypePtr Applicator::completed_data_type(const fp::RecordNumber& n) {
  DataTypePtr dt = data_type(n);
  if (dt != nullptr) {
    if (!dt->program_id && dt->kind != DataType::Kind::BuiltIn) {
      dt = resolve(dt);
      put_data_type(n, dt);
    }
    return dt;
  }
  const fp::MsTypePtr type = type_record(n);
  const auto* primitive = dynamic_cast<const fp::PrimitiveType*>(type.get());
  if (primitive == nullptr) throw fp::PdbError("Type not completed for record: " + n.str() + "; " + type->class_name());
  if (this->primitive(*primitive) == nullptr || (dt = data_type(n)) == nullptr) {
    throw fp::PdbError("Problem creating Primitive data type for record: " + n.str());
  }
  return dt;
}

CppComposite* Applicator::class_type(const fp::RecordNumber& n) const {
  const auto it = class_types_.find(mapped(n));
  return it != class_types_.end() ? it->second : nullptr;
}

void Applicator::put_class_type(const fp::RecordNumber& n, CppComposite* type) {
  CppComposite* existing = class_type(n);
  if (existing == type) return;
  if (existing != nullptr) {
    log("Existing class type; not replacing:\n" + existing->path.path() + "\n" + type->path.path() + "\n");
    return;
  }
  class_types_[mapped(n)] = type;
  ++changes_;
}

void Applicator::adopt_class(std::unique_ptr<CppComposite> type) { classes_.push_back(std::move(type)); }

int Applicator::to_int(fp::Int128 v) {
  if (v >= INT32_MIN && v <= INT32_MAX) return static_cast<int>(v);
  log("BigInteger value greater than max Integer: " + fp::int128_string(v));
  return INT32_MAX;
}

std::int64_t Applicator::to_long(fp::Int128 v) {
  if (v >= INT64_MIN && v <= INT64_MAX) return static_cast<std::int64_t>(v);
  log("BigInteger value greater than max Long: " + fp::int128_string(v));
  return INT64_MAX;
}

void Applicator::predefine_class(const std::optional<SymbolPath>& path) {
  if (!path) return;
  is_class_[*path] = true;
  for (auto p = path->parent(); p; p = p->parent()) is_class_.try_emplace(*p, false);
}

// --- The flow ---------------------------------------------------------------------------------

void Applicator::pre_work() {
  // doPdbPreWork: the address manager (once for the analysis), the categories, the symbol groups,
  // the linker module, the virtual tables. What's needed of the DBI is read once here, as
  // PdbParser's deserialize would have.
  dbi_ = fp::DebugInfo::parse(pdb);
  image_base_ = manager.program().image_base();
  if (!state_.addresses.initialized()) state_.addresses.initialize(pdb, dbi_.get(), manager.model(), image_base_);
  // setPdbCatogoryUtils: the PDB file's name and the modules'.
  std::vector<std::string> modules;
  if (dbi_) {
    for (const fp::ModuleInformation& m : dbi_->modules()) modules.push_back(m.module_name);
  }
  const auto sep = pdb_path.find_last_of("/\\");
  categories_.emplace(sep == std::string::npos ? pdb_path : pdb_path.substr(sep + 1), modules);
  // findLinkerModuleNumber.
  linker_module_ = -1;
  if (dbi_) {
    for (int n = 1; n <= dbi_->num_modules(); ++n) {
      if (dbi_->module_information(n).module_name == "* Linker *") {
        linker_module_ = n;
        break;
      }
    }
  }
  // MsVxtManager.createVirtualTables, from the ??_7 and ??_8 publics: under the members-only
  // layout no class asks for its tables, so createTables never lays one down. Only the publics'
  // address check is left of it, for what it logs.
  if (dbi_) {
    const std::vector<std::int64_t> offsets = dbi_->public_symbol_information().modified_hash_record_symbol_offsets();
    fp::MsSymbolIterator iter = dbi_->symbol_iterator();
    for (const std::int64_t offset : offsets) {
      iter.init_get_by_offset(offset);
      if (!iter.has_next()) break;
      const auto* pub = dynamic_cast<const fp::PublicSymbol*>(iter.peek().get());
      if (pub != nullptr && (pub->name.starts_with("??_7") || pub->name.starts_with("??_8"))) (void)invalid_address(address(pub->segment, pub->offset), pub->name);
    }
  }
}

void Applicator::map_complex_types() {
  // ComplexTypeMapper.mapTypes: a forward reference and its definition paired by path, first in
  // first out.
  const fp::TypeProgramInterface* tpi = pdb.tpi();
  if (tpi == nullptr) return;
  struct Fifo {
    std::list<std::pair<fp::RecordNumber, bool>> items;
  };
  std::map<SymbolPath, Fifo> composites, enums;
  complex_map_.clear();
  for (std::int32_t i = tpi->type_index_min(); i < tpi->type_index_max_exclusive(); ++i) {
    const fp::MsTypePtr type = tpi->record(i);
    const auto* complex = dynamic_cast<const fp::ComplexType*>(type.get());
    if (complex == nullptr) continue;
    auto& by_path = dynamic_cast<const fp::EnumType*>(complex) != nullptr ? enums : composites;
    if (!complex->complex_name || complex->complex_name->find_first_not_of(" \t\n\r\f\v") == std::string::npos) {
      throw JavaError("java.lang.IllegalArgumentException", "Pathname cannot be empty!");
    }
    const SymbolPath path = SymbolPath::parse(*complex->complex_name);
    const bool forward = complex->property.forward_reference;
    const fp::RecordNumber n = complex->record;
    auto it = by_path.find(path);
    if (it == by_path.end()) {
      by_path[path].items.emplace_back(n, forward);
      continue;
    }
    auto& fifo = it->second.items;
    const auto first = fifo.front();
    if (first.second == forward) {
      fifo.emplace_back(n, forward);
      continue;
    }
    fifo.pop_front();
    if (forward) {
      complex_map_[n] = first.first;
    } else {
      complex_map_[first.first] = n;
    }
    if (fifo.empty()) by_path.erase(it);
  }
}

void Applicator::resolve_record(const fp::RecordNumber& n) {
  // MultiphaseDataTypeResolver.process.
  if (data_type(n) != nullptr) return;
  schedule(n);
  // Where Java's loop would go round for ever, it's left with an exception, as the GCC analyzer
  // leaves Java's endless loops. A record applied is found from then on, so one applied again was
  // put where it isn't looked for (a record number fixed up into the other stream, a union that
  // isn't filled in as a base class), and what waits on it will ask for it again for ever. And a
  // record that can't be applied yet puts what it waits on on top, the last of them the next
  // tried; while nothing is made, that's the same each time, so a record that comes to the top
  // again with nothing made since it last couldn't be applied (a pointer to itself, two records
  // waiting on each other) is gone round for ever.
  std::set<fp::RecordNumber> applied, waiting;
  std::uint64_t changes = changes_;
  while (const auto top = todo_->peek()) {
    const fp::MsTypePtr type = type_record(*top);
    if (apply(*type)) {
      if (todo_->peek() != top) throw JavaError("ghidra.util.exception.AssertException", "Top of stack violation");
      todo_->pop();
      to_resolve_->push(*top);
      if (!applied.insert(*top).second) throw JavaError("java.lang.IllegalStateException", "type record " + top->str() + " is applied again: what waits on it doesn't find it");
      continue;
    }
    if (changes_ != changes) {
      changes = changes_;
      waiting.clear();
    }
    if (!waiting.insert(*top).second) throw JavaError("java.lang.IllegalStateException", "type record " + top->str() + " waits on records that wait on it");
  }
  while (const auto next = to_resolve_->pop()) {
    DataTypePtr dt = data_type(*next);
    if (dt == nullptr || dt->kind != DataType::Kind::BitField) {
      dt = resolve(dt);
      put_data_type(*next, dt);
    }
  }
}

void Applicator::process_types() {
  map_complex_types();
  // processAndResolveDataTypesSequentially, as one step.
  if (const fp::TypeProgramInterface* tpi = pdb.tpi()) {
    must(manager.step("PDB Universal", [&]() -> Result<void> {
      for (std::int32_t i = tpi->type_index_min(); i < tpi->type_index_max_exclusive(); ++i) resolve_record(mapped(fp::RecordNumber::type(i)));
      return {};
    }));
    // doCheck: every type made was resolved, but pointers, bit-fields and built-ins.
    for (const auto& [n, dt] : data_types_) {
      if (dt && !dt->program_id && dt->kind != DataType::Kind::Pointer && dt->kind != DataType::Kind::BitField && dt->kind != DataType::Kind::BuiltIn) {
        throw fp::PdbError("Type not fully processed: " + n.str());
      }
    }
  }
  // processItemTypesSequentially: each item's applier asked for, nothing applied.
  if (const fp::TypeProgramInterface* ipi = pdb.ipi()) {
    for (std::int32_t i = ipi->type_index_min(); i < ipi->type_index_max_exclusive(); ++i) (void)type_record(fp::RecordNumber::item(i));
  }
  define_classes();
  process_global_typedefs();
}

void Applicator::define_classes() {
  const std::optional<int> namespace_type = compat::Profile::lookup(profile.symbol_types, "NAMESPACE");
  edit::Editor& ed = manager.editor();
  for (const auto& [path, is_class] : is_class_) {
    must(manager.step("PDB Universal", [&]() -> Result<void> {
      // NamespaceUtils.getNonFunctionNamespace of the parent: each part an existing namespace.
      std::optional<std::int64_t> parent = 0;
      if (const auto pp = path.parent()) {
        for (const std::string& part : pp->parts) {
          auto found = ed.find_namespace(*parent, part, false);
          if (!found) return std::unexpected(found.error());
          parent = *found;
          if (!parent) break;
        }
      }
      if (!parent) {
        log(std::string("PDB Warning: Because parent namespace does not exist, failed to define ") + (is_class ? "class" : "namespace") + ": " + path.path());
        return {};
      }
      // defineNamespace.
      auto existing = ed.find_namespace(*parent, path.name(), true);
      if (!existing) return std::unexpected(existing.error());
      if (*existing) {
        const program::Symbol* s = manager.model().symbols().find(**existing);
        const bool simple = s != nullptr && namespace_type && s->type == *namespace_type;
        if (is_class) {
          auto c = ed.is_class(**existing);
          if (!c) return std::unexpected(c.error());
          if (*c) return {};
          if (simple) {
            auto made = ed.convert_to_class(**existing);
            return made ? Result<void>{} : std::unexpected(made.error());
          }
        } else if (simple) {
          return {};
        }
        log("PDB Warning: Unable to create class namespace due to conflicting symbol: " + (s != nullptr ? manager.model().symbols().path(*s) : path.name()));
        return {};
      }
      auto made = is_class ? ed.create_class(*parent, path.name(), kImported) : ed.create_namespace(*parent, path.name(), kImported);
      if (!made) {
        if (made.error().code == Errc::InvalidArgument) {
          log("PDB Warning: Unable to create class namespace due to exception: " + made.error().message + "; Namespace: " + path.path());
          return {};
        }
        return std::unexpected(made.error());
      }
      return {};
    }));
  }
}

void Applicator::types_and_main_symbols() {
  pre_work();
  switch (options.control) {
    case ApplicatorOptions::Control::DataTypesOnly: process_types(); break;
    case ApplicatorOptions::Control::PublicSymbolsOnly: process_public_symbols(); break;
    case ApplicatorOptions::Control::All:
      process_types();
      process_symbols();
      // vxtManager.createTables: nothing, under the members-only layout (see pre_work).
      break;
  }
  const auto boolean = compat::Profile::lookup(profile.option_types, "BOOLEAN_TYPE");
  if (!boolean) raise(Error{Errc::Unsupported, "the profile has no option types"});
  must(manager.step("PDB Universal", [&]() -> Result<void> { return manager.editor().set_option("Program Information", kPdbLoaded, *boolean, "true"); }));
}

void Applicator::function_internals() {
  pre_work();
  // doPdbFunctionInternalsWork: the deferred symbols, then the source lines.
  if (options.control != ApplicatorOptions::Control::DataTypesOnly) deferred_function_processing();
  if (options.apply_source_lines) apply_source_lines();
}

// --- Entry points -----------------------------------------------------------------------------

namespace {

/// What doAnalysis does with what escapes the applicator: a PdbException is logged and the
/// analyzer reports nothing done; a RuntimeException goes on up to the analysis manager.
Result<bool> run(Manager& manager, const std::string& pdb_path, const std::function<void()>& body) {
  try {
    body();
    return true;
  } catch (const fp::PdbError& e) {
    manager.log("PDB Universal", "Issue processing PDB file:  " + pdb_path + ":\n   ghidra.app.util.bin.format.pdb2.pdbreader.PdbException: " + e.what());
    return false;
  } catch (const ApplyError& e) {
    return std::unexpected(e.error);
  }
}

}  // namespace

std::shared_ptr<AnalysisState> new_analysis_state() { return std::make_shared<AnalysisState>(); }

Result<bool> apply_types_and_main_symbols(Manager& manager, const fp::Pdb& pdb, const std::string& pdb_path, const ApplicatorOptions& options,
                                          AnalysisState& state) {
  Applicator a(manager, pdb, pdb_path, options, state);
  return run(manager, pdb_path, [&] { a.types_and_main_symbols(); });
}

Result<bool> apply_function_internals(Manager& manager, const fp::Pdb& pdb, const std::string& pdb_path, const ApplicatorOptions& options,
                                      AnalysisState& state) {
  Applicator a(manager, pdb, pdb_path, options, state);
  return run(manager, pdb_path, [&] { a.function_internals(); });
}

}  // namespace geryon::analysis::pdb
