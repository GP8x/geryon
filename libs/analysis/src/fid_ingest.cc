// FidServiceLibraryIngest and FidPopulateResult: see fid.hh.

#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "geryon/analysis/fid.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/base/java_char.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

namespace fid = formats::fid;
using program::Address;

constexpr std::size_t kMaxNameResolutionRelations = 12;  // MAXIMUM_NUMBER_OF_NAME_RESOLUTION_RELATIONS
constexpr std::size_t kMostCalled = 500;                 // create's addChildReferences(500, …)

/// String.compareTo.
int java_compare(const std::string& a, const std::string& b) {
  const std::u16string ua = java_char::utf16(a), ub = java_char::utf16(b);
  return ua < ub ? -1 : ua == ub ? 0 : 1;
}

/// The names split at "[ ,]+", empty ones left out.
std::vector<std::string> split_ids(std::string_view names) {
  std::vector<std::string> out;
  std::string current;
  for (const char c : names) {
    if (c == ' ' || c == ',') {
      if (!current.empty()) out.push_back(std::move(current));
      current.clear();
    } else {
      current += c;
    }
  }
  if (!current.empty()) out.push_back(std::move(current));
  return out;
}

struct FunctionRow;

/// ChildRow.
struct ChildRow {
  FunctionRow* to = nullptr;
  std::optional<std::string> symbol;
  Address to_address;
  bool very_common = false;
};

/// FunctionRow.
struct FunctionRow {
  const program::Function* function = nullptr;
  std::optional<fid::FunctionRecord> record;  ///< none until committed, or as a duplicate
  fid::HashQuad hash;
  std::string name;
  std::int64_t offset = 0;
  bool has_terminator = false;
  std::vector<ChildRow> children;

  /// generateHash: Java's long arithmetic, wrapping.
  [[nodiscard]] std::int64_t generate_hash() const {
    std::uint64_t h = static_cast<std::uint64_t>(hash.specific_hash);
    h = h * 31 + static_cast<std::uint64_t>(hash.full_hash);
    h = h * 31 + static_cast<std::uint64_t>(static_cast<std::int64_t>(java_char::string_hash(name)));
    for (const ChildRow& c : children) {
      if (c.to != nullptr) {
        h = h * 31 + static_cast<std::uint64_t>(c.to->hash.full_hash);
      } else if (c.symbol) {
        h = h * 31 + static_cast<std::uint64_t>(static_cast<std::int64_t>(java_char::string_hash(*c.symbol)));
      }
    }
    return static_cast<std::int64_t>(h);
  }
};

/// ChildRow.compareTo: rows of this library by specific hash, then named symbols by name, then
/// bare addresses.
int compare_children(const ChildRow& a, const ChildRow& b) {
  if (a.to == nullptr) {
    if (b.to != nullptr) return 1;
    if (!a.symbol) {
      if (b.symbol) return 1;
      return a.to_address < b.to_address ? -1 : b.to_address < a.to_address ? 1 : 0;
    }
    if (!b.symbol) return -1;
    return java_compare(*a.symbol, *b.symbol);
  }
  if (b.to == nullptr) return -1;
  const std::int64_t x = a.to->hash.specific_hash, y = b.to->hash.specific_hash;
  return x == y ? 0 : x < y ? -1 : 1;
}

/// ChildSymbol.
struct ChildSymbol {
  std::string name;
  std::optional<fid::HashQuad> hash;
};

/// FidPopulateResult.Count.
struct Count {
  int count = 0;
  bool very_common = false;
};

}  // namespace

std::string_view fid_disposition_name(FidDisposition d) {
  switch (d) {
    case FidDisposition::Included: return "INCLUDED";
    case FidDisposition::IsThunk: return "IS_THUNK";
    case FidDisposition::FailedFunctionFilter: return "FAILED_FUNCTION_FILTER";
    case FidDisposition::FailsMinimumShorthashLength: return "FAILS_MINIMUM_SHORTHASH_LENGTH";
    case FidDisposition::NoDefinedSymbol: return "NO_DEFINED_SYMBOL";
    case FidDisposition::MemoryAccessException: return "MEMORY_ACCESS_EXCEPTION";
    case FidDisposition::DuplicateInfo: return "DUPLICATE_INFO";
  }
  return "?";
}

int FidPopulateResult::attempted() const {
  int total = 0;
  for (const int c : counts) total += c;
  return total;
}

std::string fid_id_list(std::string_view names) {
  std::vector<std::string> ids = split_ids(names);
  std::ranges::sort(ids, [](const std::string& a, const std::string& b) { return java_compare(a, b) < 0; });
  ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
  std::string out;
  for (const std::string& id : ids) {
    if (!out.empty()) out += ',';
    out += id;
  }
  return out;
}

struct FidIngest::Impl {
  fid::Writer* db = nullptr;
  FidLibrary library_info;
  std::vector<fid::LibraryRecord> link;
  fid::Filter filter;
  std::optional<fid::LibraryRecord> library;
  /// unresolvedSymbols, the functions in the order first met.
  std::vector<std::pair<fid::FunctionRecord, std::vector<ChildSymbol>>> unresolved;
  std::map<std::int64_t, std::size_t> unresolved_at;  ///< by function key
  std::set<std::int64_t> global_unique;               ///< globalUniqueFunction
  std::map<std::string, Count> histogram;             ///< childHistogram, a TreeMap
  FidPopulateResult result;
  std::map<std::tuple<std::string, std::string, std::uint64_t>, std::size_t> failure_at;
  bool finished = false;

  void disposition(const std::string& path, const std::string& name, Address entry, FidDisposition d) {
    ++result.counts[static_cast<std::size_t>(d)];
    if (d != FidDisposition::MemoryAccessException && d != FidDisposition::NoDefinedSymbol) return;
    // extremeFailureMap: a LinkedHashMap by location, the first place kept.
    auto [it, added] = failure_at.try_emplace(std::tuple{path, name, entry.offset}, result.failures.size());
    if (!added) {
      result.failures[it->second].disposition = d;
      return;
    }
    result.failures.push_back({path, name, entry.offset, d});
  }

  /// searchChildReferenceByName.
  void count_child(ChildRow& row, const std::optional<std::string>& name) {
    row.very_common = false;
    if (!name) return;
    auto [it, added] = histogram.try_emplace(*name);
    it->second.count += 1;
    if (!added) row.very_common = it->second.very_common;
  }

  void add_unresolved(const fid::FunctionRecord& f, std::string name, std::optional<fid::HashQuad> hash) {
    auto [it, added] = unresolved_at.try_emplace(f.id, unresolved.size());
    if (added) unresolved.emplace_back(f, std::vector<ChildSymbol>{});
    unresolved[it->second].second.push_back({std::move(name), hash});
  }

  /// functionIsExternal.
  static bool is_external(const listing::ListingModel& model, const program::Function& f) {
    if (f.external) return true;
    const program::MemoryBlock* block = model.program().block_at(f.entry);
    return block == nullptr || !block->initialized() || block->name == "EXTERNAL";
  }

  /// getThunkedFunction(true).
  static const program::Function* thunked_end(const listing::ListingModel& model, const program::Function* f) {
    for (int hops = 0; f != nullptr && f->thunked && hops < 64; ++hops) f = model.functions().find(*f->thunked);
    return f;
  }

  /// grabSymbol: the primary symbol's name, a made-up one where nothing's stored.
  static std::optional<std::string> grab_symbol(const listing::ListingModel& model, Address a) {
    if (const program::Symbol* s = model.primary_symbol(a)) return model.symbols().name(*s);
    if (model.has_dynamic_symbol(a)) return model.dynamic_name(a);
    return std::nullopt;
  }

  /// findTerminator: whether an instruction of the body ends flow.
  static bool find_terminator(listing::ListingModel& model, const program::Function& f) {
    program::InstructionReader& reader = model.instruction_reader();
    for (const auto& [first, last] : f.body) {
      for (auto it = reader.all().lower_bound(first); it != reader.all().end() && it->first <= last; ++it) {
        auto in = reader.view(it->second);
        if (in && program::flow_type_info((*in)->flow_type()).terminal) return true;
      }
    }
    return false;
  }

  /// handleNamedRelationSearch.
  Result<bool> named_relation(const fid::LibraryRecord& in, const fid::FunctionRecord& f, const ChildSymbol& symbol, fid::RelationType type) {
    auto list = db->functions_by_library_and_name(in, symbol.name);
    if (!list) return std::unexpected(list.error());
    std::set<std::int64_t> hashes;
    for (const fid::FunctionRecord& r : *list) {
      if (symbol.hash && symbol.hash->full_hash != r.hash.full_hash) continue;
      hashes.insert(r.hash.specific_hash);
    }
    if (!hashes.empty() && hashes.size() <= kMaxNameResolutionRelations) {
      for (const fid::FunctionRecord& r : *list) {
        if (symbol.hash && symbol.hash->full_hash != r.hash.full_hash) continue;
        if (auto w = db->add_relation(f, r, type); !w) return std::unexpected(w.error());
      }
    }
    return !list->empty();
  }
};

FidIngest::FidIngest() : impl_(std::make_unique<Impl>()) {}
FidIngest::~FidIngest() = default;

Result<std::unique_ptr<FidIngest>> FidIngest::create(fid::Writer& db, FidLibrary library, std::vector<fid::LibraryRecord> link,
                                                     const std::vector<std::string>& common_symbols) {
  const auto blank = [](const std::string& s) { return java_char::is_blank(s); };
  if (blank(library.family)) return fail(Errc::InvalidArgument, "Library Family Name is empty");
  if (blank(library.version)) return fail(Errc::InvalidArgument, "Library Version is empty");
  if (blank(library.variant)) return fail(Errc::InvalidArgument, "Library Variant is empty");
  if (library.language_id.empty()) return fail(Errc::InvalidArgument, "Language is empty");
  std::unique_ptr<FidIngest> out(new FidIngest);
  Impl& m = *out->impl_;
  m.db = &db;
  // FidFilter(langID, compilerSpecs, sourceLanguages): one language, its specs (none: any), its
  // sources (none: any); as a library record says them.
  fid::LibraryRecord as_library;
  as_library.language_id = library.language_id;
  library.compiler_specs = fid_id_list(library.compiler_specs);
  library.source_languages = fid_id_list(library.source_languages);
  as_library.metadata = library.compiler_specs + ":" + library.source_languages;
  m.filter = fid::Filter({as_library});
  m.library_info = std::move(library);
  m.link = std::move(link);
  // markCommonChildReferences.
  for (const std::string& s : common_symbols) m.histogram[s] = Count{0, true};
  return out;
}

bool FidIngest::accepts(const program::Program& p) const {
  // FidProgramID(program, false).
  fid::ProgramId id;
  id.language = p.language_id();
  id.compiler = p.compiler_spec_id();
  std::set<std::string> sources;
  for (std::string& s : split_ids(p.option("Program Information", "Source Languages").value_or(""))) sources.insert(std::move(s));
  id.sources = std::move(sources);
  return impl_->filter.test(id);
}

bool FidIngest::may_accept(const std::string& language, const std::string& compiler_spec) const {
  fid::ProgramId id;
  id.language = language;
  id.compiler = compiler_spec;
  return impl_->filter.test(id);
}

void FidIngest::count_filtered() { ++impl_->result.programs_filtered; }

Result<void> FidIngest::add_program(Manager& manager, const std::string& domain_path, const std::function<bool()>& canceled) {
  Impl& m = *impl_;
  if (m.finished) return fail(Errc::InvalidArgument, "the ingest is finished");
  listing::ListingModel& model = manager.model();
  const program::Program& program = model.program();
  if (!accepts(program)) {
    ++m.result.programs_filtered;
    return {};
  }
  ++m.result.programs;
  if (!m.library) {
    const lang::LanguageVersion version = lang::language_version(program.language().version).value_or(lang::LanguageVersion{});
    const FidLibrary& l = m.library_info;
    auto made = m.db->add_library(l.family, l.version, l.variant, l.ghidra_version, l.language_id, version.major, version.minor, l.compiler_specs,
                                  l.source_languages);
    if (!made) return std::unexpected(made.error());
    m.library = *made;
    m.result.library = *made;
  }
  const auto stop = [&] { return canceled && canceled(); };

  // hashAllTheFunctions: memory functions by entry.
  FidHasher hasher(manager);
  std::vector<std::unique_ptr<FunctionRow>> rows;
  std::map<const program::Function*, FunctionRow*> by_function;
  for (const auto& [entry, f] : model.functions().entries()) {
    if (stop()) return fail(Errc::Canceled, "canceled");
    if (Impl::is_external(model, *f)) continue;
    const program::Symbol* symbol = f->symbol != nullptr ? f->symbol : model.symbols().find(f->id);
    const std::string name = symbol != nullptr ? model.symbols().name(*symbol) : std::string();
    const bool unnamed = symbol == nullptr || model.symbols().source_name(symbol->source) == "DEFAULT";
    if (unnamed) m.disposition(domain_path, name, entry, FidDisposition::NoDefinedSymbol);
    if (f->thunked) {
      if (!unnamed) m.disposition(domain_path, name, entry, FidDisposition::IsThunk);
      continue;
    }
    if (unnamed) continue;
    bool unreadable = false;
    const std::optional<fid::HashQuad> hash = hasher.hash(*f, &unreadable);
    if (!hash) {
      m.disposition(domain_path, name, entry, unreadable ? FidDisposition::MemoryAccessException : FidDisposition::FailsMinimumShorthashLength);
      continue;
    }
    auto row = std::make_unique<FunctionRow>();
    row->function = f;
    row->hash = *hash;
    row->name = name;
    row->offset = static_cast<std::int64_t>(entry.offset);
    row->has_terminator = Impl::find_terminator(model, *f);
    by_function[f] = row.get();
    rows.push_back(std::move(row));
    m.disposition(domain_path, name, entry, FidDisposition::Included);
  }

  // addChildRelations, then each row committed unless a row like it already was.
  const auto& from = model.references().from();
  program::InstructionReader& reader = model.instruction_reader();
  for (const std::unique_ptr<FunctionRow>& row : rows) {
    if (stop()) return fail(Errc::Canceled, "canceled");
    std::set<Address> done;
    std::vector<std::pair<Address, Address>> body = row->function->body;
    std::ranges::sort(body);
    for (const auto& [first, last] : body) {
      for (auto it = from.lower_bound(first); it != from.end() && it->first <= last; ++it) {
        const program::InstructionReader::Stored* st = reader.find(it->first);
        if (st == nullptr || st->address != it->first) continue;
        auto in = reader.view(*st);
        if (!in || !program::flow_type_info((*in)->flow_type()).call) continue;
        for (const program::Reference& r : it->second) {
          const Address to = r.to;
          if (done.contains(to)) continue;
          const bool external_space = to.space != nullptr && to.space->type == program::SpaceType::External;
          const program::Function* relation = external_space ? model.function_at(to) : model.function_containing(to);
          if (relation != nullptr && relation->thunked) relation = Impl::thunked_end(model, relation);
          if (relation == nullptr || Impl::is_external(model, *relation)) {
            ChildRow child;
            child.symbol = Impl::grab_symbol(model, to);
            child.to_address = to;
            m.count_child(child, child.symbol);
            row->children.push_back(std::move(child));
          } else if (const auto found = by_function.find(relation); found != by_function.end()) {
            ChildRow child;
            child.to = found->second;
            child.to_address = to;
            m.count_child(child, found->second->name);
            row->children.push_back(std::move(child));
          }
          done.insert(to);
        }
      }
    }
    std::ranges::stable_sort(row->children, [](const ChildRow& a, const ChildRow& b) { return compare_children(a, b) < 0; });
    if (m.global_unique.insert(row->generate_hash()).second) {
      auto made = m.db->add_function(*m.library, row->hash, row->name, row->offset, domain_path, row->has_terminator);
      if (!made) return std::unexpected(made.error());
      row->record = *made;
    } else {
      m.disposition(domain_path, row->name, row->function->entry, FidDisposition::DuplicateInfo);
    }
  }

  // The relations: within the program directly, else by name once all programs are in.
  for (const std::unique_ptr<FunctionRow>& row : rows) {
    if (!row->record) continue;
    for (const ChildRow& child : row->children) {
      if (child.very_common) continue;
      if (child.to == nullptr) {
        if (child.symbol) m.add_unresolved(*row->record, *child.symbol, std::nullopt);
      } else if (!child.to->record) {
        m.add_unresolved(*row->record, child.to->name, child.to->hash);
      } else if (auto w = m.db->add_relation(*row->record, *child.to->record, fid::RelationType::DirectCall); !w) {
        return w;
      }
    }
  }
  return {};
}

Result<FidPopulateResult> FidIngest::finish(const std::function<bool()>& canceled) {
  Impl& m = *impl_;
  if (m.finished) return fail(Errc::InvalidArgument, "the ingest is finished");
  m.finished = true;
  // resolveNamedRelations.
  if (m.library) {
    for (const auto& [function, symbols] : m.unresolved) {
      if (canceled && canceled()) return fail(Errc::Canceled, "canceled");
      for (const ChildSymbol& symbol : symbols) {
        auto handled = m.named_relation(*m.library, function, symbol, fid::RelationType::IntraLibraryCall);
        if (!handled) return std::unexpected(handled.error());
        for (std::size_t i = 0; !*handled && i < m.link.size(); ++i) {
          handled = m.named_relation(m.link[i], function, symbol, fid::RelationType::InterLibraryCall);
          if (!handled) return std::unexpected(handled.error());
        }
        if (!*handled) m.result.unresolved.push_back(symbol.name);
      }
    }
    // addChildReferences(500): most called first, then by name.
    std::vector<FidPopulateResult::Called> all;
    all.reserve(m.histogram.size());
    for (const auto& [name, count] : m.histogram) all.push_back({name, count.count, count.very_common});
    std::ranges::sort(all, [](const FidPopulateResult::Called& a, const FidPopulateResult::Called& b) {
      if (a.count != b.count) return a.count > b.count;
      return java_compare(a.name, b.name) < 0;
    });
    if (all.size() > kMostCalled) all.resize(kMostCalled);
    m.result.most_called = std::move(all);
  }
  return std::move(m.result);
}

}  // namespace geryon::analysis
