// The evidence view's search in a program.

#include "evidence_search.hh"

#include <QTimer>
#include <algorithm>

#include "geryon/db/writer.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/archive_document.hh"

namespace geryon::ui {

namespace {

/// The functions an edit touched: their symbols, records, variables, and what's at an address
/// in them (code, comments, references). More than that is harmless: they're only read again.
std::set<program::Address> touched_functions(const ProgramDocument& document, const db::Changes& changes) {
  std::set<program::Address> out;
  const program::Program& program = document.program();
  const program::FunctionManager& functions = document.listing().functions();
  const auto at = [&](std::int64_t key) {
    const program::Address a = program.decode(key);
    if (!a.valid()) return;
    if (const program::Function* f = functions.containing(a)) out.insert(f->entry);
  };
  const auto function = [&](std::int64_t id) {
    if (const program::Function* f = functions.find(id)) out.insert(f->entry);
  };
  for (const db::RecordChange& c : changes.records) {
    const db::Record* record = c.after ? &*c.after : (c.before ? &*c.before : nullptr);
    if (c.table == "Symbols" && record != nullptr && record->values.size() > 2) {
      at(record->values[1].integer);
      function(record->values[2].integer);
    } else if (c.table == "Function Data" || c.table == "Thunk Functions") {
      function(c.key.integer);
    } else if (c.table == "Range Map - SCOPE ADDRESSES" && record != nullptr && record->values.size() > 1) {
      function(record->values[1].integer);
    } else if (c.table == "Equate References" && record != nullptr && record->values.size() > 1) {
      at(record->values[1].integer);
    } else if (!program::is_type_table(c.table)) {
      at(c.key.integer);
    }
  }
  return out;
}

std::map<std::int64_t, std::int64_t> stamps_of(const program::DataTypeManager& types, const edit::TypeLineage& lineage) {
  std::map<std::int64_t, std::int64_t> out;
  for (const std::int64_t id : lineage.types) {
    const program::DataTypeRecord* r = types.find(id);
    out[id] = r != nullptr ? r->last_change : -1;
  }
  return out;
}

/// Everything found of a type thrown away, and its lineage and functions read again.
void reset(const ProgramDocument& document, std::int64_t type, TypeFindings& f) {
  f.searched.clear();
  f.followed.clear();
  f.failed.clear();
  f.lineage = edit::type_lineage(document.listing().types(), type);
  f.stamps = stamps_of(document.listing().types(), f.lineage);
  f.functions = edit::evidence_functions(document.listing(), f.lineage);
}

}  // namespace

std::optional<std::int64_t> archive_type_in(ArchiveDocument& archive, std::int64_t id, ProgramDocument& program) {
  if (!program.loaded()) return std::nullopt;
  const program::DataTypeRecord* mine = archive.types().find(id);
  if (mine == nullptr || mine->universal_id == 0) return std::nullopt;
  for (const program::DataTypeRecord& t : program.listing().types().all()) {
    if (t.universal_id == mine->universal_id && t.kind == mine->kind) return t.id;
  }
  return std::nullopt;
}

// --- the cache --------------------------------------------------------------------------------------

EvidenceCache::EvidenceCache(ProgramDocument& document) : QObject(&document), document_(document) {
  setObjectName(QStringLiteral("EvidenceCache"));
  connect(&document, &ProgramDocument::edited, this, &EvidenceCache::edited);
  // What analysis changed isn't told an edit at a time: all of it is read again after.
  connect(&document, &ProgramDocument::analysis_finished, this, [this] {
    for (auto& [type, f] : by_type_) {
      reset(document_, type, *f);
      Q_EMIT invalidated(type);
    }
  });
}

EvidenceCache& EvidenceCache::of(ProgramDocument& document) {
  if (auto* found = document.findChild<EvidenceCache*>(QStringLiteral("EvidenceCache"), Qt::FindDirectChildrenOnly)) return *found;
  return *new EvidenceCache(document);
}

std::shared_ptr<TypeFindings> EvidenceCache::findings(std::int64_t type) {
  auto& f = by_type_[type];
  if (f == nullptr) {
    f = std::make_shared<TypeFindings>();
    reset(document_, type, *f);
  }
  return f;
}

void EvidenceCache::edited(ProgramDocument::Touched touched) {
  if (by_type_.empty() || document_.analyzing()) return;
  const db::Changes& changes = document_.last_changes();
  const std::set<program::Address> functions = changes.everything ? std::set<program::Address>{} : touched_functions(document_, changes);
  const program::DataTypeManager& types = document_.listing().types();
  for (auto& [type, f] : by_type_) {
    bool all = changes.everything;
    if (!all && touched.types) {
      // The type or one built on it changed: everything's read again.
      const edit::TypeLineage now = edit::type_lineage(types, type);
      all = now.types != f->lineage.types || stamps_of(types, now) != f->stamps;
    }
    if (all) {
      reset(document_, type, *f);
      Q_EMIT invalidated(type);
      continue;
    }
    bool changed = false;
    for (const program::Address& entry : functions) {
      changed = f->searched.erase(entry) > 0 || changed;
      changed = f->failed.erase(entry) > 0 || changed;
      changed = std::erase_if(f->followed, [&](const auto& kv) { return std::get<0>(kv.first) == entry; }) > 0 || changed;
    }
    if (touched.functions || touched.symbols || touched.references || touched.types) {
      // A signature retyped, a function made or removed, a reference to its data.
      auto list = edit::evidence_functions(document_.listing(), f->lineage);
      const auto same = [](const edit::EvidenceFunction& a, const edit::EvidenceFunction& b) { return a.entry == b.entry && a.reason == b.reason; };
      if (!std::ranges::equal(list, f->functions, same)) {
        f->functions = std::move(list);
        changed = true;
      }
    }
    if (changed) Q_EMIT invalidated(type);
  }
}

// --- a search ----------------------------------------------------------------------------------------

EvidenceSearch::EvidenceSearch(std::shared_ptr<ProgramDocument> document, std::int64_t type, Options options, QObject* parent)
    : QObject(parent), document_(std::move(document)), type_(type), options_(options) {
  options_.evidence.keep_c = true;  // for Ask AI
  if (document_ == nullptr || !document_->loaded()) {
    problem_ = tr("The program isn't open");
    return;
  }
  if (document_->listing().types().find(type) == nullptr) {
    problem_ = tr("The program has no such type");
    return;
  }
  EvidenceCache& cache = EvidenceCache::of(*document_);
  findings_ = cache.findings(type);
  findings_->cap = std::max(findings_->cap, options_.functions);
  // An edit stops the decompiles under way: what's still missing is asked for again.
  connect(document_.get(), &ProgramDocument::edited, this, [this] {
    if (!active_) return;
    ++generation_;
    cancel_all();
    submit_missing();
  });
  connect(&cache, &EvidenceCache::invalidated, this, [this](std::int64_t t) {
    if (t != type_) return;
    ++generation_;
    cancel_all();
    if (active_) submit_missing();
    tell();
  });
}

EvidenceSearch::~EvidenceSearch() { cancel_all(); }

void EvidenceSearch::run() {
  if (findings_ == nullptr) return;
  active_ = true;
  submit_missing();
  tell();
}

void EvidenceSearch::stop() {
  active_ = false;
  ++generation_;
  cancel_all();
}

void EvidenceSearch::more() {
  if (findings_ == nullptr) return;
  findings_->cap += std::max(1, options_.functions);
  submit_missing();
  tell();
}

void EvidenceSearch::cancel_all() {
  if (document_ != nullptr) {
    for (const auto& [ticket, entry] : tickets_) document_->cancel_decompile(ticket);
  }
  tickets_.clear();
  asked_.clear();
  asked_follows_.clear();
}

void EvidenceSearch::submit_missing() {
  if (!active_ || findings_ == nullptr || document_ == nullptr || document_->editing_in_background()) return;
  const listing::ListingModel& model = document_->listing();
  const std::size_t n = std::min(findings_->functions.size(), static_cast<std::size_t>(std::max(0, findings_->cap)));
  for (std::size_t i = 0; i < n; ++i) {
    const program::Address entry = findings_->functions[i].entry;
    if (findings_->searched.contains(entry) || findings_->failed.contains(entry) || asked_.contains(entry)) continue;
    const program::Function* f = model.function_at(entry);
    if (f == nullptr) continue;
    asked_.insert(entry);
    const std::uint64_t generation = generation_;
    const std::uint64_t ticket = document_->decompile_in_background(*f, [this, entry, generation, alive = QPointer<EvidenceSearch>(this)](std::shared_ptr<const DecompiledResult> r) {
      if (alive != nullptr) found(entry, std::move(r), generation);
    });
    if (ticket != 0) tickets_[ticket] = entry;
  }
  // The callees the pointer is passed to, from what's been found.
  std::vector<edit::EvidenceFollow> wanted;
  const auto want = [&](const edit::FunctionEvidence& ev) {
    for (const edit::EvidenceFollow& g : ev.follows) wanted.push_back(g);
  };
  for (const auto& [entry, ev] : findings_->searched) want(ev);
  for (const auto& [key, ev] : findings_->followed) want(ev);
  for (const edit::EvidenceFollow& g : wanted) {
    const auto key = std::tuple{g.callee, g.storage, g.container};
    if (findings_->followed.contains(key) || asked_follows_.contains(key) || findings_->failed.contains(g.callee)) continue;
    const program::Function* f = model.function_at(g.callee);
    if (f == nullptr || f->external || f->thunked) continue;
    asked_follows_.insert(key);
    const std::uint64_t generation = generation_;
    const std::uint64_t ticket = document_->decompile_in_background(*f, [this, g, generation, alive = QPointer<EvidenceSearch>(this)](std::shared_ptr<const DecompiledResult> r) {
      if (alive != nullptr) followed_found(g, std::move(r), generation);
    });
    if (ticket != 0) tickets_[ticket] = g.callee;
  }
}

void EvidenceSearch::found(program::Address entry, std::shared_ptr<const DecompiledResult> result, std::uint64_t generation) {
  if (generation != generation_ || findings_ == nullptr) return;  // from before an edit
  asked_.erase(entry);
  std::erase_if(tickets_, [&](const auto& kv) { return kv.second == entry; });
  if (result == nullptr || result->function == nullptr || !result->function->tree) {
    findings_->failed.insert(entry);
  } else if (auto editor = document_->editor(); !editor) {
    problem_ = QString::fromStdString(editor.error().message);
  } else {
    findings_->searched[entry] = edit::find_evidence(**editor, document_->listing().functions(), entry, *result->function, findings_->lineage, options_.evidence);
  }
  submit_missing();
  tell();
}

void EvidenceSearch::followed_found(const edit::EvidenceFollow& follow, std::shared_ptr<const DecompiledResult> result, std::uint64_t generation) {
  if (generation != generation_ || findings_ == nullptr) return;
  const auto key = std::tuple{follow.callee, follow.storage, follow.container};
  asked_follows_.erase(key);
  std::erase_if(tickets_, [&](const auto& kv) { return kv.second == follow.callee; });
  if (result == nullptr || result->function == nullptr || !result->function->tree) {
    findings_->followed[key] = {};
  } else if (auto editor = document_->editor(); !editor) {
    problem_ = QString::fromStdString(editor.error().message);
  } else {
    findings_->followed[key] = edit::follow_evidence(**editor, document_->listing().functions(), *result->function, follow, findings_->lineage, options_.evidence);
  }
  submit_missing();
  tell();
}

void EvidenceSearch::tell() {
  // At most a few times a second, as results stream in.
  if (telling_) return;
  telling_ = true;
  QTimer::singleShot(150, this, [this] {
    telling_ = false;
    Q_EMIT changed();
  });
}

std::vector<edit::TypeAccess> EvidenceSearch::accesses() const {
  std::vector<edit::TypeAccess> out;
  if (findings_ == nullptr) return out;
  const std::size_t n = std::min(findings_->functions.size(), static_cast<std::size_t>(std::max(0, findings_->cap)));
  for (std::size_t i = 0; i < n; ++i) {
    if (const auto it = findings_->searched.find(findings_->functions[i].entry); it != findings_->searched.end()) {
      out.insert(out.end(), it->second.accesses.begin(), it->second.accesses.end());
    }
  }
  for (const auto& [key, ev] : findings_->followed) out.insert(out.end(), ev.accesses.begin(), ev.accesses.end());
  return out;
}

std::map<program::Address, std::vector<std::string>> EvidenceSearch::code() const {
  std::map<program::Address, std::vector<std::string>> out;
  if (findings_ == nullptr) return out;
  const std::size_t n = std::min(findings_->functions.size(), static_cast<std::size_t>(std::max(0, findings_->cap)));
  for (std::size_t i = 0; i < n; ++i) {
    const program::Address entry = findings_->functions[i].entry;
    if (const auto it = findings_->searched.find(entry); it != findings_->searched.end() && !it->second.c.empty()) out.emplace(entry, it->second.c);
  }
  for (const auto& [key, ev] : findings_->followed) {
    if (!ev.c.empty()) out.emplace(std::get<0>(key), ev.c);
  }
  return out;
}

int EvidenceSearch::listed() const { return findings_ == nullptr ? 0 : static_cast<int>(findings_->functions.size()); }

int EvidenceSearch::searching() const { return findings_ == nullptr ? 0 : std::min(listed(), findings_->cap); }

int EvidenceSearch::done() const {
  if (findings_ == nullptr) return 0;
  int n = 0;
  for (int i = 0; i < searching(); ++i) {
    const program::Address e = findings_->functions[static_cast<std::size_t>(i)].entry;
    if (findings_->searched.contains(e) || findings_->failed.contains(e)) ++n;
  }
  return n;
}

int EvidenceSearch::followed() const { return findings_ == nullptr ? 0 : static_cast<int>(findings_->followed.size()); }

}  // namespace geryon::ui
