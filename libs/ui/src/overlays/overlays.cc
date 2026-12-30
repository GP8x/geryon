#include "geryon/ui/overlays.hh"

#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QTimer>

#include <array>
#include <span>
#include <algorithm>
#include <cmath>
#include <filesystem>

#include "geryon/base/paths.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/patches.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/overlay_settings.hh"
#include "geryon/ui_core/theme.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace fc = formats::coverage;
namespace ov = analysis::overlays;
using program::Address;

namespace {

constexpr std::string_view kHeat[] = {"heat_instructions", "heat_calls", "heat_loops"};
/// How long a slice of the heat maps' work over the whole program may take.
constexpr int kSliceMs = 12;

QString qs(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }

bool is_heat(std::string_view id) { return std::ranges::find(kHeat, id) != std::end(kHeat); }

/// A name a coverage set can have: one an expression can write, quoted or not.
bool good_name(const QString& name) {
  if (name.trimmed().isEmpty() || name.size() > 64 || name != name.trimmed()) return false;
  if (name.contains(QLatin1Char('\'')) && name.contains(QLatin1Char('"'))) return false;
  return std::ranges::none_of(name, [](QChar c) { return c.unicode() < 0x20; });
}

QJsonArray ranges_json(const program::AddressSet& set) {
  QJsonArray out;
  for (const program::AddressSet::Range& r : set.ranges()) {
    out.append(QJsonArray{qs(r.first.space->name), QString::number(r.first.offset, 16), QString::number(r.last.offset, 16)});
  }
  return out;
}

program::AddressSet ranges_of(const QJsonArray& json, const program::AddressFactory& spaces) {
  program::AddressSet out;
  for (const QJsonValue& v : json) {
    const QJsonArray r = v.toArray();
    if (r.size() != 3) continue;
    const program::AddressSpace* space = spaces.find(r[0].toString().toStdString());
    bool a = false, b = false;
    const std::uint64_t first = r[1].toString().toULongLong(&a, 16), last = r[2].toString().toULongLong(&b, 16);
    if (space != nullptr && a && b && first <= last) out.add(Address{space, first}, Address{space, last});
  }
  return out;
}

}  // namespace

// --- ProgramOverlays -----------------------------------------------------------------------------

ProgramOverlays::ProgramOverlays(Overlays& owner, ProgramDocument& document) : owner_(owner), document_(document) {
  for (const BuiltinLayer& b : builtin_layers()) {
    ov::Layer l;
    l.id = std::string(b.id);
    l.name = QObject::tr(b.name.data()).toStdString();
    l.token = std::string(b.token);
    l.column = b.column;
    if (!b.column_name.empty()) l.column_name = QObject::tr(b.column_name.data()).toStdString();
    l.unit = b.id == "coverage" ? "%" : b.id == "patched" ? "bytes" : "";
    l.log_scale = (b.id == "heat_instructions" || b.id == "heat_calls") && owner_.store().get(keys::overlays_heat_log);
    read_builtin(l);
    stack_.put(std::move(l));
  }
  heat_timer_ = new QTimer(this);
  heat_timer_->setInterval(0);
  connect(heat_timer_, &QTimer::timeout, this, &ProgramOverlays::heat_step);
  entropy_timer_ = new QTimer(this);
  entropy_timer_->setInterval(0);
  connect(entropy_timer_, &QTimer::timeout, this, &ProgramOverlays::entropy_step);
  notify_timer_ = new QTimer(this);
  notify_timer_->setSingleShot(true);
  notify_timer_->setInterval(0);
  connect(notify_timer_, &QTimer::timeout, this, &ProgramOverlays::flush);
  connect(&document_, &ProgramDocument::edited, this, &ProgramOverlays::program_edited);
  // Saved, or undone back to the saved state: what's unsaved changed without an edit.
  connect(&document_, &ProgramDocument::save_state_changed, this, [this] {
    unsaved_dirty_ = true;
    note(false);
  });
  load_coverage();
  // The highlight it had when it was last open.
  const program::AddressSet kept = ranges_of(document_.ui_state(QStringLiteral("highlight")).value(QStringLiteral("ranges")).toArray(), document_.program().addresses());
  if (!kept.empty()) {
    highlight_ = kept;
    if (ov::Layer* l = stack_.find("highlight")) l->addresses = kept;
  }
}

ProgramOverlays::~ProgramOverlays() = default;

void ProgramOverlays::read_builtin(ov::Layer& l) {
  const BuiltinLayer* b = builtin_layer(l.id);
  if (b == nullptr) return;
  const settings::Store& store = owner_.store();
  const std::string show = overlay_show_key(l.id), order = overlay_order_key(l.id);
  l.on = store.get(settings::Key<bool>{show});
  l.order = static_cast<int>(store.get(settings::Key<std::int64_t>{order}));
}

bool ProgramOverlays::is_builtin(std::string_view id) const { return builtin_layer(id) != nullptr; }

void ProgramOverlays::note(bool columns) {
  ++generation_;
  columns_pending_ = columns_pending_ || columns;
  notify_timer_->start();
}

void ProgramOverlays::flush() {
  Q_EMIT changed();
  if (std::exchange(columns_pending_, false)) Q_EMIT columns_changed();
}

const ov::Stack& ProgramOverlays::stack() {
  if (bookmarks_dirty_) rebuild_bookmarks();
  if (colors_dirty_) rebuild_colors();
  if (unsaved_dirty_) rebuild_unsaved();
  if (ai_dirty_ || ai_records_seen_ != document_.listing().provenance_records().generation()) rebuild_ai();
  if (coverage_dirty_) rebuild_coverage();
  if (patched_dirty_) rebuild_patched();
  if (entropy_dirty_) {
    // Measured a slice at a time while it shows; nothing kept while it doesn't.
    if (ov::Layer* l = stack_.find("entropy")) {
      entropy_timer_->stop();
      l->values.clear();
      l->function_values.clear();
      l->max_value = 8;
      entropy_functions_.clear();
      entropy_block_ = 0;
      entropy_offset_ = 0;
      stack_.touched(*l);
      if (l->on) {
        entropy_dirty_ = false;
        entropy_timer_->start();
      }
    }
  }
  if (heat_wanted() && !heat_started_) {
    heat_started_ = true;
    heat_todo_.clear();
    for (const program::Function& f : document_.listing().functions().all()) {
      if (!f.external && !complexity_.contains(f.entry)) heat_todo_.push_back(f.entry);
    }
    // From the end, so popping takes them in address order.
    std::ranges::reverse(heat_todo_);
    if (!heat_todo_.empty()) heat_timer_->start();
  }
  return stack_;
}

void ProgramOverlays::rebuild_bookmarks() {
  bookmarks_dirty_ = false;
  ov::Layer* l = stack_.find("bookmarks");
  if (l == nullptr) return;
  const listing::ListingModel& model = document_.listing();
  l->addresses.clear();
  const auto first = model.first(), last = model.last();
  // overlays.bookmarks.types: those types only, else every one.
  const settings::StringList types = owner_.store().get(keys::overlays_bookmark_types);
  if (first && last) {
    for (const listing::ListingModel::Mark& m : model.marks(*first, *last)) {
      if (!types.empty() && std::ranges::find(types, m.type) == types.end()) continue;
      if (m.address.valid()) l->addresses.add(m.address, model.unit_end(m.address));
    }
  }
  stack_.touched(*l);
}

void ProgramOverlays::rebuild_colors() {
  colors_dirty_ = false;
  ov::Layer* l = stack_.find("colors");
  if (l == nullptr) return;
  l->addresses.clear();
  for (const program::ColorRange& c : document_.listing().color_ranges()) l->addresses.add(c.first, c.last);
  stack_.touched(*l);
}

void ProgramOverlays::rebuild_unsaved() {
  unsaved_dirty_ = false;
  ov::Layer* l = stack_.find("unsaved");
  if (l == nullptr) return;
  const listing::ListingModel& model = document_.listing();
  l->addresses.clear();
  for (const auto& [at, count] : model.unsaved()) {
    if (at.valid() && at.space->is_memory()) l->addresses.add(at, model.unit_end(at));
  }
  stack_.touched(*l);
}

void ProgramOverlays::rebuild_ai() {
  ai_dirty_ = false;
  const listing::ListingModel& model = document_.listing();
  ai_records_seen_ = model.provenance_records().generation();
  ov::Layer* unreviewed = stack_.find("ai_unreviewed");
  ov::Layer* reviewed = stack_.find("ai_reviewed");
  if (unreviewed == nullptr || reviewed == nullptr) return;
  unreviewed->addresses.clear();
  reviewed->addresses.clear();
  const auto mark = [&](Address at, program::Provenance state) {
    if (!at.valid() || !at.space->is_memory()) return;
    const Address end = model.unit_end(at);
    if (state == program::Provenance::AiReviewed) reviewed->addresses.add(at, end);
    if (state == program::Provenance::AiUnreviewed) unreviewed->addresses.add(at, end);
  };
  // The records, and names SourceType.AI without one (AI · unreviewed).
  for (const auto& [at, records] : model.provenance_records().all()) {
    for (const auto& [about, r] : records) {
      if (!r.ai) continue;
      if (const auto state = listing::recorded_provenance(model, at, about)) mark(at, *state);
    }
  }
  for (const program::Symbol* s : model.symbols().marked_symbols()) mark(s->address, model.symbols().provenance(*s));
  stack_.touched(*unreviewed);
  stack_.touched(*reviewed);
}

void ProgramOverlays::rebuild_patched() {
  ov::Layer* l = stack_.find("patched");
  if (l == nullptr) return;
  // Worked out while it shows: it reads what the file's bytes have been written over.
  if (!l->on) {
    if (!l->addresses.empty() || !l->function_values.empty()) {
      l->addresses.clear();
      l->function_values.clear();
      stack_.touched(*l);
    }
    return;
  }
  patched_dirty_ = false;
  const listing::ListingModel& model = document_.listing();
  l->addresses.clear();
  l->function_values.clear();
  listing::PatchQuery q;
  q.unrecorded = owner_.store().get(keys::patches_unrecorded);
  if (auto found = listing::find_patches(model, q)) {
    for (const listing::PatchRow& row : found->rows) {
      if (row.length == 0) continue;
      const Address last{row.address.space, row.address.offset + row.length - 1};
      l->addresses.add(row.address, last);
    }
  }
  // Each function's patched bytes.
  for (const program::AddressSet::Range& r : l->addresses.ranges()) {
    for (std::uint64_t o = r.first.offset; o <= r.last.offset && o - r.first.offset < 65536; ++o) {
      if (const program::Function* f = model.function_containing(Address{r.first.space, o})) l->function_values[f->entry] += 1;
    }
  }
  stack_.touched(*l);
}

void ProgramOverlays::rebuild_coverage() {
  coverage_dirty_ = false;
  function_coverage_.clear();
  ov::Layer* l = stack_.find("coverage");
  if (l == nullptr) return;
  l->addresses.clear();
  expression_error_.clear();
  const auto all = [this] {
    program::AddressSet u;
    for (const CoverageSet& s : sets_) u.add(s.addresses);
    return u;
  };
  if (expression_.trimmed().isEmpty()) {
    l->addresses = all();
  } else if (auto parsed = fc::parse_expression(expression_.toStdString()); !parsed) {
    expression_error_ = QString::fromStdString(parsed.error().message);
  } else {
    const auto lookup = [this](std::string_view name) -> const program::AddressSet* {
      const CoverageSet* s = coverage_set(qs(name));
      return s != nullptr ? &s->addresses : nullptr;
    };
    if (auto value = fc::evaluate<program::AddressSet>(*parsed, lookup, all)) {
      l->addresses = std::move(*value);
    } else {
      expression_error_ = QString::fromStdString(value.error().message);
    }
  }
  stack_.touched(*l);
}

bool ProgramOverlays::heat_wanted() const {
  return std::ranges::any_of(kHeat, [this](std::string_view id) {
    const ov::Layer* l = stack_.find(id);
    return l != nullptr && l->on;
  });
}

void ProgramOverlays::put_heat(const program::Function& f, const analysis::Complexity& c) {
  const bool by_block = owner_.store().get(keys::overlays_heat_by) != "function";
  const int totals[] = {c.instructions, c.calls, c.loop_depth};
  for (std::size_t k = 0; k < std::size(kHeat); ++k) {
    ov::Layer* l = stack_.find(kHeat[k]);
    if (l == nullptr) continue;
    l->function_values[f.entry] = totals[k];
    if (by_block) {
      for (const analysis::Complexity::Block& b : c.blocks) {
        const int v = k == 0 ? b.instructions : k == 1 ? b.calls : b.loop_depth;
        if (v > 0) l->values[b.first] = {b.last, v};
      }
    } else if (totals[k] > 0) {
      for (const auto& [first, last] : f.body) l->values[first] = {last, totals[k]};
    }
    stack_.touched(*l);
  }
}

void ProgramOverlays::rebuild_heat() {
  for (std::string_view id : kHeat) {
    if (ov::Layer* l = stack_.find(id)) {
      l->values.clear();
      l->function_values.clear();
      stack_.touched(*l);
    }
  }
  const listing::ListingModel& model = document_.listing();
  for (const auto& [entry, c] : complexity_) {
    if (const program::Function* f = model.function_at(entry)) put_heat(*f, c);
  }
}

const analysis::Complexity& ProgramOverlays::complexity_of(const program::Function& f) {
  auto it = complexity_.find(f.entry);
  if (it == complexity_.end()) {
    it = complexity_.emplace(f.entry, analysis::complexity(document_.listing(), f)).first;
    put_heat(f, it->second);
  }
  return it->second;
}

void ProgramOverlays::heat_step() {
  QElapsedTimer t;
  t.start();
  const listing::ListingModel& model = document_.listing();
  bool any = false;
  while (!heat_todo_.empty() && t.elapsed() < kSliceMs) {
    const Address entry = heat_todo_.back();
    heat_todo_.pop_back();
    if (complexity_.contains(entry)) continue;
    if (const program::Function* f = model.function_at(entry)) {
      (void)complexity_of(*f);
      any = true;
    }
  }
  if (heat_todo_.empty()) heat_timer_->stop();
  if (any) note(heat_todo_.empty());
}

namespace {

/// Shannon entropy in bits a byte.
double entropy_of(std::span<const std::byte> bytes) {
  if (bytes.empty()) return 0;
  std::array<std::uint32_t, 256> counts{};
  for (const std::byte b : bytes) ++counts[static_cast<std::size_t>(b)];
  double h = 0;
  const auto n = static_cast<double>(bytes.size());
  for (const std::uint32_t c : counts) {
    if (c == 0) continue;
    const double q = static_cast<double>(c) / n;
    h -= q * std::log2(q);
  }
  return h;
}

}  // namespace

void ProgramOverlays::entropy_step() {
  ov::Layer* l = stack_.find("entropy");
  if (l == nullptr || !l->on) {
    entropy_timer_->stop();
    entropy_dirty_ = true;
    return;
  }
  QElapsedTimer t;
  t.start();
  const program::Program& p = document_.program();
  const auto chunk = static_cast<std::uint64_t>(std::clamp<std::int64_t>(owner_.store().get(keys::overlays_entropy_chunk), 64, 65536));
  std::vector<std::byte> buffer(static_cast<std::size_t>(chunk));
  bool any = false;
  while (t.elapsed() < kSliceMs) {
    if (entropy_block_ >= p.blocks().size()) {
      entropy_timer_->stop();
      if (any) stack_.touched(*l);
      note(true);
      return;
    }
    const program::MemoryBlock& b = p.blocks()[entropy_block_];
    if (!b.initialized() || b.start.space == nullptr || !b.start.space->is_loaded() || entropy_offset_ >= b.length) {
      ++entropy_block_;
      entropy_offset_ = 0;
      continue;
    }
    const auto n = static_cast<std::size_t>(std::min(chunk, b.length - entropy_offset_));
    const auto part = std::span(buffer).first(n);
    const Address first{b.start.space, b.start.offset + entropy_offset_};
    entropy_offset_ += n;
    if (!p.read_block(b, first.offset - b.start.offset, part)) continue;
    const double h = std::round(entropy_of(part) * 100) / 100;
    const Address last{first.space, first.offset + n - 1};
    // A run of chunks alike is one range.
    if (!l->values.empty()) {
      auto& [start, range] = *l->values.rbegin();
      if (range.first.space == first.space && range.first.offset + 1 == first.offset && range.second == h) {
        range.first = last;
        any = true;
        continue;
      }
    }
    l->values[first] = {last, h};
    any = true;
  }
  if (any) {
    stack_.touched(*l);
    note(false);
  }
}

QString ProgramOverlays::entropy_class(double bits) {
  // Ghidra's Entropy ranges (OverviewPlugin's defaults), nearest first.
  if (bits >= 7.5) return QObject::tr("compressed or encrypted");
  if (bits >= 5.54 && bits <= 6.34) return QObject::tr("like x86 code");
  if (bits >= 4.3 && bits <= 5.1) return QObject::tr("like ASCII text");
  if (bits >= 2.9 && bits <= 3.5) return QObject::tr("like UTF-16 text");
  if (bits < 1) return QObject::tr("mostly one value");
  return {};
}

bool ProgramOverlays::busy() const { return heat_timer_->isActive() || entropy_timer_->isActive() || notify_timer_->isActive(); }

void ProgramOverlays::settle() {
  (void)stack();
  while (heat_timer_->isActive()) heat_step();
  while (entropy_timer_->isActive()) entropy_step();
  if (notify_timer_->isActive()) {
    notify_timer_->stop();
    flush();
  }
}

std::vector<std::string> ProgramOverlays::skipped(View view) const {
  // The listing draws its own selection, there and in its overview.
  if (view == View::Listing || view == View::Overview) return {"selection"};
  return {};
}

QColor ProgramOverlays::fill_of(const ov::Layer& l, double strength) const { return owner_.fill(l, strength); }

std::vector<ov::Stack::Mark> ProgramOverlays::marks(Address first, Address last, View view) {
  (void)stack();
  if (heat_wanted() && first.valid()) {
    if (const program::Function* f = document_.listing().function_containing(first)) (void)complexity_of(*f);
  }
  return stack_.marks(first, last, skipped(view));
}

QColor ProgramOverlays::fill(const ov::Stack::Mark& mark) const { return mark.layer != nullptr ? fill_of(*mark.layer, mark.strength) : QColor(); }

void ProgramOverlays::fills(Address first, Address last, View view, std::vector<QColor>& out) {
  for (const ov::Stack::Mark& m : marks(first, last, view)) out.push_back(fill_of(*m.layer, m.strength));
}

void ProgramOverlays::fills(const std::vector<std::pair<Address, Address>>& ranges, View view, std::vector<QColor>& out) {
  (void)stack();
  std::map<const ov::Layer*, double> strongest;
  const std::vector<std::string> skip = skipped(view);
  for (const auto& [first, last] : ranges) {
    if (heat_wanted() && first.valid()) {
      if (const program::Function* f = document_.listing().function_containing(first)) (void)complexity_of(*f);
    }
    for (const ov::Stack::Mark& m : stack_.marks(first, last, skip)) strongest[m.layer] = std::max(strongest[m.layer], m.strength);
  }
  for (const ov::Layer* l : stack_.ordered()) {
    if (const auto it = strongest.find(l); it != strongest.end()) out.push_back(fill_of(*l, it->second));
  }
}

std::optional<QColor> ProgramOverlays::top(Address first, Address last, View view) {
  (void)stack();
  if (heat_wanted() && first.valid()) {
    if (const program::Function* f = document_.listing().function_containing(first)) (void)complexity_of(*f);
  }
  const std::vector<ov::Stack::Mark> marks = stack_.marks(first, last, skipped(view));
  if (marks.empty()) return std::nullopt;
  return owner_.solid(*marks.back().layer);
}

void ProgramOverlays::function_fills(const program::Function& f, View view, std::vector<QColor>& out) {
  (void)stack();
  if (heat_wanted() && !f.external) (void)complexity_of(f);
  for (const ov::Stack::Mark& m : stack_.function_marks(f, skipped(view))) out.push_back(fill_of(*m.layer, m.strength));
}

bool ProgramOverlays::frontier(Address first, Address last) {
  const ov::Layer* l = stack().find("coverage");
  if (l == nullptr || !l->on || l->addresses.empty() || !owner_.store().get(keys::overlays_coverage_frontier)) return false;
  const program::Function* f = document_.listing().function_containing(first);
  return f != nullptr && coverage_of(*f).frontier.intersects(first, last);
}

bool ProgramOverlays::frontier_branch(Address a) {
  if (!frontier(a, a)) return false;
  const program::Function* f = document_.listing().function_containing(a);
  return f != nullptr && std::ranges::find(coverage_of(*f).frontier_branches, a) != coverage_of(*f).frontier_branches.end();
}

QColor ProgramOverlays::frontier_color() const {
  const ThemeManager* t = ThemeManager::instance();
  return t != nullptr ? t->color("overlay.coverage_frontier") : QColor();
}

const std::vector<std::optional<QColor>>& ProgramOverlays::overview(const listing::ListingModel& model, int rows) {
  (void)stack();
  const std::vector<std::string> skip = skipped(View::Overview);
  const ThemeManager* themes = ThemeManager::instance();
  std::vector<std::uint64_t> key{static_cast<std::uint64_t>(rows), themes != nullptr ? themes->generation() : 0, model.index_size()};
  for (const ov::Layer* l : stack_.ordered(true)) {
    if (std::ranges::find(skip, l->id) != skip.end()) continue;
    key.insert(key.end(), {reinterpret_cast<std::uintptr_t>(l), l->revision, l->on ? 1u : 0u, static_cast<std::uint64_t>(static_cast<std::int64_t>(l->order))});
  }
  if (key == overview_key_) return overview_;
  overview_key_ = std::move(key);
  overview_.assign(static_cast<std::size_t>(std::max(rows, 0)), std::nullopt);
  const std::uint64_t size = model.index_size();
  if (rows <= 0 || size == 0) return overview_;
  const auto row_of = [&](std::uint64_t index) {
    return static_cast<std::size_t>(std::min<double>(static_cast<double>(index) / static_cast<double>(size) * rows, rows - 1));
  };
  const auto paint = [&](Address first, Address last, const QColor& c) {
    const auto a = model.index_of(first), b = model.index_of(last);
    if (!a && !b) return;
    const std::size_t from = row_of(a ? *a : *b), to = row_of(b ? *b : *a);
    for (std::size_t r = from; r <= to && r < overview_.size(); ++r) overview_[r] = c;
  };
  for (const ov::Layer* l : stack_.ordered()) {
    if (std::ranges::find(skip, l->id) != skip.end()) continue;
    const QColor solid = owner_.solid(*l);
    for (const program::AddressSet::Range& r : l->addresses.ranges()) paint(r.first, r.last, solid);
    for (const auto& [first, value] : l->values) {
      const double s = l->strength_of(value.second);
      if (s <= 0) continue;
      QColor c = solid;
      c.setAlphaF(static_cast<float>(0.35 + 0.65 * s));
      paint(first, value.first, c);
    }
  }
  return overview_;
}

void ProgramOverlays::set_selection(const program::AddressSet& selection) {
  ov::Layer* l = stack_.find("selection");
  if (l == nullptr || l->addresses == selection) return;
  l->addresses = selection;
  stack_.touched(*l);
  note();
}

void ProgramOverlays::set_search(const program::AddressSet& hits) {
  ov::Layer* l = stack_.find("search");
  if (l == nullptr || l->addresses == hits) return;
  l->addresses = hits;
  stack_.touched(*l);
  note();
}

void ProgramOverlays::set_diff(const std::array<program::AddressSet, 4>& differences) {
  constexpr std::array<const char*, 4> kLayers = {"diff_code", "diff_symbols", "diff_comments", "diff_other"};
  bool changed = false;
  for (std::size_t i = 0; i < kLayers.size(); ++i) {
    ov::Layer* l = stack_.find(kLayers[i]);
    if (l == nullptr || l->addresses == differences[i]) continue;
    l->addresses = differences[i];
    stack_.touched(*l);
    changed = true;
  }
  if (changed) note();
}

void ProgramOverlays::set_highlight(const program::AddressSet& highlight) {
  highlight_ = highlight;
  ov::Layer* l = stack_.find("highlight");
  if (l == nullptr || l->addresses == highlight) return;
  l->addresses = highlight;
  stack_.touched(*l);
  note();
  // Kept as Ghidra keeps it in the tool's state, here in the window state.
  document_.set_ui_state(QStringLiteral("highlight"), highlight.empty() ? QJsonObject() : QJsonObject{{QStringLiteral("ranges"), ranges_json(highlight)}});
}

void ProgramOverlays::set_ai_highlight(const program::AddressSet& addresses) {
  ov::Layer* l = stack_.find("ai_highlight");
  if (l == nullptr || l->addresses == addresses) return;
  l->addresses = addresses;
  stack_.touched(*l);
  note();
}

Result<void> ProgramOverlays::put_script_layer(const ScriptLayer& s) {
  if (s.id.empty() || s.id.size() > 64) return fail(Errc::InvalidArgument, "a layer's id is 1 to 64 characters");
  if (is_builtin(s.id)) return fail(Errc::InvalidArgument, "\"" + s.id + "\" is a built-in layer's id");
  std::optional<std::string> token;  // a token renamed may be named by the name it had
  if (s.token) {
    token = std::string(current_token_name(*s.token));
    const auto specs = token_specs();
    if (std::ranges::none_of(specs, [&](const TokenSpec& t) { return t.name == *token; })) return fail(Errc::NotFound, "there's no theme token " + *s.token);
  }
  ov::Layer* l = stack_.find(s.id);
  if (l == nullptr) {
    ov::Layer made;
    made.id = s.id;
    made.name = s.id;
    made.token = std::string(kScriptLayerTokens[next_script_token_++ % std::size(kScriptLayerTokens)]);
    made.order = kScriptLayerOrder + static_cast<int>(stack_.ordered(true).size());
    made.column = true;
    l = &stack_.put(std::move(made));
  }
  if (s.name) l->name = *s.name;
  if (token) l->token = *token;
  if (s.order) l->order = *s.order;
  if (s.on) l->on = *s.on;
  if (s.addresses) l->addresses = *s.addresses;
  if (s.values) {
    l->values.clear();
    for (const auto& [first, last, value] : *s.values) {
      if (first.valid() && last.valid() && first.space == last.space && !(last < first)) l->values[first] = {last, value};
    }
  }
  if (s.function_values) l->function_values = *s.function_values;
  if (s.column) l->column = *s.column;
  if (s.unit) l->unit = *s.unit;
  if (s.log_scale) l->log_scale = *s.log_scale;
  stack_.touched(*l);
  note(true);
  return {};
}

bool ProgramOverlays::remove_script_layer(std::string_view id) {
  if (is_builtin(id) || !stack_.remove(id)) return false;
  note(true);
  return true;
}

void ProgramOverlays::set_on(std::string_view id, bool on) {
  ov::Layer* l = stack_.find(id);
  if (l == nullptr || l->on == on) return;
  l->on = on;
  stack_.touched(*l);
  if (is_builtin(id)) {
    settings::Store& store = owner_.store();
    if (store.set(overlay_show_key(id), on, settings::Scope::User)) (void)settings::save_scope(store, settings::Scope::User, settings::standard_dirs().user);
  }
  note(true);
}

void ProgramOverlays::move(std::string_view id, int by) {
  std::map<std::string, int> before;
  for (const ov::Layer* l : stack_.ordered(true)) before[l->id] = l->order;
  if (!stack_.move(id, by)) return;
  settings::Store& store = owner_.store();
  bool wrote = false;
  for (const ov::Layer* l : stack_.ordered(true)) {
    if (!is_builtin(l->id) || before[l->id] == l->order) continue;
    wrote = store.set(overlay_order_key(l->id), std::int64_t{l->order}, settings::Scope::User) || wrote;
  }
  if (wrote) (void)settings::save_scope(store, settings::Scope::User, settings::standard_dirs().user);
  note(true);
}

const CoverageSet* ProgramOverlays::coverage_set(const QString& name) const {
  const auto it = std::ranges::find(sets_, name, &CoverageSet::name);
  return it == sets_.end() ? nullptr : &*it;
}

Result<void> ProgramOverlays::set_expression(const QString& text) {
  const QString trimmed = text.trimmed();
  if (!trimmed.isEmpty()) {
    if (auto parsed = fc::parse_expression(trimmed.toStdString()); !parsed) return std::unexpected(parsed.error());
  }
  if (trimmed == expression_) return {};
  expression_ = trimmed;
  coverage_dirty_ = true;
  save_coverage();
  note(true);
  Q_EMIT coverage_changed();
  return {};
}

Result<void> ProgramOverlays::add_coverage(CoverageSet set) {
  if (!good_name(set.name)) return fail(Errc::InvalidArgument, "a coverage set's name is 1 to 64 characters, without both kinds of quote or controls");
  if (coverage_set(set.name) != nullptr) return fail(Errc::InvalidArgument, "there's a coverage set named " + set.name.toStdString() + " already");
  sets_.push_back(std::move(set));
  coverage_dirty_ = true;
  save_coverage();
  note(true);
  Q_EMIT coverage_changed();
  return {};
}

bool ProgramOverlays::remove_coverage(const QString& name) {
  const auto it = std::ranges::find(sets_, name, &CoverageSet::name);
  if (it == sets_.end()) return false;
  sets_.erase(it);
  coverage_dirty_ = true;
  save_coverage();
  note(true);
  Q_EMIT coverage_changed();
  return true;
}

Result<void> ProgramOverlays::rename_coverage(const QString& from, const QString& to) {
  const auto it = std::ranges::find(sets_, from, &CoverageSet::name);
  if (it == sets_.end()) return fail(Errc::NotFound, "there's no coverage set named " + from.toStdString());
  if (from == to) return {};
  if (!good_name(to)) return fail(Errc::InvalidArgument, "a coverage set's name is 1 to 64 characters, without both kinds of quote or controls");
  if (coverage_set(to) != nullptr) return fail(Errc::InvalidArgument, "there's a coverage set named " + to.toStdString() + " already");
  it->name = to;
  // The expression names it by its new name.
  if (auto parsed = fc::parse_expression(expression_.toStdString())) {
    for (fc::Expression::Node& n : parsed->nodes) {
      if (n.op == fc::Expression::Op::Name && qs(n.name) == from) n.name = to.toStdString();
    }
    expression_ = QString::fromStdString(parsed->text());
  }
  coverage_dirty_ = true;
  save_coverage();
  note(true);
  Q_EMIT coverage_changed();
  return {};
}

QString ProgramOverlays::next_coverage_name() const {
  for (int n = 0;; ++n) {
    QString name;
    for (int k = n;; k = k / 26 - 1) {
      name.prepend(QChar(u'A' + k % 26));
      if (k < 26) break;
    }
    if (coverage_set(name) == nullptr) return name;
  }
}

const program::AddressSet& ProgramOverlays::coverage() { return stack().find("coverage")->addresses; }

program::AddressSet ProgramOverlays::step_set(std::string_view id) {
  const ov::Layer* l = stack().find(id);
  if (l == nullptr) return {};
  program::AddressSet out = l->addresses;
  for (const auto& [first, rest] : l->values) {
    if (rest.second != 0) out.add(first, rest.first);
  }
  const listing::ListingModel& model = document_.listing();
  for (const auto& [entry, value] : l->function_values) {
    if (value == 0) continue;
    if (const program::Function* f = model.function_at(entry)) {
      for (const auto& [first, last] : f->body) out.add(first, last);
    } else {
      out.add(entry, entry);
    }
  }
  return out;
}

const analysis::coverage::FunctionCoverage& ProgramOverlays::coverage_of(const program::Function& f) {
  (void)stack();
  auto it = function_coverage_.find(f.entry);
  if (it == function_coverage_.end()) it = function_coverage_.emplace(f.entry, analysis::coverage::function_coverage(document_.listing(), f, coverage())).first;
  return it->second;
}

std::vector<const ov::Layer*> ProgramOverlays::column_layers() {
  std::vector<const ov::Layer*> out;
  const settings::StringList hidden = owner_.store().get(keys::overlays_columns_hidden);
  for (const ov::Layer* l : stack().ordered()) {
    if (!l->column || std::ranges::find(hidden, l->id) != hidden.end()) continue;
    if (l->id == "coverage" && sets_.empty()) continue;
    if (!is_builtin(l->id) && l->function_values.empty()) continue;
    out.push_back(l);
  }
  return out;
}

std::optional<double> ProgramOverlays::column_value(const ov::Layer& layer, const program::Function& f) {
  if (f.external) return std::nullopt;
  if (layer.id == "coverage") return coverage_of(f).percent(owner_.store().get(keys::overlays_coverage_measure) == "blocks");
  if (layer.id == "entropy") {
    // A function's own bytes, measured together.
    auto it = entropy_functions_.find(f.entry);
    if (it == entropy_functions_.end()) {
      std::vector<std::byte> bytes;
      const program::Program& p = document_.program();
      for (const auto& [first, last] : f.body) {
        const std::uint64_t n = std::min<std::uint64_t>(last.offset - first.offset + 1, (1u << 20) - std::min<std::uint64_t>(bytes.size(), 1u << 20));
        if (n == 0) break;
        const std::size_t at = bytes.size();
        bytes.resize(at + static_cast<std::size_t>(n));
        if (!p.read(first, std::span(bytes).subspan(at))) bytes.resize(at);
      }
      it = entropy_functions_.emplace(f.entry, std::round(entropy_of(bytes) * 100) / 100).first;
    }
    return it->second;
  }
  if (is_heat(layer.id)) {
    const analysis::Complexity& c = complexity_of(f);
    return layer.id == "heat_instructions" ? c.instructions : layer.id == "heat_calls" ? c.calls : c.loop_depth;
  }
  const auto it = layer.function_values.find(f.entry);
  if (it == layer.function_values.end()) return std::nullopt;
  return it->second;
}

QString ProgramOverlays::column_text(const ov::Layer& layer, std::optional<double> value) {
  if (!value) return {};
  if (layer.unit == "%") return QString::number(*value, 'f', 1) + QStringLiteral("%");
  if (layer.id == "entropy") return QString::number(*value, 'f', 2);
  QString text = std::floor(*value) == *value && std::abs(*value) < 1e15 ? QString::number(static_cast<qlonglong>(*value)) : QString::number(*value, 'g', 6);
  if (!layer.unit.empty()) text += QLatin1Char(' ') + qs(layer.unit);
  return text;
}

void ProgramOverlays::settings_changed(const std::vector<std::string>& changed) {
  bool columns = false, any = false;
  for (const std::string& k : changed) {
    if (k == keys::patches_unrecorded.name) {
      patched_dirty_ = true;
      any = true;
      continue;
    }
    if (!k.starts_with("overlays.")) continue;
    any = true;
    for (const BuiltinLayer& b : builtin_layers()) {
      if (k == overlay_show_key(b.id) || k == overlay_order_key(b.id)) {
        if (ov::Layer* l = stack_.find(b.id)) {
          read_builtin(*l);
          stack_.touched(*l);
        }
        columns = columns || b.column;
      }
    }
    if (k == keys::overlays_heat_by.name) rebuild_heat();
    if (k == overlay_show_key("patched")) patched_dirty_ = true;
    if (k == keys::overlays_bookmark_types.name) bookmarks_dirty_ = true;
    if (k == overlay_show_key("entropy") || k == keys::overlays_entropy_chunk.name) entropy_dirty_ = true;
    if (k == keys::overlays_heat_log.name) {
      for (std::string_view id : {std::string_view("heat_instructions"), std::string_view("heat_calls")}) {
        if (ov::Layer* l = stack_.find(id)) {
          l->log_scale = owner_.store().get(keys::overlays_heat_log);
          stack_.touched(*l);
        }
      }
    }
    if (k == keys::overlays_coverage_measure.name || k == keys::overlays_columns_hidden.name) columns = true;
  }
  if (any) note(columns);
}

void ProgramOverlays::program_edited(ProgramDocument::Touched t) {
  if (t.bookmarks) bookmarks_dirty_ = true;
  if (t.colors) colors_dirty_ = true;
  unsaved_dirty_ = true;
  if (t.symbols || t.comments || t.functions || t.types || t.references) ai_dirty_ = true;
  if (t.memory || t.code || t.provenance || t.functions) patched_dirty_ = true;
  if (t.memory) entropy_dirty_ = true;
  if (t.functions || t.memory) entropy_functions_.clear();
  if (t.code || t.functions || t.memory) {
    function_coverage_.clear();
    complexity_.clear();
    rebuild_heat();
    heat_started_ = false;
    heat_timer_->stop();
    heat_todo_.clear();
  }
  note(t.code || t.functions || t.symbols);
}

// --- The sidecar ---------------------------------------------------------------------------------

void ProgramOverlays::load_coverage() {
  QFile in(owner_.coverage_file());
  if (!in.open(QIODevice::ReadOnly)) return;
  const QJsonObject root = QJsonDocument::fromJson(in.readAll()).object();
  const QJsonObject mine = root[QStringLiteral("programs")].toObject()[document_.path()].toObject();
  if (mine.isEmpty()) return;
  const program::AddressFactory& spaces = document_.program().addresses();
  for (const QJsonValue& v : mine[QStringLiteral("sets")].toArray()) {
    const QJsonObject o = v.toObject();
    CoverageSet s;
    s.name = o[QStringLiteral("name")].toString();
    s.source = o[QStringLiteral("source")].toString();
    s.format = o[QStringLiteral("format")].toString();
    s.module = o[QStringLiteral("module")].toString();
    s.blocks = static_cast<std::size_t>(std::max(0.0, o[QStringLiteral("blocks")].toDouble()));
    s.addresses = ranges_of(o[QStringLiteral("ranges")].toArray(), spaces);
    if (good_name(s.name) && coverage_set(s.name) == nullptr) sets_.push_back(std::move(s));
  }
  const QString expression = mine[QStringLiteral("expression")].toString();
  // What's kept is read again as anything else is: an expression that doesn't parse is dropped.
  if (fc::parse_expression(expression.toStdString())) expression_ = expression;
  coverage_dirty_ = true;
}

void ProgramOverlays::save_coverage() const {
  const QString file = owner_.coverage_file();
  QJsonObject root;
  {
    QFile in(file);
    if (in.open(QIODevice::ReadOnly)) root = QJsonDocument::fromJson(in.readAll()).object();
  }
  QJsonObject programs = root[QStringLiteral("programs")].toObject();
  if (sets_.empty() && expression_.isEmpty()) {
    programs.remove(document_.path());
  } else {
    QJsonArray sets;
    for (const CoverageSet& s : sets_) {
      sets.append(QJsonObject{{QStringLiteral("name"), s.name},
                              {QStringLiteral("source"), s.source},
                              {QStringLiteral("format"), s.format},
                              {QStringLiteral("module"), s.module},
                              {QStringLiteral("blocks"), static_cast<double>(s.blocks)},
                              {QStringLiteral("ranges"), ranges_json(s.addresses)}});
    }
    QJsonObject mine{{QStringLiteral("sets"), sets}};
    if (!expression_.isEmpty()) mine[QStringLiteral("expression")] = expression_;
    programs[document_.path()] = mine;
  }
  root[QStringLiteral("version")] = 1;
  root[QStringLiteral("programs")] = programs;
  std::error_code ec;
  std::filesystem::create_directories(std::filesystem::path(file.toStdString()).parent_path(), ec);
  QSaveFile out(file);
  if (!out.open(QIODevice::WriteOnly)) return;
  out.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
  (void)out.commit();
}

// --- Overlays ------------------------------------------------------------------------------------

Overlays::Overlays(settings::Store& store, Workspace& workspace, QObject* parent) : QObject(parent), store_(store), workspace_(workspace) {
  subscription_ = store_.subscribe([this](const std::vector<std::string>& keys) {
    if (std::ranges::none_of(keys, [](const std::string& k) { return k.starts_with("overlays."); })) return;
    QMetaObject::invokeMethod(this, [this, keys] {
      for (auto& [document, overlays] : programs_) overlays->settings_changed(keys);
    }, Qt::QueuedConnection);
  });
  if (auto* themes = ThemeManager::instance()) {
    connect(themes, &ThemeManager::changed, this, [this] {
      for (auto& [document, overlays] : programs_) overlays->note();
    });
  }
}

Overlays::~Overlays() = default;

ProgramOverlays* Overlays::of(ProgramDocument* document) {
  if (document == nullptr || !document->loaded()) return nullptr;
  if (const auto it = programs_.find(document); it != programs_.end()) return it->second.get();
  auto made = std::make_unique<ProgramOverlays>(*this, *document);
  ProgramOverlays* out = made.get();
  programs_.emplace(document, std::move(made));
  connect(document, &QObject::destroyed, this, [this, document] { programs_.erase(document); });
  Q_EMIT added(out);
  return out;
}

ProgramOverlays* Overlays::find(const QString& path) const {
  for (const auto& [document, overlays] : programs_) {
    if (document->path() == path) return overlays.get();
  }
  return nullptr;
}

QString Overlays::coverage_file() const {
  ProjectSession& session = workspace_.session();
  if (session.is_open() && !session.is_archive()) return QString::fromStdString((session.project()->locator().sidecar() / "ui" / "coverage.json").string());
  return QString::fromStdString((paths::user_state_dir() / "coverage.json").string());
}

QColor Overlays::solid(const ov::Layer& layer) const {
  const ThemeManager* t = ThemeManager::instance();
  QColor c = t != nullptr ? t->color(layer.token) : QColor();
  c.setAlpha(255);
  return c;
}

QColor Overlays::fill(const ov::Layer& layer, double strength) const {
  QColor c = solid(layer);
  const double opacity = std::clamp(store_.get(keys::overlays_opacity), 0.05, 1.0);
  c.setAlphaF(static_cast<float>(opacity * (0.4 + 0.6 * std::clamp(strength, 0.0, 1.0))));  // the weakest is still seen
  return c;
}

// --- GraphOverlays -------------------------------------------------------------------------------

GraphOverlays::GraphOverlays(GraphView* view, std::function<ProgramOverlays*()> overlays, std::function<std::optional<OverlayElement>(graph::Vertex)> element)
    : QObject(view), view_(view), overlays_(std::move(overlays)), element_(std::move(element)) {
  timer_ = new QTimer(this);
  timer_->setSingleShot(true);
  timer_->setInterval(0);
  connect(timer_, &QTimer::timeout, this, &GraphOverlays::apply);
  connect(view, &GraphView::scene_changed, this, &GraphOverlays::apply);
}

void GraphOverlays::refresh() { timer_->start(); }

void GraphOverlays::apply() {
  timer_->stop();
  if (view_ == nullptr) return;
  ProgramOverlays* o = overlays_ ? overlays_() : nullptr;
  if (o != watched_) {
    QObject::disconnect(connection_);
    watched_ = o;
    if (o != nullptr) connection_ = connect(o, &ProgramOverlays::changed, this, &GraphOverlays::refresh);
  }
  const GraphScene* scene = view_->scene();
  if (o == nullptr || scene == nullptr) {
    view_->set_overlays({});
    return;
  }
  std::vector<VertexOverlay> marks(scene->graph.size());
  bool any = false;
  for (graph::Vertex v = 0; v < scene->graph.size(); ++v) {
    const std::optional<OverlayElement> e = element_(v);
    if (!e) continue;
    VertexOverlay& out = marks[v];
    if (e->function != nullptr) {
      o->function_fills(*e->function, ProgramOverlays::View::Graph, out.fills);
    } else if (e->ranges.size() == 1) {
      o->fills(e->ranges.front().first, e->ranges.front().second, ProgramOverlays::View::Graph, out.fills);
    } else if (!e->ranges.empty()) {
      o->fills(e->ranges, ProgramOverlays::View::Graph, out.fills);
    }
    if (e->blocks) {
      for (const auto& [first, last] : e->ranges) {
        if (o->frontier(first, last)) {
          out.frame = o->frontier_color();
          break;
        }
      }
    }
    any = any || !out.empty();
  }
  view_->set_overlays(any ? std::move(marks) : std::vector<VertexOverlay>{});
}

// --- Importing coverage --------------------------------------------------------------------------

Result<CoverageImport> import_coverage(ProgramOverlays& overlays, const QString& path, std::optional<fc::Format> format, const ChooseModule& choose, QString name) {
  QFile in(path);
  if (!in.open(QIODevice::ReadOnly)) return fail(Errc::Io, "couldn't read " + path.toStdString() + ": " + in.errorString().toStdString());
  // It's read whole: no bigger than overlays.coverage.max_file_mb says.
  const std::int64_t most = overlays.owner().store().get(keys::overlays_import_max_mb);
  if (in.size() > most * (qint64{1} << 20)) {
    return fail(Errc::InvalidArgument, path.toStdString() + " is bigger than overlays.coverage.max_file_mb lets Import Coverage read (" + std::to_string(most) + " MB)");
  }
  const QByteArray data = in.readAll();
  const std::span<const std::byte> bytes(reinterpret_cast<const std::byte*>(data.constData()), static_cast<std::size_t>(data.size()));
  ProgramDocument& document = overlays.document();
  // A Tenet trace's program counter is the program's.
  const program::Register* pc = document.program().registers().program_counter();
  auto file = fc::read(bytes, format, pc != nullptr ? std::string_view(pc->name) : std::string_view());
  if (!file) return fail(file.error().code, path.toStdString() + ": " + file.error().message);
  std::optional<std::size_t> module;
  if (!file->modules.empty()) {
    const analysis::coverage::Matching matching = analysis::coverage::match_modules(*file, analysis::coverage::program_names(document.program()));
    if (matching.chosen == 1) {
      module = matching.candidates.front().module;
    } else {
      const std::optional<std::size_t> picked = choose ? choose(*file, matching) : std::nullopt;
      if (!picked || *picked >= matching.candidates.size()) {
        return fail(Errc::Canceled, matching.chosen == 0 ? "no module of the file is named as the program is" : "no module was chosen");
      }
      module = matching.candidates[*picked].module;
    }
  }
  auto mapped = analysis::coverage::map_to_program(*file, module, document.listing());
  if (!mapped) return std::unexpected(mapped.error());
  CoverageImport out;
  for (const std::string& w : file->warnings) out.report << QString::fromStdString(w);
  for (const std::string& line : mapped->report()) out.report << QString::fromStdString(line);
  if (mapped->addresses.empty()) {
    return fail(Errc::NotFound, "nothing it covers is in the program: " + out.report.join(QStringLiteral("; ")).toStdString());
  }
  CoverageSet set;
  set.name = name.isEmpty() ? overlays.next_coverage_name() : name;
  set.source = path;
  set.format = qs(fc::format_name(file->format));
  set.module = QString::fromStdString(mapped->module);
  set.blocks = mapped->blocks - mapped->outside;
  set.addresses = std::move(mapped->addresses);
  out.name = set.name;
  out.addresses = set.addresses.count();
  if (auto r = overlays.add_coverage(std::move(set)); !r) return std::unexpected(r.error());
  return out;
}

}  // namespace geryon::ui
