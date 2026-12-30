#include "geryon/ui/program_diff_view.hh"
#include "geryon/ui/item_menu.hh"

#include <QAction>
#include <QButtonGroup>
#include <QDateTime>
#include <QLocale>
#include <QToolButton>
#include <QComboBox>
#include <QHash>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStyledItemDelegate>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <set>
#include <utility>

#include "geryon/changeset/changeset.hh"
#include "geryon/compare/compare_settings.hh"
#include "geryon/db/versions.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_footer.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "../rows_filter.hh"
#include "compare/compare_parts.hh"

namespace geryon::ui {

namespace {

using diff::DiffKind;

QString q(const std::string& s) { return QString::fromStdString(s); }
QString q(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }

/// The overlay group a kind is drawn in: code, symbols, comments, the rest.
int group_of(DiffKind kind) {
  switch (kind) {
    case DiffKind::ProgramContext:
    case DiffKind::Bytes:
    case DiffKind::CodeUnits: return 0;
    case DiffKind::Labels:
    case DiffKind::Functions:
    case DiffKind::FunctionTags: return 1;
    case DiffKind::EolComments:
    case DiffKind::PreComments:
    case DiffKind::PostComments:
    case DiffKind::PlateComments:
    case DiffKind::RepeatableComments: return 2;
    default: return 3;
  }
}
constexpr std::array<const char*, 4> kGroupLayers = {"diff_code", "diff_symbols", "diff_comments", "diff_other"};

/// A kind as its chip says it.
QString chip_text(DiffKind kind) {
  switch (kind) {
    case DiffKind::ProgramContext: return QStringLiteral("context");
    case DiffKind::Bytes: return QStringLiteral("bytes");
    case DiffKind::CodeUnits: return QStringLiteral("code");
    case DiffKind::EolComments: return QStringLiteral("eol");
    case DiffKind::PreComments: return QStringLiteral("pre");
    case DiffKind::PostComments: return QStringLiteral("post");
    case DiffKind::PlateComments: return QStringLiteral("plate");
    case DiffKind::RepeatableComments: return QStringLiteral("repeatable");
    case DiffKind::References: return QStringLiteral("refs");
    case DiffKind::Equates: return QStringLiteral("equates");
    case DiffKind::Labels: return QStringLiteral("labels");
    case DiffKind::Functions: return QStringLiteral("function");
    case DiffKind::Bookmarks: return QStringLiteral("bookmarks");
    case DiffKind::Properties: return QStringLiteral("properties");
    case DiffKind::FunctionTags: return QStringLiteral("tags");
    case DiffKind::SourceMap: return QStringLiteral("source map");
  }
  return {};
}

constexpr int kRowRole = Qt::UserRole + 4;     ///< group, row
constexpr int kPreviewRole = Qt::UserRole + 5; ///< a preview line's mark: '-', '+', ' '

}  // namespace

// The session.

DiffSession::DiffSession(settings::Store& store, Workspace& workspace, AiWork* work, std::shared_ptr<ProgramDocument> a, std::shared_ptr<ProgramDocument> b,
                         Options options, QObject* parent)
    : QObject(parent), store_(store), workspace_(workspace), work_(work), a_(std::move(a)), b_(std::move(b)), options_(std::move(options)) {
  // Done again as either program changes, once the edits settle.
  redo_ = new QTimer(this);
  redo_->setSingleShot(true);
  redo_->setInterval(800);
  connect(redo_, &QTimer::timeout, this, [this] { start(false); });
  for (ProgramDocument* d : {a_.get(), b_.get()}) {
    // A Save says so too, but changes nothing a diff reads: only a new state of the program counts.
    connect(d, &ProgramDocument::edited, this, [this, d, seen = d->content_generation()]() mutable {
      if (d->content_generation() == seen) return;
      seen = d->content_generation();
      edited_since();
    });
  }
  // A snapshot is a source Apply takes from while it's held.
  workspace_.add_snapshot(b_);
}

DiffSession::~DiffSession() {
  // Its marks go with it. A diff under way stops as the session goes (it's the task's context), and
  // nothing it finds comes back.
  for (const auto& d : {a_, b_}) {
    if (ProgramOverlays* o = d->loaded() ? workspace_.overlays().of(d) : nullptr) o->set_diff({});
  }
}

QString DiffSession::title() const { return tr("%1 ⇄ %2").arg(name_beside(*a_, *b_), name_beside(*b_, *a_)); }

void DiffSession::set_options(Options options) {
  options_ = std::move(options);
  compute();
}

void DiffSession::compute() { start(true); }

void DiffSession::stop() {
  // As the row's Stop: its `done` hears it was stopped, and says so.
  if (asked_.id != 0) stop_copy_task(asked_.id);
}

bool DiffSession::updating() const { return asked_.id != 0 || after_edit_.id != 0 || redo_->isActive(); }

QString DiffSession::working() const {
  if (asked_.id != 0) return tr("Diffing %1 with %2…").arg(name_beside(*a_, *b_), name_beside(*b_, *a_));
  if (after_edit_.id != 0 || redo_->isActive()) return result_ ? tr("Out of date: diffing again…") : tr("Diffing again…");
  return {};
}

void DiffSession::drop(Run& run) {
  // Forgotten first: a queued task's `done` is called as it's stopped, and mustn't take it for
  // the run in hand.
  const CopyTaskId id = std::exchange(run.id, 0);
  run.generation = 0;
  if (id != 0) stop_copy_task(id);
}

void DiffSession::edited_since() {
  const bool was = updating();
  // A run started before this edit finds what's out of date already: the one after the edits
  // settle replaces it. A diff asked for goes on: what it finds is shown, out of date, meanwhile.
  drop(after_edit_);
  out_of_date_ = true;
  redo_->start();
  if (!was) Q_EMIT working_changed();
}

void DiffSession::start(bool asked) {
  if (!a_->loaded() || !b_->loaded()) return;
  // A diff asked for takes in every edit so far, and may have other options: nothing under way or
  // due is wanted any more.
  if (asked) {
    redo_->stop();
    drop(asked_);
  }
  drop(after_edit_);
  diff::ProgramDiffOptions o;
  o.align = options_.align;
  o.kinds = options_.kinds;
  const std::uint64_t generation = ++started_;
  const CopyTaskId id = start_copy_task<diff::ProgramDiff>({
      .programs = {a_.get(), b_.get()},
      .title = tr("Diffing %1 with %2").arg(name_beside(*a_, *b_), name_beside(*b_, *a_)),
      .kind = TaskKind::Compare,
      .context = this,
      .body = [o](CopyWork& work) -> Result<diff::ProgramDiff> {
        const ProgramCopy& a = work.copy(0);
        const ProgramCopy& b = work.copy(1);
        // An alignment the two can't have is said before anything is compared.
        if (auto map = diff::AddressMap::make(a.program(), b.program(), o.align); !map) return std::unexpected(map.error());
        auto found = diff::diff_programs(a.listing(), b.listing(), o, [&work] { return work.stopped(); });
        if (!found) return std::unexpected(found.error());
        // Every set is in A's addresses: the document's from here, as the copies close.
        diff::ProgramDiff out = std::move(*found);
        for (program::AddressSet& kind : out.kinds) kind = a.to_document(kind);
        out.in_common = a.to_document(out.in_common);
        out.only_a = a.to_document(out.only_a);
        out.only_b = a.to_document(out.only_b);
        return out;
      },
      .done = [this, generation, asked, align = o.align](CopyDone<diff::ProgramDiff>& done) { land(generation, asked, align, done); },
      .quiet = !asked,
  });
  if (id != 0) (asked ? asked_ : after_edit_) = Run{id, generation};
  Q_EMIT working_changed();
}

void DiffSession::land(std::uint64_t generation, bool asked, diff::DiffAlign align, CopyDone<diff::ProgramDiff>& done) {
  Run& run = asked ? asked_ : after_edit_;
  // Stopped by the session, or replaced by a later run: what it found never lands.
  if (run.generation != generation) return;
  run = {};
  if (generation < landed_) {
    Q_EMIT working_changed();
    return;
  }
  landed_ = generation;
  error_.clear();
  if (!done.result) {
    if (done.result.error().code == Errc::Canceled) {
      // Stopped from its row or the tab: nothing more is diffed until asked, or edited again.
      redo_->stop();
      drop(after_edit_);
      error_ = tr("The diff was stopped");
    } else {
      error_ = q(done.result.error().message);
      if (asked) Q_EMIT failed(error_);
    }
    result_.reset();
    map_.reset();
    out_of_date_ = updating();
  } else if (auto map = diff::AddressMap::make(a_->program(), b_->program(), align); !map) {
    // The documents' alignment, for following one listing with the other and marking B.
    error_ = q(map.error().message);
    result_.reset();
    map_.reset();
    out_of_date_ = updating();
    if (asked) Q_EMIT failed(error_);
  } else {
    map_ = std::move(*map);
    result_ = std::move(*done.result);
    // An edit while it ran: the diff after the edits settle is due, or under way.
    out_of_date_ = done.changed_since(0) || done.changed_since(1);
    if (out_of_date_ && !updating()) redo_->start();
  }
  regroup();
  Q_EMIT working_changed();
}

program::AddressSet DiffSession::shown(DiffKind kind) const {
  if (!result_) return {};
  program::AddressSet out = result_->of(kind);
  for (const program::AddressSet& gone : ignored_) out.remove(gone);
  return out;
}

program::AddressSet DiffSession::shown() const {
  program::AddressSet out;
  for (int i = 0; i < diff::kDiffKinds; ++i) out.add(shown(static_cast<DiffKind>(i)));
  return out;
}

void DiffSession::ignore(const program::AddressSet& addresses) {
  if (addresses.empty()) return;
  ignored_.push_back(addresses);
  regroup();
}

bool DiffSession::undo_ignore() {
  if (ignored_.empty()) return false;
  ignored_.pop_back();
  regroup();
  return true;
}

void DiffSession::regroup() {
  groups_.clear();
  if (result_) {
    std::array<program::AddressSet, diff::kDiffKinds> kinds;
    for (int i = 0; i < diff::kDiffKinds; ++i) kinds[static_cast<std::size_t>(i)] = shown(static_cast<DiffKind>(i));
    program::AddressSet all;
    for (const program::AddressSet& k : kinds) all.add(k);
    const listing::ListingModel& m = a_->listing();
    std::map<program::Address, std::size_t> by_function;
    for (const program::AddressSet::Range& r : all.ranges()) {
      Row row{r.first, r.last, {}};
      for (int i = 0; i < diff::kDiffKinds; ++i) {
        if (kinds[static_cast<std::size_t>(i)].intersects(r.first, r.last)) row.kinds.push_back(static_cast<DiffKind>(i));
      }
      const program::Function* f = r.first.space != nullptr && r.first.space->is_memory() ? m.function_containing(r.first) : nullptr;
      const program::Address entry = f != nullptr ? f->entry : program::Address{};
      auto it = by_function.find(entry);
      if (it == by_function.end()) {
        Group g;
        g.entry = entry;
        g.name = f != nullptr && f->symbol != nullptr ? q(m.symbols().name(*f->symbol)) : tr("outside functions");
        it = by_function.emplace(entry, groups_.size()).first;
        groups_.push_back(std::move(g));
      }
      groups_[it->second].rows.push_back(std::move(row));
    }
    // Functions by their entries, those outside last.
    std::ranges::stable_sort(groups_, [](const Group& x, const Group& y) {
      if (x.entry.valid() != y.entry.valid()) return x.entry.valid();
      return x.entry < y.entry;
    });
  }
  mark();
  Q_EMIT changed();
}

void DiffSession::mark() {
  std::array<program::AddressSet, 4> in_a, in_b;
  for (int i = 0; i < diff::kDiffKinds; ++i) {
    const program::AddressSet s = shown(static_cast<DiffKind>(i));
    in_a[static_cast<std::size_t>(group_of(static_cast<DiffKind>(i)))].add(s);
  }
  if (map_) {
    for (std::size_t g = 0; g < 4; ++g) in_b[g] = map_->set_to_b(in_a[g]);
  }
  if (ProgramOverlays* o = workspace_.overlays().of(a_)) o->set_diff(in_a);
  if (ProgramOverlays* o = workspace_.overlays().of(b_)) o->set_diff(in_b);
}

QColor DiffSession::color(DiffKind kind) const {
  ProgramOverlays* o = workspace_.overlays().of(a_);
  if (o == nullptr) return {};
  const analysis::overlays::Layer* layer = o->stack().find(kGroupLayers[static_cast<std::size_t>(group_of(kind))]);
  return layer != nullptr ? workspace_.overlays().solid(*layer) : QColor();
}

std::optional<program::Address> DiffSession::to_b(program::Address in_a) const { return map_ ? map_->to_b(in_a) : std::nullopt; }
std::optional<program::Address> DiffSession::to_a(program::Address in_b) const { return map_ ? map_->to_a(in_b) : std::nullopt; }

QStringList DiffSession::preview(const Row& row, int most) const {
  QStringList out;
  const auto side = [&](listing::ListingModel& m, program::Address first, program::Address last, QChar mark) {
    int lines = 0;
    std::optional<program::Address> at = m.containing(first);
    if (!at) at = first;
    while (at && *at <= last && lines < most) {
      for (const listing::ListingModel::StoredSymbol& s : m.symbols_at(*at)) {
        out << QStringLiteral("%1 %2:").arg(mark, q(s.shown));
        ++lines;
      }
      for (int kind : {3, 1}) {  // plate, pre
        if (const auto c = m.comment_at(*at, kind); c && !c->empty()) {
          out << QStringLiteral("%1   ; %2").arg(mark, q(*c).section(QLatin1Char('\n'), 0, 0));
          ++lines;
        }
      }
      QString line = QStringLiteral("%1 %2 %3").arg(mark, q(at->str()), q(m.code_unit_text(*at)));
      if (const auto eol = m.comment_at(*at, 0); eol && !eol->empty()) line += QStringLiteral("    ; ") + q(*eol).section(QLatin1Char('\n'), 0, 0);
      out << line;
      ++lines;
      const program::Address end = m.unit_end(*at);
      if (end.offset == std::numeric_limits<std::uint64_t>::max() || end.space != at->space) break;
      const program::Address next{end.space, end.offset + 1};
      if (next > last) break;
      at = next;
    }
  };
  side(a_->listing(), row.first, row.last, QLatin1Char('-'));
  if (map_) {
    const auto bf = map_->to_b(row.first), bl = map_->to_b(row.last);
    if (bf && bl) side(b_->listing(), *bf, *bl, QLatin1Char('+'));
  }
  return out;
}

Result<QString> DiffSession::apply(const program::AddressSet& within) {
  if (!result_) return fail(Errc::InvalidArgument, "there's no diff to apply");
  const program::AddressSet chosen = within.intersection(shown());
  if (chosen.empty()) return fail(Errc::NotFound, "no differences there");
  changeset::Item item;
  item.op = "diff_apply";
  const auto text = [](const std::string& s) { return changeset::Value::text(s); };
  item.fields.emplace_back("from", text(b_->path().toStdString()));
  item.fields.emplace_back("align", text(options_.align == diff::DiffAlign::Same ? "same" : options_.align == diff::DiffAlign::ImageBase ? "image_base" : "blocks"));
  changeset::Value::List ranges;
  for (const program::AddressSet::Range& r : chosen.ranges()) {
    ranges.push_back(changeset::Value::object({{"address", text(r.first.str())}, {"end", text(r.last.str())}}));
  }
  item.fields.emplace_back("within", changeset::Value::list(std::move(ranges)));
  // Each kind as the Apply Settings say (diff.apply.<kind>).
  const std::pair<const char*, const settings::Key<std::string>*> settings_of[] = {
      {"program_context", &compare::keys::diff_apply_program_context}, {"bytes", &compare::keys::diff_apply_bytes},
      {"code_units", &compare::keys::diff_apply_code_units},           {"references", &compare::keys::diff_apply_references},
      {"plate_comments", &compare::keys::diff_apply_plate_comments},   {"pre_comments", &compare::keys::diff_apply_pre_comments},
      {"eol_comments", &compare::keys::diff_apply_eol_comments},       {"repeatable_comments", &compare::keys::diff_apply_repeatable_comments},
      {"post_comments", &compare::keys::diff_apply_post_comments},     {"labels", &compare::keys::diff_apply_labels},
      {"bookmarks", &compare::keys::diff_apply_bookmarks},             {"properties", &compare::keys::diff_apply_properties},
      {"functions", &compare::keys::diff_apply_functions},             {"function_tags", &compare::keys::diff_apply_function_tags},
      {"source_map", &compare::keys::diff_apply_source_map}};
  const settings::Context scope = a_->settings_context();
  for (const auto& [field, key] : settings_of) item.fields.emplace_back(field, text(store_.get(*key, scope)));
  changeset::ChangeSet set;
  set.label = tr("Apply from %1").arg(b_->path()).toStdString();
  set.origin = "Program Diff";
  set.items.push_back(std::move(item));
  if (store_.get(compare::keys::diff_apply_review, scope)) {
    if (work_ == nullptr) return fail(Errc::Unsupported, "there's no Review here");
    return work_->review_changes(*a_, set, tr("Apply from %1").arg(b_->path()), tr("Program Diff"));
  }
  const std::shared_ptr<ProgramDocument> from = b_;
  auto done = a_->apply_changeset(set, {}, [from](const std::string& name) -> listing::ListingModel* {
    return name == from->path().toStdString() && from->loaded() ? &from->listing() : nullptr;
  });
  if (!done) return std::unexpected(done.error());
  return tr("Applied %1's differences over %n address(es)", nullptr, static_cast<int>(chosen.count())).arg(b_->path());
}

// Diff Against….

std::vector<DiffSource> diff_sources(Workspace& workspace, const std::shared_ptr<ProgramDocument>& a) {
  using Source = DiffSource::Kind;
  std::vector<DiffSource> out;
  const auto folder_of = [](const QString& path) { return QString::fromStdString(project::split_path(path.toStdString()).first); };
  // Programs: the open ones, then the project's, by name.
  QStringList seen{a->path()};
  std::vector<DiffSource> open, rest;
  for (const auto& d : workspace.open_documents()) {
    if (!d->loaded() || seen.contains(d->path())) continue;
    seen << d->path();
    open.push_back({Source::Program, d->path(), -1, {}, d->name(), folder_of(d->path()), QObject::tr("open")});
  }
  const project::Project* project = workspace.session().project();
  if (project != nullptr) {
    std::vector<std::string> folders{"/"};
    while (!folders.empty()) {
      const std::string folder = folders.back();
      folders.pop_back();
      if (auto subs = project->folders(folder)) {
        for (const std::string& sub : *subs) folders.push_back((folder == "/" ? std::string() : folder) + "/" + sub);
      }
      if (auto files = project->files(folder)) {
        for (const project::FileEntry& f : *files) {
          if (f.link || f.item.content_type != "Program" || seen.contains(q(f.path))) continue;
          seen << q(f.path);
          rest.push_back({Source::Program, q(f.path), -1, {}, q(f.name), folder_of(q(f.path)), {}});
        }
      }
    }
  }
  const auto by_name = [](const DiffSource& x, const DiffSource& y) { return std::pair(x.title, x.quiet) < std::pair(y.title, y.quiet); };
  std::ranges::sort(open, by_name);
  std::ranges::sort(rest, by_name);
  out.insert(out.end(), open.begin(), open.end());
  out.insert(out.end(), rest.begin(), rest.end());
  // This program as it was.
  if (project != nullptr) {
    out.push_back({Source::LastSave, a->path(), -1, {}, QObject::tr("%1 as last saved").arg(a->name()), folder_of(a->path()), {}});
    if (const auto file = project->real_file(a->path().toStdString())) {
      std::vector<int> backups = project->backups(*file);
      std::ranges::sort(backups, std::greater<>());
      for (const int b : backups) {
        std::error_code ec;
        const auto when = std::filesystem::last_write_time(project->backup_dir(*file) / ("db." + std::to_string(b) + ".gbf"), ec);
        QString stamp;
        if (!ec) {
          const auto secs = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::clock_cast<std::chrono::system_clock>(when).time_since_epoch()).count();
          stamp = date_text(QDateTime::fromSecsSinceEpoch(secs));
        }
        out.push_back({Source::Backup, a->path(), b, {}, stamp.isEmpty() ? QObject::tr("Backup %1").arg(b) : QObject::tr("Backup %1 · %2").arg(b).arg(stamp), a->name(), {}});
      }
      if (file->versioned) {
        const auto [folder, name] = project::split_path(file->path);
        if (const auto* fs = project->file_system("versioned")) {
          if (auto item = fs->item(folder, name)) {
            if (auto v = db::item_versions(item->data_dir)) {
              for (int n = v->current; n >= v->min; --n) out.push_back({Source::Version, a->path(), n, {}, QObject::tr("Version %1").arg(n), a->name(), {}});
            }
          }
        }
      }
    }
  }
  out.push_back({Source::Gzf, {}, -1, {}, QObject::tr("A .gzf file…"), QObject::tr("chosen from a folder"), {}});
  return out;
}

DiffSession::Options diff_options(const settings::Store& store) {
  DiffSession::Options o;
  const std::string align = store.get(compare::keys::diff_align);
  o.align = align == "image_base" ? diff::DiffAlign::ImageBase : align == "blocks" ? diff::DiffAlign::Blocks : diff::DiffAlign::Same;
  const settings::StringList on = store.get(compare::keys::diff_kinds);
  for (int i = 0; i < diff::kDiffKinds; ++i) {
    if (std::ranges::find(on, std::string(diff::diff_kind_id(static_cast<DiffKind>(i)))) != on.end()) o.kinds.push_back(static_cast<DiffKind>(i));
  }
  return o;
}

// The Differences panel.

DifferencesPanel::DifferencesPanel(settings::Store& store, QWidget* parent) : QWidget(parent) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  // The panel's bar, first: it rides in the area's title bar while there's room.
  QHBoxLayout* bar = bar_layout();
  kinds_ = new ChoiceChip(tr("The differences of one kind, or of all of them"), this);
  kinds_->add(tr("All kinds"), -1);
  for (int i = 0; i < diff::kDiffKinds; ++i) kinds_->add(q(diff::diff_kind_ghidra_name(static_cast<DiffKind>(i))), i);
  kinds_->set_plain(0);
  connect(kinds_, &ChoiceChip::current_changed, this, [this] {
    const int k = kinds_->current_data().toInt();
    kind_ = k < 0 ? std::nullopt : std::optional(static_cast<DiffKind>(k));
    filtering_->run();
  });
  bar->addWidget(kinds_);
  tree_ = new QTreeWidget(this);
  filter_ = panel_filter(this);
  filtering_ = new RowsFilter(store, filter_, tree_, [this](const TextFilter&) {
    fill();
    return rows_;
  });
  bar->addWidget(filter_);
  apply_ = new QPushButton(tr("Apply"), this);
  connect(apply_, &QPushButton::clicked, this, [this] { apply_selected(); });
  bar->addWidget(apply_);
  ignore_ = bar_icon("eye-off", tr("Ignore"), tr("take the selected rows' differences out of view"), this);
  connect(ignore_, &QAbstractButton::clicked, this, [this] { ignore_selected(); });
  bar->addWidget(ignore_);
  undo_ = bar_icon("undo-2", tr("Undo ignore"), tr("the differences last ignored, back in view"), this);
  connect(undo_, &QAbstractButton::clicked, this, [this] {
    if (session_ != nullptr) session_->undo_ignore();
  });
  bar->addWidget(undo_);
  layout->addLayout(bar);
  tree_->setFrameShape(QFrame::NoFrame);  // flush under the bar, as the other panels' content
  tree_->setColumnCount(2);
  tree_->setHeaderLabels({tr("Where"), tr("Kinds")});
  tree_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  ui::use_row_design(tree_);
  tree_->header()->setSectionResizeMode(0, QHeaderView::Interactive);
  tree_->header()->setStretchLastSection(true);
  tree_->setColumnWidth(0, 320);
  connect(tree_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item) {
    if (item == nullptr || session_ == nullptr) return;
    const QVariant at = item->data(0, Qt::UserRole);
    if (!at.isValid()) return;
    if (auto a = changeset::parse_address(session_->a()->program(), at.toString().toStdString())) Q_EMIT go_to(*a);
  });
  // A row's −/+ preview, made when it's opened.
  connect(tree_, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem* item) {
    if (session_ == nullptr || item->childCount() != 1 || !item->child(0)->data(0, kPreviewRole).toString().isEmpty() || !item->data(0, kRowRole).isValid()) return;
    const QPoint gr = item->data(0, kRowRole).toPoint();
    const auto& groups = session_->groups();
    if (gr.x() >= static_cast<int>(groups.size()) || gr.y() >= static_cast<int>(groups[static_cast<std::size_t>(gr.x())].rows.size())) return;
    delete item->takeChild(0);
    const QFont mono = code_font();
    // On the comparison's colors: red what only A has, green what only B has.
    const ThemeManager* themes = ThemeManager::instance();
    for (const QString& line : session_->preview(groups[static_cast<std::size_t>(gr.x())].rows[static_cast<std::size_t>(gr.y())])) {
      auto* l = new QTreeWidgetItem(item, {line});
      l->setFont(0, mono);
      l->setData(0, kPreviewRole, line.left(1));
      if (themes != nullptr) l->setBackground(0, themes->color(line.startsWith(QLatin1Char('-')) ? "compare.only_a" : "compare.only_b"));
      l->setFirstColumnSpanned(true);
      l->setFlags(Qt::ItemIsEnabled);
    }
  });
  stack_ = new EmptyStack(tree_, this);
  layout->addWidget(stack_, 1);
  // What's shown and what's under way, while there's a diff; with none the empty state says so.
  status_ = new TableFooter(this);
  layout->addWidget(status_);
  if (ThemeManager* themes = ThemeManager::instance()) connect(themes, &ThemeManager::changed, this, [this] { filtering_->run(); });
  name_apply();
  filtering_->run();
}

void DifferencesPanel::name_apply() {
  const QString from = session_ != nullptr ? name_beside(*session_->b(), *session_->a()) : QString();
  apply_->setToolTip(session_ != nullptr ? tr("Write what %1 has into %2 where the selected rows differ").arg(from, name_beside(*session_->a(), *session_->b()))
                                         : tr("Write what the other program has into this one where the selected rows differ"));
}

void DifferencesPanel::set_diff_action(QAction* diff_against) {
  diff_against_ = diff_against;
  if (session_ == nullptr) show_no_diff();  // again, with its button
}

void DifferencesPanel::set_program_open(bool open) {
  if (program_open_ == open) return;
  program_open_ = open;
  if (session_ == nullptr) show_no_diff();
}

void DifferencesPanel::show_no_diff() {
  if (!program_open_) {
    stack_->show_empty(EmptyPicture::Tree, tr("No program open"), tr("Open a program to diff it against another version or program."), {});
    return;
  }
  QList<QAction*> actions;
  if (diff_against_ != nullptr) actions << diff_against_;
  stack_->show_empty(EmptyPicture::Tree, tr("No diff"), tr("Diff this program against another version or program to list what differs."), actions);
}

void DifferencesPanel::set_session(DiffSession* session) {
  if (session_ == session) return;
  if (session_ != nullptr) disconnect(session_, nullptr, this, nullptr);
  session_ = session;
  if (session_ != nullptr) {
    connect(session_, &DiffSession::changed, this, [this] { filtering_->run(); });
    connect(session_, &DiffSession::working_changed, this, [this] { say(); });
    // Its Diff tab closed: its rows go with it. Queued, so the pointer to it is null by then.
    connect(session_, &QObject::destroyed, this, [this] { filtering_->run(); }, Qt::QueuedConnection);
  }
  name_apply();
  filtering_->run();
}

void DifferencesPanel::set_kind(std::optional<DiffKind> kind) {
  kinds_->set_current(kinds_->find(kind ? static_cast<int>(*kind) : -1));
}

void DifferencesPanel::fill() {
  // Made again where it was: the rows opened stay open, and the current one stays, or where it's
  // gone (ignored, applied) the next one is.
  const auto start_of = [](const QTreeWidgetItem* row) { return row->data(0, Qt::UserRole).toString(); };
  const QTreeWidgetItem* current = tree_->currentItem();
  if (current != nullptr && current->data(0, kPreviewRole).isValid()) current = current->parent();
  const QString whole = current != nullptr && current->parent() == nullptr ? current->text(0) : QString();  // a group, all its rows with it
  std::set<QString> opened;
  QStringList onward, before;
  bool reached = false;
  for (int g = 0; g < tree_->topLevelItemCount(); ++g) {
    const QTreeWidgetItem* top = tree_->topLevelItem(g);
    reached = reached || top == current;
    for (int r = 0; r < top->childCount(); ++r) {
      const QTreeWidgetItem* row = top->child(r);
      reached = reached || row == current;
      (reached ? onward : before) << start_of(row);
      if (row->isExpanded()) opened.insert(start_of(row));
    }
  }
  const bool had_current = current != nullptr, moving_on = std::exchange(moving_on_, false);
  const int scrolled = tree_->verticalScrollBar()->value();
  tree_->clear();
  rows_ = 0;
  if (session_ == nullptr) {
    // Made again only when it isn't shown already: its button may be the one being clicked.
    if (stack_->showing_content()) show_no_diff();
    say();
    return;
  }
  stack_->show_content();
  const auto& groups = session_->groups();
  int rows = 0;
  QHash<QString, QTreeWidgetItem*> made;  // by where each starts
  const TextFilter filter = filtering_->filter();
  for (std::size_t g = 0; g < groups.size(); ++g) {
    const DiffSession::Group& group = groups[g];
    if (!filter.matches(group.name)) continue;
    QTreeWidgetItem* top = nullptr;
    int count = 0;
    for (std::size_t r = 0; r < group.rows.size(); ++r) {
      const DiffSession::Row& row = group.rows[r];
      if (kind_ && std::ranges::find(row.kinds, *kind_) == row.kinds.end()) continue;
      if (top == nullptr) {
        top = new QTreeWidgetItem(tree_, {group.name});
        if (group.entry.valid()) top->setData(0, Qt::UserRole, q(group.entry.str()));
        top->setFont(0, role_font(TextRole::Strong, top->font(0)));
      }
      const QString where = row.first == row.last ? q(row.first.str()) : QStringLiteral("%1–%2").arg(q(row.first.str()), q(row.last.str()).section(QLatin1Char(':'), -1));
      auto* item = new QTreeWidgetItem(top, {where});
      item->setData(0, Qt::UserRole, q(row.first.str()));
      item->setData(0, kRowRole, QPoint(static_cast<int>(g), static_cast<int>(r)));
      QStringList chips;
      QVariantList colors;
      for (const DiffKind k : row.kinds) {
        chips << chip_text(k);
        colors << session_->color(k);
      }
      // The kinds as chips, each in its overlay group's color.
      item->setData(1, ui::LookRole, static_cast<int>(ui::CellLook::Tags));
      item->setData(1, ui::TagsRole, chips);
      item->setData(1, ui::ChipColorsRole, colors);
      item->setToolTip(1, chips.join(QStringLiteral(", ")));
      // Its preview is made when it's opened.
      new QTreeWidgetItem(item, {QString()});
      made.insert(start_of(item), item);
      ++count;
      ++rows;
    }
    if (top != nullptr) {
      top->setData(0, TrailRole, number_text(count));
      top->setExpanded(true);
    }
  }
  for (const QString& start : opened) {
    if (QTreeWidgetItem* row = made.value(start)) row->setExpanded(true);
  }
  if (const auto same = whole.isEmpty() || moving_on ? QList<QTreeWidgetItem*>{} : tree_->findItems(whole, Qt::MatchExactly); !same.isEmpty()) {
    tree_->verticalScrollBar()->setValue(scrolled);
    const QSignalBlocker quiet(tree_);
    tree_->setCurrentItem(same.front());
  } else if (had_current) {
    tree_->verticalScrollBar()->setValue(scrolled);
    std::ranges::reverse(before);
    const QStringList order = onward + before;
    const auto next = std::ranges::find_if(order, [&](const QString& start) { return made.contains(start); });
    if (next != order.end()) {
      // The listing goes along only where the panel's own act took the row away.
      const QSignalBlocker quiet(moving_on ? nullptr : tree_);
      tree_->setCurrentItem(made.value(*next));
      tree_->scrollToItem(tree_->currentItem());
    }
  }
  undo_->setEnabled(session_->can_undo_ignore());
  rows_ = rows;
  say();
}

void DifferencesPanel::say() {
  if (session_ == nullptr) return status_->clear();
  // What's shown, then what's under way: the rows stay, out of date, while it's diffed again.
  const QString working = session_->working();
  if (!session_->result()) {
    status_->set_text(working.isEmpty() ? session_->error() : working);
    return;
  }
  QString text = rows_ == 0 ? tr("%1: no differences shown").arg(session_->title()) : tr("%1: %n difference(s) shown", nullptr, rows_).arg(session_->title());
  if (!session_->result()->warning.empty()) text += QStringLiteral(" · ") + q(session_->result()->warning);
  if (!working.isEmpty()) text += QStringLiteral(" · ") + working;
  status_->set_text(text);
}

program::AddressSet DifferencesPanel::selected() const {
  program::AddressSet out;
  if (session_ == nullptr) return out;
  const auto& groups = session_->groups();
  const auto add_row = [&](const QTreeWidgetItem* item) {
    const QVariant gr = item->data(0, kRowRole);
    if (!gr.isValid()) return;
    const QPoint p = gr.toPoint();
    if (p.x() < static_cast<int>(groups.size()) && p.y() < static_cast<int>(groups[static_cast<std::size_t>(p.x())].rows.size())) {
      const DiffSession::Row& row = groups[static_cast<std::size_t>(p.x())].rows[static_cast<std::size_t>(p.y())];
      out.add(row.first, row.last);
    }
  };
  for (const QTreeWidgetItem* item : tree_->selectedItems()) {
    if (item->data(0, kRowRole).isValid()) {
      add_row(item);
    } else if (item->parent() == nullptr) {
      for (int i = 0; i < item->childCount(); ++i) add_row(item->child(i));
    }
  }
  return out;
}

void DifferencesPanel::apply_selected() {
  if (session_ == nullptr) return;
  const program::AddressSet chosen = selected();
  if (chosen.empty()) {
    notify_refusal(this, tr("Choose the differences to apply"));
    return;
  }
  moving_on_ = true;
  auto done = session_->apply(chosen);
  if (!done) moving_on_ = false;
  if (!done) return notify_refusal(this, tr("Couldn't apply them: %1").arg(q(done.error().message)));
  Q_EMIT message(*done);
}

void DifferencesPanel::ignore_selected() {
  if (session_ == nullptr) return;
  moving_on_ = true;
  session_->ignore(selected());
  moving_on_ = false;
}

// The Diff tab.

ProgramDiffTab::ProgramDiffTab(Workspace& workspace, std::shared_ptr<DiffSession> session, QWidget* parent)
    : EditorTab(parent), workspace_(workspace), session_(std::move(session)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  auto* bar = new QWidget(this);
  auto* tools = new QHBoxLayout(bar);
  set_bar_metrics(tools);
  // How the two are lined up and what's compared: diffed again as either changes.
  QButtonGroup* aligns = nullptr;
  QWidget* align = segmented_switch({tr("Same addresses"), tr("Image base"), tr("Memory blocks")}, this, aligns);
  align->setObjectName(QStringLiteral("DiffAlign"));
  align->setToolTip(tr("Align by"));
  const diff::DiffAlign now = session_->options().align;
  aligns->button(now == diff::DiffAlign::ImageBase ? 1 : now == diff::DiffAlign::Blocks ? 2 : 0)->setChecked(true);
  tools->addWidget(align);
  auto* kinds = new QToolButton;
  kinds->setObjectName(QStringLiteral("DiffKinds"));
  kinds->setText(tr("Kinds"));
  kinds->setPopupMode(QToolButton::InstantPopup);
  auto* kinds_menu = new ItemMenu(kinds);
  const std::vector<DiffKind>& on = session_->options().kinds;
  for (int i = 0; i < diff::kDiffKinds; ++i) {
    QAction* k = kinds_menu->addAction(q(diff::diff_kind_ghidra_name(static_cast<DiffKind>(i))));
    k->setCheckable(true);
    k->setChecked(on.empty() || std::ranges::find(on, static_cast<DiffKind>(i)) != on.end());
  }
  kinds->setMenu(kinds_menu);
  kinds->setToolTip(tr("What's compared"));
  tools->addWidget(kinds);
  tools->addStretch(1);
  const auto redo = [this, aligns, kinds_menu] {
    DiffSession::Options o;
    const int id = aligns->checkedId();
    o.align = id == 1 ? diff::DiffAlign::ImageBase : id == 2 ? diff::DiffAlign::Blocks : diff::DiffAlign::Same;
    const QList<QAction*> all = kinds_menu->actions();
    for (int i = 0; i < all.size(); ++i) {
      if (all[i]->isChecked()) o.kinds.push_back(static_cast<DiffKind>(i));
    }
    session_->set_options(std::move(o));
  };
  connect(aligns, &QButtonGroup::idClicked, this, redo);
  connect(kinds_menu, &QMenu::triggered, this, redo);
  layout->addWidget(bar);
  auto* heads = new SideHeads(this);
  heads->set_name(0, session_->a()->path());
  heads->set_name(1, session_->b()->path());
  layout->addWidget(heads);
  auto* split = new QSplitter(Qt::Horizontal);
  listing_a_ = session_->a()->new_listing();
  listing_b_ = session_->b()->new_listing();
  view_a_ = new ListingView(workspace_.store(), *listing_a_);
  view_b_ = new ListingView(workspace_.store(), *listing_b_);
  for (ListingView* v : {view_a_, view_b_}) {
    v->set_layouts(&workspace_.layouts());
    v->set_indicators(&workspace_.indicators());
    split->addWidget(v);
  }
  if (ProgramOverlays* o = workspace_.overlays().of(session_->a())) view_a_->set_overlays(o);
  if (ProgramOverlays* o = workspace_.overlays().of(session_->b())) view_b_->set_overlays(o);
  layout->addWidget(split, 1);
  heads->set_split([this] { return view_b_->mapTo(this, QPoint()).x(); }, {view_b_});
  // What the colors over the listings mean, and how many runs of each differ: in a line of its
  // own, as the bar has no room to spare for all of them.
  const auto line = [this, layout] {
    auto* strip = new QWidget(this);
    strip->setObjectName(QStringLiteral("TableFooter"));
    auto* row = new QHBoxLayout(strip);
    row->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::XS));
    layout->addWidget(strip);
    return row;
  };
  QHBoxLayout* colors = line();
  legend_ = new DiffCounts(this);
  legend_->setObjectName(QStringLiteral("DiffLegend"));
  colors->addWidget(legend_);
  // What's under way, with Stop while a diff asked for runs (the task list has it too), and what
  // there is to say about the one shown; gone while there's neither.
  QHBoxLayout* foot = line();
  foot_ = foot->parentWidget();
  summary_ = new QLabel;
  summary_->setObjectName(QStringLiteral("DiffSummary"));
  foot->addWidget(summary_, 1);
  stop_ = new QPushButton(tr("Stop"));
  stop_->setObjectName(QStringLiteral("DiffStop"));
  stop_->setProperty("quiet", true);
  stop_->setToolTip(tr("Stop diffing"));
  stop_->hide();
  connect(stop_, &QPushButton::clicked, this, [this] { session_->stop(); });
  foot->addWidget(stop_);
  // Scrolled together: where one goes, the other follows to its counterpart.
  connect(view_a_, &ListingView::cursor_moved, this, [this](program::Address a) {
    if (following_) return;
    following_ = true;
    if (auto b = session_->to_b(a)) view_b_->follow(*b);
    following_ = false;
  });
  connect(view_b_, &ListingView::cursor_moved, this, [this](program::Address b) {
    if (following_) return;
    following_ = true;
    if (auto a = session_->to_a(b)) view_a_->follow(*a);
    following_ = false;
  });
  connect(view_a_, &ListingView::context_requested, this, [this](QPoint global, const ListingContext&) { menu(0, global); });
  connect(view_b_, &ListingView::context_requested, this, [this](QPoint global, const ListingContext&) { menu(1, global); });
  connect(session_.get(), &DiffSession::changed, this, [this] {
    summarize();
    view_a_->viewport()->update();
    view_b_->viewport()->update();
  });
  connect(session_.get(), &DiffSession::working_changed, this, [this] { summarize(); });
  // A diff asked for that failed: its row says why, and so does a toast here, where it's awaited.
  connect(session_.get(), &DiffSession::failed, this, [this](const QString& error) {
    notify_failure(this, tr("Couldn't diff %1 with %2").arg(session_->a()->name(), session_->b()->name()), plain_cause(error), error, {}, false);
  });
  connect(session_->a().get(), &ProgramDocument::edited, this, [this] { view_a_->reload(); });
  connect(session_->b().get(), &ProgramDocument::edited, this, [this] { view_b_->reload(); });
  summarize();
}

ProgramDiffTab::~ProgramDiffTab() = default;

void ProgramDiffTab::summarize() {
  const auto* r = session_->result() ? &*session_->result() : nullptr;
  const QString working = session_->working();
  QStringList parts;
  if (r == nullptr) {
    parts << (working.isEmpty() ? session_->error() : working);
  } else {
    if (!r->warning.empty()) parts << q(r->warning);
    // What's shown stays until the diff under way lands.
    if (!working.isEmpty()) parts << working;
  }
  stop_->setVisible(session_->diffing());
  tell(parts.join(QStringLiteral(" · ")));
  // The runs each color is over; one with several kinds of difference counts for each.
  std::array<int, 4> runs{};
  for (const DiffSession::Group& group : session_->groups()) {
    for (const DiffSession::Row& row : group.rows) {
      std::array<bool, 4> has{};
      for (const DiffKind kind : row.kinds) has[static_cast<std::size_t>(group_of(kind))] = true;
      for (std::size_t g = 0; g < has.size(); ++g) runs[g] += has[g] ? 1 : 0;
    }
  }
  const std::array<QString, 4> named{tr("%1 bytes and code"), tr("%1 names"), tr("%1 comments"), tr("%1 references and others")};
  static constexpr std::array<std::string_view, 4> kColors{"overlay.diff_code", "overlay.diff_symbols", "overlay.diff_comments", "overlay.diff_other"};
  std::vector<DiffCounts::Part> legend;
  for (std::size_t g = 0; g < runs.size(); ++g) {
    if (runs[g] > 0) legend.push_back({named[g].arg(number_text(runs[g])), kColors[g], kColors[g]});
  }
  if (legend.empty() && r != nullptr) legend.push_back({tr("Nothing differs")});
  legend_->parentWidget()->setVisible(!legend.empty());
  legend_->set(std::move(legend));
  // The listings go to the first difference once there's a diff to show.
  if (r != nullptr && !placed_) {
    placed_ = true;
    const program::AddressSet shown = session_->shown();
    if (!shown.empty()) go_to(shown.first());
  }
}

void ProgramDiffTab::tell(const QString& text) {
  summary_->setText(text);
  foot_->setVisible(!text.isEmpty() || session_->diffing());
}

QString ProgramDiffTab::title() const { return tr("Diff: %1").arg(session_->title()); }
QString ProgramDiffTab::short_title() const { return session_->title(); }
QString ProgramDiffTab::kind_word() const { return tr("diff"); }
QString ProgramDiffTab::tip() const { return tr("%1 against %2").arg(session_->a()->path(), session_->b()->path()); }

void ProgramDiffTab::go_to(program::Address a) {
  following_ = true;
  view_a_->go_to(a);
  if (auto b = session_->to_b(a)) view_b_->go_to(*b);
  following_ = false;
}

void ProgramDiffTab::menu(int side, QPoint global) {
  const program::Address at = side == 0 ? view_a_->cursor_address() : session_->to_a(view_b_->cursor_address()).value_or(program::Address{});
  const program::AddressSet selection = side == 0 ? view_a_->selection() : program::AddressSet{};
  // The run of differences at the cursor, or the selection's.
  program::AddressSet here;
  const program::AddressSet shown = session_->shown();
  if (!selection.empty()) {
    here = selection.intersection(shown);
  } else if (at.valid()) {
    for (const program::AddressSet::Range& r : shown.ranges()) {
      if (at >= r.first && at <= r.last) here.add(r.first, r.last);
    }
  }
  ItemMenu m(this);
  QAction* apply = m.addAction(tr("Apply Difference Here"));
  QAction* ignore = m.addAction(tr("Ignore Difference Here"));
  apply->setEnabled(!here.empty());
  ignore->setEnabled(!here.empty());
  QAction* undo = m.addAction(tr("Undo Ignore"));
  undo->setEnabled(session_->can_undo_ignore());
  QAction* chosen = m.exec(global);
  if (chosen == apply) {
    auto done = session_->apply(here);
    tell(done ? *done : tr("Apply: %1").arg(q(done.error().message)));
  } else if (chosen == ignore) {
    session_->ignore(here);
  } else if (chosen == undo) {
    session_->undo_ignore();
  }
}

}  // namespace geryon::ui
