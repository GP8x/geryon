#include "source_files_panel.hh"

#include <QHBoxLayout>
#include <QToolButton>
#include <algorithm>
#include <filesystem>
#include <set>

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"

namespace geryon::ui {

using program::Address;
using program::AddressSet;

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

constexpr const char* kIdTypes[] = {"NONE", "UNKNOWN", "TIMESTAMP_64", "MD5", "SHA1", "SHA256", "SHA512"};

Address entry_last(const program::SourceMapEntry& e) { return Address{e.base.space, e.base.offset + std::max<std::uint64_t>(e.length, 1) - 1}; }

}  // namespace

std::vector<const program::SourceMapEntry*> SourceIndex::at(Address a) const {
  std::vector<const program::SourceMapEntry*> out;
  // Entries start at or before a; the ranges are short, so the walk back is too.
  auto it = std::ranges::upper_bound(entries, a, {}, &program::SourceMapEntry::base);
  for (int guard = 0; it != entries.begin() && guard < 4096; ++guard) {
    --it;
    if (it->base.space != a.space) continue;
    if (!(entry_last(*it) < a)) out.push_back(&*it);
    if (a.offset - it->base.offset > (1u << 20)) break;
  }
  std::ranges::reverse(out);
  return out;
}

AddressSet SourceIndex::addresses_of(std::int64_t file, std::optional<int> line) const {
  AddressSet out;
  for (const program::SourceMapEntry& e : entries) {
    if (e.file_id == file && (!line || e.line == *line)) out.add(e.base, entry_last(e));
  }
  return out;
}

SourceIndex SourceIndex::read(const program::Program& p) {
  SourceIndex out;
  if (auto files = p.source_files()) {
    for (program::SourceFile& f : *files) out.files[f.id] = std::move(f);
  }
  if (auto entries = p.source_map()) out.entries = std::move(*entries);
  std::ranges::stable_sort(out.entries, {}, &program::SourceMapEntry::base);
  return out;
}

SourceFilesPanel::SourceFilesPanel(settings::Store& store, TablePanel& panel, QObject* parent)
    : QObject(parent), store_(store), panel_(panel), files_(std::make_shared<std::vector<program::SourceFile>>()), index_(std::make_shared<SourceIndex>()) {
  const auto button = [&](const QString& text, std::string_view icon_name, const QString& tip) {
    QToolButton* b = bar_icon(icon_name, text, tip, &panel_);
    panel_.bar()->addWidget(b);
    return b;
  };
  QToolButton* open = button(tr("Open Source"), "file-code", tr("show the selected file at its first line with code"));
  connect(open, &QToolButton::clicked, this, [this] {
    const program::SourceFile* f = selected();
    if (f == nullptr) return;
    int line = 1;
    for (const program::SourceMapEntry& e : index_->entries) {
      if (e.file_id == f->id && (line == 1 || e.line < line)) line = std::max(1, e.line);
    }
    Q_EMIT open_wanted(*f, line);
  });
  QToolButton* scope = button(tr("Scope to File"), "crosshair", tr("keep the program's panels, search and AI to the code from this file"));
  connect(scope, &QToolButton::clicked, this, [this] {
    const program::SourceFile* f = selected();
    if (f == nullptr) return;
    const AddressSet set = index_->addresses_of(f->id);
    if (set.empty()) {
      notify_refusal(&panel_, tr("No code came from %1").arg(qs(f->path)));
      return;
    }
    Q_EMIT scope_wanted(set, tr("Source: %1").arg(qs(f->path.substr(f->path.find_last_of('/') + 1))));
  });
  QToolButton* lines = button(tr("Show Lines"), "list-ordered", tr("list the file's Source Map entries in a Search tab"));
  connect(lines, &QToolButton::clicked, this, [this] {
    const program::SourceFile* f = selected();
    if (f == nullptr || view_ == nullptr) return;
    auto mine = std::make_shared<std::vector<program::SourceMapEntry>>();
    for (const program::SourceMapEntry& e : index_->entries) {
      if (e.file_id == f->id) mine->push_back(e);
    }
    listing::ListingModel* m = &view_->model();
    TableRows t;
    t.count = static_cast<int>(mine->size());
    const auto row = [mine](int r) -> const program::SourceMapEntry& { return (*mine)[static_cast<std::size_t>(r)]; };
    t.columns = {
        {"location", tr("Location"), [row](int r) { return qs(program::ghidra_address_string(row(r).base)); }, [row](int a, int b) { return row(a).base < row(b).base; }, false, true},
        {"label", tr("Line"), [row](int r) { return QString::number(row(r).line); }, [row](int a, int b) { return row(a).line < row(b).line; }, true},
        {"match", tr("Length"), [row](int r) { return QString::number(row(r).length); }, {}, true},
        {"code_unit", tr("Function"), [m, row](int r) {
           const program::Function* fn = m->function_containing(row(r).base);
           return fn == nullptr || fn->symbol == nullptr ? QString() : qs(m->symbols().shown_name(*fn->symbol));
         }},
    };
    t.address = [row](int r) { return std::optional<Address>(row(r).base); };
    t.all_columns = true;
    Q_EMIT lines_wanted(tr("%1: %n entries", nullptr, t.count).arg(qs(f->path)), std::move(t));
  });
  QToolButton* transform = button(tr("Transform"), "replace", tr("read the selected file from another path, for this program"));
  connect(transform, &QToolButton::clicked, this, [this] {
    const program::SourceFile* f = selected();
    if (f == nullptr || document_ == nullptr) return;
    const auto now = document_->resolve_source(*f);
    QString file = qs(std::filesystem::path(f->path).filename().string());
    if (file.isEmpty()) file = qs(f->path);
    Prompt p;
    p.title = tr("Where is %1 on this machine?").arg(file);
    p.value = now ? qs(now->string()) : qs(f->path);
    p.hint = tr("Recorded as %1. Leave it empty to read it from there.").arg(qs(f->path));
    p.accept = tr("Use this path");
    p.allow_empty = true;
    if (const std::optional<QString> target = prompt(&panel_, p)) Q_EMIT message(transform_selected(*target));
  });
}

SourceFilesPanel::~SourceFilesPanel() = default;

TableRows SourceFilesPanel::rows(ListingView& view, std::shared_ptr<ProgramDocument> document) {
  view_ = &view;
  document_ = std::move(document);
  listing::ListingModel* m = &view.model();
  index_ = std::make_shared<SourceIndex>(SourceIndex::read(m->program()));
  files_ = std::make_shared<std::vector<program::SourceFile>>();
  for (const auto& [id, f] : index_->files) files_->push_back(f);
  // What came from each: entries, bytes, functions; and where each is read from.
  struct Facts {
    int entries = 0;
    std::uint64_t bytes = 0;
    int functions = 0;
    QString resolved;
    bool found = false;
  };
  auto facts = std::make_shared<std::vector<Facts>>(files_->size());
  std::map<std::int64_t, std::size_t> slot;
  for (std::size_t i = 0; i < files_->size(); ++i) slot[(*files_)[i].id] = i;
  std::map<std::int64_t, std::set<const program::Function*>> functions;
  for (const program::SourceMapEntry& e : index_->entries) {
    const auto it = slot.find(e.file_id);
    if (it == slot.end()) continue;
    Facts& f = (*facts)[it->second];
    ++f.entries;
    f.bytes += e.length;
    if (const program::Function* fn = m->function_containing(e.base)) functions[e.file_id].insert(fn);
  }
  for (std::size_t i = 0; i < files_->size(); ++i) {
    Facts& f = (*facts)[i];
    f.functions = static_cast<int>(functions[(*files_)[i].id].size());
    if (document_ != nullptr) {
      if (const auto path = document_->resolve_source((*files_)[i])) {
        f.resolved = qs(path->string());
        std::error_code ec;
        f.found = std::filesystem::is_regular_file(*path, ec);
      }
    }
  }
  const auto files = files_;
  const auto file = [files](int r) -> const program::SourceFile& { return (*files)[static_cast<std::size_t>(r)]; };
  const auto fact = [facts](int r) -> const Facts& { return (*facts)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(files_->size());
  t.columns = {
      {"path", tr("Path"), [file](int r) { return qs(file(r).path); }},
      {"name", tr("File Name"), [file](int r) { return qs(file(r).path.substr(file(r).path.find_last_of('/') + 1)); }},
      // Only where that's another file than the one recorded.
      {"resolved", tr("Read From"), [file, fact](int r) { return fact(r).resolved == qs(file(r).path) ? QString() : fact(r).resolved; }},
      {"found", tr("Found"), [fact](int r) { return fact(r).found ? tr("yes") : tr("no"); }},
      {"id_type", tr("ID Type"), [file](int r) { return QString::fromLatin1(kIdTypes[std::clamp(file(r).id_type, 0, 6)]); }},
      {"identifier", tr("Identifier"), [file](int r) { return qs(file(r).id_string()); }, {}, false, true},
      {"entries", tr("Entries"), [fact](int r) { return QString::number(fact(r).entries); }, [fact](int a, int b) { return fact(a).entries < fact(b).entries; }, true},
      {"bytes", tr("Bytes"), [fact](int r) { return QString::number(fact(r).bytes); }, [fact](int a, int b) { return fact(a).bytes < fact(b).bytes; }, true},
      {"functions", tr("Functions"), [fact](int r) { return QString::number(fact(r).functions); }, [fact](int a, int b) { return fact(a).functions < fact(b).functions; }, true},
  };
  // A file goes to the first of its code.
  auto first = std::make_shared<std::map<std::int64_t, Address>>();
  for (const program::SourceMapEntry& e : index_->entries) first->try_emplace(e.file_id, e.base);
  t.address = [file, first](int r) -> std::optional<Address> {
    const auto it = first->find(file(r).id);
    return it == first->end() ? std::nullopt : std::optional(it->second);
  };
  // A file that isn't there is faint, and says so.
  t.tinted = "path";
  t.tint = [fact](int r) -> std::string_view { return fact(r).found ? "" : "ui.placeholder_text"; };
  t.columns.front().hint = [file, fact](int r) {
    const QString path = qs(file(r).path);
    if (fact(r).found) return path;
    const QString& read = fact(r).resolved;
    return path + QLatin1Char('\n') + (read.isEmpty() || read == path ? tr("There's no such file on this computer.") : tr("There's no file at %1.").arg(read));
  };
  t.stretch = "path";
  return t;
}

const program::SourceFile* SourceFilesPanel::selected() const {
  const std::vector<int> rows = panel_.selected_rows();
  if (rows.empty() || rows.front() < 0 || static_cast<std::size_t>(rows.front()) >= files_->size()) return nullptr;
  return &(*files_)[static_cast<std::size_t>(rows.front())];
}

QString SourceFilesPanel::transform_selected(const QString& target) {
  const program::SourceFile* f = selected();
  if (f == nullptr) return tr("Select a source file first");
  if (document_ == nullptr) return tr("No program is open");
  const std::string to = target.trimmed().toStdString();
  document_->set_source_transform(f->path, to == f->path ? std::string() : to);
  return to.empty() || to == f->path ? tr("%1 is read from where it was recorded").arg(qs(f->path)) : tr("%1 is read from %2").arg(qs(f->path), target);
}

}  // namespace geryon::ui
