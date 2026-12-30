// The Data Types tree's model.
#include <QApplication>
#include <QMimeData>
#include <QPalette>
#include <QRegularExpression>
#include <algorithm>
#include <map>

#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/rows.hh"

namespace geryon::ui {

namespace {

using program::DataTypeManager;
using program::DataTypeRecord;
using program::TypeKind;

constexpr std::pair<unsigned, const char*> kKindNames[] = {
    {TypeFilter::Structures, "structures"}, {TypeFilter::Unions, "unions"},     {TypeFilter::Enums, "enums"}, {TypeFilter::Functions, "functions"},
    {TypeFilter::Arrays, "arrays"},         {TypeFilter::Pointers, "pointers"}, {TypeFilter::Other, "other"},
};

char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

std::string lowered(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = lower(c);
  return out;
}

/// Names by Ghidra's tree order: ignoring case, then by case.
bool name_less(const std::string& a, const std::string& b) {
  const auto n = std::min(a.size(), b.size());
  for (std::size_t i = 0; i < n; ++i) {
    const char x = lower(a[i]), y = lower(b[i]);
    if (x != y) return x < y;
  }
  if (a.size() != b.size()) return a.size() < b.size();
  return a < b;
}

/// What the filter takes a type for, and its icon.
struct KindOf {
  unsigned bits = TypeFilter::Other;
  bool is_typedef = false;
  const char* icon = "binary";
};

unsigned bits_of(const DataTypeRecord* t) {
  if (t == nullptr) return TypeFilter::Other;
  switch (t->kind) {
    case TypeKind::Composite: return t->is_union ? TypeFilter::Unions : TypeFilter::Structures;
    case TypeKind::Enum: return TypeFilter::Enums;
    case TypeKind::FunctionDef: return TypeFilter::Functions;
    case TypeKind::Array: return TypeFilter::Arrays;
    case TypeKind::Pointer: return TypeFilter::Pointers;
    default: return TypeFilter::Other;
  }
}

const char* icon_of(unsigned bits) {
  switch (bits) {
    case TypeFilter::Structures: return "braces";
    case TypeFilter::Unions: return "layers";
    case TypeFilter::Enums: return "list-ordered";
    case TypeFilter::Functions: return "square-function";
    case TypeFilter::Arrays: return "brackets";
    case TypeFilter::Pointers: return "asterisk";
    default: return "binary";
  }
}

KindOf kind_of(const DataTypeManager& types, const DataTypeRecord& t) {
  KindOf k;
  if (t.kind == TypeKind::Typedef) {
    k.is_typedef = true;
    k.bits = bits_of(types.find(types.typedef_base(t.id)));
    k.icon = "type";
    return k;
  }
  k.bits = bits_of(&t);
  k.icon = icon_of(k.bits);
  return k;
}

/// The filter's text test.
class Matcher {
 public:
  explicit Matcher(const TypeFilter& f) : f_(f) {
    if (f.text.isEmpty()) return;
    if (f.mode == TypeFilter::Mode::Glob || f.mode == TypeFilter::Mode::Regex) {
      const QString pattern = f.mode == TypeFilter::Mode::Glob ? QRegularExpression::wildcardToRegularExpression(f.text) : f.text;
      re_.setPattern(pattern);
      re_.setPatternOptions(f.match_case ? QRegularExpression::NoPatternOption : QRegularExpression::CaseInsensitiveOption);
      return;
    }
    needle_ = f.text.toStdString();
    if (!f.match_case) needle_ = lowered(needle_);
  }
  [[nodiscard]] bool empty() const { return f_.text.isEmpty(); }
  /// Where it matches in a name, to mark it there: (start, length) each.
  [[nodiscard]] QList<QPoint> spans(const QString& name) const {
    QList<QPoint> out;
    if (f_.text.isEmpty() || f_.mode == TypeFilter::Mode::Glob) return out;
    if (f_.mode == TypeFilter::Mode::Regex) {
      if (!re_.isValid()) return out;
      for (QRegularExpressionMatchIterator it = re_.globalMatch(name); it.hasNext();) {
        const QRegularExpressionMatch m = it.next();
        if (m.capturedLength() > 0) out << QPoint(static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()));
      }
      return out;
    }
    const Qt::CaseSensitivity by_case = f_.match_case ? Qt::CaseSensitive : Qt::CaseInsensitive;
    for (qsizetype at = name.indexOf(f_.text, 0, by_case); at >= 0; at = name.indexOf(f_.text, at + f_.text.size(), by_case)) {
      if (at > 0 && f_.mode != TypeFilter::Mode::Contains) break;
      out << QPoint(static_cast<int>(at), static_cast<int>(f_.text.size()));
    }
    return out;
  }
  [[nodiscard]] bool valid() const { return f_.text.isEmpty() || needle_.size() > 0 || re_.isValid(); }
  [[nodiscard]] bool match(std::string_view s) const {
    if (f_.mode == TypeFilter::Mode::Glob || f_.mode == TypeFilter::Mode::Regex) {
      return re_.isValid() && re_.match(QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size()))).hasMatch();
    }
    const std::string subject = f_.match_case ? std::string(s) : lowered(s);
    switch (f_.mode) {
      case TypeFilter::Mode::StartsWith: return subject.starts_with(needle_);
      case TypeFilter::Mode::Exact: return subject == needle_;
      default: return subject.find(needle_) != std::string::npos;
    }
  }

 private:
  const TypeFilter& f_;
  std::string needle_;
  QRegularExpression re_;
};

}  // namespace

unsigned TypeFilter::kinds_of(const std::vector<std::string>& names) {
  unsigned out = 0;
  for (const auto& [bit, name] : kKindNames) {
    if (std::ranges::find(names, name) != names.end()) out |= bit;
  }
  return out;
}

std::vector<std::string> TypeFilter::names_of(unsigned kinds) {
  std::vector<std::string> out;
  for (const auto& [bit, name] : kKindNames) {
    if ((kinds & bit) != 0) out.emplace_back(name);
  }
  return out;
}

struct DataTypesModel::Node {
  NodeKind kind = NodeKind::Type;
  Node* parent = nullptr;
  int row = 0;  ///< in its parent's shown
  std::string name;
  std::string path;
  std::int64_t id = 0;
  unsigned bits = TypeFilter::Other;
  bool is_typedef = false;
  const char* icon = "binary";
  std::vector<std::string> members;
  std::vector<std::unique_ptr<Node>> children;
  std::vector<Node*> shown;
  int count = 0;  ///< types shown beneath
};

struct DataTypesModel::Source {
  SourceKind kind = SourceKind::BuiltIn;
  QString name;
  QPointer<ArchiveDocument> archive;
  QPointer<ProgramDocument> program;
  ArchiveRegistry::Missing missing;
  std::unique_ptr<Node> root;
  bool built = false;
  int types = 0;  ///< shown
};

DataTypesModel::DataTypesModel(QObject* parent) : QAbstractItemModel(parent) {
  filter_.kinds = TypeFilter::Structures | TypeFilter::Unions | TypeFilter::Enums | TypeFilter::Functions | TypeFilter::Other;
  filter_.typedef_kinds = ~0U;
}

DataTypesModel::~DataTypesModel() = default;

void DataTypesModel::set_builtins(const compat::Profile* profile) {
  profile_ = profile;
  rebuild();
}

void DataTypesModel::set_program(ProgramDocument* program) {
  if (program_ == program) return;
  program_ = program;
  rebuild();
}

void DataTypesModel::set_archives(const std::vector<ArchiveDocument*>& archives, const std::vector<ArchiveRegistry::Missing>& missing) {
  archives_.assign(archives.begin(), archives.end());
  missing_ = missing;
  by_uid_.clear();
  rebuild();
}

const DataTypeManager* DataTypesModel::types_of(const Source& s) const {
  if (s.kind == SourceKind::Program) return s.program != nullptr && s.program->loaded() ? &s.program->listing().types() : nullptr;
  if (s.kind == SourceKind::Project || s.kind == SourceKind::File) return s.archive != nullptr ? &s.archive->types() : nullptr;
  return nullptr;
}

void DataTypesModel::rebuild() {
  beginResetModel();
  // The sources, in Ghidra's order (ArchiveNode.compareTo); trees already read are kept.
  std::vector<std::unique_ptr<Source>> old = std::move(sources_);
  sources_.clear();
  const auto take = [&](const std::function<bool(const Source&)>& same) -> std::unique_ptr<Source> {
    for (auto& s : old) {
      if (s != nullptr && same(*s)) return std::move(s);
    }
    return nullptr;
  };
  const auto make = [](SourceKind kind, QString name) {
    auto s = std::make_unique<Source>();
    s->kind = kind;
    s->name = std::move(name);
    s->root = std::make_unique<Node>();
    s->root->kind = NodeKind::Root;
    s->root->name = s->name.toStdString();
    s->root->path = "/";
    return s;
  };
  if (profile_ != nullptr) {
    auto s = take([](const Source& o) { return o.kind == SourceKind::BuiltIn; });
    sources_.push_back(s != nullptr ? std::move(s) : make(SourceKind::BuiltIn, QStringLiteral("BuiltInTypes")));
  }
  if (program_ != nullptr && program_->loaded()) {
    auto s = take([&](const Source& o) { return o.kind == SourceKind::Program && o.program == program_; });
    if (s == nullptr) {
      s = make(SourceKind::Program, program_->name());
      s->program = program_;
    }
    sources_.push_back(std::move(s));
  }
  std::vector<std::unique_ptr<Source>> projects, files, missing;
  for (const QPointer<ArchiveDocument>& a : archives_) {
    if (a == nullptr) continue;
    auto s = take([&](const Source& o) { return (o.kind == SourceKind::Project || o.kind == SourceKind::File) && o.archive == a; });
    if (s == nullptr) {
      s = make(a->kind() == ArchiveDocument::Kind::Project ? SourceKind::Project : SourceKind::File, a->name());
      s->archive = a;
    }
    s->name = a->name();  // Save As renames it
    s->root->name = s->name.toStdString();
    (s->kind == SourceKind::Project ? projects : files).push_back(std::move(s));
  }
  for (const ArchiveRegistry::Missing& m : missing_) {
    auto s = make(SourceKind::Missing, m.place.name());
    s->missing = m;
    s->built = true;
    missing.push_back(std::move(s));
  }
  for (auto* group : {&projects, &files, &missing}) {
    std::ranges::sort(*group, [](const auto& a, const auto& b) { return name_less(a->name.toStdString(), b->name.toStdString()); });
    for (auto& s : *group) sources_.push_back(std::move(s));
  }
  apply_filter();
  endResetModel();
}

void DataTypesModel::build(Source& s) {
  Node* root = s.root.get();
  root->children.clear();
  root->shown.clear();
  std::map<std::string, Node*, std::less<>> categories{{"/", root}};
  const std::function<Node*(const std::string&)> category = [&](const std::string& path) -> Node* {
    if (path.empty() || path == "/") return root;
    if (const auto it = categories.find(path); it != categories.end()) return it->second;
    const auto slash = path.rfind('/');
    Node* parent = category(slash == 0 ? std::string("/") : path.substr(0, slash));
    auto n = std::make_unique<Node>();
    n->kind = NodeKind::Category;
    n->parent = parent;
    n->name = path.substr(slash + 1);
    n->path = path;
    n->icon = "folder";
    Node* raw = n.get();
    parent->children.push_back(std::move(n));
    categories.emplace(path, raw);
    return raw;
  };
  const auto add_type = [&](Node* parent, std::unique_ptr<Node> n) {
    n->parent = parent;
    parent->children.push_back(std::move(n));
  };
  if (s.kind == SourceKind::BuiltIn && profile_ != nullptr) {
    for (std::size_t i = 0; i < profile_->builtins.size(); ++i) {
      const compat::BuiltinType& b = profile_->builtins[i];
      const std::string cat = b.category.empty() ? std::string("/") : std::string(b.category);
      auto n = std::make_unique<Node>();
      n->name = std::string(b.name);
      n->path = (cat == "/" ? std::string() : cat) + "/" + n->name;
      n->id = static_cast<std::int64_t>(i);
      n->bits = b.kind == "pointer" ? TypeFilter::Pointers : TypeFilter::Other;
      n->is_typedef = b.kind == "typedef";
      n->icon = n->is_typedef ? "type" : icon_of(n->bits);
      add_type(category(cat), std::move(n));
    }
  } else if (const DataTypeManager* types = types_of(s)) {
    for (const std::string& path : types->category_paths()) category(path);
    for (const DataTypeRecord* t : types->listed()) {
      auto n = std::make_unique<Node>();
      n->name = t->name.empty() ? types->display_name(t->id) : t->name;
      n->path = types->path(t->id);
      n->id = t->id;
      const KindOf k = kind_of(*types, *t);
      n->bits = k.bits;
      n->is_typedef = k.is_typedef;
      n->icon = k.icon;
      if (t->kind == TypeKind::Composite) {
        for (const program::TypeComponent& c : t->components) {
          if (c.name && !c.name->empty()) n->members.push_back(*c.name);
        }
      } else if (t->kind == TypeKind::Enum) {
        for (const auto& [name, value] : t->values) n->members.push_back(name);
      }
      add_type(category(types->category_path(t->category)), std::move(n));
    }
  }
  // Categories first, then types, each by name.
  const std::function<void(Node*)> sort = [&](Node* n) {
    std::ranges::stable_sort(n->children, [](const auto& a, const auto& b) {
      if ((a->kind == NodeKind::Category) != (b->kind == NodeKind::Category)) return a->kind == NodeKind::Category;
      return name_less(a->name, b->name);
    });
    for (auto& c : n->children) {
      if (c->kind == NodeKind::Category) sort(c.get());
    }
  };
  sort(root);
  s.built = true;
}

bool DataTypesModel::active_filter() const { return !filter_.text.isEmpty(); }

void DataTypesModel::filter(Source& s) {
  const Matcher matcher(filter_);
  const bool text = !matcher.empty();
  const auto type_shown = [&](const Node& n) {
    const bool kind = n.is_typedef ? (filter_.typedef_kinds & n.bits) != 0 : (filter_.kinds & n.bits) != 0;
    if (!kind) return false;
    if (!text) return true;
    if (matcher.match(filter_.name_only ? n.name : n.path)) return true;
    return filter_.members && std::ranges::any_of(n.members, [&](const std::string& m) { return matcher.match(m); });
  };
  // Shown: a type that passes; a category with what's shown beneath it, or any category when
  // there's no text to match (an empty one among them), or one whose name matches.
  const std::function<void(Node*)> compute = [&](Node* n) {
    n->shown.clear();
    n->count = 0;
    for (auto& c : n->children) {
      bool show = false;
      if (c->kind == NodeKind::Type) {
        show = type_shown(*c);
        if (show) ++n->count;
      } else {
        compute(c.get());
        n->count += c->count;
        show = !text || c->count > 0 || matcher.match(filter_.name_only ? c->name : c->path);
      }
      if (show) {
        c->row = static_cast<int>(n->shown.size());
        n->shown.push_back(c.get());
      }
    }
  };
  compute(s.root.get());
  s.types = s.root->count;
}

void DataTypesModel::apply_filter() {
  const bool text = active_filter();
  roots_shown_.clear();
  for (auto& s : sources_) {
    if (text && !s->built) build(*s);  // the filter reads every source
    if (s->built) filter(*s);
    if (text && s->built && s->root->count == 0 && s->root->shown.empty()) continue;
    s->root->row = static_cast<int>(roots_shown_.size());
    roots_shown_.push_back(s->root.get());
  }
}

void DataTypesModel::set_filter(const TypeFilter& filter) {
  beginResetModel();
  filter_ = filter;
  apply_filter();
  endResetModel();
}

void DataTypesModel::set_counts(bool counts) {
  if (counts_ == counts) return;
  beginResetModel();
  counts_ = counts;
  endResetModel();
}

void DataTypesModel::refresh(ArchiveDocument* archive) {
  for (auto& s : sources_) {
    if (s->archive != archive) continue;
    beginResetModel();
    if (s->archive != nullptr) by_uid_.erase(s->archive->types().universal_id());
    s->name = archive->name();
    s->root->name = s->name.toStdString();
    if (s->built) build(*s);
    apply_filter();
    endResetModel();
    return;
  }
}

void DataTypesModel::refresh_program() {
  for (auto& s : sources_) {
    if (s->kind != SourceKind::Program) continue;
    beginResetModel();
    if (s->built) build(*s);
    apply_filter();
    endResetModel();
    return;
  }
}

std::vector<std::pair<QString, const program::DataTypeManager*>> DataTypesModel::managers() const {
  std::vector<std::pair<QString, const program::DataTypeManager*>> out;
  for (const auto& s : sources_) {
    if (const DataTypeManager* types = types_of(*s)) out.emplace_back(s->name, types);
  }
  return out;
}

int DataTypesModel::shown_types() const {
  int n = 0;
  for (const auto& s : sources_) n += s->root->count;
  return n;
}

int DataTypesModel::all_types() const {
  std::size_t n = 0;
  for (const auto& s : sources_) {
    if (s->kind == SourceKind::BuiltIn && profile_ != nullptr) {
      n += profile_->builtins.size();
    } else if (const DataTypeManager* types = types_of(*s)) {
      n += types->listed().size();
    }
  }
  return static_cast<int>(n);
}

DataTypesModel::Node* DataTypesModel::node(const QModelIndex& index) const {
  return index.isValid() ? static_cast<Node*>(index.internalPointer()) : nullptr;
}

DataTypesModel::Source* DataTypesModel::source_of(const Node* n) const {
  while (n != nullptr && n->parent != nullptr) n = n->parent;
  for (const auto& s : sources_) {
    if (s->root.get() == n) return s.get();
  }
  return nullptr;
}

QModelIndex DataTypesModel::index_of(const Node* n) const {
  if (n == nullptr) return {};
  return createIndex(n->row, 0, const_cast<Node*>(n));
}

QModelIndex DataTypesModel::index(int row, int column, const QModelIndex& parent) const {
  if (column != 0 || row < 0) return {};
  if (!parent.isValid()) {
    if (row >= static_cast<int>(roots_shown_.size())) return {};
    return createIndex(row, 0, roots_shown_[static_cast<std::size_t>(row)]);
  }
  const Node* p = node(parent);
  if (row >= static_cast<int>(p->shown.size())) return {};
  return createIndex(row, 0, p->shown[static_cast<std::size_t>(row)]);
}

QModelIndex DataTypesModel::parent(const QModelIndex& child) const {
  const Node* n = node(child);
  if (n == nullptr || n->parent == nullptr) return {};
  return index_of(n->parent);
}

int DataTypesModel::rowCount(const QModelIndex& parent) const {
  if (!parent.isValid()) return static_cast<int>(roots_shown_.size());
  return static_cast<int>(node(parent)->shown.size());
}

int DataTypesModel::columnCount(const QModelIndex&) const { return 1; }

bool DataTypesModel::hasChildren(const QModelIndex& parent) const {
  if (!parent.isValid()) return !roots_shown_.empty();
  const Node* n = node(parent);
  if (n->kind == NodeKind::Root) {
    const Source* s = source_of(n);
    if (s != nullptr && !s->built) return s->kind != SourceKind::Missing;
  }
  return !n->shown.empty();
}

bool DataTypesModel::canFetchMore(const QModelIndex& parent) const {
  const Node* n = node(parent);
  if (n == nullptr || n->kind != NodeKind::Root) return false;
  const Source* s = source_of(n);
  return s != nullptr && !s->built;
}

void DataTypesModel::fetchMore(const QModelIndex& parent) {
  Node* n = node(parent);
  Source* s = source_of(n);
  if (s == nullptr || s->built) return;
  // The source's rows, as the filter has them, put in.
  build(*s);
  filter(*s);
  std::vector<Node*> rows = std::move(n->shown);
  n->shown.clear();
  if (rows.empty()) return;
  beginInsertRows(parent, 0, static_cast<int>(rows.size()) - 1);
  n->shown = std::move(rows);
  endInsertRows();
}

DataTypesModel::Sync DataTypesModel::sync_of(const DataTypeManager& types, const DataTypeRecord& t) const {
  if (t.source_archive == 0 || t.source_archive == 1 || t.kind == TypeKind::Pointer || t.kind == TypeKind::Array) return Sync::None;
  const auto rec = types.source_archives().find(t.source_archive);
  if (rec == types.source_archives().end()) return Sync::None;
  const std::int64_t archive_id = rec->second.id;
  if (archive_id == types.universal_id()) return Sync::None;
  // DataTypeSynchronizer: the archive's own type, by universal id, and when each last changed.
  const DataTypeManager* archive = nullptr;
  for (const QPointer<ArchiveDocument>& a : archives_) {
    if (a != nullptr && a->types().universal_id() == archive_id) archive = &a->types();
  }
  const edit::SyncIndex* index = nullptr;
  if (archive != nullptr) {
    auto [it, made] = by_uid_.try_emplace(archive_id);
    if (made) it->second = std::make_unique<edit::SyncIndex>(*archive);
    index = it->second.get();
  }
  // DataTypeSynchronizer.getSyncStatus: where the archive isn't open, a type changed since
  // it was synced is one to commit; one that hasn't is shown as not open.
  switch (edit::tree_sync_state(types, t, index)) {
    case edit::SyncState::InSync: return archive != nullptr ? Sync::InSync : Sync::Unknown;
    case edit::SyncState::Update: return Sync::Update;
    case edit::SyncState::Commit: return Sync::Commit;
    case edit::SyncState::Conflict: return Sync::Conflict;
    case edit::SyncState::Orphan: return Sync::Orphan;
    case edit::SyncState::Unknown: return Sync::None;
  }
  return Sync::None;
}

DataTypesModel::Item DataTypesModel::item(const QModelIndex& index) const {
  Item out;
  const Node* n = node(index);
  if (n == nullptr) return out;
  const Source* s = source_of(n);
  if (s == nullptr) return out;
  out.kind = n->kind;
  out.source = s->kind;
  out.path = n->path;
  out.id = n->id;
  out.archive = s->archive;
  out.program = s->program;
  out.types = types_of(*s);
  out.place = s->missing.place;
  out.why = s->missing.why;
  return out;
}

QModelIndex DataTypesModel::root(const QString& name) const {
  for (const Node* r : roots_shown_) {
    if (QString::fromStdString(r->name) == name) return index_of(r);
  }
  return {};
}

QModelIndex DataTypesModel::root_of(const ArchiveDocument* archive) const {
  for (const auto& s : sources_) {
    if (s->archive == archive && std::ranges::find(roots_shown_, s->root.get()) != roots_shown_.end()) return index_of(s->root.get());
  }
  return {};
}

QModelIndex DataTypesModel::program_root() const {
  for (const auto& s : sources_) {
    if (s->kind == SourceKind::Program && std::ranges::find(roots_shown_, s->root.get()) != roots_shown_.end()) return index_of(s->root.get());
  }
  return {};
}

QModelIndex DataTypesModel::find(const QModelIndex& root_index, const std::string& path) {
  Node* n = node(root_index);
  if (n == nullptr) return {};
  if (canFetchMore(root_index)) fetchMore(root_index);
  if (path.empty() || path == "/") return root_index;
  // Down the categories by name; the last part is a category's or a type's.
  std::size_t at = 1;
  while (n != nullptr && at <= path.size()) {
    const std::size_t slash = path.find('/', at);
    const std::string part = path.substr(at, slash == std::string::npos ? std::string::npos : slash - at);
    Node* next = nullptr;
    for (Node* c : n->shown) {
      if (c->name == part && (slash == std::string::npos || c->kind == NodeKind::Category)) {
        next = c;
        break;
      }
    }
    // A type whose name has a '/' in it: matched whole by its path.
    if (next == nullptr) {
      for (Node* c : n->shown) {
        if (c->kind == NodeKind::Type && c->path == path) return index_of(c);
      }
      return {};
    }
    n = next;
    if (slash == std::string::npos) break;
    at = slash + 1;
  }
  return index_of(n);
}

QString DataTypesModel::key(const QModelIndex& index) const {
  const Node* n = node(index);
  if (n == nullptr) return {};
  const Source* s = source_of(n);
  return (s != nullptr ? s->name : QString()) + QLatin1Char('\n') + QString::fromStdString(n->path);
}

QModelIndex DataTypesModel::from_key(const QString& key) {
  const auto cut = key.indexOf(QLatin1Char('\n'));
  if (cut < 0) return {};
  return find(root(key.left(cut)), key.mid(cut + 1).toStdString());
}

bool DataTypesModel::modifiable(const QModelIndex& index) const {
  const Node* n = node(index);
  if (n == nullptr) return false;
  const Source* s = source_of(n);
  if (s == nullptr) return false;
  if (s->kind == SourceKind::Program) {
    if (s->program == nullptr || !s->program->read_only_reason().isEmpty()) return false;
  } else if (s->kind == SourceKind::Project || s->kind == SourceKind::File) {
    if (s->archive == nullptr || !s->archive->editable()) return false;
  } else {
    return false;
  }
  if (n->kind != NodeKind::Type) return true;
  // DataTypeDB.setName: a pointer's, an array's or a built-in's name is its own.
  const DataTypeManager* types = types_of(*s);
  const DataTypeRecord* t = types != nullptr ? types->find(n->id) : nullptr;
  return t != nullptr && t->kind != TypeKind::Pointer && t->kind != TypeKind::Array && t->kind != TypeKind::Builtin;
}

void DataTypesModel::set_favorites(std::vector<std::string> favorites) {
  std::ranges::sort(favorites);
  if (favorites == favorites_) return;
  favorites_ = std::move(favorites);
  beginResetModel();
  endResetModel();
}

void DataTypesModel::set_cut(const QStringList& keys) {
  if (keys == cut_) return;
  cut_ = keys;
  beginResetModel();
  endResetModel();
}

QStringList DataTypesModel::mimeTypes() const { return {QString::fromLatin1(kMimeType)}; }

QMimeData* DataTypesModel::mimeData(const QModelIndexList& indexes) const {
  QStringList keys;
  for (const QModelIndex& at : indexes) {
    const Node* n = node(at);
    if (n != nullptr && n->kind != NodeKind::Root && !keys.contains(key(at))) keys << key(at);
  }
  if (keys.isEmpty()) return nullptr;
  auto* data = new QMimeData;
  data->setData(QString::fromLatin1(kMimeType), keys.join(QLatin1Char('\x1f')).toUtf8());
  data->setText(keys.join(QLatin1Char('\n')).replace(QLatin1Char('\n'), QLatin1Char(' ')));
  return data;
}

Qt::DropActions DataTypesModel::supportedDropActions() const { return Qt::MoveAction | Qt::CopyAction; }
Qt::DropActions DataTypesModel::supportedDragActions() const { return Qt::MoveAction | Qt::CopyAction; }

bool DataTypesModel::canDropMimeData(const QMimeData* data, Qt::DropAction, int, int, const QModelIndex& parent) const {
  if (data == nullptr || !data->hasFormat(QString::fromLatin1(kMimeType)) || !parent.isValid()) return false;
  const Node* n = node(parent);
  // Onto a category or a root that can be changed (a type: into its category).
  if (n->kind == NodeKind::Type) return modifiable(parent.parent()) || (n->parent != nullptr && n->parent->kind == NodeKind::Root && modifiable(parent));
  const Source* s = source_of(n);
  if (s == nullptr) return false;
  if (s->kind == SourceKind::Program) return s->program != nullptr && s->program->read_only_reason().isEmpty();
  if (s->kind == SourceKind::Project || s->kind == SourceKind::File) return s->archive != nullptr && s->archive->editable();
  return false;
}

bool DataTypesModel::dropMimeData(const QMimeData* data, Qt::DropAction action, int row, int column, const QModelIndex& parent) {
  if (!canDropMimeData(data, action, row, column, parent)) return false;
  const QStringList keys = QString::fromUtf8(data->data(QString::fromLatin1(kMimeType))).split(QLatin1Char('\x1f'), Qt::SkipEmptyParts);
  // The panel moves or copies them once the drag is over: the tree is read again under it.
  const QString target = key(parent);
  QMetaObject::invokeMethod(this, [this, keys, target, action] { Q_EMIT drop_asked(keys, from_key(target), action); }, Qt::QueuedConnection);
  // Nothing for the view to take away: a move is the panel's to make.
  return false;
}

bool DataTypesModel::favorite(const QModelIndex& index) const {
  const Node* n = node(index);
  if (n == nullptr || n->kind != NodeKind::Type) return false;
  const Source* s = source_of(n);
  if (s == nullptr) return false;
  return std::ranges::binary_search(favorites_, s->name.toStdString() + ":" + n->path);
}

Qt::ItemFlags DataTypesModel::flags(const QModelIndex& index) const {
  if (!index.isValid()) return Qt::NoItemFlags;
  Qt::ItemFlags f = Qt::ItemIsSelectable | Qt::ItemIsEnabled;
  const Node* n = node(index);
  if (n->kind != NodeKind::Root && modifiable(index)) f |= Qt::ItemIsEditable;
  const Source* s = source_of(n);
  if (n->kind != NodeKind::Root && s != nullptr && s->kind != SourceKind::Missing) f |= Qt::ItemIsDragEnabled;
  if (n->kind != NodeKind::Type) f |= Qt::ItemIsDropEnabled;
  return f;
}

bool DataTypesModel::setData(const QModelIndex& index, const QVariant& value, int role) {
  if (role != Qt::EditRole || !index.isValid()) return false;
  const QString name = value.toString().trimmed();
  if (name.isEmpty() || name == QString::fromStdString(node(index)->name)) return false;
  // The panel renames it; the tree's read again once it has.
  Q_EMIT rename_asked(index, name);
  return true;
}

QVariant DataTypesModel::data(const QModelIndex& index, int role) const {
  const Node* n = node(index);
  if (n == nullptr) return {};
  const Source* s = source_of(n);
  if (s == nullptr) return {};
  const DataTypeManager* types = types_of(*s);
  const DataTypeRecord* t = (n->kind == NodeKind::Type && types != nullptr) ? types->find(n->id) : nullptr;
  switch (role) {
    case Qt::EditRole: return QString::fromStdString(n->name);
    case Qt::DisplayRole: {
      if (n->kind == NodeKind::Root) {
        QString text = s->name;
        if (s->kind == SourceKind::Missing) return text + tr(" (missing)");
        if (s->archive != nullptr && s->archive->unsaved()) text += QStringLiteral(" *");
        return text;
      }
      if (n->kind == NodeKind::Category) return QString::fromStdString(n->name);
      QString text = QString::fromStdString(n->name);
      if (std::ranges::binary_search(favorites_, s->name.toStdString() + ":" + n->path)) text += QStringLiteral(" \u2605");
      // A type from another archive says which, and how it stands with it.
      if (t != nullptr && t->source_archive != 0 && t->source_archive != 1 && t->kind != TypeKind::Pointer && t->kind != TypeKind::Array) {
        const auto rec = types->source_archives().find(t->source_archive);
        if (rec != types->source_archives().end() && rec->second.id != types->universal_id()) {
          text += QStringLiteral("  [") + QString::fromStdString(rec->second.name) + QLatin1Char(']');
          switch (sync_of(*types, *t)) {
            case Sync::Commit: text += QStringLiteral(" ↑"); break;
            case Sync::Update: text += QStringLiteral(" ↓"); break;
            case Sync::Conflict: text += QStringLiteral(" ⇅"); break;
            case Sync::Orphan: text += QStringLiteral(" ✕"); break;
            default: break;
          }
        }
      }
      return text;
    }
    case Qt::DecorationRole: {
      if (n->kind == NodeKind::Root) {
        switch (s->kind) {
          case SourceKind::BuiltIn: return icon("package");
          case SourceKind::Program: return icon("app-window");
          case SourceKind::Project: return icon(s->archive != nullptr && s->archive->editable() ? "archive" : "book-lock");
          case SourceKind::File: return icon(s->archive != nullptr && s->archive->editable() ? "book-open" : "book");
          case SourceKind::Missing: return icon("file-x");
        }
      }
      if (n->kind == NodeKind::Type) return {};  // its kind's mark
      return icon(n->icon);
    }
    case ui::KindRole:
      if (n->kind != NodeKind::Type) return {};
      if (!n->is_typedef && (n->bits & (TypeFilter::Structures | TypeFilter::Unions)) != 0) return static_cast<int>(Kind::Struct);
      return static_cast<int>(!n->is_typedef && n->bits == TypeFilter::Enums ? Kind::Enum : Kind::Type);
    case MatchRole: {
      const QList<QPoint> spans = n->kind == NodeKind::Type ? Matcher(filter_).spans(QString::fromStdString(n->name)) : QList<QPoint>();
      return spans.isEmpty() ? QVariant() : QVariant::fromValue(spans);
    }
    case Qt::ToolTipRole: {
      if (n->kind == NodeKind::Root) {
        switch (s->kind) {
          case SourceKind::BuiltIn: return tr("Ghidra's built-in types");
          case SourceKind::Program: return tr("The types of %1").arg(s->name);
          case SourceKind::Missing: return tr("%1 can't be opened: %2").arg(QString::fromStdString(s->missing.place.path), s->missing.why);
          default: break;
        }
        if (s->archive == nullptr) return {};
        QString tip = s->archive->location();
        if (s->archive->editable()) {
          tip += s->kind == SourceKind::File ? tr("\nOpen for editing (holding its lock)") : tr("\nCan be changed");
        } else if (!s->archive->read_only_reason().isEmpty()) {
          tip += tr("\nRead-only: %1").arg(s->archive->read_only_reason());
        } else {
          tip += tr("\nRead-only: Open for Editing to change it");
        }
        if (s->archive->unsaved()) tip += tr("\nChanged since it was saved");
        return tip;
      }
      if (n->kind == NodeKind::Category) return QString::fromStdString(n->path);
      QString tip = QString::fromStdString(n->path);
      if (t != nullptr) {
        const int length = types->length(t->id);
        if (length >= 0) tip += tr("\nSize: %1").arg(length);
        if (const auto source = types->source_archive_of(*t); source && source->id != types->universal_id()) {
          tip += tr("\nFrom: %1").arg(QString::fromStdString(source->name));
          switch (sync_of(*types, *t)) {
            case Sync::InSync: tip += tr(" (in sync)"); break;
            case Sync::Commit: tip += tr(" (changed here since)"); break;
            case Sync::Update: tip += tr(" (changed there since)"); break;
            case Sync::Conflict: tip += tr(" (changed here and there)"); break;
            case Sync::Orphan: tip += tr(" (no longer there)"); break;
            case Sync::Unknown: tip += tr(" (not open)"); break;
            default: break;
          }
        }
      } else if (s->kind == SourceKind::BuiltIn && profile_ != nullptr && n->id < static_cast<std::int64_t>(profile_->builtins.size())) {
        const compat::BuiltinType& b = profile_->builtins[static_cast<std::size_t>(n->id)];
        if (!b.length.empty()) tip += tr("\nSize: %1").arg(b.length[0]);
      }
      return tip;
    }
    case Qt::ForegroundRole:
      // A missing archive, and what's cut, dimmed.
      if (s->kind == SourceKind::Missing || (!cut_.isEmpty() && cut_.contains(key(index)))) {
        return QApplication::palette().color(QPalette::Disabled, QPalette::Text);
      }
      return {};
    // An archive's and a category's count, at the row's right.
    case TrailRole:
      if (!counts_ || (n->kind == NodeKind::Root && !s->built) || (n->kind != NodeKind::Root && n->kind != NodeKind::Category)) return {};
      return QLocale().toString(n->count);
    case KindRole: return static_cast<int>(n->kind);
    case PathRole: return QString::fromStdString(n->path);
    case TypeIdRole: return static_cast<qlonglong>(n->id);
    case SourceRole: return s->name;
    case SyncRole: return t != nullptr ? static_cast<int>(sync_of(*types, *t)) : 0;
    default: return {};
  }
}

}  // namespace geryon::ui
