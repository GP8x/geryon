#include "geryon/changeset/replace.hh"

#include <algorithm>
#include <format>
#include <functional>
#include <map>

#include "geryon/db/database.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/search/text.hh"

namespace geryon::changeset {

using program::Address;

namespace {

struct KindName {
  ReplaceKind kind;
  const char* name;
};
constexpr KindName kNames[] = {
    {ReplaceKind::Classes, "classes"},
    {ReplaceKind::Comments, "comments"},
    {ReplaceKind::DatatypeCategories, "datatype_categories"},
    {ReplaceKind::DatatypeComments, "datatype_comments"},
    {ReplaceKind::DatatypeFields, "datatype_fields"},
    {ReplaceKind::Datatypes, "datatypes"},
    {ReplaceKind::EnumValues, "enum_values"},
    {ReplaceKind::Functions, "functions"},
    {ReplaceKind::Labels, "labels"},
    {ReplaceKind::LocalVariables, "local_variables"},
    {ReplaceKind::MemoryBlocks, "memory_blocks"},
    {ReplaceKind::Namespaces, "namespaces"},
    {ReplaceKind::Parameters, "parameters"},
    {ReplaceKind::ProgramTrees, "program_trees"},
};

std::string trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return std::string(s);
}

std::string lower(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return s;
}

Item item(std::string op, Value::Object fields) {
  Item out;
  out.op = std::move(op);
  out.fields = std::move(fields);
  return out;
}

Value text(std::string s) { return Value::text(std::move(s)); }
Value at(Address a) { return Value::text(a.str()); }

void error(ReplaceRow& r, std::string message) {
  r.status = ReplaceRow::Status::Error;
  r.message = std::move(message);
  r.items.clear();
}

void warn(ReplaceRow& r, std::string message) {
  if (r.status == ReplaceRow::Status::Ok) {
    r.status = ReplaceRow::Status::Warning;
    r.message = std::move(message);
  }
}

/// RenameQuickFix: a blank name isn't one.
bool blank(ReplaceRow& r) {
  if (trim(r.preview).empty() && r.action == "Rename") {
    error(r, "Can't rename to \"\"");
    return true;
  }
  return false;
}

/// What's being gathered: the rows so far, the limit, and the pattern.
class Finder {
 public:
  Finder(listing::ListingModel& model, const ReplaceQuery& q, search::TextPattern pattern, std::size_t max)
      : model_(model), query_(q), pattern_(std::move(pattern)), max_(max) {}

  /// A row for `original` if the pattern is in it, its preview the text with every match
  /// replaced. False once past the limit.
  using Maker = std::function<std::vector<Item>(const std::string& preview)>;
  bool offer(ReplaceRow row, Result<void>* failure, const Maker& make = {}) {
    if (!pattern_.find(row.original)) return true;
    auto replaced = pattern_.replace_all(row.original, query_.replace, query_.regex);
    if (!replaced) {
      *failure = std::unexpected(replaced.error());
      return false;
    }
    if (out_.rows.size() >= max_) {
      out_.more = true;
      return false;
    }
    row.preview = std::move(*replaced);
    if (make && row.status != ReplaceRow::Status::Error) row.items = make(row.preview);
    (void)blank(row);
    out_.rows.push_back(std::move(row));
    return true;
  }

  [[nodiscard]] std::vector<ReplaceRow>& rows() { return out_.rows; }
  [[nodiscard]] Replacements take() { return std::move(out_); }
  [[nodiscard]] listing::ListingModel& model() { return model_; }

 private:
  listing::ListingModel& model_;
  const ReplaceQuery& query_;
  search::TextPattern pattern_;
  std::size_t max_;
  Replacements out_;
};

}  // namespace

std::string_view replace_kind_name(ReplaceKind kind) {
  for (const KindName& k : kNames) {
    if (k.kind == kind) return k.name;
  }
  return "?";
}

std::optional<ReplaceKind> replace_kind_named(std::string_view name) {
  for (const KindName& k : kNames) {
    if (name == k.name) return k.kind;
  }
  return std::nullopt;
}

const std::vector<ReplaceKind>& all_replace_kinds() {
  static const std::vector<ReplaceKind> all = [] {
    std::vector<ReplaceKind> out;
    for (const KindName& k : kNames) out.push_back(k.kind);
    return out;
  }();
  return all;
}

Result<Replacements> find_replacements(listing::ListingModel& model, const ReplaceQuery& query_in, std::size_t max) {
  ReplaceQuery query = query_in;
  query.find = trim(query.find);
  query.replace = trim(query.replace);
  if (query.find.empty()) return fail(Errc::InvalidArgument, "Enter something to look for");
  if (query.kinds.empty()) return fail(Errc::InvalidArgument, "Choose at least one kind of thing to look in");
  auto pattern = search::TextPattern::make(query.find, query.regex ? search::TextMatch::Regex : search::TextMatch::Contains, query.case_sensitive, query.whole_word);
  if (!pattern) return std::unexpected(pattern.error());
  Finder finder(model, query, std::move(*pattern), max);
  Result<void> failure;
  const program::SymbolTable& symbols = model.symbols();
  const program::Program& p = model.program();
  const auto wants = [&](ReplaceKind k) { return query.kinds.contains(k); };
  // Each kind in turn, as the dialog lists them; stopping at the limit.
  bool going = true;
  for (const ReplaceKind kind : all_replace_kinds()) {
    if (!going || !wants(kind)) continue;
    const std::size_t first_row = finder.rows().size();
    switch (kind) {
      case ReplaceKind::Classes:
      case ReplaceKind::Functions:
      case ReplaceKind::Labels:
      case ReplaceKind::LocalVariables:
      case ReplaceKind::Namespaces:
      case ReplaceKind::Parameters: {
        const int type = kind == ReplaceKind::Classes      ? symbols.class_type
                         : kind == ReplaceKind::Functions  ? symbols.function_type
                         : kind == ReplaceKind::Labels     ? symbols.label_type
                         : kind == ReplaceKind::Namespaces ? symbols.namespace_type
                         : kind == ReplaceKind::Parameters ? symbols.parameter_type
                                                           : symbols.local_type;
        static const std::map<ReplaceKind, const char*> types = {{ReplaceKind::Classes, "Class"},       {ReplaceKind::Functions, "Function"},
                                                                 {ReplaceKind::Labels, "Label"},        {ReplaceKind::LocalVariables, "Local Var"},
                                                                 {ReplaceKind::Namespaces, "Namespace"}, {ReplaceKind::Parameters, "Parameter"}};
        for (const program::Symbol& s : symbols.all()) {
          if (s.type != type || symbols.external(s)) continue;
          if (kind == ReplaceKind::Functions && symbols.thunked(s.id)) continue;  // thunks take their names from what they thunk
          ReplaceRow r;
          r.kind = kind;
          r.type = types.at(kind);
          r.action = "Rename";
          r.original = symbols.name(s);
          const program::Symbol* parent = s.parent != 0 ? symbols.find(s.parent) : nullptr;
          r.path = parent != nullptr ? symbols.path(*parent) : std::string("Global");
          if (s.address.valid() && s.address.space->is_memory()) r.address = s.address;
          Finder::Maker make;
          const std::string original = r.original;
          if (kind == ReplaceKind::Labels || kind == ReplaceKind::Functions) {
            make = [address = s.address, original](const std::string& to) {
              return std::vector<Item>{item("rename", {{"address", at(address)}, {"name", text(original)}, {"new_name", text(to)}})};
            };
          } else if (kind == ReplaceKind::Namespaces || kind == ReplaceKind::Classes) {
            make = [path = symbols.path(s)](const std::string& to) { return std::vector<Item>{item("namespace_rename", {{"path", text(path)}, {"new_name", text(to)}})}; };
          } else {
            if (parent == nullptr) continue;
            make = [entry = parent->address, original](const std::string& to) {
              return std::vector<Item>{item("variable_rename", {{"entry", at(entry)}, {"name", text(original)}, {"new_name", text(to)}})};
            };
          }
          if (!finder.offer(std::move(r), &failure, make)) going = false;
          if (!going) break;
        }
        break;
      }
      case ReplaceKind::Datatypes:
      case ReplaceKind::DatatypeComments:
      case ReplaceKind::DatatypeFields:
      case ReplaceKind::EnumValues: {
        const program::DataTypeManager& types = model.types();
        // As the Data Types panel sorts them: by name ignoring case, then path.
        std::vector<const program::DataTypeRecord*> all;
        for (const program::DataTypeRecord& t : types.all()) {
          if (t.kind == program::TypeKind::Pointer || t.kind == program::TypeKind::Array) continue;
          all.push_back(&t);
        }
        std::ranges::stable_sort(all, [&](const program::DataTypeRecord* a, const program::DataTypeRecord* b) {
          const std::string x = lower(types.name(a->id)), y = lower(types.name(b->id));
          return x != y ? x < y : types.path(a->id) < types.path(b->id);
        });
        for (const program::DataTypeRecord* t : all) {
          const std::string path = types.path(t->id);
          const std::string category = types.type_category(t->id);
          const bool composite = t->kind == program::TypeKind::Composite;
          if (kind == ReplaceKind::Datatypes) {
            ReplaceRow r;
            r.kind = kind;
            r.type = "Datatype";
            r.action = "Rename";
            r.original = types.name(t->id);
            r.path = category;
            if (t->kind == program::TypeKind::Builtin) {
              r.status = ReplaceRow::Status::Error;
              r.message = "This datatype doesn't support renaming";
            }
            going = finder.offer(std::move(r), &failure, [path](const std::string& to) { return std::vector<Item>{item("type_rename", {{"type", text(path)}, {"name", text(to)}})}; });
          } else if (kind == ReplaceKind::DatatypeComments) {
            if ((composite || t->kind == program::TypeKind::Enum) && t->description && !t->description->empty()) {
              ReplaceRow r;
              r.kind = kind;
              r.type = "Datatype Description";
              r.action = "Update";
              r.original = *t->description;
              r.path = category;
              going = finder.offer(std::move(r), &failure,
                                   [path](const std::string& to) { return std::vector<Item>{item("type_description", {{"type", text(path)}, {"description", text(to)}})}; });
            }
            for (const program::TypeComponent& c : composite ? t->components : std::vector<program::TypeComponent>{}) {
              if (!going) break;
              if (!c.comment || c.comment->empty()) continue;
              ReplaceRow r;
              r.kind = kind;
              r.type = "Field Comment";
              r.action = "Update";
              r.original = *c.comment;
              r.path = path;
              going = finder.offer(std::move(r), &failure, [path, ordinal = c.ordinal](const std::string& to) {
                return std::vector<Item>{item("type_member_edit", {{"type", text(path)}, {"ordinal", Value::integer(ordinal)}, {"comment", text(to)}})};
              });
            }
            if (t->kind == program::TypeKind::Enum) {
              for (std::size_t i = 0; going && i < t->values.size(); ++i) {
                const std::optional<std::string>& comment = i < t->value_comments.size() ? t->value_comments[i] : std::nullopt;
                if (!comment || comment->empty()) continue;
                ReplaceRow r;
                r.kind = kind;
                r.type = "Enum Comment";
                r.action = "Update";
                r.original = *comment;
                r.path = category;
                const auto& [name, value] = t->values[i];
                going = finder.offer(std::move(r), &failure, [path, name, value](const std::string& to) {
                  return std::vector<Item>{item("type_enum_remove", {{"type", text(path)}, {"name", text(name)}}),
                                           item("type_enum_add", {{"type", text(path)}, {"name", text(name)}, {"value", Value::integer(value)}, {"comment", text(to)}})};
                });
              }
            }
          } else if (kind == ReplaceKind::DatatypeFields && composite) {
            for (const program::TypeComponent& c : t->components) {
              if (!going) break;
              if (!t->is_union && c.type == 0 && !c.name) continue;  // an undefined filler byte
              ReplaceRow r;
              r.kind = kind;
              r.type = "Field Name";
              r.action = "Rename";
              // DataTypeComponent.getDefaultFieldName for a member with no name of its own.
              r.original = c.name.value_or(t->is_union ? "field" + std::to_string(c.ordinal)
                                                        : "field" + std::to_string(c.ordinal) + "_0x" + std::format("{:x}", c.offset));
              r.path = path;
              going = finder.offer(std::move(r), &failure, [path, ordinal = c.ordinal](const std::string& to) {
                return std::vector<Item>{item("type_member_edit", {{"type", text(path)}, {"ordinal", Value::integer(ordinal)}, {"name", text(to)}})};
              });
            }
          } else if (kind == ReplaceKind::EnumValues && t->kind == program::TypeKind::Enum) {
            // By value, as Enum.getNames gives them.
            std::vector<std::size_t> order(t->values.size());
            for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
            std::ranges::stable_sort(order, [&](std::size_t a, std::size_t b) { return t->values[a].second < t->values[b].second; });
            for (const std::size_t i : order) {
              if (!going) break;
              const auto& [name, value] = t->values[i];
              ReplaceRow r;
              r.kind = kind;
              r.type = "Enum Value";
              r.action = "Rename";
              r.original = name;
              r.path = path;
              // The new name first, a taken one failing before anything changes; the comment kept,
              // which Ghidra's quick fix drops.
              const std::optional<std::string> comment = i < t->value_comments.size() ? t->value_comments[i] : std::nullopt;
              going = finder.offer(std::move(r), &failure, [path, name, value, comment](const std::string& to) {
                Value::Object added = {{"type", text(path)}, {"name", text(to)}, {"value", Value::integer(value)}};
                if (comment) added.emplace_back("comment", text(*comment));
                return std::vector<Item>{item("type_enum_add", std::move(added)), item("type_enum_remove", {{"type", text(path)}, {"name", text(name)}})};
              });
            }
          }
          if (!going) break;
        }
        break;
      }
      case ReplaceKind::DatatypeCategories: {
        for (const std::string& path : model.types().category_paths()) {
          if (path == "/" || path.empty()) continue;  // the root's name is the program's
          ReplaceRow r;
          r.kind = kind;
          r.type = "datatype category";
          r.action = "Rename";
          r.original = path.substr(path.rfind('/') + 1);
          r.path = path.substr(0, path.rfind('/'));
          if (r.path.empty()) r.path = "/";
          if (!(going = finder.offer(std::move(r), &failure, [path](const std::string& to) { return std::vector<Item>{item("category_rename", {{"path", text(path)}, {"name", text(to)}})}; }))) break;
        }
        break;
      }
      case ReplaceKind::Comments: {
        // Every comment of a block's addresses, EOL, PRE, POST, PLATE and REPEATABLE at each.
        static const char* kinds[] = {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"};
        for (const program::MemoryBlock& b : p.blocks()) {
          for (std::optional<Address> a = model.next_comment(b.start); going && a && *a <= b.end(); a = model.next_comment(Address{a->space, a->offset + 1})) {
            for (int k = 0; going && k < 5; ++k) {
              const std::optional<std::string> comment = model.comment_at(*a, k);
              if (!comment) continue;
              ReplaceRow r;
              r.kind = kind;
              r.type = "Code Comment";
              r.action = "Update";
              r.original = *comment;
              r.address = *a;
              going = finder.offer(std::move(r), &failure, [address = *a, k](const std::string& to) {
                return std::vector<Item>{item("comment", {{"address", at(address)}, {"kind", text(kinds[k])}, {"text", text(to)}})};
              });
            }
            if (a->offset == b.end().offset) break;
          }
          if (!going) break;
        }
        break;
      }
      case ReplaceKind::MemoryBlocks:
        for (const program::MemoryBlock& b : p.blocks()) {
          ReplaceRow r;
          r.kind = kind;
          r.type = "Memory Block";
          r.action = "Rename";
          r.original = b.name;
          r.address = b.start;
          if (!(going = finder.offer(std::move(r), &failure, [start = b.start](const std::string& to) { return std::vector<Item>{item("block_set_at", {{"address", at(start)}, {"name", text(to)}})}; }))) break;
        }
        break;
      case ReplaceKind::ProgramTrees: {
        // Every tree's modules and fragments, by key, the root module (the program's name) left out.
        const db::Database& d = p.db();
        std::vector<std::pair<std::int64_t, std::string>> trees;
        if (const db::TableInfo* t = d.find_table("Trees")) {
          (void)d.scan(*t, [&](const db::Record& rec) {
            if (!rec.values.empty()) trees.emplace_back(rec.key.integer, rec.values[0].bytes);
            return true;
          });
        }
        for (const auto& [id, tree] : trees) {
          for (const bool fragments : {false, true}) {
            const db::TableInfo* t = d.find_table((fragments ? "Fragment Table" : "Module Table") + std::to_string(id));
            if (t == nullptr) continue;
            std::vector<std::string> names;
            (void)d.scan(*t, [&](const db::Record& rec) {
              if (!rec.values.empty() && (fragments || rec.key.integer != 0)) names.push_back(rec.values[0].bytes);
              return true;
            });
            for (const std::string& name : names) {
              ReplaceRow r;
              r.kind = kind;
              r.type = fragments ? "Program Tree Fragment" : "Program Tree Module";
              r.action = "Rename";
              r.original = name;
              r.path = tree;
              if (!(going = finder.offer(std::move(r), &failure, [name, tree](const std::string& to) {
                    return std::vector<Item>{item("group_rename", {{"name", text(name)}, {"new_name", text(to)}, {"tree", text(tree)}})};
                  }))) {
                break;
              }
            }
            if (!going) break;
          }
          if (!going) break;
        }
        break;
      }
    }
    if (!failure) return std::unexpected(failure.error());
    (void)first_row;
  }
  if (!failure) return std::unexpected(failure.error());
  Replacements out = finder.take();

  // What would fail or clash, checked before anything's applied.
  std::map<std::pair<std::int64_t, std::string>, std::vector<const program::Symbol*>> named;  // (parent, name)
  for (const program::Symbol& s : symbols.all()) named[{s.parent, symbols.name(s)}].push_back(&s);
  std::map<std::string, int> taken;  // a scope and a new name, for rows giving the same one
  const auto scope_of = [&](const ReplaceRow& r) -> std::string {
    switch (r.kind) {
      case ReplaceKind::Labels:
      case ReplaceKind::Functions:
      case ReplaceKind::Comments:
      case ReplaceKind::DatatypeComments:
      case ReplaceKind::MemoryBlocks: return {};  // names that may be shared, and texts
      case ReplaceKind::ProgramTrees: return "tree:" + r.path;
      default: return std::string(replace_kind_name(r.kind)) + ":" + r.path;
    }
  };
  for (const ReplaceRow& r : out.rows) {
    if (r.status != ReplaceRow::Status::Error && !scope_of(r).empty()) ++taken[scope_of(r) + "\n" + r.preview];
  }
  const program::DataTypeManager& types = model.types();
  for (ReplaceRow& r : out.rows) {
    if (r.status == ReplaceRow::Status::Error) continue;
    if (const std::string scope = scope_of(r); !scope.empty() && taken[scope + "\n" + r.preview] > 1) {
      error(r, "Another change here gives the name \"" + r.preview + "\" too");
      continue;
    }
    switch (r.kind) {
      case ReplaceKind::Labels:
      case ReplaceKind::Functions:
      case ReplaceKind::Namespaces:
      case ReplaceKind::Classes:
      case ReplaceKind::Parameters:
      case ReplaceKind::LocalVariables: {
        // The symbol renamed, by its item's fields, and those of the new name beside it.
        const program::Symbol* self = nullptr;
        std::int64_t parent = 0;
        for (const program::Symbol& s : symbols.all()) {
          if (symbols.name(s) != r.original) continue;
          const program::Symbol* sp = s.parent != 0 ? symbols.find(s.parent) : nullptr;
          if ((sp != nullptr ? symbols.path(*sp) : std::string("Global")) != r.path) continue;
          if (r.address && s.address != *r.address) continue;
          self = &s;
          parent = s.parent;
          break;
        }
        const auto it = named.find({parent, r.preview});
        if (it == named.end()) break;
        const bool unique = r.kind != ReplaceKind::Labels && r.kind != ReplaceKind::Functions;
        for (const program::Symbol* other : it->second) {
          if (other == self) continue;
          if (unique) {
            error(r, "A " + r.type + " symbol with name " + r.preview + " already exists in namespace " + r.path);
          } else if (r.address && other->address == *r.address) {
            error(r, "A symbol named " + r.preview + " already exists at this address!");
          } else {
            warn(r, "There is already a symbol named \"" + r.preview + "\" in namespace \"" + r.path + "\"");
          }
          break;
        }
        break;
      }
      case ReplaceKind::Datatypes:
        for (const program::DataTypeRecord& t : types.all()) {
          if (t.kind != program::TypeKind::Pointer && t.kind != program::TypeKind::Array && types.name(t.id) == r.preview && types.type_category(t.id) == r.path) {
            error(r, "DataType named " + r.preview + " already exists in category " + r.path);
            break;
          }
        }
        break;
      case ReplaceKind::EnumValues:
        for (const program::DataTypeRecord& t : types.all()) {
          if (t.kind != program::TypeKind::Enum || types.path(t.id) != r.path) continue;
          for (const auto& [name, value] : t.values) {
            if (name == r.preview) error(r, r.preview + " already exists in this enum");
          }
        }
        break;
      case ReplaceKind::DatatypeCategories:
        for (const std::string& path : types.category_paths()) {
          if (path == (r.path == "/" ? "/" : r.path + "/") + r.preview || path == r.path + "/" + r.preview) {
            error(r, "Category named " + r.preview + " already exists");
            break;
          }
        }
        break;
      case ReplaceKind::MemoryBlocks:
        if (std::ranges::any_of(r.preview, [](char c) { return static_cast<unsigned char>(c) < 0x20; })) error(r, "Invalid block name: " + r.preview);
        break;
      default: break;
    }
  }
  return out;
}

ChangeSet replacement_changeset(const std::vector<ReplaceRow>& rows, std::string label) {
  ChangeSet cs;
  cs.label = std::move(label);
  cs.origin = "replace";
  for (const ReplaceRow& r : rows) {
    if (r.status == ReplaceRow::Status::Error) continue;
    for (const Item& it : r.items) cs.items.push_back(it);
  }
  return cs;
}

}  // namespace geryon::changeset
