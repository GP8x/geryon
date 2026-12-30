// The Data Type Preview's engine: DataTypePreviewPlugin, DataTypePreview
// and DataTypeComponentPreview.

#include "geryon/edit/value_preview.hh"

#include <algorithm>
#include <array>
#include <cstdio>
#include <nlohmann/json.hpp>

#include "geryon/compat/compat.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/settings.hh"

namespace geryon::edit {

namespace {

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

/// The built-ins Ghidra's isValid refuses: DynamicDataType's, which lay themselves out from the
/// bytes there, by name, and the factory types.
bool refused_builtin(const compat::BuiltinType& b) {
  static constexpr std::string_view kDynamic[] = {"PEx64_UnwindInfo", "BitmapResource", "IconResource", "GroupIconResource", "MenuResource",
                                                  "DialogResource",   "WEVTResource",   "MUIResource",  "IMAGE_RICH_HEADER", "AndroidElfRelocationTable"};
  return std::ranges::find(kDynamic, b.name) != std::end(kDynamic);
}
bool factory_builtin(const compat::BuiltinType& b) { return b.class_name.find("Factory") != std::string_view::npos; }

/// Up to `n` bytes readable from `at` on.
std::vector<std::uint8_t> read_bytes(const program::Program& program, program::Address at, int n) {
  std::vector<std::uint8_t> out;
  for (int i = 0; i < n; ++i) {
    const program::Address a{at.space, at.offset + static_cast<std::uint64_t>(i)};
    if (a.offset < at.offset) break;
    const program::MemoryBlock* b = program.block_at(a);
    std::array<std::byte, 1> byte{};
    if (b == nullptr || !b->initialized() || !program.read_block(*b, a.offset - b->start.offset, byte)) break;
    out.push_back(static_cast<std::uint8_t>(byte[0]));
  }
  return out;
}

constexpr std::size_t kSummary = 200;  ///< a composite's braces, at most

}  // namespace

// --- rows ---------------------------------------------------------------------------------------

std::string PreviewRow::to_json() const {
  nlohmann::json j = {{"from", from}, {"type", type}};
  if (!settings.empty()) {
    nlohmann::json s = nlohmann::json::object();
    for (const auto& [key, value] : settings) {
      if (const auto* n = std::get_if<std::int64_t>(&value)) {
        s[key] = *n;
      } else {
        s[key] = std::get<std::string>(value);
      }
    }
    j["settings"] = s;
  }
  return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

Result<PreviewRow> PreviewRow::from_json(std::string_view text) {
  const nlohmann::json j = nlohmann::json::parse(text, nullptr, false);
  if (j.is_discarded() || !j.is_object() || !j.contains("type") || !j["type"].is_string()) {
    return fail(Errc::InvalidArgument, "not a Data Type Preview row: " + std::string(text));
  }
  PreviewRow row;
  row.type = j["type"].get<std::string>();
  if (j.contains("from") && j["from"].is_string()) row.from = j["from"].get<std::string>();
  if (j.contains("settings") && j["settings"].is_object()) {
    for (const auto& [key, value] : j["settings"].items()) {
      if (value.is_number_integer()) {
        row.settings[key] = value.get<std::int64_t>();
      } else if (value.is_string()) {
        row.settings[key] = value.get<std::string>();
      }
    }
  }
  return row;
}

std::vector<PreviewRow> default_preview_rows() {
  std::vector<PreviewRow> out;
  for (const char* name : {"byte", "word", "dword", "qword", "float", "double", "char", "string", "unicode"}) {
    PreviewRow row;
    row.type = name;
    out.push_back(std::move(row));
  }
  return out;
}

// --- the preview manager --------------------------------------------------------------------------

ValuePreview::~ValuePreview() = default;

Result<std::unique_ptr<ValuePreview>> ValuePreview::make(Editor& program) {
  // createLayeredDataTypeManager: a StandAloneDataTypeManager with the program's data
  // organization (as TypeView::make lays out a type editor's copy).
  const compat::Profile& profile = program.profile();
  const std::int64_t now = now_ms();
  Result<std::shared_ptr<db::Store>> store = fail(Errc::Internal, "no store");
  if (const program::Program* p = program.program(); p != nullptr) {
    store = create_file_archive_database(ArchiveArchitecture{p->language_id(), p->language_version(), p->compiler_spec_id()}, profile, now);
  }
  if (!store) store = create_file_archive_database(static_cast<std::size_t>(std::max(program.types().organization_index(), 0)), profile, now);
  if (!store) return std::unexpected(store.error());
  auto editor = Editor::open_archive(*store, "DataTypePreviewer", ArchiveKind::File, profile);
  if (!editor) return std::unexpected(editor.error());
  std::unique_ptr<ValuePreview> out(new ValuePreview());
  out->program_ = &program;
  out->scratch_ = std::move(*editor);
  return out;
}

const program::DataTypeManager& ValuePreview::types() const { return scratch_->types(); }

Result<std::int64_t> ValuePreview::resolve(const PreviewRow& row, const program::DataTypeManager* source) {
  if (row.from != "builtin" && source == nullptr) return fail(Errc::NotFound, "not open: " + row.from);
  std::map<std::int64_t, DataTypePtr> made;
  // A name the preview manager hasn't: the source's type of that path (or name), cloned in.
  if (row.from != "builtin") {
    scratch_->set_type_fallback([&](std::string_view wanted) -> Result<std::optional<std::int64_t>> {
      const program::DataTypeRecord* found = nullptr;
      if (wanted.starts_with("/")) {
        found = source->listed_named(wanted);
      } else {
        for (const program::DataTypeRecord* t : source->listed()) {
          if (t->name == wanted) {
            found = t;
            break;
          }
        }
      }
      if (found == nullptr) return std::optional<std::int64_t>{};
      auto t = archive_type(*source, found->id, made);
      if (!t) return std::unexpected(t.error());
      auto resolved = scratch_->resolve(cloned_type(*t), ConflictHandler::Default);
      if (!resolved) return std::unexpected(resolved.error());
      return std::optional<std::int64_t>{*resolved};
    });
  }
  std::int64_t id = 0;
  auto done = scratch_->step("Add " + row.type, [&]() -> Result<void> {
    auto spec = scratch_->parse_type(row.type);
    if (!spec) return std::unexpected(spec.error());
    auto r = scratch_->resolve_type(*spec);
    if (!r) return std::unexpected(r.error());
    id = *r;
    return {};
  });
  scratch_->set_type_fallback({});
  release_archive_types(made);
  defaults_.reset();
  if (!done) return std::unexpected(done.error());
  // DTPPTableModel.isValid.
  const program::DataTypeManager& types = scratch_->types();
  const program::DataTypeRecord* base = types.find(types.typedef_base(id));
  if (base != nullptr && program::type_kind(base->id) == program::TypeKind::FunctionDef) {
    return fail(Errc::InvalidArgument, "Function definition data types do not support previewing.");
  }
  if (base != nullptr && base->builtin != nullptr && factory_builtin(*base->builtin)) {
    return fail(Errc::InvalidArgument, "Dynamic structure data types do not support previewing.");
  }
  if (base != nullptr && base->builtin != nullptr && refused_builtin(*base->builtin)) {
    return fail(Errc::InvalidArgument, "Dynamic data types do not support previewing.");
  }
  return id;
}

Result<const program::DataSettings*> ValuePreview::defaults() {
  if (defaults_ == nullptr) {
    auto snapshot = scratch_->snapshot();
    if (!snapshot) return std::unexpected(snapshot.error());
    auto loaded = program::DataSettings::load_defaults(**snapshot);
    if (!loaded) return std::unexpected(loaded.error());
    defaults_ = std::make_unique<program::DataSettings>(std::move(*loaded));
  }
  return defaults_.get();
}

std::string ValuePreview::row_name(std::int64_t type, const PreviewRow& row) const {
  std::string name = types().display_name(type);
  if (row.settings.empty()) return name;
  std::string said;
  for (const auto& [key, value] : row.settings) {
    std::string text;
    const auto def = program::setting_definition(key);
    if (const auto* n = std::get_if<std::int64_t>(&value)) {
      text = def ? def->value_text(def->read(*n)) : std::to_string(*n);
    } else {
      text = std::get<std::string>(value);
    }
    said += (said.empty() ? "" : ", ") + text;
  }
  return name + " (" + said + ")";
}

struct ValuePreview::Reading {
  const program::Program& program;
  const program::DataTypeManager& types;
  program::DataSettings settings;
  const program::GuidNames* guids = nullptr;
  program::Address at;
  int max_length = 150;
  int max_elements = 64;
};

PreviewValue ValuePreview::read(std::int64_t type, const PreviewRow& row, program::Address at, int max_length, int max_elements,
                                const program::GuidNames* guids) {
  PreviewValue out;
  out.name = row_name(type, row);
  const program::Program* program = program_->program();
  if (program == nullptr || !at.valid()) return out;
  auto defaults = this->defaults();
  program::DataSettings settings = defaults ? **defaults : program::DataSettings::of_types(types());
  // The row's own settings, as an instance's at the address it reads.
  for (const auto& [key, value] : row.settings) {
    program::DataSettings::Value v;
    if (const auto* n = std::get_if<std::int64_t>(&value)) {
      v.number = *n;
    } else {
      v.text = std::get<std::string>(value);
    }
    settings.set_instance(at, key, std::move(v));
  }
  Reading r{*program, types(), std::move(settings), guids, at, std::max(1, max_length), std::max(0, max_elements)};
  // DataTypeInstance.getDataTypeInstance(dt, buf, MAX_PREVIEW_LENGTH): a dynamic type's length
  // measured from the bytes, at most the preview's.
  int length = types().length(type);
  if (length < 1) {
    const program::DataTypeRecord* base = types().find(types().typedef_base(type));
    if (base != nullptr && base->builtin != nullptr) {
      auto measured = program_->data_length(at, TypeSpec::of(*base->builtin), std::nullopt);
      length = measured ? measured->first : -1;
    }
    if (length < 1) {
      out.length = 0;  // none: Ghidra shows nothing
      return out;
    }
    length = std::min(length, r.max_length);
  }
  PreviewValue v = read_at(r, type, out.name, 0, length, at, 0, 0);
  return v;
}

PreviewValue ValuePreview::read_at(Reading& r, std::int64_t type, std::string name, int offset, int length, std::optional<program::Address> settings_at,
                                   std::int64_t component_key, int depth) {
  PreviewValue out;
  out.name = std::move(name);
  out.offset = offset;
  out.length = length;
  const program::Address a{r.at.space, r.at.offset + static_cast<std::uint64_t>(offset)};
  out.bytes = read_bytes(r.program, a, std::min(std::max(length, 0), r.max_length));
  const program::DataTypeRecord* base = r.types.find(r.types.typedef_base(type));
  program::DefinedData data{a, type, std::max(length, 1)};
  data.settings_at = settings_at;
  data.component_key = component_key;
  const auto represent = [&]() -> bool {
    auto text = program::value_representation(r.program, r.types, r.settings, r.guids, data);
    if (!text) {
      out.value = text.error().message;
      out.error = true;
      return false;
    }
    out.value = *text;
    return true;
  };
  const auto braces = [&] {
    std::string text = "{";
    for (std::size_t i = 0; i < out.members.size(); ++i) {
      if (i > 0) text += ", ";
      text += out.members[i].value;
      if (text.size() > kSummary) break;
    }
    if (out.more) text += ", …";
    if (text.size() > kSummary) text = text.substr(0, kSummary) + "…";
    out.value = text + "}";
    out.error = false;
  };
  if (base != nullptr && program::type_kind(base->id) == program::TypeKind::Composite && depth < 16) {
    // getDefinedComponents: the members, at their offsets from the address read.
    std::vector<const program::TypeComponent*> parts;
    for (const program::TypeComponent& c : base->components) parts.push_back(&c);
    std::ranges::stable_sort(parts, [](const program::TypeComponent* x, const program::TypeComponent* y) {
      return x->offset != y->offset ? x->offset < y->offset : x->ordinal < y->ordinal;
    });
    for (const program::TypeComponent* c : parts) {
      char hex[16];
      std::snprintf(hex, sizeof hex, "%x", static_cast<unsigned>(c->offset));
      const std::string field = c->name && !c->name->empty() ? *c->name : "field" + std::to_string(c->ordinal) + "_0x" + hex;
      out.members.push_back(read_at(r, c->type, field, offset + (base->is_union ? 0 : c->offset), c->length, std::nullopt, c->key, depth + 1));
    }
    braces();
    return out;
  }
  if (base != nullptr && program::type_kind(base->id) == program::TypeKind::Array && depth < 16) {
    // An element's settings are the array's (getDataSettingsAddress, its default settings).
    const int count = std::max(base->count, 0);
    const int element = count > 0 ? std::max(1, length / count) : 0;
    const int listed = std::min(count, r.max_elements);
    for (int i = 0; i < listed; ++i) {
      out.members.push_back(read_at(r, base->target, "[" + std::to_string(i) + "]", offset + i * element, element, settings_at.value_or(a), component_key,
                                    depth + 1));
    }
    out.more = listed < count;
    // A char array is a string; another's is its elements'.
    if (!represent() || out.value.empty()) braces();
    return out;
  }
  represent();
  if (program::is_pointer(r.types, type)) out.target = program::pointer_value(r.program, r.types, r.settings, data);
  return out;
}

}  // namespace geryon::edit
