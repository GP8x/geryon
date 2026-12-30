#include "geryon/program/type_dump.hh"

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

#include "geryon/base/json_line.hh"

namespace geryon::program {

namespace {

void opt_str(JsonLine& l, const std::optional<std::string>& s) {
  if (s) {
    l.str(*s);
  } else {
    l.raw("null");
  }
}

const char* kind_of(const DataTypeRecord& t) {
  switch (t.kind) {
    case TypeKind::Composite: return t.is_union ? "union" : "struct";
    case TypeKind::Enum: return "enum";
    case TypeKind::Typedef: return "typedef";
    case TypeKind::Pointer: return "pointer";
    case TypeKind::Array: return "array";
    case TypeKind::FunctionDef: return "function";
    default:
      return t.builtin != nullptr && t.builtin->kind == "typedef" ? "typedef" : t.builtin != nullptr && t.builtin->kind == "pointer" ? "pointer" : "builtin";
  }
}

void archive(const DataTypeManager& m, JsonLine& l) {
  l.raw("{").key("t").str("archive").key("name").str(m.manager_name()).key("language");
  opt_str(l, m.architecture() ? std::optional(m.architecture()->first) : std::nullopt);
  l.key("compiler");
  opt_str(l, m.architecture() ? std::optional(m.architecture()->second) : std::nullopt);
  l.raw("}").end();
}

void organization(const DataTypeManager& m, JsonLine& l) {
  const compat::DataOrganization& o = m.organization();
  l.raw("{").key("t").str("org").key("big_endian").boolean(o.big_endian).key("pointer_size").num(o.pointer_size);
  l.key("pointer_shift").num(o.pointer_shift).key("signed_char").boolean(o.signed_char).key("char").num(o.char_size);
  l.key("wchar").num(o.wchar_size).key("short").num(o.short_size).key("int").num(o.int_size).key("long").num(o.long_size);
  l.key("long_long").num(o.long_long_size).key("float").num(o.float_size).key("double").num(o.double_size);
  l.key("long_double").num(o.long_double_size).key("absolute_max_align").num(o.absolute_max_alignment);
  l.key("machine_align").num(o.machine_alignment).key("default_align").num(o.default_alignment);
  l.key("pointer_align").num(o.default_pointer_alignment).key("size_align").raw("{");
  // DataOrganizationImpl.getSizes: by size.
  std::vector<compat::SizeAlignment> sizes(o.size_alignment.begin(), o.size_alignment.end());
  std::ranges::sort(sizes, {}, &compat::SizeAlignment::size);
  for (const compat::SizeAlignment& s : sizes) l.key(std::to_string(s.size)).num(s.alignment);
  l.raw("}").key("ms_bitfields").boolean(o.bitfield_ms_convention).key("type_align_bitfields").boolean(o.bitfield_type_alignment);
  l.key("zero_length_boundary").num(o.bitfield_zero_length_boundary).raw("}").end();
}

void composite(const DataTypeManager& m, const DataTypeRecord& t, JsonLine& l) {
  l.key("description").str(t.description.value_or(""));
  l.key("packing").str(t.packing < 0 ? "DISABLED" : t.packing == 0 ? "DEFAULT" : "EXPLICIT").key("pack");
  if (t.packing > 0) {
    l.num(t.packing);
  } else {
    l.raw("null");
  }
  l.key("min_align").str(t.min_alignment == 0 ? "DEFAULT" : t.min_alignment < 0 ? "MACHINE" : "EXPLICIT").key("min_align_value");
  if (t.min_alignment > 0) {
    l.num(t.min_alignment);
  } else {
    l.raw("null");
  }
  l.key("components").raw("[");
  bool first = true;
  for (const TypeComponent& c : t.components) {
    l.raw(first ? "{" : ",{");
    first = false;
    l.key("ordinal").num(c.ordinal).key("offset").num(c.offset).key("len").num(c.length).key("name");
    const auto bits = m.bitfield(c.type);
    // DataTypeComponentDB.getFieldName: blank names and zero-length bit-fields have none.
    const bool blank = !c.name || c.name->find_first_not_of(" \t\n\r\f\v") == std::string::npos;
    opt_str(l, blank || (bits && bits->bit_size == 0) ? std::nullopt : c.name);
    l.key("type").str(m.path(c.type));
    if (bits) {
      // BitFieldDataType.getBitSize: the declared size, as far as its base type holds (a plain
      // int when the id names none).
      const int base_bits = 8 * std::max(0, bits->base ? m.length(*bits->base) : m.organization().int_size);
      l.key("bit_offset").num(bits->bit_offset).key("bit_size").num(std::min(bits->bit_size, base_bits)).key("bit_declared").num(bits->bit_size);
      l.key("bit_base").str(bits->base ? m.path(*bits->base) : "/int");
    }
    l.key("comment");
    opt_str(l, c.comment);
    l.raw("}");
  }
  l.raw("]");
}

void enumeration(const DataTypeRecord& t, JsonLine& l) {
  l.key("description").str(t.description.value_or(""));
  std::vector<std::size_t> order(t.values.size());
  for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
  std::ranges::stable_sort(order, {}, [&](std::size_t i) -> const std::string& { return t.values[i].first; });
  l.key("values").raw("{");
  const std::string* last = nullptr;
  for (const std::size_t i : order) {
    if (last != nullptr && *last == t.values[i].first) continue;
    last = &t.values[i].first;
    l.key(t.values[i].first).num(t.values[i].second);
  }
  l.raw("}").key("comments").raw("{");
  last = nullptr;
  for (const std::size_t i : order) {
    if (last != nullptr && *last == t.values[i].first) continue;
    last = &t.values[i].first;
    const auto& comment = i < t.value_comments.size() ? t.value_comments[i] : std::nullopt;
    if (comment && !comment->empty()) l.key(t.values[i].first).str(*comment);
  }
  l.raw("}");
}

void settings(const DataTypeRecord& t, JsonLine& l) {
  auto sorted = t.settings;
  std::ranges::stable_sort(sorted, {}, &std::pair<std::string, std::variant<std::int64_t, std::string>>::first);
  l.key("settings").raw("{");
  for (const auto& [name, value] : sorted) {
    l.key(name);
    if (const auto* n = std::get_if<std::int64_t>(&value)) {
      l.num(*n);
    } else {
      l.str(std::get<std::string>(value));
    }
  }
  l.raw("}");
}

void function(const DataTypeManager& m, const DataTypeRecord& t, JsonLine& l) {
  l.key("comment");
  opt_str(l, t.comment);
  l.key("return").str(m.path(t.target)).key("params").raw("[");
  for (std::size_t i = 0; i < t.params.size(); ++i) {
    const TypeParameter& p = t.params[i];
    l.raw(i == 0 ? "{" : ",{").key("name");
    // ParameterDefinitionDB.getName: an unnamed parameter is param_<ordinal + 1>.
    l.str(p.name ? *p.name : "param_" + std::to_string(p.ordinal + 1));
    l.key("type").str(m.path(p.type)).key("comment");
    opt_str(l, p.comment);
    l.raw("}");
  }
  l.raw("]").key("varargs").boolean((t.flags & 1) != 0).key("noreturn").boolean((t.flags & 2) != 0);
  l.key("convention").str(m.calling_convention_name(t.calling_convention)).key("prototype").str(m.prototype(t));
}

void type(const DataTypeManager& m, const DataTypeRecord& t, JsonLine& l) {
  l.raw("{").key("t").str("type").key("path").str(m.path(t.id)).key("kind").str(kind_of(t));
  l.key("len").num(m.length(t.id)).key("align").num(m.alignment(t.id)).key("source_archive");
  const std::string source = m.source_archive_name(t);
  if (source.empty()) {
    l.raw("null");
  } else {
    l.str(source);
  }
  switch (t.kind) {
    case TypeKind::Composite: composite(m, t, l); break;
    case TypeKind::Enum: enumeration(t, l); break;
    case TypeKind::Typedef:
      l.key("base").str(m.path(t.target));
      settings(t, l);
      break;
    case TypeKind::Pointer:
      l.key("target");
      if (t.target == -1) {
        l.raw("null");
      } else {
        l.str(m.path(t.target));
      }
      break;
    case TypeKind::Array: {
      // ArrayDB.getElementLength: the element type's own, a dynamic one's as stored.
      const int element = m.length(t.target);
      l.key("element").str(m.path(t.target)).key("count").num(t.count).key("element_len").num(element > 0 ? element : t.length);
      break;
    }
    case TypeKind::FunctionDef: function(m, t, l); break;
    default:
      if (t.builtin != nullptr && t.builtin->kind == "typedef") {
        l.key("base").str(t.builtin->base);
        settings(t, l);
      } else if (t.builtin != nullptr && t.builtin->kind == "pointer") {
        l.key("target");
        if (t.builtin->base.empty()) {
          l.raw("null");
        } else {
          l.str(t.builtin->base);
        }
      }
      break;
  }
  l.raw("}").end();
}

}  // namespace

void dump_type_records(const DataTypeManager& types, std::FILE* out) {
  JsonLine l(out);
  archive(types, l);
  organization(types, l);
  for (const std::string& path : types.category_paths()) l.raw("{").key("t").str("category").key("path").str(path).raw("}").end();
  std::vector<std::pair<std::string, const DataTypeRecord*>> listed;
  for (const DataTypeRecord* t : types.listed()) listed.emplace_back(types.path(t->id), t);
  std::ranges::stable_sort(listed, {}, &std::pair<std::string, const DataTypeRecord*>::first);
  for (const auto& [path, t] : listed) type(types, *t, l);
}

}  // namespace geryon::program
