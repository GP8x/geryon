#include "geryon/program/type_text.hh"

#include <algorithm>
#include <cstdio>

namespace geryon::program {

namespace {

constexpr std::int64_t kNull = -1;
constexpr int kMaxDepth = 64;

using Kind = TypeSpan::Kind;

void add(TypeLine& line, std::string text, Kind kind = Kind::Plain, std::int64_t type = 0) {
  if (text.empty()) return;
  if (kind == Kind::Plain && !line.empty() && line.back().kind == Kind::Plain) {
    line.back().text += text;
    return;
  }
  line.push_back({std::move(text), kind, type});
}

void prepend(TypeLine& line, std::string text, Kind kind) {
  line.emplace(line.begin());
  line.front().text = std::move(text);
  line.front().kind = kind;
}

void append(TypeLine& line, const TypeLine& more) {
  for (const TypeSpan& s : more) add(line, s.text, s.kind, s.type);
}

std::string hex(std::int64_t v, int width = 0) {
  char buf[32];
  if (v < 0) {
    std::snprintf(buf, sizeof buf, "-0x%llx", static_cast<unsigned long long>(-static_cast<unsigned long long>(v)));
  } else {
    std::snprintf(buf, sizeof buf, "0x%0*llx", width, static_cast<unsigned long long>(v));
  }
  return buf;
}

std::string number(std::int64_t v, bool in_hex) { return in_hex ? hex(v) : std::to_string(v); }

/// A calling convention worth writing: not the unknown or default one.
std::string convention_keyword(const DataTypeManager& types, const DataTypeRecord& f) {
  const std::string name = types.calling_convention_name(f.calling_convention);
  if (name.empty() || name == "unknown" || name == "default") return {};
  return name;
}

TypeLine declare(const DataTypeManager& types, std::int64_t id, const std::string& name, int depth);

/// A function's parameter list, "(int a, char *b)".
TypeLine parameters(const DataTypeManager& types, const DataTypeRecord& f, int depth) {
  TypeLine out;
  add(out, "(");
  bool first = true;
  for (const TypeParameter& p : f.params) {
    if (!first) add(out, ", ");
    first = false;
    append(out, declare(types, p.type, p.name.value_or(std::string()), depth + 1));
  }
  if ((f.flags & 1) != 0) {
    if (!first) add(out, ", ");
    add(out, "...");
    first = false;
  }
  if (first) add(out, "void", Kind::Keyword);
  add(out, ")");
  return out;
}

/// C's declarator rules: the pointers, arrays and functions between `name` and the type they
/// end in, parenthesized where a pointer comes under an array or function.
TypeLine declare(const DataTypeManager& types, std::int64_t id, const std::string& name, int depth) {
  TypeLine prefix, suffix;
  if (!name.empty()) add(prefix, name, Kind::Name);
  bool pointer_last = false;
  std::int64_t at = id;
  TypeLine base;
  for (int i = 0; depth + i < kMaxDepth; ++i) {
    if (at == kNull) {
      add(base, "void", Kind::Keyword);
      break;
    }
    if (const auto bits = types.bitfield(at)) {
      // A bit-field's base, then its width after the name.
      if (bits->base) {
        append(base, declare(types, *bits->base, std::string(), depth + 1));
      } else {
        add(base, "int", Kind::Keyword);
      }
      add(suffix, " : ");
      add(suffix, std::to_string(bits->bit_size), Kind::Number);
      break;
    }
    const DataTypeRecord* t = types.find(at);
    if (t == nullptr || (t->kind != TypeKind::Pointer && t->kind != TypeKind::Array && (t->kind != TypeKind::FunctionDef || at == id))) {
      if (t != nullptr && t->kind == TypeKind::FunctionDef) {
        // A function definition named for itself: its return type, the name, its parameters.
        TypeLine params = parameters(types, *t, depth);
        if (const std::string conv = convention_keyword(types, *t); !conv.empty()) {
          prepend(prefix, conv + " ", Kind::Keyword);
        }
        append(suffix, params);
        at = t->target;
        // The return type, which may itself be a pointer to a function: go round again.
        if (at != kNull && types.find(at) != nullptr && types.find(at)->kind == TypeKind::FunctionDef) {
          add(base, types.display_name(at), Kind::Type, at);
          break;
        }
        id = kNull - 1;  // what follows is no longer the type named for itself
        continue;
      }
      add(base, types.display_name(at), Kind::Type, at);
      break;
    }
    if (t->kind == TypeKind::Pointer) {
      if (t->target == kNull) {
        // Ghidra's pointer of no type: the built-in "pointer".
        add(base, types.display_name(at), Kind::Type, at);
        break;
      }
      prepend(prefix, "*", Kind::Plain);
      pointer_last = true;
      at = t->target;
      continue;
    }
    if (pointer_last) {
      prepend(prefix, "(", Kind::Plain);
      add(suffix, ")");
      pointer_last = false;
    }
    if (t->kind == TypeKind::Array) {
      add(suffix, "[");
      add(suffix, std::to_string(t->count), Kind::Number);
      add(suffix, "]");
      at = t->target;
      continue;
    }
    // A function definition reached through a pointer or array: its parameters, then its return.
    if (const std::string conv = convention_keyword(types, *t); !conv.empty()) {
      prepend(prefix, conv + " ", Kind::Keyword);
    }
    append(suffix, parameters(types, *t, depth));
    at = t->target;
  }
  TypeLine out = base;
  if (out.empty()) add(out, "?");
  if (!prefix.empty() || !suffix.empty()) {
    if (!prefix.empty()) add(out, " ");
    append(out, prefix);
    append(out, suffix);
  }
  // Merge the plain spans the inserts left apart.
  TypeLine merged;
  append(merged, out);
  return merged;
}

std::string default_field_name(bool is_union, const TypeComponent& c) {
  // DataTypeComponent.getDefaultFieldName.
  if (is_union) return "field" + std::to_string(c.ordinal);
  char buf[32];
  std::snprintf(buf, sizeof buf, "field_0x%x", c.offset);
  return buf;
}

void composite(const DataTypeManager& types, const DataTypeRecord& t, const TypeTextOptions& options, std::vector<TypeLine>& out) {
  const std::string pad(static_cast<std::size_t>(std::max(options.indent, 0)), ' ');
  const int length = types.length(t.id);
  int width = 2;
  for (int l = std::max(length, 1); l > 0xff; l >>= 4) ++width;
  TypeLine head;
  add(head, t.is_union ? "union" : "struct", Kind::Keyword);
  add(head, " ");
  add(head, t.name, Kind::Name);
  add(head, " {");
  out.push_back(std::move(head));
  const bool packed = t.packing >= 0;
  const auto gap = [&](int from, int to) {
    TypeLine line;
    add(line, pad);
    std::string text;
    if (options.offsets) text = "/* " + hex(from, width) + " */ ";
    text += "// " + std::to_string(to - from) + (packed ? " bytes of padding" : " undefined bytes");
    add(line, text, Kind::Comment);
    out.push_back(std::move(line));
  };
  std::vector<const TypeComponent*> members;
  for (const TypeComponent& c : t.components) members.push_back(&c);
  std::ranges::stable_sort(members, [](const TypeComponent* a, const TypeComponent* b) { return a->ordinal < b->ordinal; });
  int next = 0;
  for (const TypeComponent* c : members) {
    if (!t.is_union && c->offset > next) gap(next, c->offset);
    TypeLine line;
    add(line, pad);
    if (options.offsets || options.sizes) {
      std::string text = "/* ";
      if (options.offsets) {
        text += hex(c->offset, width);
        if (const auto bits = types.bitfield(c->type)) text += ":" + std::to_string(bits->bit_offset);
        if (options.sizes) text += " ";
      }
      if (options.sizes) {
        const auto bits = types.bitfield(c->type);
        text += bits ? std::to_string(bits->bit_size) + "b" : std::to_string(c->length);
      }
      add(line, text + " */ ", Kind::Comment);
    }
    append(line, declare(types, c->type, c->name.value_or(default_field_name(t.is_union, *c)), 0));
    add(line, ";");
    if (c->comment && !c->comment->empty()) add(line, " // " + c->comment->substr(0, c->comment->find('\n')), Kind::Comment);
    out.push_back(std::move(line));
    next = std::max(next, c->offset + c->length);
  }
  if (!t.is_union && next < length && !(length == 1 && members.empty())) gap(next, length);
  TypeLine tail;
  add(tail, "};");
  if (options.sizes) add(tail, " /* size " + std::to_string(length) + ", alignment " + std::to_string(types.alignment(t.id)) + " */", Kind::Comment);
  out.push_back(std::move(tail));
}

void enumeration(const DataTypeManager& types, const DataTypeRecord& t, const TypeTextOptions& options, std::vector<TypeLine>& out) {
  const std::string pad(static_cast<std::size_t>(std::max(options.indent, 0)), ' ');
  TypeLine head;
  add(head, "enum", Kind::Keyword);
  add(head, " ");
  add(head, t.name, Kind::Name);
  add(head, " {");
  out.push_back(std::move(head));
  for (std::size_t i = 0; i < t.values.size(); ++i) {
    TypeLine line;
    add(line, pad);
    add(line, t.values[i].first, Kind::Name);
    add(line, " = ");
    add(line, number(t.values[i].second, options.hex), Kind::Number);
    if (i + 1 < t.values.size()) add(line, ",");
    if (i < t.value_comments.size() && t.value_comments[i] && !t.value_comments[i]->empty()) {
      add(line, " // " + t.value_comments[i]->substr(0, t.value_comments[i]->find('\n')), Kind::Comment);
    }
    out.push_back(std::move(line));
  }
  TypeLine tail;
  add(tail, "};");
  if (options.sizes) add(tail, " /* size " + std::to_string(types.length(t.id)) + " */", Kind::Comment);
  out.push_back(std::move(tail));
}

}  // namespace

TypeLine declaration(const DataTypeManager& types, std::int64_t id, const std::string& name) { return declare(types, id, name, 0); }

std::vector<TypeLine> type_as_c(const DataTypeManager& types, std::int64_t id, const TypeTextOptions& options) {
  std::vector<TypeLine> out;
  const DataTypeRecord* t = types.find(id);
  const auto sized = [&](TypeLine line) {
    if (options.sizes) {
      const int length = types.length(id);
      add(line, length >= 0 ? " /* size " + std::to_string(length) + " */" : std::string(" /* no fixed size */"), Kind::Comment);
    }
    out.push_back(std::move(line));
  };
  if (t == nullptr) {
    // The default type, a bit-field, or one the manager doesn't hold.
    sized(declare(types, id, std::string(), 0));
    return out;
  }
  switch (t->kind) {
    case TypeKind::Composite: composite(types, *t, options, out); break;
    case TypeKind::Enum: enumeration(types, *t, options, out); break;
    case TypeKind::Typedef: {
      TypeLine line;
      add(line, "typedef", Kind::Keyword);
      add(line, " ");
      append(line, declare(types, t->target, t->name, 0));
      add(line, ";");
      sized(std::move(line));
      break;
    }
    case TypeKind::FunctionDef: {
      TypeLine line;
      if ((t->flags & 2) != 0) add(line, "noreturn ", Kind::Keyword);
      append(line, declare(types, id, t->name, 0));
      add(line, ";");
      out.push_back(std::move(line));
      break;
    }
    case TypeKind::Builtin: {
      TypeLine line;
      add(line, types.display_name(id), Kind::Type, id);
      sized(std::move(line));
      break;
    }
    default: sized(declare(types, id, std::string(), 0)); break;
  }
  return out;
}

std::string plain_text(const std::vector<TypeLine>& lines) {
  std::string out;
  for (const TypeLine& line : lines) {
    for (const TypeSpan& s : line) out += s.text;
    out += '\n';
  }
  return out;
}

}  // namespace geryon::program
