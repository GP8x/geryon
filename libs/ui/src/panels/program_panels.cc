#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/bookmark_look.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/sarif_panel.hh"

#include <map>
#include <QApplication>
#include <QJsonObject>
#include <DockWidget.h>

#include <QClipboard>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QPointer>
#include <QScrollBar>
#include <QAbstractItemView>
#include <QStatusBar>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <algorithm>
#include <charconv>
#include <memory>
#include <set>

#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/table_export.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/value_preview_panel.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/call_trees_panel.hh"
#include "geryon/ui/instruction_panel.hh"
#include "geryon/ui/pcode_panel.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/overlays_panel.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/search_panel.hh"
#include "checksums_panel.hh"
#include "libraries_panel.hh"
#include "geryon/ui/class_recovery.hh"
#include "geryon/ui/classes_panel.hh"
#include "patches_panel.hh"
#include "string_candidates.hh"
#include "geryon/ui/symbol_tree_commands.hh"
#include "geryon/ui/symbol_tree_panel.hh"
#include "geryon/ui/program_trees_panel.hh"
#include "comments_panel.hh"
#include "source_files_panel.hh"
#include "property_maps_panel.hh"
#include "tags_panel.hh"
#include "reference_words.hh"
#include "registers_panel.hh"
#include "geryon/ui_core/ui_settings.hh"
#ifdef GERYON_SCRIPTING
#include "geryon/ui/extensions.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/signature.hh"
#endif

namespace geryon::ui {

namespace {

using program::Address;

QString qs(const std::string& s) { return QString::fromStdString(s); }
QString address_text(const Address& a) { return a.valid() ? qs(program::ghidra_address_string(a)) : QString(); }
QString hex(std::uint64_t v) { return QStringLiteral("0x") + QString::number(v, 16); }

/// Texts made once each, as the view or a filter first asks for them (signatures, values).
std::function<QString(int)> cached(int count, std::function<QString(int)> make) {
  struct Cache {
    std::vector<QString> texts;
    std::vector<bool> made;
    std::function<QString(int)> make;
  };
  auto c = std::make_shared<Cache>();
  c->texts.resize(static_cast<std::size_t>(count));
  c->made.resize(static_cast<std::size_t>(count));
  c->make = std::move(make);
  return [c](int row) {
    const auto i = static_cast<std::size_t>(row);
    if (!c->made[i]) {
      c->texts[i] = c->make(row);
      c->made[i] = true;
    }
    return c->texts[i];
  };
}

/// The first line of a field's text.
QString first_line(const std::string& text) { return qs(text.substr(0, text.find('\n'))); }

/// Where an address can be shown: in memory, not in the EXTERNAL space.
std::optional<Address> in_memory(const Address& a) {
  if (!a.valid() || a.space->type == program::SpaceType::External) return std::nullopt;
  return a;
}

QString namespace_of(const program::SymbolTable& symbols, const program::Symbol& s) {
  const program::Symbol* ns = symbols.find(symbols.parent_namespace(s));
  return ns == nullptr ? QStringLiteral("Global") : qs(symbols.shown_path(*ns));
}

/// A string's text on one line: control characters as escapes.
QString string_text(const std::u32string& value) {
  QString out;
  out.reserve(static_cast<qsizetype>(value.size()));
  for (char32_t cp : value) {
    switch (cp) {
      case U'\n': out += QStringLiteral("\\n"); break;
      case U'\r': out += QStringLiteral("\\r"); break;
      case U'\t': out += QStringLiteral("\\t"); break;
      case 0: out += QStringLiteral("\\0"); break;
      default:
        if (cp < 0x20) {
          out += QStringLiteral("\\x%1").arg(static_cast<int>(cp), 2, 16, QLatin1Char('0'));
        } else {
          out += QString::fromUcs4(&cp, 1);
        }
    }
  }
  return out;
}

// --- The tables' rows ------------------------------------------------------------------------

TableRows functions_rows(ListingView& v) {
  listing::ListingModel* m = &v.model();
  auto rows = std::make_shared<std::vector<const program::Function*>>();
  for (const program::Function& f : m->functions().all()) {
    if (!f.external && f.symbol != nullptr) rows->push_back(&f);
  }
  const auto fn = [rows](int r) { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"name", QObject::tr("Name"), [m, fn](int r) { return qs(m->symbols().shown_name(*fn(r)->symbol)); }},
      {"source", QObject::tr("Source"), [m, fn](int r) { return Indicators::label(m->symbols().provenance(*fn(r)->symbol)); }},
      {"location", QObject::tr("Location"), [fn](int r) { return address_text(fn(r)->entry); },
       [fn](int a, int b) { return fn(a)->entry < fn(b)->entry; }, false, true},
      {"signature", QObject::tr("Function Signature"), cached(t.count, [m, fn](int r) {
         // Its namespace and convention have columns of their own.
         Signature s = signature_of(*m, *fn(r));
         s.scope.clear();
         s.convention.clear();
         return signature_text(s, SignatureForm::AsC);
       }), {},
       false, true},
      {"size", QObject::tr("Function Size"), [fn](int r) { return QString::number(listing::ListingModel::body_size(*fn(r))); },
       [fn](int a, int b) { return listing::ListingModel::body_size(*fn(a)) < listing::ListingModel::body_size(*fn(b)); }, true},
      {"convention", QObject::tr("Calling Convention"), [m, fn](int r) { return qs(m->functions().convention_name(*fn(r))); }},
      {"namespace", QObject::tr("Namespace"), [m, fn](int r) { return namespace_of(m->symbols(), *fn(r)->symbol); }},
      {"references", QObject::tr("References"), [m, fn](int r) { return QString::number(m->reference_count(fn(r)->entry)); },
       [m, fn](int a, int b) { return m->reference_count(fn(a)->entry) < m->reference_count(fn(b)->entry); }, true},
      {"tags", QObject::tr("Tags"), [fn](int r) {
         QStringList tags;
         for (const std::string& tag : fn(r)->tags) tags << qs(tag);
         return tags.join(QStringLiteral(", "));
       }},
      {"thunk", QObject::tr("Thunk Of"), [m, fn](int r) {
         const program::Function* f = fn(r);
         if (!f->thunked) return QString();
         const program::Symbol* s = m->symbols().find(*f->thunked);
         return s == nullptr ? QString() : qs(m->symbols().shown_path(*s));
       }},
  };
  // What the AI knows of each, while it's on: its kept summary, its AI changes and proposals.
  if (!rows->empty() && ai_facts(*m, (*rows)[0]->entry)) {
    t.columns.push_back({"summary", QObject::tr("Summary"), [m, fn](int r) {
                           const auto f = ai_facts(*m, fn(r)->entry);
                           return f ? f->summary : QString();
                         }});
    const auto state = [m, fn](int r) {
      const auto f = ai_facts(*m, fn(r)->entry);
      return f ? std::pair{f->unreviewed, f->reviewed + f->waiting} : std::pair{0, 0};
    };
    t.columns.push_back({"ai_state", QObject::tr("AI"), [m, fn](int r) {
                           const auto f = ai_facts(*m, fn(r)->entry);
                           if (!f) return QString();
                           QStringList said;
                           if (f->unreviewed > 0) said << QObject::tr("%1 unreviewed").arg(f->unreviewed);
                           if (f->waiting > 0) said << QObject::tr("%1 waiting").arg(f->waiting);
                           if (said.isEmpty() && f->reviewed > 0) said << QObject::tr("reviewed");
                           return said.join(QStringLiteral(" · "));
                         },
                         [state](int a, int b) { return state(a) < state(b); }});
    t.columns.back().tip = QObject::tr("Its AI changes not yet reviewed, and the proposals waiting in it");
  }
  t.address = [fn](int r) { return std::optional<Address>(fn(r)->entry); };
  // What its sorts compare, read once a row.
  for (TableColumn& c : t.columns) {
    if (c.id == "location") c.sort_address = [fn](int r) { return fn(r)->entry; };
    if (c.id == "size") c.sort_number = [fn](int r) { return static_cast<std::int64_t>(listing::ListingModel::body_size(*fn(r))); };
    if (c.id == "references") c.sort_number = [m, fn](int r) { return static_cast<std::int64_t>(m->reference_count(fn(r)->entry)); };
  }
  t.stretch = "name";
  // Drawn as what they hold: names in the code font after their kind, the entry as an address,
  // the size with its bar, the tags as chips.
  for (TableColumn& c : t.columns) {
    if (c.id == "name" || c.id == "thunk" || c.id == "namespace") c.code = true;
    if (c.id == "location") c.look = CellLook::Address;
    if (c.id == "size") {
      c.look = CellLook::Count;
      c.title = QObject::tr("Size");
      c.tip = QObject::tr("The function's size in bytes");
    }
    if (c.id == "references") {
      c.look = CellLook::Count;
      c.title = QObject::tr("Refs");
      c.tip = QObject::tr("References to it");
    }
    if (c.id == "tags") {
      c.look = CellLook::Tags;
      c.items = [fn](int r) {
        QStringList tags;
        for (const std::string& tag : fn(r)->tags) tags << qs(tag);
        return tags;
      };
    }
  }
  t.kind = [m, fn](int r) { return std::optional(symbol_kind(*m, *fn(r)->symbol)); };
  t.named = "name";
  // How many have no name yet, and how many are thunks (an import's, mostly).
  t.summary = [m, fn, count = t.count, made = std::make_shared<std::optional<QStringList>>()] {
    if (*made) return **made;
    int unnamed = 0;
    int thunks = 0;
    for (int r = 0; r < count; ++r) {
      const RowKind k = symbol_kind(*m, *fn(r)->symbol);
      unnamed += k.generic ? 1 : 0;
      thunks += k.kind == Kind::Thunk ? 1 : 0;
    }
    QStringList out;
    const QLocale locale;
    if (unnamed > 0) out << QObject::tr("%1 unnamed").arg(locale.toString(unnamed));
    if (thunks > 0) out << (QObject::tr("%n thunk(s)", nullptr, static_cast<int>(thunks)));
    *made = out;
    return out;
  };
  return t;
}

TableRows strings_rows(ListingView& v) {
  listing::ListingModel* m = &v.model();
  struct Row {
    Address address;
    QString value, translation, representation, type, charset;
    int length = 0;
  };
  auto rows = std::make_shared<std::vector<Row>>();
  for (const auto& [address, d] : m->defined_data()) {
    const program::StringData sd = program::string_data(m->program(), m->types(), m->data_settings(), d);
    if (!sd.is_string || !sd.value) continue;
    // Its translation, shown or not.
    const QString translation = sd.translated ? string_text(*sd.translated) : QString();
    rows->push_back({d.address, string_text(*sd.value), translation, sd.representation ? qs(*sd.representation) : QString(),
                     qs(m->types().display_name(d.type)), qs(sd.charset), d.length});
  }
  const auto row = [rows](int r) -> const Row& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"location", QObject::tr("Location"), [row](int r) { return address_text(row(r).address); },
       [row](int a, int b) { return row(a).address < row(b).address; }, false, true},
      {"value", QObject::tr("String Value"), [row](int r) { return row(r).value; }},
      {"translation", QObject::tr("Translation"), [row](int r) { return row(r).translation; }},
      {"representation", QObject::tr("String Representation"), [row](int r) { return row(r).representation; }, {}, false, true},
      {"type", QObject::tr("Data Type"), [row](int r) { return row(r).type; }},
      {"length", QObject::tr("Length"), [row](int r) { return QString::number(row(r).length); },
       [row](int a, int b) { return row(a).length < row(b).length; }, true},
      // What its bytes are read as: ASCII plain, anything else marked.
      {"encoding", QObject::tr("Encoding"), [row](int r) {
         const QString& cs = row(r).charset;
         return cs == QLatin1String("US-ASCII") ? QStringLiteral("ASCII") : cs;
       }},
      {"references", QObject::tr("References"), [m, row](int r) { return QString::number(m->reference_count(row(r).address)); },
       [m, row](int a, int b) { return m->reference_count(row(a).address) < m->reference_count(row(b).address); }, true},
  };
  t.address = [row](int r) { return std::optional<Address>(row(r).address); };
  t.stretch = "value";
  for (TableColumn& c : t.columns) {
    if (c.id == "value") c.look = CellLook::String;
    if (c.id == "value" || c.id == "translation") c.code = true;
    if (c.id == "type") c.look = CellLook::Type;
    if (c.id == "length") c.sort_number = [row](int r) { return static_cast<std::int64_t>(row(r).length); };
    if (c.id == "references") {
      c.sort_number = [m, row](int r) { return static_cast<std::int64_t>(m->reference_count(row(r).address)); };
      c.title = QObject::tr("Refs");
      c.tip = QObject::tr("References to it");
    }
    if (c.id == "encoding") {
      // Text that doesn't read as ASCII is marked: UTF-8 does, UTF-16 and the rest don't.
      c.look = CellLook::Chip;
      c.tone = [row](int r) {
        const QString& cs = row(r).charset;
        return cs.isEmpty() || cs == QLatin1String("US-ASCII") || cs == QLatin1String("UTF-8") ? Tone::Neutral : Tone::Warning;
      };
    }
  }
  return t;
}

TableRows data_rows(ListingView& v) {
  listing::ListingModel* m = &v.model();
  auto data = std::make_shared<std::vector<program::DefinedData>>();
  for (const auto& [address, item] : m->defined_data()) data->push_back(item);
  const auto d = [data](int r) -> const program::DefinedData& { return (*data)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(data->size());
  t.columns = {
      {"location", QObject::tr("Location"), [d](int r) { return address_text(d(r).address); },
       [d](int a, int b) { return d(a).address < d(b).address; }, false, true},
      {"label", QObject::tr("Label"), cached(t.count, [m, d](int r) { return first_line(m->field_text(d(r).address, "Label")); })},
      {"value", QObject::tr("Data"), cached(t.count, [m, d](int r) { return qs(m->field_text(d(r).address, "Operands")); }), {},
       false, true},
      {"type", QObject::tr("Data Type"), [m, d](int r) { return qs(m->types().display_name(d(r).type)); }},
      {"size", QObject::tr("Size"), [d](int r) { return QString::number(d(r).length); },
       [d](int a, int b) { return d(a).length < d(b).length; }, true},
  };
  t.address = [d](int r) { return std::optional<Address>(d(r).address); };
  t.stretch = "label|value";
  for (TableColumn& c : t.columns) {
    if (c.id == "type") c.look = CellLook::Type;
  }
  return t;
}

TableRows bookmarks_rows(ListingView& v) {
  listing::ListingModel* m = &v.model();
  auto rows = std::make_shared<std::vector<program::Bookmark>>();
  if (auto b = m->program().bookmarks()) *rows = std::move(*b);
  const auto row = [rows](int r) -> const program::Bookmark& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"type", QObject::tr("Type"), [row](int r) { return qs(row(r).type); }},
      {"category", QObject::tr("Category"), [row](int r) { return qs(row(r).category); }},
      {"comment", QObject::tr("Description"), [row](int r) { return qs(row(r).comment); }},
      {"location", QObject::tr("Location"), [row](int r) { return address_text(row(r).address); },
       [row](int a, int b) { return row(a).address < row(b).address; }, false, true},
      {"label", QObject::tr("Label"), cached(t.count, [m, row](int r) { return first_line(m->field_text(row(r).address, "Label")); })},
      {"code_unit", QObject::tr("Code Unit"), cached(t.count, [m, row](int r) { return qs(m->code_unit_text(row(r).address)); }), {},
       false, true},
  };
  t.columns.front().mark = [row](int r) { return bookmark_icon(row(r).type); };  // as in the listing's margin
  t.address = [row](int r) { return in_memory(row(r).address); };
  t.stretch = "comment";
  return t;
}

TableRows references_rows_at(ListingView& v, Address at) {
  listing::ListingModel* m = &v.model();
  struct Row {
    listing::ListingModel::Xref ref;
    bool to_here = true;
    [[nodiscard]] Address other() const { return to_here ? ref.from : ref.to; }
  };
  auto rows = std::make_shared<std::vector<Row>>();
  for (auto& x : m->references_to(at)) rows->push_back({std::move(x), true});
  for (auto& x : m->references_from(at)) rows->push_back({std::move(x), false});
  const auto row = [rows](int r) -> const Row& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"direction", QObject::tr("Direction"), [row](int r) { return row(r).to_here ? QObject::tr("Incoming") : QObject::tr("Outgoing"); }},
      {"location", QObject::tr("Location"), [row](int r) {
         const Address a = row(r).other();
         return a.valid() ? address_text(a) : QObject::tr("Entry Point");
       }, [row](int a, int b) { return row(a).other() < row(b).other(); }, false, true},
      {"label", QObject::tr("Label"), cached(t.count, [m, row](int r) {
         const auto a = in_memory(row(r).other());
         return a ? first_line(m->field_text(*a, "Label")) : QString();
       })},
      {"function", QObject::tr("Function"), [m, row](int r) {
         const auto a = in_memory(row(r).other());
         const program::Function* f = a ? m->function_containing(*a) : nullptr;
         return f == nullptr || f->symbol == nullptr ? QString() : qs(m->symbols().shown_path(*f->symbol));
       }},
      {"code_unit", QObject::tr("Code Unit"), cached(t.count, [m, row](int r) {
         const auto a = in_memory(row(r).other());
         return a ? qs(m->code_unit_text(*a)) : QString();
       }), {}, false, true},
      {"type", QObject::tr("Type"), [row](int r) {
         const auto& x = row(r).ref;
         return reference_words(x.type) + (x.offcut ? QObject::tr(" (offcut)") : QString());
       }},
      {"operand", QObject::tr("Operand"), [row](int r) {
         const int op = row(r).ref.op;
         return op < 0 ? QObject::tr("mnemonic") : QString::number(op);
       }, {}, true},
      {"primary", QObject::tr("Primary"), [row](int r) { return row(r).ref.primary ? QStringLiteral("✓") : QString(); }},
  };
  t.address = [row](int r) { return in_memory(row(r).other()); };
  t.stretch = "code_unit";
  // Which reference a row is, for Delete References: from, to and operand.
  t.identity = [row](int r) {
    const auto& x = row(r).ref;
    return QString::fromStdString(x.from.str() + "\n" + x.to.str() + "\n" + std::to_string(x.op));
  };
  return t;
}

/// A flow type's name (FlowType): calls, jumps, fall-throughs, terminators and indirection.
bool flow_reference(std::string_view type) {
  return type.find("CALL") != std::string_view::npos || type.find("JUMP") != std::string_view::npos || type.find("FLOW") != std::string_view::npos ||
         type.find("TERMINATOR") != std::string_view::npos || type == "FALL_THROUGH" || type == "INDIRECTION";
}

/// The symbol references provider's Data References From and Instruction References From:
/// what the function's body refers to, its data references or its flows.
TableRows references_rows_of_function(ListingView& v, Address entry, bool data) {
  listing::ListingModel* m = &v.model();
  auto rows = std::make_shared<std::vector<listing::ListingModel::Xref>>();
  if (const program::Function* f = m->function_containing(entry)) {
    for (const auto& [first, last] : f->body) {
      for (auto it = m->references().from().lower_bound(first); it != m->references().from().end() && it->first.space == first.space && it->first.offset <= last.offset; ++it) {
        for (auto& x : m->references_from(it->first)) {
          if (x.from != it->first || flow_reference(x.type) == data) continue;
          rows->push_back(std::move(x));
        }
      }
    }
  }
  const auto row = [rows](int r) -> const listing::ListingModel::Xref& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"direction", QObject::tr("Direction"), [](int) { return QObject::tr("Outgoing"); }},
      {"location", QObject::tr("Location"), [row](int r) { return address_text(row(r).to); }, [row](int a, int b) { return row(a).to < row(b).to; }, false, true},
      {"label", QObject::tr("Label"), cached(t.count, [m, row](int r) {
         const auto a = in_memory(row(r).to);
         return a ? first_line(m->field_text(*a, "Label")) : QString();
       })},
      {"function", QObject::tr("Function"), [m, row](int r) {
         const auto a = in_memory(row(r).to);
         const program::Function* f = a ? m->function_containing(*a) : nullptr;
         return f == nullptr || f->symbol == nullptr ? QString() : qs(m->symbols().shown_path(*f->symbol));
       }},
      {"code_unit", QObject::tr("Code Unit"), cached(t.count, [m, row](int r) { return qs(m->code_unit_text(row(r).from)); }), {}, false, true},
      {"type", QObject::tr("Type"), [row](int r) { return reference_words(row(r).type); }},
      {"operand", QObject::tr("Operand"), [row](int r) { return row(r).op < 0 ? QObject::tr("mnemonic") : QString::number(row(r).op); }, {}, true},
      {"primary", QObject::tr("Primary"), [row](int r) { return row(r).primary ? QStringLiteral("✓") : QString(); }},
  };
  t.address = [row](int r) { return in_memory(row(r).to); };
  t.stretch = "code_unit";
  t.identity = [row](int r) { return QString::fromStdString(row(r).from.str() + "\n" + row(r).to.str() + "\n" + std::to_string(row(r).op)); };
  return t;
}

TableRows references_rows(ListingView& v) { return references_rows_at(v, v.cursor_address()); }

TableRows memory_map_rows(ListingView& v) {
  // The rows' own copy: the program's list changes under an edit.
  const auto blocks = std::make_shared<const std::vector<program::MemoryBlock>>(v.model().program().blocks());
  const auto b = [blocks](int r) -> const program::MemoryBlock& { return (*blocks)[static_cast<std::size_t>(r)]; };
  const auto flag = [b](std::uint8_t f) {
    return [b, f](int r) { return (b(r).flags & f) != 0 ? QStringLiteral("✓") : QString(); };
  };
  TableRows t;
  t.count = static_cast<int>(blocks->size());
  t.columns = {
      {"name", QObject::tr("Name"), [b](int r) { return qs(b(r).name); }},
      {"start", QObject::tr("Start"), [b](int r) { return address_text(b(r).start); },
       [b](int x, int y) { return b(x).start < b(y).start; }, false, true},
      {"end", QObject::tr("End"), [b](int r) { return address_text(b(r).end()); },
       [b](int x, int y) { return b(x).end() < b(y).end(); }, false, true},
      {"length", QObject::tr("Length"), [b](int r) { return hex(b(r).length); },
       [b](int x, int y) { return b(x).length < b(y).length; }, true, true},
      {"permissions", QObject::tr("Permissions"), [b](int r) {
         const std::uint8_t f = b(r).flags;
         QString s;
         s += (f & program::MemoryBlock::Read) != 0 ? QLatin1Char('r') : QLatin1Char('-');
         s += (f & program::MemoryBlock::Write) != 0 ? QLatin1Char('w') : QLatin1Char('-');
         s += (f & program::MemoryBlock::Execute) != 0 ? QLatin1Char('x') : QLatin1Char('-');
         return s;
       }, {}, false, true},
      {"volatile", QObject::tr("Volatile"), flag(program::MemoryBlock::Volatile)},
      {"artificial", QObject::tr("Artificial"), flag(program::MemoryBlock::Artificial)},
      {"overlay", QObject::tr("Overlay"), [b](int r) { return b(r).start.space->overlay_id >= 0 ? QStringLiteral("✓") : QString(); }},
      // Most are ordinary, which needs no word.
      {"type", QObject::tr("Type"), [b](int r) {
         if (!b(r).mapped()) return QString();
         return b(r).subs.front().type == program::SubBlock::BitMapped ? QObject::tr("bit-mapped") : QObject::tr("byte-mapped");
       }},
      {"initialized", QObject::tr("Initialized"), [b](int r) { return b(r).initialized() ? QStringLiteral("✓") : QString(); }},
      {"byte_source", QObject::tr("Byte Source"), [b](int r) {
         QStringList parts;
         for (const program::SubBlock& s : b(r).subs) {
           switch (s.type) {
             case program::SubBlock::FileBytes: parts << QObject::tr("File bytes @ %1").arg(hex(static_cast<std::uint64_t>(s.long_data))); break;
             case program::SubBlock::ByteMapped: parts << QObject::tr("Byte mapped"); break;
             case program::SubBlock::BitMapped: parts << QObject::tr("Bit mapped"); break;
             case program::SubBlock::Buffer: parts << QObject::tr("Buffer"); break;
             default: parts << QObject::tr("Uninitialized"); break;
           }
         }
         return parts.join(QStringLiteral("; "));
       }},
      {"source", QObject::tr("Source"), [b](int r) { return b(r).source ? qs(*b(r).source) : QString(); }},
      {"comment", QObject::tr("Comment"), [b](int r) { return b(r).comment ? qs(*b(r).comment) : QString(); }},
  };
  t.address = [b](int r) { return in_memory(b(r).start); };
  t.stretch = "name";
  // The blocks' starts are theirs; their ends are where they stop, not a place to go. Their
  // lengths as bars.
  for (TableColumn& c : t.columns) {
    if (c.id == "start") c.look = CellLook::Address;
    if (c.id == "end") c.look = CellLook::Address;
    if (c.id == "name") c.code = true;
    if (c.id == "length") {
      c.look = CellLook::Bar;
      c.sort_number = [b](int r) { return static_cast<std::int64_t>(b(r).length); };
    }
  }
  return t;
}

TableRows equates_rows(ListingView& v) {
  auto rows = std::make_shared<std::vector<program::Equate>>();
  if (auto e = v.model().program().equates()) *rows = std::move(*e);
  const auto e = [rows](int r) -> const program::Equate& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"name", QObject::tr("Name"), [e](int r) { return qs(e(r).name); }},
      {"value", QObject::tr("Value"), [e](int r) {
         const std::int64_t x = e(r).value;
         return x < 0 ? QStringLiteral("-") + hex(static_cast<std::uint64_t>(-x)) : hex(static_cast<std::uint64_t>(x));
       }, [e](int a, int b) { return e(a).value < e(b).value; }, true, true},
      {"decimal", QObject::tr("Decimal"), [e](int r) { return QString::number(e(r).value); },
       [e](int a, int b) { return e(a).value < e(b).value; }, true},
      {"references", QObject::tr("Refs"), [e](int r) { return QString::number(e(r).refs.size()); },
       [e](int a, int b) { return e(a).refs.size() < e(b).refs.size(); }, true},
  };
  t.address = [e](int r) -> std::optional<Address> {
    if (e(r).refs.empty()) return std::nullopt;
    return in_memory(e(r).refs.front().address);
  };
  t.stretch = "name";
  t.columns.front().code = true;
  t.columns.back().tip = QObject::tr("References to it");
  t.identity = [e](int r) { return qs(e(r).name); };  // the stored name, which the equates.* commands take
  return t;
}

TableRows relocations_rows(ListingView& v) {
  auto rows = std::make_shared<std::vector<program::Relocation>>();
  const program::Program* p = &v.model().program();
  if (auto r = p->relocations()) *rows = std::move(*r);
  const auto rel = [rows](int r) -> const program::Relocation& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"location", QObject::tr("Location"), [rel](int r) { return address_text(rel(r).address); },
       [rel](int a, int b) { return rel(a).address < rel(b).address; }, false, true},
      {"status", QObject::tr("Status"), [rel](int r) {
         // APPLIED_OTHER: "Applied other".
         QString said = QString::fromUtf8(program::relocation_status_name(rel(r).status)).toLower().replace(QLatin1Char('_'), QLatin1Char(' '));
         if (!said.isEmpty()) said[0] = said[0].toUpper();
         return said;
       }},
      {"type", QObject::tr("Type"), [rel, p](int r) {
         // By name, where the format has one for this processor; else its number.
         const std::string_view name = program::relocation_type_name(*p, rel(r).type);
         return name.empty() ? hex(static_cast<std::uint32_t>(rel(r).type)) : QString::fromUtf8(name);
       }, [rel](int a, int b) { return rel(a).type < rel(b).type; }, false, true},
      {"values", QObject::tr("Values"), [rel](int r) {
         QStringList vs;
         if (rel(r).values) {
           for (std::int64_t x : *rel(r).values) vs << hex(static_cast<std::uint64_t>(x));
         }
         return vs.join(QStringLiteral(", "));
       }, {}, false, true},
      {"original_bytes", QObject::tr("Original Bytes"), [rel](int r) {
         QStringList bs;
         if (rel(r).bytes) {
           for (std::byte x : *rel(r).bytes) bs << QStringLiteral("%1").arg(static_cast<int>(x), 2, 16, QLatin1Char('0'));
         }
         return bs.join(QLatin1Char(' '));
       }, {}, false, true},
      {"name", QObject::tr("Name"), [rel](int r) { return rel(r).symbol ? qs(*rel(r).symbol) : QString(); }},
  };
  t.address = [rel](int r) { return in_memory(rel(r).address); };
  t.columns.back().code = true;
  t.stretch = "name";
  return t;
}

TableRows symbol_table_rows(ListingView& v) {
  listing::ListingModel* m = &v.model();
  const program::SymbolTable* st = &m->symbols();
  auto rows = std::make_shared<std::vector<const program::Symbol*>>();
  for (const program::Symbol& s : st->all()) {
    if (s.type == st->parameter_type || s.type == st->local_type) continue;
    rows->push_back(&s);
  }
  const auto s = [rows](int r) { return (*rows)[static_cast<std::size_t>(r)]; };
  const auto refs = [m](const program::Symbol* x) { return in_memory(x->address) ? m->reference_count(x->address) : 0; };
  // The references' index brought up to date here, on the window's thread: the threads a filter
  // may read the counts on then only read it. (The rows are made again when references change.)
  (void)m->reference_count(Address{});
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"name", QObject::tr("Name"), [st, s](int r) { return qs(st->shown_name(*s(r))); }},
      {"location", QObject::tr("Location"), [st, s](int r) {
         const program::Symbol* x = s(r);
         if (st->external(*x)) return QObject::tr("External");
         return address_text(x->address);
       }, [s](int a, int b) { return s(a)->address < s(b)->address; }, false, true},
      {"type", QObject::tr("Type"), [st, s](int r) { return qs(st->type_name(*s(r))); }},
      {"namespace", QObject::tr("Namespace"), [st, s](int r) { return namespace_of(*st, *s(r)); }},
      {"source", QObject::tr("Source"), [st, s](int r) { return Indicators::label(st->provenance(*s(r))); }},
      {"references", QObject::tr("Refs"), [s, refs](int r) { return QString::number(refs(s(r))); },
       [s, refs](int a, int b) { return refs(s(a)) < refs(s(b)); }, true},
      {"primary", QObject::tr("Primary"), [st, s](int r) { return st->primary(*s(r)) ? QStringLiteral("✓") : QString(); }},
  };
  t.address = [s](int r) { return in_memory(s(r)->address); };
  // What its sorts compare, read once a row; its columns only read the symbol table and the
  // references, so a filter or sort may make them on several threads.
  for (TableColumn& c : t.columns) {
    if (c.id == "location") c.sort_address = [s](int r) { return s(r)->address; };
    if (c.id == "references") c.sort_number = [s, refs](int r) { return static_cast<std::int64_t>(refs(s(r))); };
    // The texts that are UTF-8 to begin with, given so.
    if (c.id == "name") c.utf8 = [st, s](int r) { return st->shown_name(*s(r)); };
    if (c.id == "type") c.utf8 = [st, s](int r) { return st->type_name(*s(r)); };
    if (c.id == "location") {
      c.utf8 = [st, s, external = QObject::tr("External").toStdString()](int r) {
        const program::Symbol* x = s(r);
        if (st->external(*x)) return external;
        return x->address.valid() ? program::ghidra_address_string(x->address) : std::string();
      };
    }
    if (c.id == "references") c.utf8 = [s, refs](int r) { return std::to_string(refs(s(r))); };
    if (c.id == "namespace") {
      c.utf8 = [st, s](int r) {
        const program::Symbol* ns = st->find(st->parent_namespace(*s(r)));
        return ns == nullptr ? std::string("Global") : st->shown_path(*ns);
      };
    }
  }
  t.parallel = true;
  t.stretch = "name";
  for (TableColumn& c : t.columns) {
    if (c.id == "name" || c.id == "namespace") c.code = true;
    if (c.id == "location") c.look = CellLook::Address;
    if (c.id == "references") {
      c.look = CellLook::Count;
      c.tip = QObject::tr("References to it");
    }
  }
  t.kind = [m, s](int r) { return std::optional(symbol_kind(*m, *s(r))); };
  t.named = "name";
  t.identity = [st, s](int r) { return qs(st->path(*s(r))); };
  return t;
}

/// The functions table's overlay columns, after its own: each layer on that's worth one,
/// a function's value in it (coverage's per cent, a heat map's count, a script's value), sorted by
/// the value, an empty cell first.
void add_overlay_columns(ProgramOverlays* overlays, listing::ListingModel& model, TableRows& rows) {
  if (overlays == nullptr || !rows.address) return;
  const QPointer<ProgramOverlays> held(overlays);
  for (const analysis::overlays::Layer* layer : overlays->column_layers()) {
    auto value = [held, &model, id = layer->id, address = rows.address](int r) -> std::optional<double> {
      const std::optional<Address> at = address(r);
      if (held == nullptr || !at) return std::nullopt;
      const program::Function* f = model.function_at(*at);
      const analysis::overlays::Layer* l = held->stack().find(id);
      return f != nullptr && l != nullptr ? held->column_value(*l, *f) : std::nullopt;
    };
    auto text = [held, value, id = layer->id](int r) {
      const analysis::overlays::Layer* l = held != nullptr ? held->stack().find(id) : nullptr;
      return l != nullptr ? ProgramOverlays::column_text(*l, value(r)) : QString();
    };
    auto less = [value](int a, int b) { return value(a).value_or(-1) < value(b).value_or(-1); };
    TableColumn column("layer:" + layer->id, QString::fromStdString(layer->column_name.empty() ? layer->name : layer->column_name), std::move(text), std::move(less), true, false);
    column.layer = true;
    rows.columns.push_back(std::move(column));
  }
}

#ifdef GERYON_SCRIPTING
/// The extensions' columns of a table, after its own: each cell as it has been computed
/// for the row, "…" until then.
void add_extension_columns(Extensions& extensions, const std::string& table, const std::shared_ptr<ProgramDocument>& document, TableRows& rows) {
  if (document == nullptr || !rows.address) return;
  const QPointer<Extensions> held(&extensions);
  const std::weak_ptr<ProgramDocument> weak = document;
  for (const ExtensionColumn& c : extensions.columns()) {
    if (c.table != table) continue;
    // A row's cell, asked for if it hasn't been computed.
    auto cell = [held, weak, column = c.id, address = rows.address, identity = rows.identity](int r) -> const ExtensionCell* {
      const std::shared_ptr<ProgramDocument> doc = weak.lock();
      const std::optional<program::Address> at = address(r);
      if (held == nullptr || doc == nullptr || !at) return nullptr;
      return held->cell(doc, column, *at, identity ? identity(r) : QString());
    };
    auto text = [cell](int r) {
      const ExtensionCell* got = cell(r);
      return got != nullptr ? got->text : QStringLiteral("…");
    };
    // Numbers by their value, before what isn't one; the rest by their text.
    auto less = [cell](int a, int b) {
      const ExtensionCell* x = cell(a);
      const ExtensionCell* y = cell(b);
      const std::optional<double> nx = x != nullptr ? x->number : std::nullopt;
      const std::optional<double> ny = y != nullptr ? y->number : std::nullopt;
      if (nx && ny) return *nx < *ny;
      if (nx || ny) return nx.has_value();
      const QString tx = x != nullptr ? x->text : QString();
      const QString ty = y != nullptr ? y->text : QString();
      return tx.compare(ty, Qt::CaseInsensitive) < 0;
    };
    TableColumn column("ext:" + c.id.toStdString(), c.title, std::move(text), std::move(less), c.numeric, false);
    column.extension = true;
    rows.columns.push_back(std::move(column));
  }
}
#endif

}  // namespace

// --- ProgramPanels ---------------------------------------------------------------------------

ProgramPanels::ProgramPanels(settings::Store& store, MainWindow& window) : QObject(&window), store_(store), window_(window) {
  using Area = MainWindow::PanelArea;
  tree_ = new SymbolTreePanel(store_, &window_);
  tree_->set_indicators(&window_.workspace().indicators());
  tree_edited_ = new QTimer(this);
  tree_edited_->setSingleShot(true);
  tree_edited_->setInterval(250);
  connect(tree_edited_, &QTimer::timeout, this, &ProgramPanels::tree_after_edits);
  tree_dock_ = window_.add_panel(QStringLiteral("symbol_tree"), tr("Symbol Tree"), "list-tree", tree_, Area::Left);
  connect(tree_, &SymbolTreePanel::activated, this, &ProgramPanels::go_to);
  connect(tree_, &SymbolTreePanel::picked, this, &ProgramPanels::glance);
  // The tree's own commands and menu.
  symbol_commands_ = new SymbolTreeCommands(store_, window_, *tree_, [this] { return view_.data(); }, [this] { return document_.lock(); });
  connect(tree_dock_, &ads::CDockWidget::visibilityChanged, this, [this](bool visible) {
    if (visible) refresh_tree();
  });

  struct Spec {
    const char* id;
    QString title;
    std::string_view icon;
    Area area;
    QString placeholder;
    std::function<TableRows(ListingView&)> build;
    std::function<bool(ProgramDocument::Touched)> reads = [](ProgramDocument::Touched) { return false; };
  };
  const auto marks = [](ProgramDocument::Touched t) { return t.bookmarks || t.symbols || t.code; };  // their labels and code units too
  const auto functions = [](ProgramDocument::Touched t) { return t.symbols || t.functions || t.references || t.provenance; };
  const auto memory = [](ProgramDocument::Touched t) { return t.memory; };
  const auto references = [](ProgramDocument::Touched t) { return t.symbols || t.references; };
  const QString none = tr("Open a program to see its %1.");
  const std::vector<Spec> specs = {
      {"functions", tr("Functions"), "square-function", Area::Left, none.arg(tr("functions")), functions_rows, functions},
      // Strings made or cleared, retyped, and their translations.
      {"strings", tr("Strings"), "quote", Area::Bottom, none.arg(tr("strings")), strings_rows,
       [](ProgramDocument::Touched t) { return t.code || t.types || t.properties || t.references; }},
      {"data", tr("Data"), "database", Area::Bottom, none.arg(tr("defined data")), data_rows, [](ProgramDocument::Touched t) { return t.code || t.types || t.symbols; }},
      {"bookmarks", tr("Bookmarks"), "bookmark", Area::Bottom, none.arg(tr("bookmarks")), bookmarks_rows, marks},
      {"references", tr("References"), "view-references", Area::Bottom, none.arg(tr("references")), references_rows, references},
      {"memory_map", tr("Memory Map"), "view-memory-map", Area::Bottom, none.arg(tr("memory blocks")), memory_map_rows, memory},
      {"equates", tr("Equates"), "equal", Area::Bottom, none.arg(tr("equates")), equates_rows, [](ProgramDocument::Touched t) { return t.equates; }},
      {"relocations", tr("Relocations"), "replace", Area::Bottom, none.arg(tr("relocations")), relocations_rows, memory},
      // The Libraries panel (Ghidra's External Programs): its rows and commands its own object's.
      {"libraries", tr("Libraries"), "package", Area::Left, none.arg(tr("libraries")),
       [this](ListingView& v) { return libraries_ != nullptr ? libraries_->rows(v, document_.lock()) : TableRows{}; },
       [](ProgramDocument::Touched t) { return t.symbols; }},
      // The Checksums panel, its options its own object's.
      {"checksums", tr("Checksums"), "hash", Area::Bottom, none.arg(tr("checksums")),
       [this](ListingView& v) { return checksums_ != nullptr ? checksums_->rows(v, document_.lock()) : TableRows{}; },
       [](ProgramDocument::Touched t) { return t.memory; }},
      // The Patches panel: its rows are its own object's, which has their actions.
      {"patches", tr("Patches"), "bandage", Area::Bottom, none.arg(tr("patches")),
       [this](ListingView& v) { return patches_ != nullptr ? patches_->rows(v, document_.lock()) : TableRows{}; },
       [](ProgramDocument::Touched t) { return t.memory || t.code || t.provenance; }},
      {"symbol_table", tr("Symbol Table"), "table", Area::Bottom, none.arg(tr("symbols")), symbol_table_rows, references},
      // The Registers panel.
      {"registers", tr("Registers"), "binary", Area::Bottom, none.arg(tr("register values")),
       [this](ListingView& v) { return registers_ != nullptr ? registers_->rows(v, document_.lock()) : TableRows{}; },
       [](ProgramDocument::Touched t) { return t.code; }},
      // The Property Maps panel: advanced, out of the default layout.
      {"property_maps", tr("Property Maps"), "database", Area::Bottom, none.arg(tr("property maps")),
       [this](ListingView& v) { return property_maps_ != nullptr ? property_maps_->rows(v, document_.lock()) : TableRows{}; },
       [](ProgramDocument::Touched t) { return t.properties || t.provenance; }},
      // The Function Tags panel.
      {"function_tags", tr("Function Tags"), "tags", Area::Left, none.arg(tr("function tags")),
       [this](ListingView& v) { return tags_ != nullptr ? tags_->rows(v, document_.lock()) : TableRows{}; },
       [](ProgramDocument::Touched t) { return t.functions; }},
      // The Source Files panel.
      {"source_files", tr("Source Files"), "file-code", Area::Bottom, none.arg(tr("source files")),
       [this](ListingView& v) { return source_files_ != nullptr ? source_files_->rows(v, document_.lock()) : TableRows{}; },
       [](ProgramDocument::Touched t) { return t.sources || t.functions; }},
      // The Comments panel: its rows are its own object's, with their kinds and actions.
      {"comments", tr("Comments"), "message-square", Area::Bottom, none.arg(tr("comments")),
       [this](ListingView& v) { return comments_ != nullptr ? comments_->rows(v, document_.lock()) : TableRows{}; },
       [](ProgramDocument::Touched t) { return t.comments || t.symbols || t.functions || t.provenance; }},
  };
  // What each table's rows are, for its footer.
  const std::unordered_map<std::string_view, std::pair<QString, QString>> nouns = {
      {"functions", {tr("functions"), tr("function")}},
      {"strings", {tr("strings"), tr("string")}},
      {"data", {tr("defined data"), tr("defined data")}},
      {"bookmarks", {tr("bookmarks"), tr("bookmark")}},
      {"references", {tr("references"), tr("reference")}},
      {"memory_map", {tr("blocks"), tr("block")}},
      {"equates", {tr("equates"), tr("equate")}},
      {"relocations", {tr("relocations"), tr("relocation")}},
      {"libraries", {tr("libraries"), tr("library")}},
      {"checksums", {tr("checksums"), tr("checksum")}},
      {"patches", {tr("patches"), tr("patch")}},
      {"symbol_table", {tr("symbols"), tr("symbol")}},
      {"registers", {tr("registers"), tr("register")}},
      {"property_maps", {tr("property maps"), tr("property map")}},
      {"function_tags", {tr("tags"), tr("tag")}},
      {"source_files", {tr("source files"), tr("source file")}},
      {"comments", {tr("comments"), tr("comment")}},
  };
  for (const Spec& s : specs) {
    Table t;
    t.panel = new TablePanel(store_, s.id, s.placeholder, &window_);
    if (const auto it = nouns.find(s.id); it != nouns.end()) t.panel->set_noun(it->second.first, it->second.second);
    t.dock = window_.add_panel(QString::fromLatin1(s.id), s.title, s.icon, t.panel, s.area);
    t.build = s.build;
    t.reads = s.reads;
    if (std::string_view(s.id) == "references") {
      // A row of its own gone to: it stays about what it's about.
      connect(t.panel, &TablePanel::activated, this, [this](program::Address a) { keeping_references([this, a] { go_to(a); }); });
      connect(t.panel, &TablePanel::picked, this, [this](program::Address a) { keeping_references([this, a] { glance(a); }); });
    } else {
      connect(t.panel, &TablePanel::activated, this, &ProgramPanels::go_to);
      connect(t.panel, &TablePanel::picked, this, &ProgramPanels::glance);
    }
    connect(t.panel, &TablePanel::context_requested, this, [this, panel = t.panel](QPoint at) { show_table_menu(panel, at); });
    tables_.push_back(std::move(t));
  }
  for (std::size_t i = 0; i < tables_.size(); ++i) {
    connect(tables_[i].dock, &ads::CDockWidget::visibilityChanged, this, [this, i](bool visible) {
      if (visible) refresh(tables_[i]);
    });
    // A scope's chip clicked takes the program's scope away.
    connect(tables_[i].panel, &TablePanel::scope_cleared, this, [this] {
      if (const std::shared_ptr<ProgramDocument> doc = document_.lock()) doc->set_scope(std::nullopt);
    });
    if (tables_[i].panel->id() == "functions") {
      add_ai_chips(*tables_[i].panel);
      connect(&window_.workspace().ai().work(), &AiWork::facts_changed, this, [this, i] {
        for (const char* column : {"summary", "ai_state"}) tables_[i].panel->cells_changed(column);
        refilter_ai();
      });
    }
    if (tables_[i].panel->id() == "libraries") {
      libraries_ = new LibrariesPanel(store_, *tables_[i].panel, window_, this);
      connect(libraries_, &LibrariesPanel::message, this, [this](const QString& text) { window_.refuse(text); });
      libraries_->set_fresh([this, i] { refresh(tables_[i]); });
    }
    if (tables_[i].panel->id() == "checksums") {
      checksums_ = new ChecksumsPanel(store_, *tables_[i].panel, this);
      connect(checksums_, &ChecksumsPanel::wanted, this, [this, i] {
        tables_[i].built_for = nullptr;
        if (shown(tables_[i].dock)) refresh(tables_[i]);
      });
    }
    if (tables_[i].panel->id() == "registers") {
      registers_ = new RegistersPanel(store_, *tables_[i].panel, window_.edit_commands(), this);
      connect(registers_, &RegistersPanel::message, this, [this](const QString& text) {
        if (!text.isEmpty()) window_.refuse(text);
      });
      connect(registers_, &RegistersPanel::selection_wanted, this, [this](program::Address first, program::Address last) {
        if (view_ == nullptr) return;
        program::AddressSet set;
        set.add(first, last);
        view_->set_selection(set);
      });
      connect(registers_, &RegistersPanel::wanted, this, [this, i] {
        tables_[i].built_for = nullptr;
        refresh(tables_[i]);
      });
    }
    if (tables_[i].panel->id() == "property_maps") {
      property_maps_ = new PropertyMapsPanel(store_, *tables_[i].panel, this);
      connect(property_maps_, &PropertyMapsPanel::message, this, [this](const QString& text) { window_.refuse(text); });
      connect(property_maps_, &PropertyMapsPanel::values_wanted, this, [this](const QString& status, TableRows rows) {
        search_->show_rows(std::move(rows), status);
        if (search_dock_->isClosed()) search_dock_->toggleView(true);
        search_dock_->raise();
      });
    }
    if (tables_[i].panel->id() == "function_tags") {
      tags_ = new TagsPanel(store_, *tables_[i].panel, this);
      connect(tags_, &TagsPanel::message, this, [this](const QString& text) {
        if (!text.isEmpty()) window_.refuse(text);
      });
      connect(tags_, &TagsPanel::scope_wanted, this, [this](const program::AddressSet& set, const QString& label) {
        if (const std::shared_ptr<ProgramDocument> doc = document_.lock()) doc->set_scope(ProgramDocument::Scope{set, label, false, {}});
      });
    }
    if (tables_[i].panel->id() == "source_files") {
      source_files_ = new SourceFilesPanel(store_, *tables_[i].panel, this);
      connect(source_files_, &SourceFilesPanel::message, this, [this](const QString& text) { window_.say(text); });
      connect(source_files_, &SourceFilesPanel::open_wanted, this, [this](const program::SourceFile& f, int line) {
        if (const std::shared_ptr<ProgramDocument> doc = document_.lock()) window_.open_source(doc, f, line);
      });
      connect(source_files_, &SourceFilesPanel::scope_wanted, this, [this](const program::AddressSet& set, const QString& label) {
        if (const std::shared_ptr<ProgramDocument> doc = document_.lock()) doc->set_scope(ProgramDocument::Scope{set, label, false, {}});
      });
      connect(source_files_, &SourceFilesPanel::lines_wanted, this, [this](const QString& status, TableRows rows) {
        search_->show_rows(std::move(rows), status);
        if (search_dock_->isClosed()) search_dock_->toggleView(true);
        search_dock_->raise();
      });
    }
    if (tables_[i].panel->id() == "comments") {
      comments_ = new CommentsPanel(store_, *tables_[i].panel, this);
      connect(comments_, &CommentsPanel::message, this, [this](const QString& text) { window_.refuse(text); });
      connect(comments_, &CommentsPanel::kinds_changed, this, [this, i] {
        tables_[i].built_for = nullptr;
        refresh(tables_[i]);
      });
    }
    if (tables_[i].panel->id() == "patches") {
      patches_ = new PatchesPanel(store_, *tables_[i].panel, this);
      connect(patches_, &PatchesPanel::message, this, [this](const QString& text) { window_.say(text); });
      connect(patches_, &PatchesPanel::filter_changed, this, [this, i] {
        tables_[i].built_for = nullptr;
        refresh(tables_[i]);
      });
    }
    // The Strings panel's candidates: its table, with them or without.
    if (tables_[i].panel->id() == "strings") {
      string_candidates_ = new StringCandidates(store_, *tables_[i].panel, this);
      // Turned on or off, the table is made again: candidates found in the background, or not.
      connect(string_candidates_, &StringCandidates::toggled, this, [this, i] {
        tables_[i].built_for = nullptr;
        refresh(tables_[i]);
      });
    }
  }
#ifdef GERYON_SCRIPTING
  // Extensions' columns: the tables are made again with those imported, and draw their
  // cells as they come.
  Extensions& extensions = window_.workspace().extensions();
  connect(&extensions, &Extensions::changed, this, [this] {
    for (Table& t : tables_) {
      t.built_for = nullptr;
      if (shown(t.dock)) refresh(t);
    }
  });
  connect(&extensions, &Extensions::cells_ready, this, [this, &extensions](const QString& program, const QString& column) {
    const std::shared_ptr<ProgramDocument> document = window_.current_document();
    if (document == nullptr || document->path() != program) return;
    // The table the column is in; every table with one, for all of a program's cells.
    std::string table;
    for (const ExtensionColumn& c : extensions.columns()) {
      if (c.id == column) table = c.table;
    }
    for (Table& t : tables_) {
      if (t.built_for == nullptr || (!column.isEmpty() && t.panel->id() != table)) continue;
      t.panel->cells_changed(column.isEmpty() ? std::string() : "ext:" + column.toStdString());
    }
  });
#endif
  // Search: memory and instructions, the matches in a table.
  search_ = new SearchPanel(store_, &window_);
  search_dock_ = window_.add_panel(QStringLiteral("search"), tr("Search"), "text-search", search_, Area::Bottom);
  connect(search_, &SearchPanel::activated, this, &ProgramPanels::go_to);
  connect(search_, &SearchPanel::picked, this, &ProgramPanels::glance);
  // Function Call Trees: the cursor's function's callers and callees.
  call_trees_ = new CallTreesPanel(store_, &window_);
  call_trees_dock_ = window_.add_panel(QStringLiteral("call_trees"), tr("Function Call Trees"), "git-fork", call_trees_, Area::Bottom);
  connect(call_trees_, &CallTreesPanel::activated, this, &ProgramPanels::go_to);
  connect(call_trees_, &CallTreesPanel::picked, this, &ProgramPanels::glance);
  // Raw p-code at the cursor.
  pcode_ = new PcodePanel(store_, &window_);
  pcode_dock_ = window_.add_panel(QStringLiteral("pcode"), tr("P-code"), "binary", pcode_, Area::Bottom);
  connect(pcode_, &PcodePanel::activated, this, &ProgramPanels::go_to);
  // Instruction Info: beside P-code, following the cursor or pinned.
  instruction_ = new InstructionPanel(store_, &window_);
  instruction_dock_ = window_.add_panel(QStringLiteral("instruction"), tr("Instruction"), "cpu", instruction_, Area::Bottom);
  connect(instruction_, &InstructionPanel::source_wanted, this, [this](const QString& file, int line) { window_.open_text_file(file.toStdString(), line); });
  connect(instruction_, &InstructionPanel::pcode_wanted, this, [this] {
    pcode_dock_->toggleView(true);
    pcode_dock_->raise();
  });
  connect(instruction_, &InstructionPanel::message, this, [this](const QString& text) { window_.say(text); });
  connect(instruction_dock_, &ads::CDockWidget::viewToggled, this, [this](bool open) {
    if (open) instruction_->refresh();
  });
  // Data Types: the built-ins, the program in front and the workspace's archives.
  types_ = new DataTypesPanel(store_, window_.workspace().archives(), window_.workspace().session(), &window_);
  types_dock_ = window_.add_panel(QStringLiteral("data_types"), tr("Data Types"), "braces", types_, Area::Left);
  types_->add_commands(window_.commands());
  // Program Trees: a node goes, scopes or selects.
  trees_ = new ProgramTreesPanel(store_, &window_);
  trees_dock_ = window_.add_panel(QStringLiteral("program_trees"), tr("Program Trees"), "folder-tree", trees_, Area::Left);
  trees_->add_commands(window_.commands());
  connect(trees_, &ProgramTreesPanel::activated, this, &ProgramPanels::go_to);
  connect(trees_, &ProgramTreesPanel::picked, this, &ProgramPanels::glance);
  connect(trees_, &ProgramTreesPanel::message, this, [this](const QString& text) { window_.refuse(text); });
  connect(trees_, &ProgramTreesPanel::selection_wanted, this, [this](const program::AddressSet& set) {
    if (view_ != nullptr) view_->set_selection(set);
  });
  const auto scope_to = [this](const program::AddressSet& set, const QString& label, bool view) {
    if (const std::shared_ptr<ProgramDocument> doc = document_.lock()) doc->set_scope(ProgramDocument::Scope{set, label, view, trees_->tree()});
  };
  connect(trees_, &ProgramTreesPanel::scope_wanted, this, [scope_to](const program::AddressSet& set, const QString& label) { scope_to(set, label, false); });
  connect(trees_, &ProgramTreesPanel::view_wanted, this, [scope_to](const program::AddressSet& set, const QString& label) { scope_to(set, label, true); });
  connect(trees_dock_, &ads::CDockWidget::visibilityChanged, this, [this](bool visible) {
    if (visible && trees_stale_) {
      trees_stale_ = false;
      trees_->refresh();
    }
  });
  // Classes: beside Symbol Tree; Recover Classes reviews its runs there.
  classes_ = new ClassesPanel(store_, &window_);
  classes_dock_ = window_.add_panel(QStringLiteral("classes"), tr("Classes"), "boxes", classes_, Area::Left);
  classes_->add_commands(window_.commands());
  class_recovery_ = new ClassRecovery(store_, window_, *classes_, this);
  class_recovery_->add_commands(window_.commands());
  classes_->set_recover(window_.commands().action(QStringLiteral("analysis.recover_classes")));
  connect(classes_, &ClassesPanel::activated, this, &ProgramPanels::go_to);
  connect(classes_, &ClassesPanel::picked, this, &ProgramPanels::glance);
  connect(classes_, &ClassesPanel::message, this, [this](const QString& text) { window_.say(text); });
  connect(class_recovery_, &ClassRecovery::message, this, [this](const QString& text) { window_.say(text); });
  connect(class_recovery_, &ClassRecovery::review_waiting, this, [this](const QString& text) {
    // What a run changed opens in the Classes panel, and the notice leads back to it.
    const auto review = [this] {
      classes_dock_->toggleView(true);
      classes_dock_->raise();
      classes_->show_changes(true);
    };
    if (classes_->reviewing()) review();
    notify(&window_, text, Tone::Neutral, {.action = tr("Review"), .act = review});
  });
  connect(classes_dock_, &ads::CDockWidget::visibilityChanged, this, [this](bool visible) {
    if (visible && classes_stale_) {
      classes_stale_ = false;
      classes_->refresh();
    }
  });
  // The Data Type Preview: the bytes at the cursor as each of its types.
  preview_ = new ValuePreviewPanel(store_, window_.workspace().archives(), window_.workspace().session(), &window_);
  preview_dock_ = window_.add_panel(QStringLiteral("data_type_preview"), tr("Data Type Preview"), "scan-eye", preview_, Area::Bottom);
  preview_->add_commands(window_.commands());
  connect(preview_, &ValuePreviewPanel::go_to_requested, this, &ProgramPanels::go_to);
  connect(preview_, &ValuePreviewPanel::message, this, [this](const QString& text) { window_.refuse(text); });
  // A Data Types item dropped on it: a built-in by name, the program's or an archive's by path.
  preview_->set_drop_mapper([this](const QString& key) -> std::optional<edit::PreviewRow> {
    DataTypesModel& types = *types_->tree_model();
    const DataTypesModel::Item it = types.item(types.from_key(key));
    if (it.kind != DataTypesModel::NodeKind::Type) return std::nullopt;
    edit::PreviewRow row;
    if (it.source == DataTypesModel::SourceKind::BuiltIn) {
      const compat::Profile* profile = types.profile();
      if (profile == nullptr || it.id < 0 || it.id >= static_cast<std::int64_t>(profile->builtins.size())) return std::nullopt;
      row.type = std::string(profile->builtins[static_cast<std::size_t>(it.id)].name);
    } else if (it.archive != nullptr) {
      row.from = "archive:" + it.archive->name().toStdString();
      row.type = it.path;
    } else if (it.program != nullptr) {
      row.from = "program";
      row.type = it.path;
    } else {
      return std::nullopt;
    }
    return row;
  });
  // Capture Function Data Types takes the listing's selection in front.
  types_->set_selection_source([this]() -> program::AddressSet {
    ProgramTab* tab = window_.editor().current_tab();
    return tab != nullptr && tab->view() != nullptr ? tab->view()->selection() : program::AddressSet{};
  });
  connect(types_, &DataTypesPanel::message, this, [this](const QString& text) { window_.say(text); });
  connect(types_, &DataTypesPanel::setting_wanted, this, [this](const QString& key) { window_.show_setting(key); });
  // Structures and unions open in editor tabs.
  connect(types_, &DataTypesPanel::edit_type_requested, this,
          [this](ProgramDocument* program, ArchiveDocument* archive, qint64 id) { window_.open_type_editor(program, archive, id); });
  connect(types_, &DataTypesPanel::new_type_requested, this,
          [this](ProgramDocument* program, ArchiveDocument* archive, const QString& kind, const QString& category) {
            window_.new_type_editor(program, archive, kind, category);
          });
  // Compare in a tab.
  connect(types_, &DataTypesPanel::compare_requested, this,
          [this](ProgramDocument* lp, ArchiveDocument* la, qint64 lid, ProgramDocument* rp, ArchiveDocument* ra, qint64 rid) {
            window_.open_type_compare(lp, la, lid, rp, ra, rid);
          });
  // Find Duplicates in a tab.
  connect(types_, &DataTypesPanel::duplicates_requested, this,
          [this](ProgramDocument* program, ArchiveDocument* archive, const QString& category) { window_.open_duplicates(program, archive, category); });
  connect(types_, &DataTypesPanel::show_wanted, this, [this] {
    if (types_dock_->isClosed()) types_dock_->toggleView(true);
    types_dock_->raise();
  });
  // Find Uses fills the Search panel's table.
  connect(types_, &DataTypesPanel::results_ready, this, [this](const QString& status, TableRows rows) {
    search_->show_rows(std::move(rows), status);
    if (search_dock_->isClosed()) search_dock_->toggleView(true);
    search_dock_->raise();
  });
  // The Overlays panel: the layers drawn over every view of the program in front, and
  // its coverage sets.
  Overlays& overlays = window_.workspace().overlays();
  overlays_ = new OverlaysPanel(store_, overlays, &window_);
  overlays_dock_ = window_.add_panel(QStringLiteral("overlays"), tr("Overlays"), "layers", overlays_, Area::Bottom);
  connect(overlays_, &OverlaysPanel::setting_wanted, this, [this](const QString& key) { window_.show_setting(key); });
  connect(overlays_, &OverlaysPanel::step_wanted, this, [this](const QString& layer, bool forward) { (void)window_.step_range(layer.toStdString(), forward); });
  // The Search panel's hits are a layer of the program it searched.
  connect(search_, &SearchPanel::hits_changed, this, [this, all = &overlays] {
    if (ProgramOverlays* o = all->of(search_->document())) o->set_search(search_->hits());
  });
  // The Results panel: SARIF logs of the program in front, their layers in the overlays.
  sarif_ = new SarifPanel(store_, overlays, &window_);
  sarif_dock_ = window_.add_panel(QStringLiteral("sarif"), tr("Results"), "list", sarif_, Area::Bottom);
  connect(sarif_, &SarifPanel::go_to, this, [this](program::Address a) { glance(a); });
  connect(sarif_, &SarifPanel::select, this, [this](const program::AddressSet& set) {
    if (view_ != nullptr) view_->set_selection(set);
  });
  connect(sarif_, &SarifPanel::message, this, [this](const QString& text) { window_.say(text); });
  // A program's overlay columns changing makes its functions table again.
  const auto watch = [this](ProgramOverlays* o) {
    connect(o, &ProgramOverlays::columns_changed, this, [this, o] {
      if (const auto doc = document_.lock(); doc != nullptr && &o->document() == doc.get()) overlay_columns_changed();
    });
  };
  connect(&overlays, &Overlays::added, this, watch);
  // They start closed, so Project is in front: the rail and the View menu open them.
  for (ads::CDockWidget* dock : {tree_dock_, trees_dock_, classes_dock_, call_trees_dock_, instruction_dock_, search_dock_, sarif_dock_, pcode_dock_, types_dock_, preview_dock_, overlays_dock_}) {
    dock->toggleView(false);
  }
  for (Table& t : tables_) t.dock->toggleView(false);
  // Those that can show what the cursor's on.
  for (Table& t : tables_) {
    const std::string& id = t.panel->id();
    const settings::Key<bool>* key = id == "functions" ? &keys::functions_follow : id == "symbol_table" ? &keys::symbol_table_follow : id == "memory_map" ? &keys::memory_map_follow
                                     : id == "references" ? &keys::references_follow : nullptr;
    if (key != nullptr) t.panel->bar()->addWidget(follow_toggle(store_, *key, t.panel));
  }
  // The References panel says whose references it shows.
  for (Table& t : tables_) {
    if (t.panel->id() != "references") continue;
    references_at_ = t.panel->about();
    references_pin_ = references_at_->add_pin(tr("Pin: keep this list as the cursor moves"));
    connect(references_pin_, &QToolButton::toggled, this, [this](bool on) {
      if (on) return keep_references();
      references_given_.reset();
      references_function_.reset();
      refresh_references();
    });
  }
  CommandRegistry& commands = window_.commands();
  commands.add(QStringLiteral("nav.show_references"), tr("Show References"), tr("Navigation"), [this] {
    if (const auto there = code_target_ ? code_target_() : std::nullopt) return show_references_to(*there);
    show_references();
  },
               "view-references");
  // The Search panel's modes, each a command; what's looked for from the cursor or
  // selection for the ones that start there.
  const auto open_search = [this](std::optional<SearchPanel::Mode> mode) {
    search_dock_->toggleView(true);
    search_dock_->raise();
    if (mode) search_->set_mode(*mode);
    search_->focus_query();
  };
  commands.add(QStringLiteral("search.memory"), tr("Search Memory…"), tr("Search"), [open_search] { open_search(SearchPanel::Mode::Bytes); }, "binary");
  commands.add(QStringLiteral("search.text"), tr("Search Program Text…"), tr("Search"), [open_search] { open_search(SearchPanel::Mode::Text); }, "text-search");
  commands.add(QStringLiteral("search.instructions"), tr("Search Instructions…"), tr("Search"), [open_search] { open_search(SearchPanel::Mode::Instructions); });
  commands.add(QStringLiteral("search.scalars"), tr("Search Scalars…"), tr("Search"), [open_search] { open_search(SearchPanel::Mode::Scalars); });
  commands.add(QStringLiteral("search.address_tables"), tr("Search Address Tables…"), tr("Search"), [open_search] { open_search(SearchPanel::Mode::Tables); });
  commands.add(QStringLiteral("search.decompiled"), tr("Search Decompiled C…"), tr("Search"), [open_search] { open_search(SearchPanel::Mode::Decompiled); });
  commands.add(QStringLiteral("search.similar_code"), tr("Find Similar Code"), tr("Search"), [this, open_search] {
    open_search(std::nullopt);
    search_->similar_to_selection();
  });
  commands.add(QStringLiteral("search.scalar_at_cursor"), tr("Find This Value"), tr("Search"), [this, open_search] {
    // A constant in the C, by its text; else the listing's scalar.
    QString constant;
    if (const auto* decompiler = qobject_cast<DecompilerTab*>(window_.editor().current_page())) {
      const decomp::CToken* token = decompiler->view()->cursor_token();
      if (token != nullptr && token->kind == decomp::CToken::Kind::Variable && token->color == decomp::syntax::kConstant) constant = QString::fromStdString(token->text);
    }
    open_search(std::nullopt);
    if (!constant.isEmpty()) return search_->find_scalar(constant);
    search_->scalar_at_cursor();
  });
  commands.add(QStringLiteral("search.references_to"), tr("Find Possible References"), tr("Search"), [this, open_search] {
    open_search(std::nullopt);
    search_->references_to_cursor();
    search_->search();
  });
  commands.add(QStringLiteral("search.next_result"), tr("Next Search Result"), tr("Search"), [this] {
    if (!search_->step(true)) window_.refuse(tr("There are no search results"));
  });
  commands.add(QStringLiteral("search.previous_result"), tr("Previous Search Result"), tr("Search"), [this] {
    if (!search_->step(false)) window_.refuse(tr("There are no search results"));
  });
  // SARIF results: a log placed in the program in front, in the Results panel.
  commands.add(QStringLiteral("sarif.open_log"), tr("Open SARIF Log…"), tr("Project"), [this] {
    sarif_dock_->toggleView(true);
    sarif_dock_->raise();
    sarif_->open_asked();
  }, "list");
  sarif_->set_open_log(commands.action(QStringLiteral("sarif.open_log")));  // what a program with no log offers
  // Coverage: a file imported into the program in front, in the Overlays panel.
  commands.add(QStringLiteral("overlays.import_coverage"), tr("Import Coverage…"), tr("Project"), [this] {
    overlays_dock_->toggleView(true);
    overlays_dock_->raise();
    overlays_->import_coverage();
  }, "percent");
  overlays_->set_import(commands.action(QStringLiteral("overlays.import_coverage")));  // what a program with no layers offers
  // Instruction Info and Processor Manual, from the listing too.
  commands.add(QStringLiteral("instruction.info"), tr("Instruction Info"), tr("View"), [this] {
    instruction_dock_->toggleView(true);
    instruction_dock_->raise();
    instruction_->refresh();
  }, "cpu");
  commands.add(QStringLiteral("instruction.manual"), tr("Processor Manual"), tr("View"), [this] {
    instruction_->set_pinned(false);
    instruction_->refresh();
    window_.say(instruction_->open_manual());
  }, "book-open");
  // Ghidra's Select > Program Highlight: the highlight is an overlay of its own.
  const QString select = tr("Select");
  commands.add(QStringLiteral("select.highlight_set"), tr("Highlight Selection"), select, [this] { highlight(QStringLiteral("set")); });
  commands.add(QStringLiteral("select.highlight_add"), tr("Add Selection to Highlight"), select, [this] { highlight(QStringLiteral("add")); });
  commands.add(QStringLiteral("select.highlight_subtract"), tr("Subtract Selection from Highlight"), select, [this] { highlight(QStringLiteral("subtract")); });
  commands.add(QStringLiteral("select.highlight_clear"), tr("Clear Highlight"), select, [this] { highlight(QStringLiteral("clear")); });
  commands.add(QStringLiteral("select.from_highlight"), tr("Select Highlight"), select, [this] { highlight(QStringLiteral("select")); });
  const auto highlighted = [this] {
    const ProgramOverlays* o = window_.workspace().overlays().of(document_.lock());
    return o != nullptr && !o->highlight().empty();
  };
  commands.set_needs({"select.highlight_clear", "select.highlight_subtract", "select.from_highlight"}, tr("nothing is highlighted"), highlighted);
  // The References panel's own: delete its rows, every reference to its address, go back
  // to that address, highlight the rows' ends, and a function's data references or flows.
  const QString refs_category = tr("References");
  commands.set_needs({"references.home", "references.delete_all_to", "references.highlight"}, tr("show an address's references"),
                     [this] { return references_address().has_value() || references_function_.has_value(); });
  commands.set_needs({"references.highlight"}, tr("the References panel is empty"), [this] {
    const TablePanel* refs = table("references");
    return refs != nullptr && refs->shown_rows() > 0;
  });
  // `said`: what the toast says it did, with Undo on it.
  const auto apply_items = [this](const char* label, std::vector<changeset::Item> items, const QString& said) {
    const std::shared_ptr<ProgramDocument> doc = document_.lock();
    if (doc == nullptr || items.empty()) return;
    changeset::ChangeSet cs;
    cs.label = label;
    cs.items = std::move(items);
    if (auto done = doc->apply_changeset(cs); !done) {
      const QString why = QString::fromStdString(done.error().message);
      notify_failure(&window_, tr("Couldn't change %1").arg(doc->name()), plain_cause(why), why);
      return;
    }
    Note back;
    back.undo = undo_last(&window_, doc.get());
    notify(&window_, said, Tone::Success, std::move(back));
  };
  const auto remove_item = [](program::Address from, program::Address to, int op) {
    changeset::Item i;
    i.op = "ref_remove";
    i.fields = {{"from", changeset::Value::text(from.str())}, {"to", changeset::Value::text(to.str())}, {"op_index", changeset::Value::integer(op)}};
    return i;
  };
  commands.add(QStringLiteral("references.delete"), tr("Delete References"), refs_category, [this, apply_items, remove_item] {
    std::vector<changeset::Item> items;
    for (const auto& [from, to, op] : selected_references()) {
      if (from.valid()) items.push_back(remove_item(from, to, op));
    }
    const auto n = static_cast<int>(items.size());
    apply_items("Delete References", std::move(items), tr("Deleted %n reference(s)", nullptr, static_cast<int>(n)));
  }, "trash");
  commands.add(QStringLiteral("references.delete_all_to"), tr("Delete All References to Here"), refs_category, [this, apply_items, remove_item] {
    const std::optional<program::Address> at = references_address();
    if (view_ == nullptr || !at) return;
    std::vector<changeset::Item> items;
    for (const auto& x : view_->model().references_to(*at)) {
      if (x.from.valid()) items.push_back(remove_item(x.from, x.to, x.op));
    }
    const auto n = static_cast<int>(items.size());
    if (n == 0) return window_.refuse(tr("Nothing refers to it"));
    apply_items("Delete All References", std::move(items), tr("Deleted %n reference(s)", nullptr, static_cast<int>(n)));
  });
  commands.add(QStringLiteral("references.home"), tr("Go to the References Panel's Address"), refs_category, [this] {
    if (view_ == nullptr) return;
    const std::optional<program::Address> home = references_function_ ? std::optional(references_function_->first) : references_address();
    if (!home) return;
    if (view_->cursor_address() == *home) window_.say(tr("The cursor is there already"));
    view_->go_to(*home);
  }, "house");
  commands.add(QStringLiteral("references.highlight"), tr("Highlight the References' Other Ends"), refs_category, [this] {
    ProgramOverlays* o = window_.workspace().overlays().of(document_.lock());
    TablePanel* refs = table("references");
    if (o == nullptr || refs == nullptr || view_ == nullptr) return;
    program::AddressSet ends;
    for (int r = 0; r < refs->shown_rows(); ++r) {
      const QStringList parts = refs->identity_of(r).split(QLatin1Char('\n'));
      if (parts.size() != 3) continue;
      const bool outgoing = refs->view()->model()->index(r, 0).data().toString() == tr("Outgoing");
      const auto end = view_->model().program().addresses().parse((outgoing ? parts[1] : parts[0]).toStdString());
      if (!end || !end->valid()) continue;
      const auto unit = view_->model().defined_unit(*end);
      ends.add(unit ? unit->first : *end, unit ? unit->last : *end);
    }
    window_.say(tr("%n place(s) highlighted", nullptr, static_cast<int>(ends.ranges().size())));
    o->set_highlight(ends);
  }, "crosshair");
  // The Equates panel's: delete and rename the selected equates; an enum's equate's enum
  // shown in Data Types, or opened in its editor.
  const QString equates_category = tr("Equates");
  const auto chosen_equates = [this] {
    std::vector<std::string> names;
    if (TablePanel* t = table("equates")) {
      for (const int r : t->selected_rows()) names.push_back(t->identity_of(r).toStdString());
    }
    return names;
  };
  const auto equate_item = [](std::string op, changeset::Value::Object fields) {
    changeset::Item i;
    i.op = std::move(op);
    i.fields = std::move(fields);
    return i;
  };
  commands.add(QStringLiteral("equates.delete"), tr("Delete Equates"), equates_category, [chosen_equates, apply_items, equate_item] {
    std::vector<changeset::Item> items;
    for (const std::string& name : chosen_equates()) items.push_back(equate_item("equate_remove", {{"name", changeset::Value::text(name)}}));
    const auto n = static_cast<int>(items.size());
    apply_items("Delete Equates", std::move(items), tr("Deleted %n equate(s)", nullptr, static_cast<int>(n)));
  }, "trash");
  commands.add(QStringLiteral("equates.rename"), tr("Rename Equate…"), equates_category, [this, chosen_equates, apply_items, equate_item] {
    const auto names = chosen_equates();
    if (names.size() != 1) return window_.refuse(tr("Choose one equate"));
    // An enum's equate is named by its enum's member: renamed there.
    if (names.front().starts_with("dtID:")) return window_.say(tr("An enum's equate takes its name from the enum: rename the member"));
    const std::shared_ptr<ProgramDocument> doc = document_.lock();
    if (doc == nullptr) return;
    // The other equates' names, refused as typed.
    std::set<std::string> taken;
    if (auto all = doc->program().equates()) {
      for (const program::Equate& e : *all) {
        if (e.name != names.front()) taken.insert(e.name);
      }
    }
    Prompt p;
    p.title = tr("Rename the equate %1?").arg(QString::fromStdString(names.front()));
    p.value = QString::fromStdString(names.front());
    p.accept = tr("Rename");
    p.hint = tr("Every operand that shows it takes the new name.");
    p.check = [taken = std::move(taken)](const QString& v) {
      const QString name = v.trimmed();
      return taken.contains(name.toStdString()) ? tr("An equate named %1 already exists").arg(name) : QString();
    };
    const std::optional<QString> got = prompt(&window_, p);
    if (!got) return;
    const QString wanted = got->trimmed();
    if (wanted.isEmpty() || wanted.toStdString() == names.front()) return;
    apply_items("Rename Equate", {equate_item("equate_rename", {{"name", changeset::Value::text(names.front())}, {"new_name", changeset::Value::text(wanted.toStdString())}})}, tr("Renamed to %1").arg(wanted));
  }, "pencil");
  for (const bool edit : {false, true}) {
    commands.add(edit ? QStringLiteral("equates.edit_enum") : QStringLiteral("equates.show_enum"), edit ? tr("Edit the Equate's Enum") : tr("Show the Equate's Enum in Data Types"),
                 equates_category, [this, chosen_equates, edit] {
                   const auto names = chosen_equates();
                   const std::shared_ptr<ProgramDocument> doc = document_.lock();
                   if (names.size() != 1 || doc == nullptr || view_ == nullptr) return;
                   // "dtID:<universal id>:<value>": the program's enum of that id.
                   const std::string& name = names.front();
                   std::int64_t uid = 0;
                   if (!name.starts_with("dtID:")) return window_.refuse(tr("%1 isn't an enum's equate").arg(QString::fromStdString(name)));
                   const std::size_t colon = name.find(':', 5);
                   std::from_chars(name.data() + 5, name.data() + (colon == std::string::npos ? name.size() : colon), uid);
                   const program::DataTypeManager& types = view_->model().types();
                   for (const program::DataTypeRecord& t : types.all()) {
                     if (t.kind != program::TypeKind::Enum || t.universal_id != uid) continue;
                     if (edit) {
                       window_.open_type_editor(doc.get(), nullptr, t.id);
                     } else if (DataTypesPanel* panel = types_) {
                       panel->reveal(doc.get(), nullptr, types.path(t.id));
                     }
                     return;
                   }
                   window_.refuse(tr("The equate's enum isn't in the program"));
                 }, edit ? "square-pen" : "search");
  }
  // What's about the rows chosen can be used while there are some.
  for (const auto& [id, acts] : std::initializer_list<std::pair<const char*, QStringList>>{
           {"references", {QStringLiteral("references.delete")}},
           {"equates", {QStringLiteral("equates.rename"), QStringLiteral("equates.delete"), QStringLiteral("equates.show_enum"), QStringLiteral("equates.edit_enum")}}}) {
    TablePanel* panel = table(id);
    if (panel == nullptr) continue;
    const auto follow = [this, panel, acts = acts] {
      for (const QString& act : acts) {
        if (QAction* a = window_.commands().action(act)) a->setEnabled(!panel->selected_rows().empty());
      }
    };
    connect(panel, &TablePanel::chosen_changed, this, follow);
    follow();
  }
  // Buttons on the References panel for its own commands.
  for (Table& t : tables_) {
    if (t.panel->id() != "references") continue;
    for (const char* id : {"references.home", "references.highlight", "references.delete"}) {
      if (QAction* a = commands.action(QString::fromLatin1(id))) t.panel->bar()->addWidget(bar_button(a, t.panel));
    }
  }
  for (Table& t : tables_) {
    if (t.panel->id() != "equates") continue;
    for (const char* id : {"equates.rename", "equates.delete", "equates.show_enum", "equates.edit_enum"}) {
      if (QAction* a = commands.action(QString::fromLatin1(id))) t.panel->bar()->addWidget(bar_button(a, t.panel));
    }
  }
  for (const bool data : {true, false}) {
    commands.add(data ? QStringLiteral("references.data_from_function") : QStringLiteral("references.flows_from_function"),
                 data ? tr("Data References from This Function") : tr("Instruction References from This Function"), refs_category, [this, data] {
                   if (view_ == nullptr) return;
                   const program::Function* f = view_->model().function_containing(view_->cursor_address());
                   if (f == nullptr) return window_.refuse(tr("The cursor isn't in a function"));
                   show_references_from_function(f->entry, data);
                 });
  }
  // A panel table's context menu: on its selected rows.
  const QString panels = tr("Panels");
  // The table a command is about: the one with the keyboard, else the one a menu was last opened on.
  const auto table_of = [this](QWidget* keys) -> TablePanel* {
    for (QWidget* w = keys; w != nullptr; w = w->parentWidget()) {
      if (auto* panel = qobject_cast<TablePanel*>(w)) return panel;
    }
    return menu_table_;
  };
  const auto acting = [this, table_of] { return table_of(window_.commands().keys()); };
  for (const char* id : {"panel.go_to", "panel.show_references", "panel.copy_address", "panel.select", "panel.select_all", "panel.copy", "panel.copy_column", "panel.export"}) {
    commands.set_need(QString::fromLatin1(id), tr("click in a table first"), [table_of](QWidget* keys) { return table_of(keys) != nullptr; });
  }
  for (const char* id : {"panel.go_to", "panel.show_references", "panel.copy_address", "panel.select"}) {
    commands.set_need(QString::fromLatin1(id), tr("choose a row with an address"), [table_of](QWidget* keys) { return !table_of(keys)->selected_addresses().empty(); });
  }
  commands.set_need(QStringLiteral("panel.copy"), tr("choose a row first"), [table_of](QWidget* keys) { return !table_of(keys)->selected_rows().empty(); });
  commands.add(QStringLiteral("panel.go_to"), tr("Go To"), panels, [this, acting] { go_to(acting()->selected_addresses().front()); });
  // Compare Functions from the Functions or Symbol Table panel: the two selected rows'
  // functions, a side each.
  // The AI's batch on the rows chosen in Functions.
  commands.add(QStringLiteral("panel.ai_batch"), tr("Run AI on Selection…"), tr("AI"), [this, acting] {
    TablePanel* rows = acting() != nullptr ? acting() : table("functions");
    if (rows == nullptr || view_ == nullptr) return;
    std::vector<std::string> entries;
    for (const program::Address& a : rows->selected_addresses()) {
      const program::Function* f = view_->model().function_containing(a);
      if (f != nullptr && std::ranges::find(entries, f->entry.str()) == entries.end()) entries.push_back(f->entry.str());
    }
    if (entries.empty()) return window_.refuse(tr("Select the functions first"));
    window_.open_ai_batch({}, std::move(entries));
  }, "sparkles")->setToolTip(tr("An AI action on the functions chosen in the table, as a batch"));
  if (TablePanel* functions = table("functions")) {
    // The panel's own button: its rows, whichever table a menu was last opened on.
    auto* chosen = new QAction(icon("sparkles", "ui.ai"), tr("Run AI action…"), functions);
    QAction* command = commands.action(QStringLiteral("panel.ai_batch"));
    chosen->setToolTip(command->toolTip());
    const auto follow = [chosen, command] { chosen->setVisible(command->isVisible()); };
    connect(command, &QAction::changed, chosen, follow);
    follow();
    connect(chosen, &QAction::triggered, this, [this, functions, command] {
      menu_table_ = functions;
      command->trigger();
    });
    functions->set_selection_action(chosen, tr("Run AI action…"));
  }
  commands.add(QStringLiteral("panel.compare"), tr("Compare the Two Selected Functions"), panels, [this, acting] {
    const std::shared_ptr<ProgramDocument> doc = document_.lock();
    // The table the menu was for, else the Functions panel.
    TablePanel* rows = acting() != nullptr ? acting() : table("functions");
    if (rows == nullptr || doc == nullptr || view_ == nullptr) return;
    std::vector<program::Address> entries;
    for (const program::Address& a : rows->selected_addresses()) {
      const program::Function* f = view_->model().function_containing(a);
      if (f != nullptr && std::ranges::find(entries, f->entry) == entries.end()) entries.push_back(f->entry);
    }
    if (entries.size() != 2) return window_.refuse(tr("Select two functions to compare"));
    window_.open_compare(doc, entries[0], doc, entries[1]);
  }, "git-compare");
  // What's at the row the menu was opened on: its references, its address; and every row.
  commands.add(QStringLiteral("panel.show_references"), tr("Show References to the Row"), panels, [this, acting] { show_references_to(acting()->selected_addresses().front()); },
               "view-references");
  commands.add(QStringLiteral("panel.copy_address"), tr("Copy the Row's Address"), panels, [this, acting] {
    const QString text = QString::fromStdString(program::ghidra_address_string(acting()->selected_addresses().front()));
    QGuiApplication::clipboard()->setText(text);
    notify(&window_, tr("Copied %1").arg(text), Tone::Success);
  }, "map-pin");
  commands.add(QStringLiteral("panel.select_all"), tr("Select All Rows"), panels, [acting] { acting()->view()->selectAll(); });
  commands.add(QStringLiteral("panel.copy"), tr("Copy Rows"), panels, [acting] { QGuiApplication::clipboard()->setText(acting()->selected_text()); });
  // Copy Column and Export Table…: the column the menu was asked for over, the panel's shown
  // columns and rows.
  commands.add(QStringLiteral("panel.copy_column"), tr("Copy Column"), panels, [acting] {
    const TablePanel& t = *acting();
    QGuiApplication::clipboard()->setText(column_text(*t.view(), t.menu_column()));
  });
  commands.add(QStringLiteral("panel.export"), tr("Export Table…"), panels, [this, acting] {
    const TablePanel& t = *acting();
    (void)export_table(*t.view(), store_, QString::fromStdString(t.id()), &window_);
  });
  // The same for whichever table has the keyboard: a panel's, Script Output's, any other.
  commands.add(QStringLiteral("table.copy_column"), tr("Copy Current Column"), panels, [this] {
    QAbstractItemView* table = focused_table();
    if (table == nullptr) return window_.refuse(tr("Click in a table first"));
    QGuiApplication::clipboard()->setText(column_text(*table, table->currentIndex().column()));
  });
  commands.add(QStringLiteral("table.export"), tr("Export Focused Table…"), panels, [this] {
    QAbstractItemView* table = focused_table();
    if (table == nullptr) return window_.refuse(tr("Click in a table first"));
    (void)export_table(*table, store_, QString(), &window_);
  });
  commands.add(QStringLiteral("panel.select"), tr("Select in Listing"), panels, [this, acting] {
    if (view_ == nullptr) return;
    program::AddressSet set;
    for (const program::Address& a : acting()->selected_addresses()) set.add(a, view_->model().unit_end(a));
    view_->set_selection(std::move(set));
  });
  word_tables();
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& k : changed) {
      if (k == keys::references_follow.name) QMetaObject::invokeMethod(this, [this] { set_view(view_); }, Qt::QueuedConnection);
      if (k == keys::symbol_tree_group.name) {
        QMetaObject::invokeMethod(this, [this] {
          tree_built_for_ = nullptr;
          refresh_tree();
        }, Qt::QueuedConnection);
      }
    }
  });
}

ProgramPanels::~ProgramPanels() = default;

TablePanel* ProgramPanels::table(const std::string& id) const {
  for (const Table& t : tables_) {
    if (t.panel->id() == id) return t.panel;
  }
  return nullptr;
}

bool ProgramPanels::shown(const ads::CDockWidget* dock) const {
  return dock != nullptr && !dock->isClosed() && dock->widget() != nullptr && dock->widget()->isVisible();
}

QJsonObject ProgramPanels::arrangements() const {
  QJsonObject out;
  for (const Table& t : tables_) {
    if (const QJsonObject one = t.panel->arrangement(); !one.isEmpty()) out.insert(QString::fromStdString(t.panel->id()), one);
  }
  return out;
}

void ProgramPanels::arrange(const QJsonObject& from) {
  for (Table& t : tables_) {
    if (const QJsonObject one = from.value(QString::fromStdString(t.panel->id())).toObject(); !one.isEmpty()) t.panel->arrange(one);
  }
}

void ProgramPanels::keep_references() {
  if (!references_given_ && !references_function_ && view_ != nullptr) references_given_ = view_->cursor_address();
}

void ProgramPanels::keeping_references(const std::function<void()>& go) {
  keep_references();
  references_held_ = true;
  go();
  references_held_ = false;
}

void ProgramPanels::refilter_ai() {
  // The AI's filter chip that's on: the functions it's true of now.
  for (const auto& [chip, again] : ai_filters_) {
    if (chip != nullptr && chip->isChecked()) again();
  }
}

void ProgramPanels::program_edited(ProgramDocument::Touched touched) {
  // Another program's edit (an analysis, a batch, a script at work on it) is nothing to these.
  if (const auto* from = qobject_cast<const ProgramDocument*>(sender()); from != nullptr && from != document_.lock().get()) return;
  for (Table& t : tables_) {
    if (!t.reads(touched)) continue;
    t.built_for = nullptr;
    if (!shown(t.dock)) {
      t.panel->rows_outdated();
      continue;
    }
    refresh(t, true);
  }
  if (touched.symbols || touched.functions || touched.provenance) refilter_ai();
  if (touched.symbols || touched.functions) tree_edited_->start();
  if (touched.trees || touched.memory) {
    if (shown(trees_dock_)) {
      trees_->refresh();
    } else {
      trees_stale_ = true;
    }
  }
  if (touched.functions || touched.references || touched.symbols || touched.code) call_trees_->refresh();
  if (touched.symbols || touched.types || touched.properties) {
    if (shown(classes_dock_)) {
      classes_->refresh();
    } else {
      classes_stale_ = true;
    }
  }
  if (touched.types) {
    types_->program_types_changed();
    preview_->program_types_changed();
  }
}

void ProgramPanels::set_view(ListingView* view) {
  QObject::disconnect(cursor_connection_);
  view_ = view;
  std::shared_ptr<ProgramDocument> document;
  for (ProgramTab* tab : window_.editor().tabs()) {
    if (tab->view() == view) document = tab->document();
  }
  // Searches are kept per project.
  const project::Project* project = window_.session().project();
  search_->set_sidecar(project != nullptr ? project->locator().sidecar().string() : std::string());
  search_->set_view(view, document);
  types_->set_program(document);
  preview_->set_view(view, document);
  call_trees_->set_view(view, document);
  document_ = document;
  references_given_.reset();
  references_function_.reset();
  trees_->set_document(document, view);
  classes_->set_document(document, view);
  class_recovery_->set_document(document);
  QObject::disconnect(scope_connection_);
  if (document != nullptr) scope_connection_ = connect(document.get(), &ProgramDocument::scope_changed, this, &ProgramPanels::apply_scope);
  overlays_->set_document(document);
  sarif_->set_document(document);
  instruction_->set_view(view, document);
  pcode_->set_view(view, std::move(document));
  // No program in front: one being opened says so.
  const QString opening = view == nullptr ? window_.opening_program() : QString();
  instruction_->set_opening(opening);
  pcode_->set_opening(opening);
  call_trees_->set_opening(opening);
  trees_->set_opening(opening);
  classes_->set_opening(opening);
  if (view != nullptr) {
    cursor_connection_ = connect(view, &ListingView::location_changed, this, [this] {
      if (store_.get(keys::references_follow) && !references_held_ && !references_pin_->isChecked()) {
        references_given_.reset();
        references_function_.reset();
        refresh_references();
      }
      pcode_->refresh();
      instruction_->refresh();
      preview_->cursor_moved();
      if (registers_ != nullptr && registers_->at_cursor()) {
        for (Table& t : tables_) {
          if (t.panel->id() != "registers" || !shown(t.dock)) continue;
          t.built_for = nullptr;
          refresh(t);
        }
      }
      call_trees_->cursor_moved();
      follow_in_tree();
    });
    // The hover over the Bytes field and undefined data.
    view->set_value_hover([panel = QPointer<ValuePreviewPanel>(preview_)](const listing::ListingModel* model, program::Address a) {
      return panel != nullptr ? panel->hover_part(model, a) : std::nullopt;
    });
    // A closing view leaves nothing behind that points into its program.
    if (watched_.insert(view).second) {
      connect(view, &QObject::destroyed, this, [this, view] {
        watched_.erase(view);
        if (view_ == nullptr || view_ == view) set_view(nullptr);
      });
    }
  }
  if (view == nullptr && references_at_ != nullptr) references_at_->set({});
  for (Table& t : tables_) {
    if (view == nullptr || (t.built_for != nullptr && t.built_for != &view->model())) {
      if (view == nullptr) {
        show_no_program(*t.panel);
      } else {
        t.panel->clear();
      }
      t.built_for = nullptr;
    }
    if (shown(t.dock)) refresh(t);
  }
  if (view == nullptr || tree_built_for_ != &view->model()) {
    tree_->clear();
    tree_built_for_ = nullptr;
  }
  if (shown(tree_dock_)) refresh_tree();
  apply_scope();
}

void ProgramPanels::apply_scope() {
  const std::shared_ptr<ProgramDocument> doc = document_.lock();
  const std::optional<ProgramDocument::Scope> scope = doc != nullptr ? doc->scope() : std::nullopt;
  for (Table& t : tables_) {
    if (scope) {
      t.panel->set_scope(scope->set, scope->label);
    } else if (t.panel->scoped()) {
      t.panel->set_scope(std::nullopt);
    }
  }
  if (scope) {
    window_.say(tr("Scope: %1 (%2 bytes)").arg(scope->label, QLocale().toString(static_cast<qulonglong>(scope->set.count()))));
  }
}

void ProgramPanels::word_tables() {
  const CommandRegistry& commands = window_.commands();
  const auto act = [&commands](const char* id) { return commands.action(QString::fromLatin1(id)); };
  find_strings_ = new QAction(tr("Find Strings"), this);
  connect(find_strings_, &QAction::triggered, this, [this] {
    if (string_candidates_ != nullptr) string_candidates_->set_enabled(true);
  });
  struct Words {
    const char* id;
    QString none;  ///< what it lists, for "Open a program to see its …"
    TablePanel::Empty rows;
  };
  const std::vector<Words> words = {
      {"functions", tr("functions"), {tr("No functions yet"), tr("Analysis finds them, or make one at the cursor."), {act("analysis.auto"), act("edit.create_function")}}},
      {"strings", tr("strings"), {tr("No strings defined"), tr("Analysis defines them, or find the strings in the bytes and make those you want."), {find_strings_, act("analysis.auto")}}},
      {"data", tr("defined data"), {tr("No defined data"), tr("Data you or analysis define, from a byte to a structure, is listed here."), {act("analysis.auto")}}},
      {"bookmarks", tr("bookmarks"), {tr("No bookmarks"), tr("Bookmark a place to come back to it, with a note on why."), {act("edit.bookmark")}}},
      {"references", tr("references"), {tr("Nothing refers here"), tr("References to the cursor's address show here as it moves."), {}}},
      {"memory_map", tr("memory blocks"), {tr("No memory blocks"), tr("The program has no memory to show."), {}}},
      {"equates", tr("equates"), {tr("No equates"), tr("Name a constant at the cursor and its uses show the name."), {act("edit.equate")}}},
      {"relocations", tr("relocations"), {tr("No relocations"), tr("The file has no relocation entries, or its loader kept none."), {}}},
      {"libraries", tr("libraries"), {tr("No libraries"), tr("The program imports from no other library."), {}}},
      {"checksums", tr("checksums"), {}},
      {"patches", tr("patches"), {tr("No patches"), tr("Bytes changed in the program are listed here, to keep or put back."), {}}},
      {"symbol_table", tr("symbols"), {tr("No symbols"), tr("The loader and analysis name places, and your labels show here too."), {act("analysis.auto")}}},
      {"registers", tr("register values"), {tr("No register values"), tr("Values a register is set to over a range show here."), {}}},
      {"property_maps", tr("property maps"), {tr("No property maps"), tr("Analyzers and scripts keep their per-address properties here."), {}}},
      {"function_tags", tr("function tags"), {tr("No function tags"), tr("Tag functions to group them, by what they do or how far you've got."), {}}},
      {"source_files", tr("source files"), {tr("No source files"), tr("Debug information names the files the program was built from."), {act("analysis.load_pdb")}}},
      {"comments", tr("comments"), {tr("No comments"), tr("Comments you or analysis add are listed here."), {act("edit.comment")}}},
  };
  for (const Words& w : words) {
    for (Table& t : tables_) {
      if (t.panel->id() != w.id) continue;
      t.panel->set_empty({tr("No program open"), tr("Open a program to see its %1.").arg(w.none), {}}, w.rows);
      if (view_ == nullptr) show_no_program(*t.panel);
    }
  }
}

void ProgramPanels::show_no_program(TablePanel& panel) {
  if (const QString name = window_.opening_program(); !name.isEmpty()) {
    panel.show_working(tr("Opening %1").arg(name), tr("Reading the program"));
  } else {
    panel.clear();
  }
}

void ProgramPanels::refresh(Table& t, bool same) {
  if (view_ == nullptr) {
    show_no_program(*t.panel);
    t.built_for = nullptr;
    return;
  }
  const bool references = t.panel->id() == "references";
  if (!references && t.built_for == &view_->model()) return;
  if (t.panel->id() == "source_files") {
    // A PDB is a Windows program's; any other says so when it has none of its own.
    const bool windows = view_->model().program().option("Program Information", "Executable Format").value_or("").find("Portable Executable") != std::string::npos;
    t.panel->set_empty({tr("No program open"), tr("Open a program to see its %1.").arg(tr("source files")), {}},
                       windows ? TablePanel::Empty{tr("No source files"), tr("Its PDB names the files the program was built from."), {window_.commands().action(QStringLiteral("analysis.load_pdb"))}}
                               : TablePanel::Empty{tr("No source files"), tr("Built without debug information, which would name the files it was built from."), {}});
  }
  if (t.panel->id() == "strings" && string_candidates_ != nullptr && string_candidates_->enabled()) {
    string_candidates_->refresh(view_, document_.lock());
    t.built_for = &view_->model();
    return;
  }
  TableRows rows = references && references_function_ ? references_rows_of_function(*view_, references_function_->first, references_function_->second)
                   : references && references_given_ ? references_rows_at(*view_, *references_given_)
                                                     : t.build(*view_);
  // No columns: the panel has said why it has no rows (the Checksums panel's "Select bytes").
  if (rows.columns.empty() && rows.count == 0 && (t.panel->id() == "checksums")) {
    t.built_for = &view_->model();
    return;
  }
  if (t.panel->id() == "functions") add_overlay_columns(window_.workspace().overlays().of(document_.lock()), view_->model(), rows);
#ifdef GERYON_SCRIPTING
  add_extension_columns(window_.workspace().extensions(), t.panel->id(), window_.current_document(), rows);
#endif
  if (references) {
    const auto about = std::pair{references_function_ ? references_function_->first : references_given_.value_or(view_->cursor_address()), references_function_.has_value()};
    same = references_shown_ == about;
    references_shown_ = about;
  }
  t.panel->set_rows(std::move(rows), same);
  if (const std::shared_ptr<ProgramDocument> doc = document_.lock(); doc != nullptr && doc->scope()) t.panel->set_scope(doc->scope()->set, doc->scope()->label);
  t.built_for = &view_->model();
  mark_cursor(t);
  if (references && references_at_ != nullptr) {
    if (references_function_) {
      references_at_->set(references_function_->second ? tr("data, from the function at") : tr("flows, from the function at"),
                          QString::fromStdString(program::ghidra_address_string(references_function_->first)));
    } else {
      references_at_->set(tr("to"), QString::fromStdString(program::ghidra_address_string(references_given_.value_or(view_->cursor_address()))));
    }
  }
}

void ProgramPanels::show_references_to(program::Address a) {
  references_given_ = a;
  references_function_.reset();
  show_references();
}

std::optional<program::Address> ProgramPanels::references_address() const {
  if (references_given_) return references_given_;
  if (view_ == nullptr) return std::nullopt;
  return view_->cursor_address();
}

void ProgramPanels::show_references_from_function(program::Address entry, bool data) {
  references_given_.reset();
  references_function_ = std::pair{entry, data};
  show_references();
}

std::vector<std::tuple<program::Address, program::Address, int>> ProgramPanels::selected_references() const {
  std::vector<std::tuple<program::Address, program::Address, int>> out;
  TablePanel* refs = table("references");
  if (refs == nullptr || view_ == nullptr) return out;
  const program::AddressFactory& spaces = view_->model().program().addresses();
  for (const int r : refs->selected_rows()) {
    const QStringList parts = refs->identity_of(r).split(QLatin1Char('\n'));
    if (parts.size() != 3) continue;
    const auto from = spaces.parse(parts[0].toStdString());
    const auto to = spaces.parse(parts[1].toStdString());
    if (from && to) out.emplace_back(*from, *to, parts[2].toInt());
  }
  return out;
}

void ProgramPanels::refresh_references() {
  for (Table& t : tables_) {
    if (t.panel->id() == "references" && shown(t.dock)) refresh(t);
  }
}

void ProgramPanels::refresh_tree() {
  if (view_ == nullptr) {
    if (const QString name = window_.opening_program(); !name.isEmpty()) {
      tree_->show_working(tr("Opening %1").arg(name), tr("Reading the program"));
    } else {
      tree_->clear();
    }
    tree_built_for_ = nullptr;
    return;
  }
  if (tree_built_for_ == &view_->model()) return;
  tree_->set_model(&view_->model(), static_cast<int>(store_.get(keys::symbol_tree_group)));
  tree_built_for_ = &view_->model();
}

// Navigate on Incoming Location Changes (panels.symbol_tree.follow_cursor): the symbol at the
// cursor's code unit selected in the tree, the keyboard left in the listing.
void ProgramPanels::mark_cursor(Table& t) {
  if (view_ == nullptr || t.built_for != &view_->model()) return;
  // The row the cursor is in: its function's in Functions, its block in the Memory Map, else the
  // row at the code unit it's in.
  const listing::ListingModel& m = view_->model();
  const program::Address at = view_->cursor_address();
  const std::string& id = t.panel->id();
  if (id == "functions") {
    const program::Function* f = m.function_containing(at);
    t.panel->set_cursor(f != nullptr ? std::optional(f->entry) : std::nullopt);
  } else if (id == "memory_map") {
    t.panel->set_cursor(at, true);
  } else {
    const auto unit = m.defined_unit(at);
    t.panel->set_cursor(unit ? unit->first : at);
  }
}

void ProgramPanels::follow_in_tree() {
  for (Table& t : tables_) mark_cursor(t);
  // The tables that follow too: the function holding the cursor, its symbol, its block.
  if (view_ != nullptr) {
    const listing::ListingModel& m = view_->model();
    const program::Address at = view_->cursor_address();
    const auto unit = m.defined_unit(at);
    const program::Address start = unit ? unit->first : at;
    for (Table& t : tables_) {
      const std::string& id = t.panel->id();
      const bool follows = (id == "functions" && store_.get(keys::functions_follow)) || (id == "symbol_table" && store_.get(keys::symbol_table_follow)) ||
                           (id == "memory_map" && store_.get(keys::memory_map_follow));
      if (!follows || !shown(t.dock) || t.panel->view()->hasFocus()) continue;
      if (t.built_for != &m) refresh(t);
      if (id == "functions") {
        if (const program::Function* f = m.function_containing(at)) t.panel->select_address(f->entry);
      } else if (id == "symbol_table") {
        t.panel->select_address(start);
      } else {
        t.panel->select_address(at, true);
      }
    }
  }
  if (view_ == nullptr || !store_.get(keys::symbol_tree_follow) || !shown(tree_dock_) || tree_->view()->hasFocus()) return;
  if (tree_built_for_ != &view_->model()) refresh_tree();
  const listing::ListingModel& m = view_->model();
  const program::Address at = view_->cursor_address();
  const auto unit = m.defined_unit(at);
  if (const program::Symbol* s = m.primary_symbol(unit ? unit->first : at)) tree_->select_symbol(s->id);
}

void ProgramPanels::show_marked(const QString& state) {
  for (Table& t : tables_) {
    if (t.panel->id() != "symbol_table") continue;
    t.dock->toggleView(true);
    t.dock->raise();
    refresh(t);
    t.panel->set_filter(state);
  }
}

void ProgramPanels::tree_after_edits() {
  const bool same = view_ != nullptr && tree_built_for_ == &view_->model();
  tree_built_for_ = nullptr;
  if (!shown(tree_dock_)) return;
  if (!same) return refresh_tree();
  tree_->keep_open([this] { refresh_tree(); });
}

void ProgramPanels::show_references() {
  for (Table& t : tables_) {
    if (t.panel->id() != "references") continue;
    t.dock->toggleView(true);
    t.dock->raise();
    refresh(t);
  }
}

void ProgramPanels::add_ai_chips(TablePanel& panel) {
  enum class Filter { Unreviewed, Default, NoSummary };
  std::vector<ChipButton*> chips;
  for (const auto& [kind, words, tip] : {std::tuple{Filter::Unreviewed, tr("Unreviewed AI"), tr("Only the functions with AI changes no one has reviewed")},
                                         std::tuple{Filter::Default, tr("Default names"), tr("Only the functions still named as the program made them up")},
                                         std::tuple{Filter::NoSummary, tr("No summary"), tr("Only the functions with no AI summary kept")}}) {
    ChipButton* chip = bar_chip(words, tip, false, &panel);
    chip->setObjectName(QStringLiteral("FunctionsAiFilter"));
    panel.chip_row()->layout()->addWidget(chip);
    hold_ai_widget(window_.workspace().ai().surfaces(), chip, "control:functions.ai_filter");
    chips.push_back(chip);
    const auto filter = [this, &panel, kind = kind] {
      if (view_ == nullptr) return;
      const listing::ListingModel& m = view_->model();
      program::AddressSet keep;
      for (const program::Function& f : m.functions().all()) {
        if (f.external || f.symbol == nullptr) continue;
        bool wanted = false;
        if (kind == Filter::Default) {
          wanted = symbol_kind(m, *f.symbol).generic;
        } else if (const std::optional<FunctionAiFacts> facts = ai_facts(m, f.entry)) {
          wanted = kind == Filter::Unreviewed ? facts->unreviewed > 0 : facts->summary.isEmpty();
        }
        if (wanted) keep.add(f.entry);
      }
      panel.set_own_scope(keep);
    };
    ai_filters_.emplace_back(chip, filter);
    connect(chip, &QAbstractButton::toggled, this, [&panel, chip, chips, filter](bool on) {
      if (!on) return panel.set_own_scope(std::nullopt);
      for (ChipButton* other : chips) {
        if (other == chip || !other->isChecked()) continue;
        const QSignalBlocker quiet(other);
        other->setChecked(false);
      }
      filter();
    });
  }
  // The scope's own chip clicked: these go too.
  connect(&panel, &TablePanel::scope_cleared, this, [chips] {
    for (ChipButton* chip : chips) {
      const QSignalBlocker quiet(chip);
      chip->setChecked(false);
    }
  });
  hold_ai_widget(window_.workspace().ai().surfaces(), panel.chip_row(), "control:functions.ai_filter_row");
}

void ProgramPanels::show_table_menu(TablePanel* panel, QPoint global) {
  menu_table_ = panel;
  // Compare only where two rows are of the Functions or Symbol Table panel.
  const bool comparing = panel != nullptr && (panel->id() == "functions" || panel->id() == "symbol_table") && panel->selected_rows().size() == 2;
  ItemMenu menu;
  bool separator = false;
  for (const std::string& id : store_.get(keys::menu_panel)) {
    if (id == "-") {
      separator = !menu.actions().isEmpty();
    } else if (QAction* a = window_.commands().action(QString::fromStdString(id))) {
      if (id == "panel.compare" && !comparing) continue;
      if ((id == "panel.show_references" || id == "panel.copy_address") && (panel == nullptr || panel->selected_addresses().empty())) continue;
      if (separator) menu.addSeparator();
      separator = false;
      // In the row's own menu they needn't say whose, and read as they do in the code's.
      static const std::map<std::string, QString> kShort = {{"panel.show_references", tr("Show References")}, {"panel.copy_address", tr("Copy Address")}};
      const auto words = kShort.find(id);
      if (words == kShort.end()) {
        menu.addAction(a);
        continue;
      }
      QAction* row = menu.addAction(a->icon(), words->second, a, &QAction::trigger);
      if (!a->shortcut().isEmpty()) row->setProperty("shown_keys", QVariant::fromValue(a->shortcut()));
    }
  }
  // The panel's own acts on its rows.
  static const std::map<std::string, QStringList> kOwn = {
      {"references", {QStringLiteral("references.delete")}},
      {"equates", {QStringLiteral("equates.rename"), QStringLiteral("equates.delete"), QStringLiteral("equates.show_enum"), QStringLiteral("equates.edit_enum")}}};
  if (const auto own = panel != nullptr ? kOwn.find(panel->id()) : kOwn.end(); own != kOwn.end()) {
    menu.addSeparator();
    for (const QString& id : own->second) {
      if (QAction* a = window_.commands().action(id)) menu.addAction(a);
    }
  }
  // The AI's batch on the functions chosen, while it's on.
  if (panel != nullptr && panel->id() == "functions" && !panel->selected_rows().empty()) {
    if (QAction* a = window_.commands().action(QStringLiteral("panel.ai_batch")); a != nullptr && a->isVisible()) {
      if (!menu.actions().isEmpty()) menu.addSeparator();
      menu.addAction(a);
    }
  }
  if (!menu.actions().isEmpty()) menu.exec(global);
}

void ProgramPanels::glance(program::Address a) {
  if (view_ != nullptr) view_->go_to(a);
}

void ProgramPanels::go_to(program::Address a) {
  if (view_ == nullptr) return;
  view_->go_to(a);
  view_->setFocus();
}

void ProgramPanels::overlay_columns_changed() {
  for (Table& t : tables_) {
    if (t.panel->id() != "functions") continue;
    t.built_for = nullptr;
    if (!shown(t.dock)) {
      t.panel->rows_outdated();
      continue;
    }
    refresh(t, true);
  }
}

void ProgramPanels::highlight(const QString& how) {
  ProgramOverlays* o = window_.workspace().overlays().of(document_.lock());
  if (view_ == nullptr || o == nullptr) return;
  program::AddressSet now = o->highlight();
  const program::AddressSet selection = view_->selection();
  if (how == QLatin1String("set")) now = selection;
  if (how == QLatin1String("add")) now.add(selection);
  if (how == QLatin1String("subtract")) now.remove(selection);
  if (how == QLatin1String("clear")) now.clear();
  if (how == QLatin1String("select")) return view_->set_selection(now);
  o->set_highlight(now);
}

}  // namespace geryon::ui
