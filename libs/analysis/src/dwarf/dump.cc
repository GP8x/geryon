#include "geryon/analysis/dwarf_dump.hh"

#include <cstdio>
#include <string>

#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/analysis/manager.hh"
#include "importer.hh"
#include "program.hh"
#include "types.hh"

namespace geryon::analysis {

namespace {

std::string escaped(const std::string& part) {
  std::string out;
  for (const char c : part) {
    if (c == '/') out += '\\';
    out += c;
  }
  return out;
}

}  // namespace

int dump_dwarf(const program::Program& program, std::string_view what, std::FILE* out) {
  using namespace dwarf;
  try {
    auto sections = program_sections(program);
    if (!sections) {
      std::fprintf(out, "error %s\n", sections.error().message.c_str());
      return 1;
    }
    if (!*sections) {
      std::fprintf(out, "error no DWARF\n");
      return 1;
    }
    DwarfProgram dwarf(program, ImportOptions{}, std::move(**sections));
    dwarf.init();
    if (what == "names") {
      for (const Aggregate* a : dwarf.dies().all_aggregates()) {
        const NamePtr n = dwarf.name_of(*a);
        std::string path;
        for (const std::string& part : n->category_path()) path += "/" + escaped(part);
        std::fprintf(out, "%llx %s %s %s\n", static_cast<unsigned long long>(a->offset()), fd::tag_name(a->tag(), a->head().abbreviation->raw_tag).c_str(), path.c_str(),
                     n->original ? n->original->c_str() : "null");
      }
      return 0;
    }
    std::fprintf(out, "error unknown dump %.*s\n", static_cast<int>(what.size()), what.data());
    return 1;
  } catch (const formats::IoError& e) {
    std::fprintf(out, "error %s\n", formats::java_text(e).c_str());
  } catch (const JavaRuntimeError& e) {
    std::fprintf(out, "error %s: %s\n", e.type.c_str(), e.what());
  } catch (const fd::ExpressionError& e) {
    std::fprintf(out, "error %s\n", e.message().c_str());
  }
  return 1;
}

int import_dwarf_types(edit::Editor& editor, const program::Program& program, std::FILE* out, std::FILE* log) {
  using namespace dwarf;
  try {
    auto sections = program_sections(program);
    if (!sections) {
      std::fprintf(out, "error %s\n", sections.error().message.c_str());
      return 1;
    }
    if (!*sections) {
      std::fprintf(out, "error no DWARF\n");
      return 1;
    }
    DwarfProgram dwarf(program, ImportOptions{}, std::move(**sections));
    edit::TypeMaker maker(editor);
    TypeManager types(dwarf, maker);
    // DWARFProgram's constructor makes its type manager, whose base types come first.
    if (auto r = editor.step("DWARF", [&] { return types.init(); }); !r) {
      std::fprintf(out, "error %s\n", r.error().to_string().c_str());
      return 1;
    }
    dwarf.init();
    auto r = types.import_all([&](const std::function<Result<void>()>& body) { return editor.step("DWARF", body, true); });
    for (const std::string& m : types.messages()) std::fprintf(log, "%s\n", m.c_str());
    if (!r) {
      std::fprintf(out, "error %s\n", r.error().to_string().c_str());
      return 1;
    }
    for (const auto& [offset, path] : types.offsets()) std::fprintf(out, "%llx %s\n", static_cast<unsigned long long>(offset), path.text().c_str());
    return 0;
  } catch (const formats::IoError& e) {
    std::fprintf(out, "error %s\n", formats::java_text(e).c_str());
  } catch (const JavaRuntimeError& e) {
    std::fprintf(out, "error %s: %s\n", e.type.c_str(), e.what());
  } catch (const fd::ExpressionError& e) {
    std::fprintf(out, "error %s\n", e.message().c_str());
  }
  return 1;
}

int import_dwarf(Manager& manager, std::FILE* out, std::FILE* log) {
  using namespace dwarf;
  try {
    auto sections = program_sections(manager.program());
    if (!sections) {
      std::fprintf(out, "error %s\n", sections.error().message.c_str());
      return 1;
    }
    if (!*sections) {
      std::fprintf(out, "error no DWARF\n");
      return 1;
    }
    // DWARF writes as debug info does: it may rename what the import named.
    const auto row = manager.use_row(edit::OverwriteWriter::DebugInfo, "DWARF");
    DwarfProgram dwarf(manager.program(), ImportOptions{}, std::move(**sections));
    edit::TypeMaker maker(manager.editor());
    TypeManager types(dwarf, maker);
    if (auto r = manager.step("DWARF", [&] { return types.init(); }); !r) {
      std::fprintf(out, "error %s\n", r.error().to_string().c_str());
      return 1;
    }
    dwarf.init();
    auto r = perform_import(dwarf, types, manager);
    for (const std::string& m : types.messages()) std::fprintf(log, "%s\n", m.c_str());
    if (!r) {
      std::fprintf(out, "error %s\n", r.error().to_string().c_str());
      return 1;
    }
    manager.restore_row(row);
    std::fprintf(out, "imported\n");
    return 0;
  } catch (const formats::IoError& e) {
    std::fprintf(out, "error %s\n", formats::java_text(e).c_str());
  } catch (const JavaRuntimeError& e) {
    std::fprintf(out, "error %s: %s\n", e.type.c_str(), e.what());
  } catch (const fd::ExpressionError& e) {
    std::fprintf(out, "error %s\n", e.message().c_str());
  }
  return 1;
}

}  // namespace geryon::analysis
