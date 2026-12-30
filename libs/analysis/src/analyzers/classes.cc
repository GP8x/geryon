// C++ Class Recovery: RecoverClassesFromRTTIScript's job as an analyzer of Geryon's
// own, off by default; the window's Recover Classes command reviews what it would do first.

#include <cstdlib>

#include "analyzers/analyzers.hh"
#include "geryon/analysis/classes.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis {

namespace {

constexpr std::string_view kName = "C++ Class Recovery";

class ClassRecoveryAnalyzer final : public Analyzer {
 public:
  ClassRecoveryAnalyzer()
      : Analyzer(std::string(kName),
                 "Recovers C++ classes from RTTI as Ghidra's RecoverClassesFromRTTIScript does: class namespaces, their vftables and "
                 "hierarchy, constructors and destructors, and the class data types in /ClassDataTypes. Off by default: Recover Classes runs it "
                 "with a review.",
                 AnalyzerType::Byte) {
    set_priority(priority::kLow);
    set_one_time();
    set_default_enabled(false);
    // The command's options, each on by default as the script's.
    add_option({std::string(kFixup), true, "Make functions where code outside any function refers to a vftable, then analyze them", {}});
    add_option({std::string(kMembers), true, "Fill the class structures with the members the decompiler shows", {}});
    add_option({std::string(kSignatures), true, "Commit the decompiler's signatures of the constructors and destructors", {}});
    add_option({std::string(kThiscalls), true, "Make the virtual functions __thiscall", {}});
    add_option({std::string(kBookmarks), true, "Bookmark the functions found, by their role", {}});
    add_option({std::string(kShortTemplates), true, "Use shortened template names in structure fields", {}});
    add_option({std::string(kVirtualInheritance), true,
                "Lay out the Itanium ABI's virtual inheritance: each vftable by the subobject it's the vptr of, a complete-object structure "
                "(beyond Ghidra's script)",
                {}});
    add_option({std::string(kLibraryBases), true,
                "Keep a class whose base is a library's (std::runtime_error from libstdc++), the base with a stand-in structure (beyond "
                "Ghidra's script)",
                {}});
  }

  static constexpr std::string_view kFixup = "Fix up the program";
  static constexpr std::string_view kMembers = "Members from the decompiler";
  static constexpr std::string_view kSignatures = "Commit signatures";
  static constexpr std::string_view kThiscalls = "Virtual functions as __thiscall";
  static constexpr std::string_view kBookmarks = "Bookmark found functions";
  static constexpr std::string_view kShortTemplates = "Short template names";
  static constexpr std::string_view kVirtualInheritance = "Lay out virtual inheritance";
  static constexpr std::string_view kLibraryBases = "Keep classes with library bases";

  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    // Windows programs, the MSVC ABI (Visual Studio's or clang's), and the Itanium ABI's ELF
    // and MinGW PE programs; the recovery says which it can read.
    const std::string format = p.option("Program Information", "Executable Format").value_or("");
    return format.find("Portable Executable") != std::string::npos || format.find("Executable and Linking Format") != std::string::npos;
  }

  Result<bool> added(Manager& manager, const program::AddressSet&) override {
    ClassRecoveryOptions options;
    options.fixup = option_bool(kFixup);
    options.data_members = option_bool(kMembers);
    options.commit_signatures = option_bool(kSignatures);
    options.thiscalls = option_bool(kThiscalls);
    options.bookmarks = option_bool(kBookmarks);
    options.short_template_names = option_bool(kShortTemplates);
    options.virtual_inheritance = option_bool(kVirtualInheritance);
    options.library_bases = option_bool(kLibraryBases);
    if (const char* trace = std::getenv("GERYON_CLASS_TRACE")) options.trace_file = trace;
    auto recovered = recover_classes(manager, options);
    if (!recovered) {
      manager.log(name(), recovered.error().message);
      return false;
    }
    for (const std::string& w : recovered->warnings) manager.log(name(), w);
    return true;
  }
};

}  // namespace

void add_class_recovery_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<ClassRecoveryAnalyzer>()); }

}  // namespace geryon::analysis
