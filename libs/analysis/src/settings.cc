#include "geryon/analysis/settings.hh"

#include <initializer_list>
#include <string_view>
#include <utility>

namespace geryon::analysis {

Result<void> register_settings(settings::Registry& registry) {
  const auto add = [&](std::string_view key, settings::StringList fallback, std::string doc, settings::StringList items = {}) -> Result<void> {
    settings::Spec s;
    s.key = std::string(key);
    s.type = settings::Type::List;
    s.enum_values = std::move(items);
    s.default_value = std::move(fallback);
    s.doc = std::move(doc);
    s.category = "Analysis";
    return registry.add(std::move(s));
  };
  constexpr const char* kStates = "Values are known by where they came from: analysis, imported, ai_unreviewed, ai_reviewed, human. What's default can always "
                                 "be replaced, and people can replace anything.";
  settings::StringList states;
  for (std::size_t i = 0; i < edit::kItemStates; ++i) states.emplace_back(edit::item_state_name(static_cast<edit::ItemState>(i)));
  if (auto r = add(keys::overwrite_analysis.name, {"analysis"}, std::string("The values analyzers may replace, by where each came from. ") + kStates, states); !r) return r;
  if (auto r = add(keys::overwrite_debug_info.name, {"analysis", "imported", "ai_unreviewed"}, std::string("The values debug information, demanglers and Golang Symbols may replace, by where each came from. ") + kStates, states); !r) return r;
  if (auto r = add(keys::overwrite_ai.name, {"analysis", "ai_unreviewed"},
                   std::string("The values the AI's changes may replace when they apply without review (review turned off, an auto-apply session, an MCP "
                               "client allowed to), by where each came from. A proposal sent to review may propose anything; one this wouldn't allow "
                               "arrives unchecked. ") +
                       kStates,
                   states);
      !r) {
    return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::overwrite_kept.name);
    s.type = settings::Type::Int;
    s.default_value = std::int64_t{16};
    s.min = 1;
    s.max = 10'000;
    s.doc = "How many values each address keeps of what analysis replaced and what was put back (Analysis → Overwritten Values), the newest.";
    s.category = "Analysis";
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  if (auto r = add(keys::overwrite_analyzers.name, {},
                  "Analyzers with a row of their own, each as \"Name: state, state\", ahead of the analyzer and debug information rows: \"Demangler GNU: analysis, imported, ai_unreviewed, ai_reviewed\".");
      !r) {
    return r;
  }

  // Where analyzers look outside the program, as Ghidra's configuration dialogs keep it.
  const auto shared = [&](std::string_view key, settings::Type type, settings::Value fallback, std::string category, std::string preference, std::string doc) {
    settings::Spec s;
    s.key = std::string(key);
    s.type = type;
    s.default_value = std::move(fallback);
    s.category = std::move(category);
    s.doc = std::move(doc);
    s.ghidra_preference = std::move(preference);
    s.scopes = settings::kSystemAndUser;
    return registry.add(std::move(s));
  };
  if (auto r = shared(keys::debug_file_search.name, settings::Type::List, settings::StringList{".", "debuginfod-dir://$DEBUGINFOD_CLIENT_CACHE"},
                      "Analysis/External Debug Files", "ExternalDebugFiles.providers",
                      std::string("Where DWARF looks for a program's external debug files, in order, as Ghidra names them: \".\" the program's import location, "
                                  "\"build-id://DIR\" and \"debuglink://DIR\" a debug directory's trees, \"debuginfod-dir://DIR\" a debuginfod cache "
                                  "($DEBUGINFOD_CLIENT_CACHE the client's own), \"disabled://\" before any to skip it. http and https servers are kept "
                                  "as Ghidra keeps them but never asked."));
      !r) {
    return r;
  }
  if (auto r = shared(keys::debug_file_storage.name, settings::Type::String, std::string("debuginfod-dir://$DEFAULT"), "Analysis/External Debug Files",
                      "ExternalDebugFiles.storage",
                      std::string("Ghidra's store for debug files fetched from a server, searched first: \"debuginfod-dir://DIR\", $DEFAULT being "
                                  "debuginfo-cache in Geryon's cache directory (Ghidra's own cache is never written). Geryon fetches nothing."));
      !r) {
    return r;
  }
  if (auto r = shared(keys::pdb_symbol_storage.name, settings::Type::String, std::string(), "Analysis/PDB", "PdbSymbolServer.Symbol_Storage_Directory",
                      std::string("The local symbol store PDBs are kept in and looked for first: a directory, or empty for the program's import "
                                  "location."));
      !r) {
    return r;
  }
  if (auto r = shared(keys::pdb_symbol_search.name, settings::Type::List, settings::StringList{}, "Analysis/PDB", "PdbSymbolServer.Symbol_Search_Path",
                      std::string("Where PDBs are looked for after the symbol store, in order, as Ghidra names them: \".\" the program's import "
                                  "location, a symbol store's directory, \"disabled://\" before any to skip it. http and https servers are kept as Ghidra "
                                  "keeps them but never asked."));
      !r) {
    return r;
  }
  if (auto r = shared(keys::fid_added.name, settings::Type::List, settings::StringList{}, "Analysis/Function ID", "FID.USER.ADDED",
                      std::string("Function ID databases (.fidb) added to the ones the Ghidra install ships; $GHIDRA_HOME and $USER_HOME start a "
                                  "path as Ghidra writes them."));
      !r) {
    return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::developer_options.name);
    s.type = settings::Type::Bool;
    s.default_value = false;
    s.category = "Analysis";
    s.doc = "A program's analyzer options include those Ghidra registers only in a development mode (PDB Universal's, under ghidra.pdb.developerMode), "
            "stored in the program as Ghidra stores them. Off, a program's analyzer options are Ghidra's normal ones.";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  for (const auto& [key, doc] : std::initializer_list<std::pair<std::string_view, const char*>>{
           {keys::classes_fixup.name, "Recover Classes makes functions where code outside any function refers to a vftable, then analyzes those alone."},
           {keys::classes_members.name, "Recover Classes fills the class structures with the members the decompiler shows."},
           {keys::classes_signatures.name, "Recover Classes commits the decompiler's signatures of constructors and destructors."},
           {keys::classes_thiscalls.name, "Recover Classes makes the virtual functions __thiscall."},
           {keys::classes_bookmarks.name, "Recover Classes bookmarks the functions it finds, by their role."},
           {keys::classes_short_templates.name, "Recover Classes shortens template names in structure fields."},
           {keys::classes_virtual_inheritance.name, "Recover Classes lays out the Itanium ABI's virtual inheritance: each vftable by the subobject it's "
                                                    "the vptr of, and a complete-object structure (beyond Ghidra's script)."},
           {keys::classes_library_bases.name, "Recover Classes keeps a class whose base is a library's (std::runtime_error from libstdc++), with a "
                                              "stand-in structure for the base (beyond Ghidra's script)."},
           {keys::classes_review.name, "Recover Classes undoes its run and shows it in the Classes view for review, to Apply or Discard; off, "
                                       "it stays applied, one step of undo."}}) {
    settings::Spec s;
    s.key = std::string(key);
    s.type = settings::Type::Bool;
    s.default_value = true;
    s.category = "Analysis";
    s.doc = doc;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::classes_vtable_sync.name);
    s.type = settings::Type::Enum;
    s.enum_values = {"ask", "always", "never"};
    s.default_value = std::string("ask");
    s.category = "Analysis";
    s.doc = "Live vtable sync: when a recovered virtual function's signature is edited (or its slot's function definition), offer to "
            "update the slot's definition and the overrides in the classes below (ask: a banner; always: done with the edit's next step; never).";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::default_off.name);
    s.type = settings::Type::List;
    s.default_value = settings::StringList{"Non-Returning Functions - Discovered", "Non-Returning Functions - Known"};
    s.category = "Analysis";
    s.doc = "Analyzers that are off unless a program's own analysis options turn them on, where Ghidra has them on. What a program "
            "stores is untouched; empty, Geryon's defaults are Ghidra's.";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::fid_populate_off.name);
    s.type = settings::Type::List;
    s.default_value = settings::StringList{"Function ID", "Library Identification", "Demangler Microsoft", "Demangler GNU", "Demangler Rust", "Demangler Swift"};
    s.category = "Analysis/Function ID";
    s.doc = "Analyzers turned off when files are analyzed to populate a Function ID database from them (FunctionIDHeadlessPrescript's): "
            "names must stay as the objects have them, and nothing already known may name a function.";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::fid_populate_on.name);
    s.type = settings::Type::List;
    s.default_value = settings::StringList{"Scalar Operand References"};
    s.category = "Analysis/Function ID";
    s.doc = "Analyzers turned on when files are analyzed to populate a Function ID database from them (FunctionIDHeadlessPrescript's).";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return shared(keys::fid_inactive.name, settings::Type::List, settings::StringList{}, "Analysis/Function ID", "FID.INACTIVE",
                std::string("Function ID databases, shipped or added, that aren't used."));
}

edit::OverwritePolicy overwrite_policy(const settings::Store& store, const settings::Context& context) {
  edit::OverwritePolicy policy;
  const auto row = [&](const settings::StringList& names) {
    edit::OverwriteRow out;
    for (const std::string& name : names) {
      if (const auto state = edit::item_state_named(name)) out.may[static_cast<std::size_t>(*state)] = true;
    }
    return out;
  };
  policy.analysis = row(store.get(keys::overwrite_analysis, context));
  policy.debug_info = row(store.get(keys::overwrite_debug_info, context));
  policy.ai = row(store.get(keys::overwrite_ai, context));
  for (const std::string& text : store.get(keys::overwrite_analyzers, context)) (void)edit::parse_analyzer_row(text, policy);
  return policy;
}

}  // namespace geryon::analysis
