// geryon-cli: the command line (doctor, config, db, project, dump, import, analyze, run, ai, mcp …).

#include <cstdio>
#include <string>

#include <CLI/CLI.hpp>

#include "config_cmd.hh"
#include "db_cmd.hh"
#include "types_cmd.hh"
#include "decomp_cmd.hh"
#include "autostruct_cmd.hh"
#include "evidence_cmd.hh"
#include "graph_cmd.hh"
#include "blocks_cmd.hh"
#include "calls_cmd.hh"
#include "search_cmd.hh"
#include "patch_cmd.hh"
#include "asm_cmd.hh"
#include "compare_cmd.hh"
#include "diff_cmd.hh"
#include "match_cmd.hh"
#include "bindiff_cmd.hh"
#include "export_cmd.hh"
#include "program_graph_cmd.hh"
#include "data_graph_cmd.hh"
#include "pcode_graph_cmd.hh"
#include "demangle_cmd.hh"
#include "dump_cmd.hh"
#include "ai_cmd.hh"
#include "analyze_cmd.hh"
#include "changeset_cmd.hh"
#include "edit_cmd.hh"
#include "fid_cmd.hh"
#include "sarif_cmd.hh"
#include "fs_cmd.hh"
#include "import_cmd.hh"
#include "ghidra_script_cmd.hh"
#include "project_cmd.hh"
#ifdef GERYON_SCRIPTING
#include "run_cmd.hh"
#endif
#include "doctor.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/app/ghidra_preferences.hh"
#include "geryon/app/settings_registry.hh"
#include "geryon/base/log.hh"
#include "geryon/base/version.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/settings/files.hh"

int main(int argc, char** argv) {
  using namespace geryon;

  CLI::App app{"geryon-cli: headless tools for Geryon"};
  app.set_version_flag("--version", std::string(geryon_version()));
  app.require_subcommand(1);

  bool doctor_json = false;
  CLI::App* doctor = app.add_subcommand("doctor", "Check the Ghidra install, natives, Java, Python and sandbox support");
  doctor->add_flag("--json", doctor_json, "Machine-readable output");

  cli::ConfigArgs cfg;
  CLI::App* config = app.add_subcommand("config", "Inspect and change settings");
  config->require_subcommand(1);
  CLI::App* c_list = config->add_subcommand("list", "Show settings that differ from their defaults");
  c_list->add_flag("--all", cfg.all, "Show every setting, including defaults");
  c_list->add_flag("--json", cfg.json, "Machine-readable output");
  CLI::App* c_get = config->add_subcommand("get", "Show a setting, where its value comes from, and its documentation");
  c_get->add_option("key", cfg.key, "Setting key")->required();
  c_get->add_flag("--json", cfg.json, "Machine-readable output");
  CLI::App* c_set = config->add_subcommand("set", "Change a setting");
  c_set->add_option("key", cfg.key, "Setting key")->required();
  c_set->add_option("value", cfg.value, "New value (lists: a,b,c or [\"a\",\"b\"])")->required();
  c_set->add_option("--scope", cfg.scope, "user (default) or system")->capture_default_str();
  CLI::App* c_reset = config->add_subcommand("reset", "Remove a setting from a scope, so lower layers apply again");
  c_reset->add_option("key", cfg.key, "Setting key")->required();
  c_reset->add_option("--scope", cfg.scope, "user (default) or system")->capture_default_str();
  config->add_subcommand("reference", "Print the Markdown settings reference (docs/reference/settings.md)");
  config->add_subcommand("paths", "Show where settings are read from");

  cli::DbArgs dba;
  CLI::App* dbc = app.add_subcommand("db", "Read Ghidra databases (.gbf, ~NNNNNNNN.db item directories, .gdt/.gzf, .fidbf)");
  dbc->require_subcommand(1);
  dbc->add_option("--profile", dba.profile, "Ghidra version whose table layouts apply (default: the active install's)");
  CLI::App* d_dump = dbc->add_subcommand("dump", "Write tables, schemas, records and chained buffers as JSON lines");
  d_dump->add_option("path", dba.paths, "Database file or item directory, or a project (.gpr) and a file's path in it")->required()->expected(1, 2);
  d_dump->add_option("-o,--output", dba.output, "Write to a file instead of stdout");
  d_dump->add_option("--table", dba.tables, "Only this table (repeatable; its indexes are included)");
  d_dump->add_flag("--schema-only", dba.schema_only, "Tables and schemas, no records");
  d_dump->add_flag("--full-binary", dba.full_binary, "Hex every binary value instead of hashing long ones");
  d_dump->add_option("--version", dba.version, "A versioned item's older version: its version files over its current one (a .gpr's path is then its versioned file's)");
  CLI::App* d_info = dbc->add_subcommand("info", "Summarize a database, read everything and check table layouts");
  d_info->add_option("path", dba.paths, "Database file or item directory")->required()->expected(1);
  d_info->add_flag("--stats", dba.stats, "Also count node types, sparse and indirect records, chained buffers");
  CLI::App* d_check = dbc->add_subcommand("check", "Read databases fully and check table layouts; exit 1 on any error");
  d_check->add_option("paths", dba.paths, "Database files or item directories")->required();
  d_check->add_flag("--notes", dba.notes, "Also list tables created on demand");
  CLI::App* d_types = dbc->add_subcommand("types", "List a data type archive's types (.gdt), as JSON lines of path and kind");
  d_types->add_option("path", dba.paths, "The archive")->required()->expected(1);
  CLI::App* d_replay = dbc->add_subcommand("replay", "Apply an operation log and write the result (for the write oracle)");
  d_replay->add_option("log", dba.log, "The operation log")->required();
  d_replay->add_option("-o,--output", dba.output, "Buffer file to write")->required();
  d_replay->add_option("--input", dba.input, "Start from this database instead of a new one");
  d_replay->add_option("--block-size", dba.block_size, "Block size of a new database")->capture_default_str();
  d_replay->add_option("--recovery-snapshot", dba.recovery_dir, "Leave a recovery snapshot in this item directory");
  d_replay->add_option("--recover", dba.recover_dir, "First recover from the snapshot in this item directory");

  cli::TypesArgs tya;
  CLI::App* types_cmd = app.add_subcommand("types", "Data type archives: their types as JSON lines");
  types_cmd->require_subcommand(1);
  types_cmd->add_option("--profile", tya.profile, "Ghidra version whose layouts and built-in types apply (default: the active install's)");
  CLI::App* t_dump = types_cmd->add_subcommand("dump", "Write an archive's categories and types as the type oracle does");
  t_dump->add_option("archive", tya.paths, "The archive (.gdt), or a project (.gpr) and the archive's path in it")->required()->expected(1, 2);
  t_dump->add_option("-o,--output", tya.output, "Write to a file instead of stdout");
  CLI::App* t_new = types_cmd->add_subcommand("new", "Make an empty archive as Ghidra's createFileArchive does");
  t_new->add_option("archive", tya.paths, "The new archive (.gdt), or a project (.gpr) and the new archive's path in it")->required()->expected(1, 2);
  t_new->add_option("--language", tya.language, "The architecture's language id (x86:LE:64:default)");
  t_new->add_option("--compiler", tya.compiler, "Its compiler spec id (gcc)");
  CLI::App* t_apply = types_cmd->add_subcommand("apply", "Apply a ChangeSet of type ops to an archive and save it");
  t_apply->add_option("archive", tya.archive, "The archive (.gdt), or a project (.gpr) with --in")->required();
  t_apply->add_option("changes", tya.changes, "The ChangeSet: JSON, or an item a line")->required();
  t_apply->add_option("--in", tya.in, "With a project: the archive's path in it, saved as its next version");
  t_apply->add_option("-o,--output", tya.output, "Where to save a .gdt (the archive itself to change it in place)");
  t_apply->add_flag("--each", tya.each, "A step of undo an item, not one for the set");
  t_apply->add_flag("--keep-going", tya.keep_going, "With --each: report a failed item and go on");
  t_apply->add_option("--report", tya.report, "Write each item's outcome here as JSON lines");
  t_apply->add_option("--from-program", tya.from_program,
                      "A program the items may take from (function_capture's `from`, by its name or this path): a .gzf, or a project and the program's path in it")
      ->expected(1, 2);
  CLI::App* t_isf = types_cmd->add_subcommand("export-isf", "Write a program's types as Ghidra's Export Data Types (ISF) does");
  t_isf->add_option("program", tya.paths, "The project (.gpr) and the program's path in it")->required()->expected(2);
  t_isf->add_option("--types", tya.isf_types, "Only these types, by path (\"/foo/bar\"); every type without")->delimiter(',');
  t_isf->add_flag("!--no-symbols", tya.isf_symbols, "Leave the program's symbols out");
  t_isf->add_option("-o,--output", tya.output, "The JSON to write")->required();
  CLI::App* t_export = types_cmd->add_subcommand("export-c", "Write an archive's types as a C header, as Ghidra's Export C Header does");
  t_export->add_option("archive", tya.paths, "The archive (.gdt)")->required()->expected(1);
  t_export->add_option("--language", tya.language, "Lay the types out as a program of this language id does (Ghidra's writer is given the program's manager); "
                                                   "without one, as the archive does");
  t_export->add_option("--compiler", tya.compiler, "That program's compiler spec id");
  t_export->add_option("--builtins", tya.builtins, "Built-ins the program has (\"byte,dword\"), whose declarations open the header");
  t_export->add_flag("--compilable", tya.compilable, "A header a compiler takes, rather than Ghidra's output");
  t_export->add_option("--reserved-prefix", tya.reserved_prefix,
                       "With --compilable: the prefix for a name C reserves for the implementation (default g, empty keeps them)");
  t_export->add_option("-o,--output", tya.output, "The header to write")->required();
  CLI::App* t_parse = types_cmd->add_subcommand("parse", "Parse C headers into an archive as Ghidra's Parse C Source does");
  t_parse->add_option("archive", tya.paths, "The archive to make (.gdt); the preprocessor's output goes to <archive>_CParser.out")->required()->expected(1);
  t_parse->add_option("--prf", tya.prf, "A parser profile (.prf): its files, options, include paths and architecture");
  t_parse->add_option("--map", tya.map, "FROM=TO: replace the prefix FROM of include paths and files with TO (repeatable)");
  t_parse->add_option("--file", tya.files, "A header file to parse after the profile's (repeatable)");
  t_parse->add_option("--include", tya.includes, "An include path after the profile's (repeatable)");
  t_parse->add_option("--option", tya.options, "An options line after the profile's, as -DNAME=VALUE (repeatable)");
  t_parse->add_option("--cwd", tya.cwd, "Java's user.dir for the parse: where #include \"x\" looks first (default: the current directory)");
  t_parse->add_flag("--preprocess-only", tya.preprocess_only, "Write the preprocessor's output only");
  t_parse->add_flag("--syntax-only", tya.syntax_only, "The standards mode: check the files and say what they declare, making no types");
  t_parse->add_option("--mode", tya.mode, "standard (C17, laid out as the compiler does) or ghidra (Ghidra's parser, quirks and all); by default ghidra for a profile in a Ghidra install's parserprofiles, standard otherwise")
      ->check(CLI::IsMember({"ghidra", "standard"}));
  t_parse->add_option("--predefined", tya.predefined, "The standards mode's predefined macros: a set's id, or none; the architecture's by default");
  t_parse->add_option("--error-limit", tya.error_limit, "The standards mode's errors before it stops; 0 for no limit")->check(CLI::NonNegativeNumber);
  t_parse->add_option("--sizes", tya.sizes, "The standards mode's basic types' sizes and alignments: the compiler's (default), or the archive's data organization's")
      ->check(CLI::IsMember({"compiler", "archive"}));
  t_parse->add_flag("--ghidra-layouts", tya.ghidra_layouts, "The standards mode: structures packed as Ghidra packs them, even where the compiler lays them out otherwise");
  t_parse->add_flag("--nothing-if-errors", tya.nothing_if_errors, "The standards mode: apply nothing where the parse had errors");
  t_parse->add_flag("--no-categories", tya.no_categories, "The standards mode: every type in the root category, not its header's");
  t_parse->add_flag("--no-functions-category", tya.no_functions_category, "The standards mode: function definitions beside their header's types, not in its \"functions\"");
  t_parse->add_flag("--no-defines", tya.no_defines, "The standards mode: no define_NAME enums of the macros");
  t_parse->add_flag("--func-n-objects", tya.func_n_objects, "The standards mode: a parameter's or variable's function definition named _func_N, not after it");
  t_parse->add_option("--includes-case", tya.includes_case,
                      "The standards mode: look for a header not found as named case-insensitively: msvc (under MSVC's sets), always or never")
      ->check(CLI::IsMember({"msvc", "always", "never"}));
  t_parse->add_flag("--rename-typedef-enums", tya.rename_typedef_enums, "The standards mode: a typedef of an anonymous enum renames it, as one of a structure does");
  t_parse->add_option("--messages", tya.messages, "Write the preprocessor's messages (getParseMessages) to this file");
  t_parse->add_option("--result", tya.result, "Write the outcome as JSON ({ok, cpp, c, error, count}), as the parser oracle does");
  t_parse->add_option("--language", tya.language, "The archive's language id, over the profile's");
  t_parse->add_option("--compiler", tya.compiler, "Its compiler spec id, over the profile's");
  t_parse->add_flag("--no-architecture", tya.no_architecture, "Make the archive without the profile's architecture (one naming a language without a compiler spec)");

  cli::GhidraScriptArgs gsa;
  CLI::App* gscript = app.add_subcommand("ghidra-script", "Run a legacy Ghidra script (.java or .py) on a program in headless Ghidra, in place");
  gscript->add_option("project", gsa.project, "The project (closed: the run takes its lock)")->required();
  gscript->add_option("program", gsa.program, "The program's path in the project, /folder/name")->required();
  gscript->add_option("script", gsa.script, "The GhidraScript")->required();
  gscript->add_option("args", gsa.script_args, "What getScriptArgs() gives");
  gscript->add_option("--property", gsa.properties, "An answer for its ask*() calls, KEY=VALUE (repeatable): the key is the ask's title and message joined by a space, as in \"Name What?=Geryon\"; script arguments are read first");
  gscript->add_option("--address", gsa.address, "currentAddress, as Ghidra writes it (ram:00401000)");
  gscript->add_flag("--read-only", gsa.read_only, "Don't save what it changes (-readOnly)");
  gscript->add_flag("--verbose", gsa.verbose, "Ghidra's whole log on stderr");
  gscript->add_option("--timeout-minutes", gsa.timeout_minutes, "Stop it after so long (default a day)");

  cli::ProjectArgs pa;
  CLI::App* proj = app.add_subcommand("project", "Read Ghidra projects, and create and edit their project trees");
  proj->require_subcommand(1);
  CLI::App* p_ls = proj->add_subcommand("ls", "List a project's folders and files");
  p_ls->add_option("path", pa.path, "The .gpr file, the .rep directory, <dir>/<name>, or a .gar archive")->required();
  p_ls->add_flag("--dump", pa.dump, "JSON lines (the format the project oracle compares)");
  p_ls->add_option("-o,--output", pa.output, "With --dump: write to a file instead of stdout");
  CLI::App* p_info = proj->add_subcommand("info", "Show a project's owner, lock and file systems");
  p_info->add_option("path", pa.path, "The .gpr file, the .rep directory, or <dir>/<name>")->required();
  proj->add_subcommand("recent", "List recently opened projects: Geryon's, then Ghidra's");
  CLI::App* p_archive = proj->add_subcommand("archive", "Archive a project (.gar) as Ghidra does, with what Geryon knows of its programs under save/");
  p_archive->add_option("project", pa.path, "The project")->required();
  p_archive->add_option("output", pa.output, "The .gar to write, or a folder for <name>_yyyy_MM_dd.gar (default: beside the project)");
  p_archive->add_flag("--overwrite", pa.overwrite, "Replace an archive already there");
  p_archive->add_flag("--no-sidecar", pa.no_sidecar, "Ghidra's archive alone, nothing of Geryon's");
  p_archive->add_option("--parts", pa.parts, "The sidecar parts carried, over project.archive.sidecar_parts")->delimiter(',');
  CLI::App* p_restore = proj->add_subcommand("restore", "Restore a project archive (.gar) as Ghidra does, and what Geryon's archive carries under save/");
  p_restore->add_option("archive", pa.path, "The .gar file")->required();
  p_restore->add_option("dir", pa.dir, "Directory to create the project in")->required();
  p_restore->add_option("--name", pa.name, "Project name (default: the archived project's)");
  p_restore->add_flag("--no-sidecar", pa.no_sidecar, "Restore as Ghidra does, nothing of Geryon's");
  p_restore->add_option("--parts", pa.parts, "The sidecar parts put back, over project.archive.sidecar_parts")->delimiter(',');
  CLI::App* p_create = proj->add_subcommand("create", "Create an empty project as Ghidra does");
  p_create->add_option("dir", pa.dir, "Directory to create it in")->required();
  p_create->add_option("name", pa.name, "Project name")->required();
  CLI::App* p_mkdir = proj->add_subcommand("mkdir", "Create a folder (and missing parents)");
  p_mkdir->add_option("project", pa.path, "The project")->required();
  p_mkdir->add_option("folder", pa.item, "Folder path, e.g. /firmware/v2")->required();
  CLI::App* p_rename = proj->add_subcommand("rename", "Rename a file or folder");
  p_rename->add_option("project", pa.path, "The project")->required();
  p_rename->add_option("path", pa.item, "File or folder path")->required();
  p_rename->add_option("new-name", pa.name, "Its new name")->required();
  CLI::App* p_move = proj->add_subcommand("move", "Move a file or folder into another folder");
  p_move->add_option("project", pa.path, "The project")->required();
  p_move->add_option("path", pa.item, "File or folder path")->required();
  p_move->add_option("folder", pa.target, "Folder to move it into")->required();
  CLI::App* p_rebuild = proj->add_subcommand("rebuild-index", "Rebuild damaged file-system indexes from the files, as Ghidra does");
  p_rebuild->add_option("project", pa.path, "The project")->required();
  CLI::App* p_resave = proj->add_subcommand("resave", "Save files unchanged as their next version (for the write oracle)");
  p_resave->add_option("project", pa.path, "The project")->required();
  p_resave->add_option("path", pa.item, "One file; all of them if none");
  CLI::App* p_backups = proj->add_subcommand("backups", "List the previous versions kept of a file");
  p_backups->add_option("project", pa.path, "The project")->required();
  p_backups->add_option("path", pa.item, "File path")->required();
  cli::SetLanguageArgs sla;
  CLI::App* p_setlang = proj->add_subcommand("set-language", "Set a program's language and compiler spec, or upgrade it to its language's current version");
  p_setlang->add_option("project", sla.project, "The project")->required();
  p_setlang->add_option("path", sla.program, "The program's path in the project")->required();
  p_setlang->add_option("language", sla.language, "The language id (default: the one it has)");
  p_setlang->add_option("--compiler", sla.compiler, "The compiler spec id (default: the program's, where the language has it, else its first)");
  p_setlang->add_flag("--preview", sla.preview, "Say what it would do and lose, and change nothing");
  CLI::App* p_revert = proj->add_subcommand("revert", "Bring back a previous version of a file as its next version");
  p_revert->add_option("project", pa.path, "The project")->required();
  p_revert->add_option("path", pa.item, "File path")->required();
  p_revert->add_option("version", pa.version, "The version, from `project backups`")->required();
  CLI::App* p_rm = proj->add_subcommand("rm", "Delete a file, or a folder and everything in it, permanently");
  p_rm->add_option("project", pa.path, "The project")->required();
  p_rm->add_option("path", pa.item, "File or folder path")->required();

  cli::DumpArgs da;
  CLI::App* dump = app.add_subcommand("dump", "Write a program in the oracle's canonical JSON lines");
  dump->add_option("target", da.target, "A project (.gpr), a program item directory (~NNNNNNNN.db) or a .gzf")->required();
  dump->add_option("program", da.program, "With a project: the program's path in it, e.g. /folder/name");
  dump->add_option("-o,--output", da.output, "Write to a file instead of stdout");
  dump->add_option("--phase", da.phase, "The program record's phase (import, analyzed or reopen)")->capture_default_str();
  dump->add_option("--kind", da.kinds, "Only these record kinds (repeatable)");
  dump->add_flag("--extended-layouts", da.extended, "Layouts with every field in every format and all data open (a parity check)");
  dump->add_option("--listing-option", da.listing_options, "A listing field option over the CodeBrowser's default, by Ghidra's name: \"Name=value\", or \"Name/Entry=value\" for a custom option's entry (repeatable)");
  dump->add_flag("--label-history", da.label_history, "Write the label history too (\"labelhist\" records), as OracleDump's labelhist=1 does");

  cli::DumpArgs dwa;
  std::string pdb_file, pdb_output;
  CLI::App* pdb = app.add_subcommand("pdb", "Write what Geryon's PDB reader makes of a .pdb file, as JSON lines (to set beside Ghidra's)");
  pdb->add_option("file", pdb_file, "The .pdb file")->required();
  pdb->add_option("-o,--output", pdb_output, "Write to a file instead of stdout");
  CLI::App* dwarf = app.add_subcommand("dwarf", "Write what Geryon's DWARF reading makes of a program, a line per DIE aggregate (to set beside Ghidra's)");
  dwarf->add_option("target", dwa.target, "A project (.gpr), a program item directory (~NNNNNNNN.db) or a .gzf")->required();
  dwarf->add_option("program", dwa.program, "With a project: the program's path in it, e.g. /folder/name");
  dwarf->add_option("-o,--output", dwa.output, "Write to a file instead of stdout");
  dwarf->add_option("--what", dwa.dwarf, "What to write: names (each aggregate's DWARFProgram.getName), types (import the types, then each DIE's type path), or import (DWARFImporter.performImport)")
      ->capture_default_str();
  dwarf->add_flag("--save", dwa.save, "With --what types or import: save what was imported into the program");

  cli::AnalyzeArgs aa;
  CLI::App* analyze = app.add_subcommand("analyze", "Run auto-analysis on a program");
  analyze->add_option("project", aa.project, "The project")->required();
  analyze->add_option("--load-pdb", aa.load_pdb, "Load PDB in place of analysis: this .pdb, or with \"\" the first exact match the search finds")->expected(0, 1)->default_str("");
  analyze->add_option("--pdb-control", aa.pdb_control, "With --load-pdb: what's applied (Ghidra's Control)")->check(CLI::IsMember({"all", "types", "publics"}));
  analyze->add_flag("--pdb-record", aa.pdb_record, "With --load-pdb: keep the file in the program's PDB Universal.PDB File option");
  analyze->add_flag("--list-pdbs", aa.list_pdbs, "Say which PDB files the search finds for the program, and how near each is");
  analyze->add_flag("--ignore-age", aa.ignore_age, "With --list-pdbs or --load-pdb: a PDB of another age counts");
  analyze->add_flag("--ignore-guid", aa.ignore_guid, "With --list-pdbs or --load-pdb: a PDB of the name counts, whatever its GUID");
  analyze->add_option("program", aa.program, "The program's path in the project")->required();
  analyze->add_option("--only", aa.only, "Run just these analyzers")->delimiter(',');
  analyze->add_option("--disable", aa.disable, "Leave these analyzers out")->delimiter(',');
  analyze->add_option("--one-shot", aa.one_shot, "Run this analyzer once over memory, in place of auto-analysis (as Analysis > One Shot does)");
  analyze->add_flag("--list", aa.list, "Say which analyzers there are for it, and stop");
  analyze->add_flag("--recover-classes", aa.recover_classes, "Recover Classes in place of analysis: the classes the RTTI names not recovered yet");
  analyze->add_option("--class-hierarchy", aa.class_hierarchy, "With --recover-classes: only this class's hierarchy (its path, as ns::Class)");
  analyze->add_option("--class-off", aa.class_off, "With --recover-classes: options turned off (fixup, members, signatures, thiscalls, bookmarks, short-template-names, virtual-inheritance, library-bases)")
      ->delimiter(',')
      ->check(CLI::IsMember({"fixup", "members", "signatures", "thiscalls", "bookmarks", "short-template-names", "virtual-inheritance", "library-bases"}));
  analyze->add_flag("--list-classes", aa.list_classes, "Print the classes the program keeps records of (Recover Classes'), a JSON object a line, and stop");
  analyze->add_option("--class-header", aa.class_header,
                      "Write the recovered classes as a C++ header to this file (with --class-hierarchy, that class and its ancestors), and stop");
  analyze->add_flag("--save", aa.save, "Save the program afterwards");
  analyze->add_option("--debug-file-search", aa.debug_file_search,
                      "Where DWARF looks for external debug files, in place of analysis.debug_files.search (repeatable; Ghidra's names, e.g. build-id://DIR)");
  analyze->add_option("--pdb-symbol-storage", aa.pdb_symbol_storage,
                      "Where PDB Universal keeps and first looks for PDBs, in place of analysis.pdb.symbol_storage (a local symbol store)");
  CLI::Option* pdb_search = analyze->add_option("--pdb-symbol-search", aa.pdb_symbol_search,
                                                 "Where PDB Universal looks next, in place of analysis.pdb.symbol_search (repeatable; Ghidra's names; "
                                                 "given with none, nowhere)");
  pdb_search->expected(0, CLI::detail::expected_max_vector_size);
  CLI::Option* fid_added = analyze->add_option("--function-id-added", aa.function_id_added,
                                               "Function ID databases added to the install's, in place of analysis.function_id.added "
                                               "(repeatable; Ghidra's forms; given with none, none)");
  fid_added->expected(0, CLI::detail::expected_max_vector_size);
  CLI::Option* fid_inactive = analyze->add_option("--function-id-inactive", aa.function_id_inactive,
                                                  "Function ID databases not used, in place of analysis.function_id.inactive "
                                                  "(repeatable; Ghidra's forms; given with none, none)");
  fid_inactive->expected(0, CLI::detail::expected_max_vector_size);
  analyze->add_flag("--developer-options", aa.developer_options,
                    "Show Ghidra's development-mode analyzer options, in place of analysis.developer_options");
  analyze->add_option("--option", aa.options,
                      "Set an analyzer option in the program first, as \"Analyzer.Option=value\" (repeatable; an enum by its constant's name)");
  analyze->add_option("--pdb-file", aa.pdb_file,
                      "Set the program's \"PDB Universal.PDB File\" analysis option first (PdbUniversalAnalyzer.setPdbFileOption): the PDB to apply");
#ifdef GERYON_SCRIPTING
  cli::RunArgs ra;
  CLI::App* run = app.add_subcommand("run", "Run a Python script with the geryon package: run SCRIPT [ARGS...]");
  run->prefix_command();  // from the script's path on, the arguments are the script's own
#endif
  cli::AiArgs ai;
  CLI::App* ai_cmd = app.add_subcommand("ai", "AI profiles, their endpoints, keys in the Secret Service, and a chat");
  ai_cmd->require_subcommand(1);
  ai_cmd->add_option("--profiles", ai.profiles_file, "Profiles from this file, in place of ai.toml in the configuration directory");
  ai_cmd->add_option("--project", ai.project, "A project (.gpr): its AI policy, the hosts it has allowed, and its audit log");
  CLI::App* ai_profiles = ai_cmd->add_subcommand("profiles", "List the profiles, their roles and what's known of their endpoints");
  ai_profiles->add_flag("--json", ai.json, "As JSON");
  CLI::App* ai_probe = ai_cmd->add_subcommand("probe", "Ask a profile's endpoint what it can do, and keep the answer");
  ai_probe->add_option("profile", ai.name, "A profile or a role (chat if none)");
  ai_probe->add_flag("--json", ai.json, "As JSON");
  ai_probe->add_flag("--yes", ai.yes, "Let a host that isn't trusted be probed without asking (kept for the project)");
  CLI::App* ai_key = ai_cmd->add_subcommand("key", "Keep an API key in the Secret Service, or forget one");
  ai_key->require_subcommand(1);
  ai_key->add_subcommand("set", "Read a key from standard input (not shown on a terminal) and keep it")->add_option("name", ai.name, "The key's name: a profile names it as secret:<name>")->required();
  ai_key->add_subcommand("forget", "Forget a key")->add_option("name", ai.name, "The key's name")->required();
  CLI::App* ai_chat = ai_cmd->add_subcommand("chat", "Ask a profile's model something, the answer streamed; with --program, with the AI's tools on that program");
  ai_chat->add_option("--profile", ai.profile, "A profile or a role (chat if none)");
  ai_chat->add_flag("--yes", ai.yes, "Let a host that isn't trusted be sent to without asking (kept for the project)");
  ai_chat->add_flag("--no-stream", ai.no_stream, "Ask for the answer whole");
  ai_chat->add_option("--program", ai.program, "A program's path in the project (--project): the AI's read tools work on it");
  ai_chat->add_option("--function", ai.function, "With --program: send this function's context (by name or address) with the message");
  ai_chat->add_option("--selection", ai.selection, "With --program: send the listing of these addresses (START-END, or one address; again for more) with the message");
  ai_chat->add_flag("--agent", ai.agent, "With --program: the write tools too; what they'd change is printed as proposals");
  ai_chat->add_flag("--apply", ai.apply, "With --agent: apply the proposals the overwrite policy's AI row allows, as AI · unreviewed, and save");
  ai_chat->add_flag("--all", ai.all, "With --apply: the ones it doesn't allow too");
  ai_chat->add_flag("--json", ai.json, "With --program: the answer, proposals and usage as JSON");
  ai_chat->add_flag("--allow-tools", ai.allow_tools, "With --program: let the external MCP servers' tools (mcp.toml) run without asking, this time");
  ai_chat->add_option("--continue", ai.continue_chat, "With --program: carry on a conversation kept in the project (chat-…, as ai transcripts lists them)");
  ai_chat->add_option("prompt", ai.prompt, "What to ask")->required();
  CLI::App* ai_batch = ai_cmd->add_subcommand("batch", "Run an AI action over a program's functions, kept in the project as it goes; Ctrl+C stops it for --resume");
  ai_batch->add_option("name", ai.act, "explain, summarize, name, retype, comment or vulnerabilities (with --resume, none)");
  ai_batch->add_option("--program", ai.program, "The program's path in the project (--project)");
  ai_batch->add_option("--on", ai.on, "Which functions: default (default names, the default), all, or name:TEXT (names with TEXT in them)");
  ai_batch->add_option("--limit", ai.limit, "At most this many functions");
  ai_batch->add_option("--max-tokens", ai.max_tokens, "Stop once this many tokens are spent");
  ai_batch->add_option("--max-cost", ai.max_cost, "Stop once it has cost this many dollars (where the profile's prices are known)");
  ai_batch->add_option("--concurrency", ai.concurrency, "This many functions at once (the profile's max_concurrency if none)");
  ai_batch->add_option("--profile", ai.batch_profile, "A profile or a role (ai.batch.profile, the batch role, if none)");
  ai_batch->add_option("--resume", ai.resume, "Go on with a batch kept in the project (batch-…)");
  ai_batch->add_flag("--yes", ai.yes, "Let a host that isn't trusted be sent to without asking (kept for the project)");
  ai_batch->add_flag("--apply", ai.apply, "Apply the proposals the overwrite policy's AI row allows, as AI · unreviewed, and save; without, they wait for review in Geryon's window");
  ai_batch->add_flag("--all", ai.all, "With --apply: the ones it doesn't allow too");
  ai_batch->add_flag("--json", ai.json, "The batch, as kept, as JSON at its end");
  CLI::App* ai_transcripts = ai_cmd->add_subcommand("transcripts", "List the conversations kept in a project (--project), newest first");
  ai_transcripts->add_flag("--json", ai.json, "As JSON");
  CLI::App* ai_changes = ai_cmd->add_subcommand("changes", "Print what an agent turn changed, kept with its conversation, as a ChangeSet for geryon-cli changeset apply");
  ai_changes->add_option("run", ai.run, "The turn's run id (run-…), as ai transcripts --json shows them")->required();
  CLI::App* ai_tools = ai_cmd->add_subcommand("tools", "List the AI's tools: Geryon's own and the extensions' @gy.tool functions (with --project, its trusted extensions' too)");
  ai_tools->add_flag("--json", ai.json, "As JSON, as the model is told of them");
  CLI::App* ai_action = ai_cmd->add_subcommand("action", "Run an AI action on a function of a program: its answer, or its proposals (applied with --apply)");
  ai_action->add_option("name", ai.act, "explain, summarize, name, retype, comment, struct or vulnerabilities")->required();
  ai_action->add_option("--program", ai.program, "The program's path in the project (--project)")->required();
  ai_action->add_option("--function", ai.function, "The function, by name or by address")->required();
  ai_action->add_option("--target", ai.target, "struct: the variable that points to the structure");
  ai_action->add_option("--profile", ai.profile, "A profile or a role (chat if none)");
  ai_action->add_flag("--yes", ai.yes, "Let a host that isn't trusted be sent to without asking (kept for the project)");
  ai_action->add_flag("--no-stream", ai.no_stream, "Ask for the answer whole");
  ai_action->add_flag("--apply", ai.apply, "Apply the proposals the overwrite policy's AI row allows, as AI · unreviewed, and save");
  ai_action->add_flag("--all", ai.all, "With --apply: the ones it doesn't allow too");
  ai_action->add_flag("--json", ai.json, "The answer, proposals and usage as JSON");
  cli::McpArgs mcp_args;
  CLI::App* mcp_cmd = app.add_subcommand("mcp", "An MCP server for external agents: relayed to the Geryon window that has the project open, else headless");
  mcp_cmd->add_option("--project", mcp_args.project, "The project (.gpr)")->required();
  mcp_cmd->add_option("--program", mcp_args.program, "The program a call naming none is on (headless; the only one if the project has one)");
  mcp_cmd->add_flag("--http", mcp_args.http, "Serve MCP over HTTP on 127.0.0.1 (headless), a bearer token needed ($GERYON_MCP_TOKEN, or one made and shown)");
  mcp_cmd->add_option("--port", mcp_args.port, "With --http: the port (0, the default, for one the system picks)");
  mcp_cmd->add_flag("--headless", mcp_args.headless, "Serve here even if a window has the project open; changes wait in the project's review queue");
  cli::DemangleArgs dm;
  CLI::App* demangle = app.add_subcommand("demangle", "Demangle names as the demangler analyzers do");
  demangle->add_option("names", dm.names, "Names");
  demangle->add_option("--file", dm.file, "Read names from a file, one to a line");
  demangle->add_flag("--json", dm.json, "What each one parses to, as JSON lines (a parity check)");
  demangle->add_option("--microsoft", dm.microsoft_bits, "Use the Microsoft demangler, for this many address bits");
  demangle->add_flag("--as-function", dm.as_function, "With --microsoft: a plain C name is a function's");
  demangle->add_option("--rust", dm.rust_format, "Use the Rust demangler, in this format (AUTO, LEGACY or V0)");
  demangle->add_flag("--rust-all", dm.rust_all, "With --rust: not only the known mangled patterns");
  cli::EditArgs ea;
  CLI::App* edit = app.add_subcommand("edit", "Apply a list of edits to a program and save it (for the edit oracle)");
  edit->add_option("project", ea.project, "The project")->required();
  edit->add_option("program", ea.program, "The program's path in the project")->required();
  edit->add_option("ops", ea.ops, "The edits, as JSON lines")->required();
  edit->add_flag("--keep-going", ea.keep_going, "Say which edits failed and carry on, as the oracle wants");
  edit->add_flag("--check-model", ea.check_model, "Keep a listing model up to date and compare it with a fresh read, through undo and redo");
  edit->add_option("--from-program", ea.from_program,
                   "A program the edits may take from (function_apply's `from`, by its name or this path): a .gzf, or a project and the program's path in it")
      ->expected(1, 2);

  cli::ImportArgs ia;
  CLI::App* imp = app.add_subcommand("import", "Import files with the native loaders, as analyzeHeadless -import does");
  imp->add_option("project", ia.project, "The project (.gpr)")->required();
  imp->add_option("files", ia.files, "The files to import (none with --libraries-for)");
  imp->add_option("--folder", ia.folder, "The project folder to import into (made if missing)");
  imp->add_option("--name", ia.name, "The program's name, for one file; the file's name if none");
  imp->add_option("--loader", ia.loader, "The loader, by Ghidra's name or class (\"Raw Binary\", BinaryLoader)");
  imp->add_option("--language", ia.language, "The language id; the preferred load spec if none");
  imp->add_option("--compiler-spec", ia.compiler_spec, "The compiler spec id; with --language, its default if none");
  imp->add_option("--arg", ia.args, "A loader argument as analyzeHeadless spells it, with its value: -loader-baseAddr=0x1000");
  imp->add_flag("--overwrite", ia.overwrite, "Replace a program already at the name");
  imp->add_flag("--keep-both", ia.keep_both, "Save a program whose name is taken beside it, as name.0, name.1 ...")->excludes("--overwrite");
  imp->add_option("--inside", ia.inside, "Import a file inside the container FILE is, by its path there (/rootfs.cpio/bin/busybox); FILE may also be an FSRL");
  imp->add_flag("--create", ia.create, "Create the project if it doesn't exist");
  imp->add_flag("--list-specs", ia.list_specs, "List the loaders and load specs that take each file, and import nothing");
  imp->add_flag("--json", ia.json, "With --list-specs: a JSON line a file, with every spec");
  imp->add_flag("--recursive", ia.recursive, "Import directories' subdirectories, and what's in archives, each in a folder named for it (-recursive)");
  imp->add_option("--depth", ia.depth, "With --recursive: how many archives deep to open (1 under a file, 0 under a directory, if not given)");
  imp->add_option("--library-search-paths", ia.library_search_paths,
                  "Where to search for libraries, \"path;path...\", in place of the project's list for this import (-librarySearchPaths)");
  imp->add_option("--into", ia.into, "Add to Program: load the file into this program in the project (\"/folder/name\") instead of making one");
  imp->add_option("--libraries-for", ia.libraries_for,
                  "Load Libraries: load this program's libraries (\"/folder/name\") with the library options (--option, -loader-*), link it to them, and save");
  imp->add_flag("--preview", ia.preview, "With --libraries-for: say how each library would be found, and load nothing");
  imp->add_option("--option", ia.options, "A loader option by its name, with its value: \"Load Local Symbols=false\"");
  imp->add_option("--log", ia.log, "Write each import's loader messages (Ghidra's MessageLog) to this file, a JSON line each");

  cli::FidArgs fid;
  CLI::App* fidc = app.add_subcommand("fid", "Function ID databases: create, populate from programs or static libraries, search, flag, repack");
  fidc->require_subcommand(1);
  const auto fid_action = [&](const char* name, const char* about) {
    CLI::App* sub = fidc->add_subcommand(name, about);
    sub->add_option("database", fid.file, "The database: a packed .fidb, or a raw .fidbf")->required();
    sub->callback([&fid, name] { fid.action = name; });
    return sub;
  };
  const auto fid_pick = [&](CLI::App* sub) {
    sub->add_option("--id", fid.id, "A record's id (0x hex or decimal)");
    sub->add_option("--name", fid.name, "Names containing this");
    sub->add_option("--regex", fid.regex, "Names this regular expression matches whole");
    sub->add_option("--path", fid.path, "Domain paths containing this");
    sub->add_option("--full-hash", fid.full_hash, "The full hash (0x hex or decimal)");
    sub->add_option("--specific-hash", fid.specific_hash, "The specific hash");
  };
  fid_action("create", "Create an empty database (packed .fidb; raw where the name ends in .fidbf), as Create new empty FidDb does");
  CLI::App* fid_populate = fid_action("populate", "Add a library to a database from a project folder's programs (Ghidra's way), or from object files, static libraries and folders of them");
  fid_populate->add_option("--family", fid.family, "Library family name")->required();
  fid_populate->add_option("--version", fid.version, "Library version")->required();
  fid_populate->add_option("--variant", fid.variant, "Library variant")->required();
  fid_populate->add_option("--language", fid.language, "The language the programs are in (x86:LE:64:default)")->required();
  fid_populate->add_option("--compiler-specs", fid.compiler_specs, "Compiler specs the programs may have, comma-separated; none for any");
  fid_populate->add_option("--source-languages", fid.source_languages, "Source languages, comma-separated; none for any");
  fid_populate->add_option("--common-symbols", fid.common_symbols, "A file of names too commonly called to tell callers apart, one a line");
  fid_populate->add_option("--base-library", fid.base_library, "A library already in the database (\"family version variant\") names may resolve into");
  fid_populate->add_option("--project", fid.project, "Populate from this project's programs");
  fid_populate->add_option("--folder", fid.folder, "The project folder (and those in it)")->capture_default_str();
  fid_populate->add_option("--report", fid.report, "Write the result as JSON here");
  fid_populate->add_option("--default-off", fid.default_off, "In place of analysis.default_off for the files' analysis, comma-separated; \"\" for none (Ghidra's defaults)");
  fid_populate->add_option("inputs", fid.inputs, "Object files, static libraries or folders, imported and analyzed in memory");
  CLI::App* fid_ls = fid_action("ls", "List a database's libraries");
  fid_ls->add_flag("--json", fid.json, "JSON lines");
  CLI::App* fid_find = fid_action("find", "Search a database's function records (as FidDebug's search does)");
  fid_pick(fid_find);
  fid_find->add_flag("--json", fid.json, "JSON lines");
  CLI::App* fid_flags = fid_action("flags", "Set or clear the records' flags (auto-pass, auto-fail, force-specific, force-relation)");
  fid_pick(fid_flags);
  fid_flags->add_option("--set", fid.set, "Flags to set")->delimiter(',');
  fid_flags->add_option("--clear", fid.clear, "Flags to clear")->delimiter(',');
  CLI::App* fid_repack = fid_action("repack", "Write a read-only raw copy (.fidbf), as RepackFid and Create Read-only Database do");
  fid_repack->add_option("out", fid.out, "The .fidbf to write")->required();
  CLI::App* fid_dump = fid_action("dump", "Write the database by content, keys resolved, as JSON lines (for the oracle)");
  fid_dump->add_flag("!--no-relations", fid.relations, "Leave out the relations (resolving them is slow for large databases)");

  cli::SarifArgs sarif;
  CLI::App* sarifc = app.add_subcommand("sarif", "SARIF results placed in a program: rule, level, message, address and function, or why not");
  sarifc->add_option("target", sarif.target, "A project (.gpr), a program item directory (~NNNNNNNN.db) or a .gzf")->required();
  sarifc->add_option("program", sarif.program, "With a project: the program's path in it, e.g. /folder/name");
  sarifc->add_option("--log", sarif.log, "The SARIF log")->required();
  sarifc->add_flag("--json", sarif.json, "JSON lines, with each location and code flow step");
  sarifc->add_flag("!--no-source-lines", sarif.source_lines, "Place locations only as Ghidra does: no source lines through the source map");

  cli::FsArgs fa;
  CLI::App* fsc = app.add_subcommand("fs", "What's in containers: archives, compressed files, dyld shared caches");
  fsc->add_option("files", fa.files, "Files to list every file of, with its size and SHA-256 (a parity check)");
  fsc->add_flag("--json", fa.json, "JSON lines");
  fsc->add_option("--password-file", fa.password_file, "Passwords for encrypted archives, one a line, tried on each");
  const auto fs_action = [&](const char* name, const char* about) {
    CLI::App* sub = fsc->add_subcommand(name, about);
    sub->add_option("container", fa.container, "The file, or an FSRL (file:///x.zip?MD5=...|zip:///a)")->required();
    sub->add_option("path", fa.path, "A path in it, walking into the containers in it as folders: /rootfs.cpio/bin");
    sub->add_flag("--json", fa.json, "JSON lines");
    sub->add_option("--password-file", fa.password_file, "Passwords for encrypted archives, one a line, tried on each");
    sub->callback([&fa, name] { fa.action = name; });
    return sub;
  };
  CLI::App* fs_ls = fs_action("ls", "List a container's folder (or the container a file is)");
  fs_ls->add_flag("-r,--recursive", fa.recursive, "Every folder below it too");
  fs_action("cat", "Write a file's bytes to standard output");
  CLI::App* fs_extract = fs_action("extract", "Extract a file, a folder or a whole container into a folder");
  fs_extract->add_option("-o,--out", fa.out, "The folder to extract into")->required();
  fs_extract->add_flag("--force", fa.force, "Replace files already there");
  CLI::App* fs_find = fs_action("find", "Find files through nested containers, with each one's kind by its bytes");
  fs_find->add_option("--name", fa.name, "A glob over the file's name");
  fs_find->add_option("--kind", fa.kind, "Kinds, comma-separated: elf, pe, macho, zip, ... or program, container");
  fs_find->add_option("--depth", fa.depth, "How many containers deep (8)");
  fs_action("info", "A file's kind, size, mode, hashes and FSRL");

  cli::ChangeSetArgs csa;
  cli::EditArgs cse;
  CLI::App* cs = app.add_subcommand("changeset", "Read, check, convert and apply ChangeSets");
  cs->require_subcommand(1);
  CLI::App* cs_reference = cs->add_subcommand("reference", "Print the Markdown op reference (docs/reference/changeset.md)");
  CLI::App* cs_check = cs->add_subcommand("check", "Read a ChangeSet and check every item against the op table");
  cs_check->add_option("file", csa.input, "JSON, JSON Lines or binary")->required();
  CLI::App* cs_show = cs->add_subcommand("show", "Print a ChangeSet an item a line");
  cs_show->add_option("file", csa.input, "JSON, JSON Lines or binary")->required();
  CLI::App* cs_convert = cs->add_subcommand("convert", "Write a ChangeSet in another encoding");
  cs_convert->add_option("file", csa.input, "JSON, JSON Lines or binary")->required();
  cs_convert->add_option("-o,--output", csa.output, "Where to write it; stdout if none");
  cs_convert->add_option("--to", csa.to, "json, lines or binary")->check(CLI::IsMember({"json", "lines", "binary"}));
  cs_convert->add_flag("--pretty", csa.pretty, "Indent the JSON");
  CLI::App* cs_diff = cs->add_subcommand("diff", "Show what differs between two ChangeSets; exit 1 if anything does");
  cs_diff->add_option("before", csa.input, "The first")->required();
  cs_diff->add_option("after", csa.other, "The second")->required();
  CLI::App* cs_apply = cs->add_subcommand("apply", "Apply a ChangeSet as one step of undo, all or nothing, and save");
  cs_apply->add_option("project", cse.project, "The project")->required();
  cs_apply->add_option("program", cse.program, "The program's path in the project")->required();
  cs_apply->add_option("file", cse.ops, "JSON, JSON Lines or binary")->required();
  cs_apply->add_option("--from-program", cse.from_program,
                       "A program the items may take from (function_apply's `from`, by its name or this path): a .gzf, or a project and the program's path in it")
      ->expected(1, 2);

  cli::DecompArgs dca;
  CLI::App* decomp = app.add_subcommand("decompile", "Decompile functions with the installed decompiler");
  decomp->add_option("target", dca.target, "A project (.gpr), a program item directory or a .gzf")->required();
  decomp->add_option("program", dca.program, "With a project: the program's path in it");
  decomp->add_option("--function", dca.function, "A function's name or address; all of them if none");
  decomp->add_flag("--trace", dca.trace, "Say which queries the decompiler asks");
  decomp->add_flag("--json", dca.json, "One JSON record a function");
  decomp->add_option("-j,--jobs", dca.jobs, "Decompiler processes, over decompiler.processes");
  decomp->add_option("--timeout", dca.timeout, "Seconds a function may take, over decompiler.timeout");
  decomp->add_flag("--tree", dca.tree, "Read the decompiler's syntax tree too (a check of it)");
  decomp->add_flag("--ghidra-comments", dca.ghidra_comments, "Only the comments Ghidra shows by default, and a headless script's options, to compare with it");
  decomp->add_option("--debug-xml", dca.debug_xml, "Write --function's Debug Function Decompilation file here, as Ghidra writes it");
  decomp->add_option("-o,--output", dca.output, "Write to a file instead of stdout");

  cli::AutoStructArgs asa;
  CLI::App* autostruct = app.add_subcommand("auto-struct", "Auto Create Structure on each pointer-sized parameter, each undone, for the oracle check");
  autostruct->group("");  // a developer check, not listed
  autostruct->add_option("project", asa.project, "A copy of a project (.gpr): the program is opened for writing")->required();
  autostruct->add_option("program", asa.program, "The program's path in it")->required();
  autostruct->add_option("-o,--output", asa.output, "Write to a file instead of stdout");
  autostruct->add_option("--limit", asa.limit, "At most this many parameters");
  autostruct->add_option("--depth", asa.depth, "Call levels followed (Ghidra: 1)");
  autostruct->add_option("--cut-off", asa.cut_off, "Size cut-off (Ghidra: 4096)");
  autostruct->add_option("--timeout", asa.timeout, "Seconds a decompile may take");

  cli::GraphArgs ga;
  CLI::App* graph_app = app.add_subcommand("graph", "Lay out functions' flow graphs: SVG, or a line of measures each");
  graph_app->add_option("target", ga.target, "A project (.gpr), a program item directory (~NNNNNNNN.db) or a .gzf")->required();
  graph_app->add_option("program", ga.program, "With a project: the program's path in it, e.g. /folder/name");
  graph_app->add_option("-f,--function", ga.functions, "A function: its entry (0x...) or name (repeatable)");
  graph_app->add_flag("--all", ga.all, "Every function with a body");
  graph_app->add_option("--format", ga.format,
                        "stats (JSON lines of measures), svg, nested (each function's structure and Nested Code grid, as JSON lines), or a graph format: "
                        "csv-adjacency, csv-edges, dimacs, dot, gml, graphml, json, matrix, visio, gexf, cytoscape, mermaid, geryon")
      ->capture_default_str();
  graph_app->add_option("-o,--output", ga.output, "Write to a file instead of stdout");
  graph_app->add_option("--layout", ga.layout,
                        "structured (with regions, without sliding), its switches turned on or off after it (structured-regions, structured+sliding), "
                        "nested-code (Ghidra's Nested Code, from the decompiler's structure), or an arrangement: layered, tree, "
                        "tree-compact, radial, radial-compact, balloon, circle, force, force-balanced")
      ->capture_default_str();
  graph_app->add_option("--repeat", ga.repeat, "Lay each out this many times, timing the fastest");

  cli::EvidenceArgs eva;
  CLI::App* evidence = app.add_subcommand("evidence", "The evidence view's search on types of a program, for the oracle check");
  evidence->group("");  // a developer check, not listed
  evidence->add_option("project", eva.project, "A copy of a project (.gpr): the program is opened for writing")->required();
  evidence->add_option("program", eva.program, "The program's path in it")->required();
  evidence->add_option("--type", eva.types, "A type's path (repeatable)");
  evidence->add_option("--pick", eva.pick, "Or this many structures, unions and enums with users, by path");
  evidence->add_option("--max-functions", eva.max_functions, "What --pick passes over: types with more functions than this");
  evidence->add_option("--depth", eva.depth, "Call levels the pointer is followed (1)");
  evidence->add_option("-j,--jobs", eva.jobs, "Decompiler processes");
  evidence->add_option("--timeout", eva.timeout, "Seconds a decompile may take");
  evidence->add_option("-o,--output", eva.output, "Write to a file instead of stdout");
  evidence->add_option("--dump", eva.dump, "Write a function's tokens and their ops instead (an entry address)");
  evidence->add_flag("--ghidra-options", eva.ghidra_options, "Decompile with a headless script's options (no EOL or POST comments), to compare with Ghidra");

  CLI::App* bench = app.add_subcommand("bench-listing", "Time the listing: opening, the first screen and every layout");
  bench->group("");  // a developer check, not listed
  bench->add_option("target", da.target, "A project (.gpr), a program item directory or a .gzf")->required();
  bench->add_option("program", da.program, "With a project: the program's path in it");
  bench->add_flag("--first-screen", da.first_screen_only, "Stop after the first screen (not every layout)");

  cli::BlocksArgs bla;
  CLI::App* blocks_app = app.add_subcommand("blocks", "Block models and their selections for tools/oracle/graphs/blockmodel-check.py");
  blocks_app->group("");  // a developer check, not listed
  blocks_app->add_option("target", bla.target, "A project (.gpr), a program item directory or a .gzf")->required();
  blocks_app->add_option("program", bla.program, "With a project: the program's path in it");
  blocks_app->add_option("--model", bla.models, "A model by Ghidra's name (repeatable); every one if none");
  blocks_app->add_flag("--externals", bla.externals, "Each model again with external addresses as blocks");
  blocks_app->add_option("--max", bla.max, "Blocks described per model at most (every Nth)");
  blocks_app->add_option("--cases", bla.cases, "Ghidra's records: the lookups and selections from their addresses instead");
  blocks_app->add_option("-o,--output", bla.output, "Write to a file instead of stdout");

  cli::AsmArgs asm_args;
  CLI::App* asm_app = app.add_subcommand("asm", "Ghidra's assembler, ported");
  asm_app->require_subcommand(1);
  CLI::App* asm_line = asm_app->add_subcommand("line", "A line of assembly's encodings for a language, best first (Ghidra's choice on the first line)");
  asm_line->add_option("--language", asm_args.language, "A language id, e.g. x86:LE:64:default")->required();
  asm_line->add_option("--at", asm_args.at, "The address it's at, in the default space (default 0)");
  asm_line->add_option("text", asm_args.line, "The line, e.g. 'MOV EAX,0x1'")->required();
  asm_line->add_flag("--wild", asm_args.wild,
                     "The wildcard assembler's encodings: wildcards in backticks (`Q1`, `Q1[..]` numbers only, `Q1[0x0..0x7]` those, `Q1/regex` names "
                     "matching, `!Q1` a whole table's worth), each encoding's bits and where each wildcard's are");
  CLI::App* asm_model = asm_app->add_subcommand("model", "What the assembler reads of a language, as text (OracleAssembler.java's model)");
  asm_model->add_option("--language", asm_args.language, "A language id, e.g. x86:LE:64:default")->required();
  asm_model->add_option("-o,--output", asm_args.output, "Write to a file instead of stdout");
  CLI::App* asm_grammar = asm_app->add_subcommand("grammar", "The assembler's grammar for a language, as text (OracleAssembler.java's grammar)");
  asm_grammar->add_option("--language", asm_args.language, "A language id")->required();
  asm_grammar->add_flag("--wild", asm_args.wild, "The wildcard assembler's grammar (OracleAssembler.java's wild-grammar)");
  asm_grammar->add_option("-o,--output", asm_args.output, "Write to a file instead of stdout");
  CLI::App* asm_parse = asm_app->add_subcommand("parse", "OracleAssembler.java's parse cases answered by the port: the tables, then each line's parses");
  asm_parse->add_option("--language", asm_args.language, "A language id")->required();
  asm_parse->add_flag("--wild", asm_args.wild, "The wildcard assembler's parser (OracleAssembler.java's wild-parse)");
  asm_parse->add_option("--cases", asm_args.cases, "The cases, as OracleAssembler.java wrote them")->required();
  asm_parse->add_option("-o,--output", asm_args.output, "Write to a file instead of stdout");
  CLI::App* asm_assemble_cases = asm_app->add_subcommand("assemble-cases", "OracleAssembler.java's assemble cases answered by the port: each line's bytes");
  asm_assemble_cases->add_option("--language", asm_args.language, "A language id")->required();
  asm_assemble_cases->add_option("--cases", asm_args.cases, "The cases, as OracleAssembler.java wrote them")->required();
  asm_assemble_cases->add_option("-o,--output", asm_args.output, "Write to a file instead of stdout");
  CLI::App* asm_resolve = asm_app->add_subcommand("resolve", "OracleAssembler.java's resolve cases answered by the port: each line's records");
  asm_resolve->add_option("--language", asm_args.language, "A language id")->required();
  asm_resolve->add_option("--cases", asm_args.cases, "The cases, as OracleAssembler.java wrote them")->required();
  asm_resolve->add_option("-o,--output", asm_args.output, "Write to a file instead of stdout");
  CLI::App* asm_wild = asm_app->add_subcommand("wild", "OracleAssembler.java's wild cases answered by the port: each line with wildcards' records");
  asm_wild->add_option("--language", asm_args.language, "A language id")->required();
  asm_wild->add_option("--cases", asm_args.cases, "The cases, as OracleAssembler.java wrote them")->required();
  asm_wild->add_option("-o,--output", asm_args.output, "Write to a file instead of stdout");
  CLI::App* asm_solve = asm_app->add_subcommand("solve", "OracleAssembler.java's solve cases answered by the port");
  asm_solve->add_option("--language", asm_args.language, "A language id")->required();
  asm_solve->add_option("--cases", asm_args.cases, "The cases, as OracleAssembler.java wrote them")->required();
  asm_solve->add_option("-o,--output", asm_args.output, "Write to a file instead of stdout");

  cli::CompareArgs cma;
  CLI::App* compare_app = app.add_subcommand("compare", "Compare functions of two programs: correlate, Ghidra's instruction correlation of function pairs; pin, Pinning of their decompiles; diff, their instructions side by side; variables, each side's decompiled variables and the pairs Pinning matched; graph, the CFG diff's union of their blocks");
  compare_app->add_option("action", cma.action, "correlate, pin, diff, variables or graph")->required();
  compare_app->add_option("target", cma.target, "A project (.gpr)")->required();
  compare_app->add_option("a", cma.a, "The left program's path in the project")->required();
  compare_app->add_option("b", cma.b, "The right program's path in the project")->required();
  compare_app->add_option("--b-target", cma.b_target, "The right program's own project (.gpr) or .gzf, where it isn't the left's");
  compare_app->add_option("--pairs", cma.pairs, "A file of function pairs, a line each: the left's entry and the right's")->required();
  compare_app->add_option("-o,--output", cma.output, "Where to write the JSON lines (stdout without)");
  compare_app->add_option("--svg", cma.svg, "graph: a folder for each pair's drawing, <a>_<b>.svg, identical regions folded");
  compare_app->add_flag("--ignore-bytes", cma.ignore_bytes, "diff, graph: matched instructions may differ in their bytes (compare.listing.ignore_bytes)");
  compare_app->add_flag("--ignore-constants", cma.ignore_constants, "diff, graph: and in their constants and addresses (compare.listing.ignore_constants)");
  compare_app->add_flag("--ignore-registers", cma.ignore_registers, "diff, graph: and in their registers of the same width (compare.listing.ignore_registers)");
  compare_app->add_flag("--no-structural", cma.no_structural, "graph: match blocks by the correlation alone (compare.graph.structural_match off)");
  compare_app->add_option("--fold-min", cma.fold_min, "graph: the fewest identical blocks a region folds with, 0 for none (compare.graph.fold_min_blocks)")->check(CLI::NonNegativeNumber);
  cli::DiffArgs dfa;
  CLI::App* diff_app = app.add_subcommand("diff", "Where two programs differ, kind by kind as Ghidra's Program Diff finds it; exit 0 if nowhere, 1 if anywhere, 2 on an error");
  diff_app->add_option("target", dfa.target, "A project (.gpr), or a .gzf")->required();
  diff_app->add_option("a", dfa.a, "The first program's path in the project")->required();
  diff_app->add_option("b", dfa.b, "The second program's path in the project (in --b-target where given; empty for a .gzf)")->required();
  diff_app->add_option("--b-target", dfa.b_target, "The second program's own project (.gpr) or .gzf, where it isn't the first's");
  diff_app->add_option("--b-version", dfa.b_version, "The second program as this version of its versioned file (b empty: the first program's own)");
  diff_app->add_option("--b-backup", dfa.b_backup, "The second program as the version a Save kept in the sidecar (b empty: the first program's own)");
  diff_app->add_option("--kind", dfa.kinds, "Only this kind (again for more): program_context, bytes, code_units, eol_comments, pre_comments, post_comments, plate_comments, "
                       "repeatable_comments, references, equates, labels, functions, bookmarks, properties, function_tags, source_map");
  diff_app->add_option("--align", dfa.align, "How the second's addresses meet the first's: same (Ghidra's), image-base, or blocks (matched by name and file offset)")
      ->check(CLI::IsMember({"same", "image-base", "blocks"}))
      ->capture_default_str();
  diff_app->add_option("--within", dfa.within, "Only the first program's addresses or FIRST..LAST ranges");
  diff_app->add_flag("--geryon-maps", dfa.geryon_maps, "Geryon's own property maps (provenance, overwritten values, decompiler options) as property differences too");
  diff_app->add_flag("--json", dfa.json, "One JSON object: the memory in common and in one alone, and each kind's ranges");
  diff_app->add_option("-o,--output", dfa.output, "Write to a file instead of stdout");
  cli::MatchArgs mta;
  CLI::App* match_app = app.add_subcommand("match", "Pair the functions of two programs by the matchers the settings turn on (match.<matcher>), each with a similarity and a confidence");
  match_app->add_option("target", mta.target, "A project (.gpr), or a .gzf")->required();
  match_app->add_option("a", mta.a, "The first program's path in the project")->required();
  match_app->add_option("b", mta.b, "The second program's path in the project (in --b-target where given; empty for a .gzf)")->required();
  match_app->add_option("--b-target", mta.b_target, "The second program's own project (.gpr) or .gzf, where it isn't the first's");
  match_app->add_option("--matcher", mta.only, "Only this matcher (again for more): exact_bytes, exact_instructions, names, references, calls, structure");
  match_app->add_option("--min-function-size", mta.min_function_size, "The exact matchers' smallest function, in addresses (match.min_function_size)");
  match_app->add_flag("--no-similarity", mta.no_similarity, "Don't work out each pair's similarity (the instruction correlation)");
  match_app->add_flag("--json", mta.json, "A JSON line each: pairs, data, and the functions each program has alone");
  match_app->add_option("-o,--output", mta.output, "Write to a file instead of stdout");
  match_app->add_option("--port", mta.port,
                        "Write a ChangeSet of what the second program's matched functions and data carry into the first (port.<what>), to apply with "
                        "`geryon-cli edit` and --from-program");
  match_app->add_flag("--port-all", mta.port_all, "Port every pair, not just the confident ones (port.confident_only)");
  match_app->add_option("--port-signature", mta.port_signature, "What Port does with signatures: none, skeleton or full (port.signature)");
  match_app->add_flag("--keep", mta.keep,
                      "Keep the matches in the first program's project (its sidecar), with the decisions kept before carried over");
  match_app->add_option("--accept", mta.accept, "Accept a pair, <a entry>=<b entry>: taken first whenever these programs are matched (again for more)");
  match_app->add_option("--reject", mta.reject, "Reject a pair, <a entry>=<b entry>: never made (again for more)");
  match_app->add_option("--manual", mta.manual, "Pair two functions by hand, <a entry>=<b entry> (again for more)");
  match_app->add_option("--import", mta.import_bindiff, "Take a BinDiff result's (.BinDiff) pairs first, as imported ones");
  match_app->add_option("--bindiff", mta.bindiff, "Write the pairs matched (none rejected) as a BinDiff result, .BinDiff");
  match_app->add_flag("--triage", mta.triage,
                      "Triage the Changes: the changed pairs through the AI, each given a kind, an interest from 0 to 3, a line and a confidence; "
                      "a batch kept in the first program's project");
  match_app->add_option("--profile", mta.triage_profile, "--triage: a profile or a role (ai.batch.profile, the batch role, if none)");
  match_app->add_option("--profiles", mta.profiles_file, "--triage: profiles from this file, in place of ai.toml");
  match_app->add_flag("--yes", mta.yes, "--triage: let a host that isn't trusted be sent to without asking (kept for the project)");
  match_app->add_option("--max-tokens", mta.max_tokens, "--triage: stop once this many tokens are spent");
  match_app->add_option("--max-cost", mta.max_cost, "--triage: stop once it has cost this many dollars (where the profile's prices are known)");
  match_app->add_option("--concurrency", mta.concurrency, "--triage: this many pairs at once (the profile's max_concurrency if none)");
  match_app->add_flag("--fresh", mta.fresh, "Match without the decisions kept for these programs (accepted pairs taken first, rejected ones never made)");
  match_app->add_option("--port-variables", mta.port_variables,
                        "What Port does with the variables Pinning matches, each pair decompiled: none, skeleton or full (port.variables)");
  cli::BinDiffArgs bda;
  CLI::App* bindiff_app = app.add_subcommand("bindiff", "BinDiff interop: export, a program as a BinExport file; read, a BinExport file or a .BinDiff result read back and checked against its format's rules (exit 1 on a problem); match --bindiff and --import write and take results");
  bindiff_app->add_option("action", bda.action, "export or read")->required();
  bindiff_app->add_option("target", bda.target, "export: a project (.gpr) or .gzf; read: a .BinExport or .BinDiff file")->required();
  bindiff_app->add_option("program", bda.program, "export: the program's path in the project");
  bindiff_app->add_option("-o,--output", bda.output, "export: the .BinExport to write");
  bindiff_app->add_flag("--json", bda.json, "read: a JSON object");
  cli::ExportArgs exa;
  CLI::App* export_app = app.add_subcommand("export", "Write a program out: GZF, XML, the original file with its patches, raw bytes, Intel HEX, S-records, decompiled C");
  export_app->add_option("target", exa.target, "A project (.gpr), a program item directory or a .gzf");
  export_app->add_option("program", exa.program, "With a project: the program's path in it");
  export_app->add_option("--format", exa.format, "gzf, xml, original, raw, ihex, srec, text, html or c (--list says what each is)");
  export_app->add_option("-o,--output", exa.output, "Where to write it");
  export_app->add_option("--within", exa.within, "Only these addresses or FIRST..LAST ranges (raw, ihex, srec, text, html, xml; c: the functions whose entries they hold)");
  export_app->add_option("--set", exa.set, "A format option, key=value: original modified=false, directory=true; raw loaded_only=true; ihex/srec record_size=32, align=true, space=ram; xml user=true, or a section off (data=false, functions=false, memory_contents=false …); "
                         "c header=false, types=false, globals=false, helpers=false, addresses=false, compilable=true, comment_style=c|cplusplus, "
                         "tags=A,B, exclude_tags=false, skip_library=true");
  export_app->add_flag("--list", exa.list, "List the formats");

  cli::PatchArgs pta;
  CLI::App* patch_app = app.add_subcommand("patch", "A program's patches: list them, export them, or apply a patch file");
  patch_app->require_subcommand(1);
  CLI::App* patch_list = patch_app->add_subcommand("list", "A JSON line a patch: address, length, original and current bytes, its record");
  CLI::App* patch_export = patch_app->add_subcommand("export", "The patches as a ChangeSet of patch ops, or as an x64dbg .1337 file");
  for (CLI::App* sub : {patch_list, patch_export}) {
    sub->add_option("target", pta.target, "A project (.gpr), a program item directory or a .gzf")->required();
    sub->add_option("program", pta.program, "With a project: the program's path in it");
    sub->add_flag("--recorded-only", pta.recorded_only, "Only the patches a record explains");
    sub->add_flag("--unrecorded-only", pta.unrecorded_only, "Only the changes no record explains");
    sub->add_option("-o,--output", pta.output, "Write to a file instead of stdout");
  }
  patch_export->add_option("--format", pta.format, "changeset or 1337")->check(CLI::IsMember({"changeset", "1337"}))->capture_default_str();
  CLI::App* patch_apply = patch_app->add_subcommand("apply", "Apply an x64dbg .1337 file or a ChangeSet as one step of undo, and save");
  patch_apply->add_option("project", pta.target, "The project")->required();
  patch_apply->add_option("program", pta.program, "The program's path in the project")->required();
  patch_apply->add_option("file", pta.file, "A .1337 file, or a ChangeSet")->required();
  patch_apply->add_flag("--force", pta.force, ".1337: patch even where a byte isn't the file's old one");
  patch_apply->add_option("--note", pta.note, "Each patch's note (\"from FILE\" if none)");
  for (CLI::App* sub : {patch_export, patch_apply}) {
    sub->add_option("--offsets", pta.offsets, ".1337: its numbers are rva (from the image base, as x64dbg writes them) or file (offsets in the file)")
        ->check(CLI::IsMember({"rva", "file"}))
        ->capture_default_str();
  }

  cli::SearchArgs sa;
  CLI::App* search_app = app.add_subcommand("search", "Search a program as the Search panel does: a JSON line a match");
  search_app->add_option("target", sa.target, "A project (.gpr), a program item directory or a .gzf")->required();
  search_app->add_option("program", sa.program, "With a project: the program's path in it; \"-\" for none")->required();
  search_app->add_option("mode", sa.mode, "bytes, text, instructions, assembly, similar, scalars, references, tables, strings or charsets")->required();
  search_app->add_option("query", sa.query,
                         "What to look for: the bytes or text; instructions a line each, by \";\"; assembly: instructions with `Q1` wildcards, by \";\"; "
                         "similar: FIRST..LAST; scalars: values and ranges; "
                         "references: addresses and ranges, by commas; strings: \"\"; charsets: an address (the data item there, else "
                         "strings.charset_picker.bytes) or FIRST..LAST, read in each charset, the most readable first");
  search_app->add_option("--max", sa.max, "Matches at most")->capture_default_str();
  search_app->add_option("--regions", sa.regions, "loaded, other or all blocks")->capture_default_str();
  search_app->add_option("--within", sa.within, "Only within these addresses or FIRST..LAST ranges");
  search_app->add_option("-o,--output", sa.output, "Write to a file instead of stdout");
  search_app->add_option("--format", sa.format, "bytes: hex, binary, value, float, double, string or regex")->capture_default_str();
  search_app->add_option("--size", sa.size, "bytes, value: 1 to 8 or 16 bytes")->capture_default_str();
  search_app->add_flag("--unsigned", sa.is_unsigned, "bytes, value: unsigned");
  search_app->add_option("--endian", sa.endian, "big or little; the program's by default");
  search_app->add_option("--charset", sa.charset, "bytes, string: the charset")->capture_default_str();
  search_app->add_flag("--case", sa.case_sensitive, "Match case");
  search_app->add_flag("--escapes", sa.escapes, "bytes, string: \\n, \\xHH and the like");
  search_app->add_option("--align", sa.align, "Only at multiples of this (references, tables: the language's by default; strings: 1)");
  search_app->add_option("--code-units", sa.code_units, "bytes: only in instructions, defined or undefined")->delimiter(',');
  search_app->add_option("--match", sa.match, "text, instructions: glob, contains, starts_with, exact or regex")->capture_default_str();
  search_app->add_flag("--whole-word", sa.whole_word, "text: whole words");
  search_app->add_flag("--displayed", sa.displayed, "text: every field as laid out, not the fields chosen");
  search_app->add_option("--fields", sa.fields, "text: comments, plate, pre, eol, repeatable, post, labels, functions, mnemonics, operands, data-mnemonics, data-values")
      ->delimiter(',');
  search_app->add_option("--gap", sa.gap, "instructions: what \"...\" lets come between")->capture_default_str();
  search_app->add_option("--mask", sa.mask, "similar: operands, scalars, addresses, data")->delimiter(',');
  search_app->add_flag("--instructions-only", sa.instructions_only, "similar: leave data out");
  search_app->add_flag("--pattern", sa.pattern_only, "similar: print the pattern as Ghidra's strings; assembly: each line's encodings; not searching");
  search_app->add_option("--at", sa.at, "assembly: assemble as if at this address (what branch distances are from); the scope's start by default");
  search_app->add_flag("--code-only", sa.code_only, "assembly: only where each line's instruction starts, as disassembled");
  search_app->add_flag("--no-instructions", sa.no_instructions, "scalars: not in instructions");
  search_app->add_flag("--no-data", sa.no_data, "scalars: not in data");
  search_app->add_flag("--include-referenced", sa.include_referenced, "scalars: operands with references too");
  search_app->add_flag("--image-relative", sa.image_relative, "references: 32-bit image-base offsets too");
  search_app->add_flag("--no-pointers", sa.no_pointers, "references: not pointers");
  search_app->add_option("--min-length", sa.min_length, "tables: entries at least (3); strings: characters at least (5)");
  search_app->add_option("--skip", sa.skip, "tables: bytes between entries")->capture_default_str();
  search_app->add_flag("--no-null", sa.no_null, "strings: not only those ending with a NUL");
  search_app->add_flag("--pascal", sa.pascal, "strings: Pascal strings (PascalStringSearcher), in place of the others");
  search_app->add_flag("--no-ascii", sa.no_ascii, "strings: only the --charsets");
  search_app->add_option("--charsets", sa.charsets, "strings: other charsets, as Encoded Strings finds them; charsets: those to read in (all by default)")->delimiter(',');
  search_app->add_flag("--defined", sa.defined, "strings: defined strings found again too");
  search_app->add_option("--word-model", sa.word_model, "strings: a .sng word model (a file, or a name in the install's stringngrams), for each match's Is Word");
  search_app->add_flag("--words-only", sa.words_only, "strings: only those the word model takes for words");
  search_app->add_flag("--no-align-start", sa.no_align_start, "strings, --charsets: start anywhere, not at the characters' alignment");
  search_app->add_flag("--no-break-on-ref", sa.no_break_on_ref, "strings, --charsets: don't cut a string short at an address referred to");
  search_app->add_flag("--keep-codec-errors", sa.keep_codec_errors, "strings, --charsets: keep strings that don't decode");
  search_app->add_flag("--keep-control", sa.keep_control, "strings, --charsets: keep strings with control characters other than tab, CR and LF");
  search_app->add_option("--required-script", sa.required_script, "strings, --charsets: only strings with this script (Java's name: HAN, CYRILLIC …)");
  search_app->add_flag("--no-latin", sa.no_latin, "strings, --charsets: leave out strings with Latin letters");
  search_app->add_flag("--no-common", sa.no_common, "strings, --charsets: leave out strings with Common characters (digits, punctuation)");
  search_app->add_flag("--no-other-scripts", sa.no_other_scripts, "strings, --charsets: leave out strings with scripts other than these");
  search_app->add_flag("--require-valid", sa.require_valid, "strings, --charsets: only strings the word model's trigrams take for valid");

  cli::CallsArgs ca;
  CLI::App* calls_app = app.add_subcommand("calls", "Call trees and the call graph's sets for tools/oracle/graphs/calltree-check.py");
  calls_app->group("");  // a developer check, not listed
  calls_app->add_option("target", ca.target, "A project (.gpr), a program item directory or a .gzf")->required();
  calls_app->add_option("program", ca.program, "With a project: the program's path in it");
  calls_app->add_option("--max", ca.max, "Functions the trees start from at most (every Nth)");
  calls_app->add_option("--depth", ca.depth, "Levels of children with Ghidra's default options (3)");
  calls_app->add_option("-o,--output", ca.output, "Write to a file instead of stdout");

  cli::ProgramGraphArgs pga;
  CLI::App* program_graph = app.add_subcommand("program-graph", "The Graph menu's graphs for tools/oracle/graphs/program-graph-check.py");
  program_graph->group("");  // a developer check, not listed
  program_graph->add_option("target", pga.target, "A project (.gpr), a program item directory or a .gzf")->required();
  program_graph->add_option("program", pga.program, "With a project: the program's path in it");
  program_graph->add_option("--graph", pga.graph, "block, code, call or data (block)");
  program_graph->add_option("--model", pga.model, "A block model by Ghidra's name (Simple Block; Isolated Entry for call)");
  program_graph->add_option("--direction", pga.direction, "Data References: both, to or from (both)");
  program_graph->add_option("--selection", pga.selection, "A selected range first-last, \"[space:]hex\" (repeatable)");
  program_graph->add_option("--location", pga.location, "The location, \"[space:]hex\"");
  program_graph->add_flag("--nexus", pga.nexus, "Graph Entry Point Nexus");
  program_graph->add_option("--code-lines", pga.code_lines, "Max Code Lines Displayed (10)");
  program_graph->add_option("--depth", pga.depth, "Max Reference Depth (1; 0 for no limit)");
  program_graph->add_option("--cases", pga.cases, "OracleProgramGraphs.java's records: each one's graph instead");
  program_graph->add_option("-o,--output", pga.output, "Write to a file instead of stdout");

  cli::DataGraphArgs dga;
  CLI::App* data_graph = app.add_subcommand("data-graph", "Display as Graph's type graphs and the Data Graph for tools/oracle/graphs/data-graph-check.py");
  data_graph->group("");  // a developer check, not listed
  data_graph->add_option("target", dga.target, "A project (.gpr), a program item directory or a .gzf")->required();
  data_graph->add_option("program", dga.program, "With a project: the program's path in it");
  data_graph->add_option("--type", dga.types, "A type to graph by its path (repeatable)");
  data_graph->add_flag("--additions", dga.additions, "The type graph with Geryon's additions, not Ghidra's");
  data_graph->add_option("--start", dga.start, "A data item to explore, \"[space:]hex\"");
  data_graph->add_option("--op", dga.ops, "What to explore from it: out, in, row:<i.j...>, out2, in2 (repeatable)");
  data_graph->add_option("--cases", dga.cases, "OracleDataGraphs.java's records: each one's graph instead");
  data_graph->add_option("-o,--output", dga.output, "Write to a file instead of stdout");

  cli::PcodeGraphArgs pcg;
  bool pcg_ghidra_options = false;
  CLI::App* pcode_graph = app.add_subcommand("pcode-graph", "The decompiler's p-code graphs for tools/oracle/graphs/pcode-graph-check.py");
  pcode_graph->group("");  // a developer check, not listed
  pcode_graph->add_option("target", pcg.target, "A project (.gpr), a program item directory or a .gzf")->required();
  pcode_graph->add_option("program", pcg.program, "With a project: the program's path in it");
  pcode_graph->add_option("--function", pcg.function, "The function, by its entry \"[space:]hex\" or its name");
  pcode_graph->add_option("--graph", pcg.graph, "cfg, dfg, combined, selected or slice (cfg)");
  pcode_graph->add_option("--style", pcg.style, "The simplification style (decompile)");
  pcode_graph->add_option("--at", pcg.at, "A control flow graph's location, or Selected's address, \"[space:]hex\"");
  pcode_graph->add_option("--varnode", pcg.varnode, "A slice's varnode, by the decompiler's reference to it");
  pcode_graph->add_flag("--backward", pcg.backward, "A slice backward, not forward");
  pcode_graph->add_flag("--improved", pcg.improved, "With Geryon's additions, not Ghidra's graph exactly");
  pcode_graph->add_option("--code-lines", pcg.code_lines, "Max Code Lines Displayed (10)");
  pcode_graph->add_option("--cases", pcg.cases, "OraclePcodeGraphs.java's records: each one's graph instead");
  pcode_graph->add_option("--jobs", pcg.jobs, "Decompiler processes (2)");
  pcode_graph->add_option("--timeout", pcg.timeout, "Seconds a function may take (60)");
  pcode_graph->add_flag("--ghidra-options", pcg_ghidra_options, "A headless script's decompiler options, to compare with it");
  pcode_graph->add_option("-o,--output", pcg.output, "Write to a file instead of stdout");

  std::string cf_cases;
  CLI::App* check_flows = app.add_subcommand("check-flows", "Flow selections for tools/oracle/flow-check.py");
  check_flows->group("");  // a developer check, not listed
  check_flows->add_option("target", da.target, "A project (.gpr), a program item directory or a .gzf")->required();
  check_flows->add_option("program", da.program, "With a project: the program's path in it");
  check_flows->add_option("cases", cf_cases, "Cases (JSON lines)")->required();
  check_flows->add_option("-o,--output", da.output, "Results (JSON lines)")->required();

  std::string cs_in, cs_out;
  CLI::App* check_strings = app.add_subcommand("check-strings", "Render byte strings for tools/oracle/string-check.py");
  check_strings->group("");  // a developer check, not listed
  check_strings->add_option("cases", cs_in, "Cases (JSON lines)")->required();
  check_strings->add_option("-o,--output", cs_out, "Results (JSON lines)")->required();

  std::string cv_in, cv_out;
  CLI::App* check_values = app.add_subcommand("check-values", "Encode values for tools/oracle/value-check.py");
  check_values->group("");  // a developer check, not listed
  check_values->add_option("cases", cv_in, "Cases (JSON lines)")->required();
  check_values->add_option("-o,--output", cv_out, "Results (JSON lines)")->required();

  CLI11_PARSE(app, argc, argv);
  if (check_strings->parsed()) return cli::run_check_strings(cs_in, cs_out);
  if (check_values->parsed()) return cli::run_check_values(cv_in, cv_out);
  // These need no settings, nor anyone's configuration.
  if (cs_reference->parsed()) return cli::run_changeset_reference();
  if (cs_check->parsed()) return cli::run_changeset_check(csa);
  if (cs_show->parsed()) return cli::run_changeset_show(csa);
  if (cs_convert->parsed()) return cli::run_changeset_convert(csa);
  if (cs_diff->parsed()) return cli::run_changeset_diff(csa);

  settings::Registry registry;
  if (auto r = geryon::app::register_all_settings(registry); !r) {
    std::fprintf(stderr, "internal error registering settings: %s\n", r.error().to_string().c_str());
    return 70;
  }
  settings::Store store(registry);

  // The reference must not depend on anyone's configuration files.
  const bool reference_only = config->parsed() && config->got_subcommand("reference");
  const settings::StandardDirs dirs = settings::standard_dirs();
  std::vector<settings::Diagnostic> diags;
  if (!reference_only) {
    diags = settings::load_standard(store, dirs);
    geryon::app::use_ghidra_preferences(store);
    geryon::importer::setup_containers(store);
  }
  if (auto level = parse_log_level(store.get(settings::keys::log_level))) set_log_level(*level);

  if (doctor->parsed()) return cli::run_doctor(store, dirs, diags, doctor_json);
  if (dump->parsed()) return cli::run_dump(store, da);
  if (dwarf->parsed()) return cli::run_dwarf(store, dwa);
  if (pdb->parsed()) return cli::run_pdb(pdb_file, pdb_output);
  aa.pdb_symbol_search_given = pdb_search->count() > 0;
  aa.function_id_added_given = fid_added->count() > 0;
  aa.function_id_inactive_given = fid_inactive->count() > 0;
  if (bench->parsed()) return cli::run_bench_listing(store, da);
  if (autostruct->parsed()) return cli::run_auto_struct(store, asa);
  // new DecompileOptions(), which headless scripts and the goldens use: no grabFromProgram, and
  // only the comments Ghidra shows by default. In this run's store only.
  const auto ghidra_decompile_options = [&]() -> bool {
    for (const char* key : {"decompiler.display.comments.eol", "decompiler.display.comments.post"}) {
      if (auto r = store.set(key, false, settings::Scope::User); !r) return false;
    }
    return store.set("decompiler.expert.prototype_evaluation", std::string("default"), settings::Scope::User).has_value();
  };
  if (graph_app->parsed()) return cli::run_graph(store, ga);
  if (evidence->parsed()) {
    if (eva.ghidra_options && !ghidra_decompile_options()) return 1;
    return cli::run_evidence(store, eva);
  }
  if (decomp->parsed()) {
    if (dca.ghidra_comments && !ghidra_decompile_options()) return 1;
    return cli::run_decompile(store, dca);
  }
  if (check_flows->parsed()) return cli::run_check_flows(store, da, cf_cases);
  if (blocks_app->parsed()) return cli::run_blocks(store, bla);
  if (calls_app->parsed()) return cli::run_calls(store, ca);
  if (export_app->parsed()) return cli::run_export(store, exa);
  if (compare_app->parsed()) return cli::run_compare(store, cma);
  if (diff_app->parsed()) return cli::run_diff(store, dfa);
  if (match_app->parsed()) return cli::run_match(store, mta);
  if (bindiff_app->parsed()) return cli::run_bindiff(store, bda);
  if (asm_app->parsed()) {
    asm_args.action = asm_line->parsed()             ? "line"
                      : asm_assemble_cases->parsed() ? "assemble"
                      : asm_solve->parsed()     ? "solve"
                      : asm_resolve->parsed() ? "resolve"
                      : asm_wild->parsed()    ? "wild"
                      : asm_parse->parsed()   ? "parse"
                      : asm_grammar->parsed() ? "grammar"
                                              : "model";
    return cli::run_asm(store, asm_args);
  }
  if (patch_app->parsed()) {
    pta.action = patch_list->parsed() ? "list" : patch_export->parsed() ? "export" : "apply";
    return cli::run_patch(store, pta);
  }
  if (search_app->parsed()) {
    if (sa.program == "-") sa.program.clear();
    return cli::run_search(store, sa);
  }
  if (program_graph->parsed()) return cli::run_program_graph(store, pga);
  if (data_graph->parsed()) return cli::run_data_graph(store, dga);
  if (pcode_graph->parsed()) {
    if (pcg_ghidra_options && !ghidra_decompile_options()) return 1;
    return cli::run_pcode_graph(store, pcg);
  }
  if (proj->parsed()) {
    if (p_setlang->parsed()) return cli::run_set_language(store, sla);
    for (CLI::App* sub : proj->get_subcommands()) pa.action = sub->get_name();
    return cli::run_project(store, pa);
  }
  if (*gscript) {
    return cli::run_ghidra_script(store, gsa);
  }
  if (edit->parsed()) return cli::run_edit(store, ea);
  if (imp->parsed()) return cli::run_import(store, ia);
  if (fidc->parsed()) return cli::run_fid(store, fid);
  if (sarifc->parsed()) return cli::run_sarif(store, sarif);
  if (fsc->parsed()) return cli::run_fs(store, fa);
  if (cs_apply->parsed()) {
    cse.one_step = true;
    return cli::run_edit(store, cse);
  }
  if (analyze->parsed()) return cli::run_analyze(store, aa);
  if (demangle->parsed()) return cli::run_demangle(store, dm);
  if (mcp_cmd->parsed()) return cli::run_mcp(store, mcp_args);
  if (ai_cmd->parsed()) {
    for (CLI::App* sub : ai_cmd->get_subcommands()) ai.action = sub->get_name();
    for (CLI::App* sub : ai_key->get_subcommands()) ai.key_action = sub->get_name();
    return cli::run_ai(store, ai);
  }
#ifdef GERYON_SCRIPTING
  if (run->parsed()) {
    ra.script_and_args = run->remaining();
    return cli::run_script(store, ra);
  }
#endif
  if (types_cmd->parsed()) {
    for (CLI::App* sub : types_cmd->get_subcommands()) tya.action = sub->get_name();
    return cli::run_types(store, tya);
  }
  if (dbc->parsed()) {
    for (CLI::App* sub : dbc->get_subcommands()) dba.action = sub->get_name();
    return cli::run_db(store, dba);
  }

  for (CLI::App* sub : config->get_subcommands()) cfg.action = sub->get_name();
  return cli::run_config(store, dirs, diags, cfg);
}
