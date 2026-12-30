#include "bindiff_cmd.hh"

#include <cstdio>

#include "compare_cmd.hh"
#include "geryon/bindiff/binexport.hh"
#ifdef GERYON_HAVE_BINDIFF_RESULTS
#include "geryon/bindiff/bindiff_file.hh"
#endif
#include "geryon/ghidra_env/ghidra_env.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

std::string json_string(std::string_view text) {
  std::string out = "\"";
  for (const char c : text) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(c);
    } else if (static_cast<unsigned char>(c) < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof buf, "\\u%04x", c);
      out += buf;
    } else {
      out.push_back(c);
    }
  }
  return out + "\"";
}

#ifdef GERYON_HAVE_BINDIFF_RESULTS
/// `bindiff read` of a `.BinDiff` result.
int read_result(const BinDiffArgs& args) {
  auto file = bindiff::read_bindiff(args.target);
  if (!file) return report(file.error());
  if (args.json) {
    std::string problems, functions;
    for (const std::string& p : file->problems) problems += (problems.empty() ? "" : ",") + json_string(p);
    for (const bindiff::BinDiffFile::Function& f : file->functions) {
      char numbers[160];
      std::snprintf(numbers, sizeof numbers, "\"similarity\":%.6f,\"confidence\":%.6f,\"basic_blocks\":%d,\"instructions\":%d", f.similarity, f.confidence, f.basic_blocks,
                    f.instructions);
      functions += std::string(functions.empty() ? "" : ",") + "{\"address1\":" + std::to_string(f.address1) + ",\"address2\":" + std::to_string(f.address2) +
                   ",\"name1\":" + json_string(f.name1) + ",\"name2\":" + json_string(f.name2) + ",\"algorithm\":" + json_string(f.algorithm) + "," + numbers + "}";
    }
    const auto program = [](const bindiff::BinDiffFile::Program& p) {
      return "{\"filename\":" + json_string(p.filename) + ",\"exe_filename\":" + json_string(p.exe_filename) + ",\"hash\":" + json_string(p.hash) +
             ",\"functions\":" + std::to_string(p.functions) + ",\"library_functions\":" + std::to_string(p.library_functions) +
             ",\"basic_blocks\":" + std::to_string(p.basic_blocks) + ",\"instructions\":" + std::to_string(p.instructions) + ",\"calls\":" + std::to_string(p.calls) + "}";
    };
    std::printf("{\"version\":%s,\"description\":%s,\"created\":%s,\"similarity\":%.6f,\"confidence\":%.6f,\"primary\":%s,\"secondary\":%s,"
                "\"basic_block_matches\":%d,\"instruction_matches\":%d,\"problems\":[%s],\"functions\":[%s]}\n",
                json_string(file->version).c_str(), json_string(file->description).c_str(), json_string(file->created).c_str(), file->similarity, file->confidence,
                program(file->primary).c_str(), program(file->secondary).c_str(), file->basic_block_matches, file->instruction_matches, problems.c_str(),
                functions.c_str());
  } else {
    std::printf("%s against %s (%s): %zu function matches, %d basic block matches, %d instruction matches, similarity %.2f, confidence %.2f\n",
                file->primary.filename.c_str(), file->secondary.filename.c_str(), file->version.c_str(), file->functions.size(), file->basic_block_matches,
                file->instruction_matches, file->similarity, file->confidence);
    for (const std::string& p : file->problems) std::printf("problem: %s\n", p.c_str());
  }
  return file->problems.empty() ? 0 : 1;
}
#endif

}  // namespace

int run_bindiff(const settings::Store& store, const BinDiffArgs& args) {
  if (args.action == "read") {
#ifdef GERYON_HAVE_BINDIFF_RESULTS
    if (bindiff::is_sqlite(args.target)) return read_result(args);
#endif
    auto file = bindiff::read_binexport_file(args.target);
    if (!file) return report(file.error());
    if (args.json) {
      std::string problems, functions;
      for (const std::string& p : file->problems) problems += (problems.empty() ? "" : ",") + json_string(p);
      for (const bindiff::BinExportFunction& f : file->functions) {
        functions += std::string(functions.empty() ? "" : ",") + "{\"address\":" + std::to_string(f.address) + ",\"type\":" + json_string(f.type) +
                     ",\"name\":" + json_string(f.name) + ",\"blocks\":" + std::to_string(f.blocks) + ",\"edges\":" + std::to_string(f.edges) + "}";
      }
      std::printf("{\"executable_name\":%s,\"executable_id\":%s,\"architecture\":%s,\"timestamp\":%lld,\"instructions\":%d,\"basic_blocks\":%d,"
                  "\"flow_graphs\":%d,\"call_edges\":%d,\"mnemonics\":%d,\"expressions\":%d,\"operands\":%d,\"comments\":%d,\"string_references\":%d,"
                  "\"data_references\":%d,\"sections\":%d,\"libraries\":%d,\"problems\":[%s],\"functions\":[%s]}\n",
                  json_string(file->executable_name).c_str(), json_string(file->executable_id).c_str(), json_string(file->architecture).c_str(),
                  static_cast<long long>(file->timestamp), file->instructions, file->basic_blocks, file->flow_graphs, file->call_edges, file->mnemonics,
                  file->expressions, file->operands, file->comments, file->string_references, file->data_references, file->sections, file->libraries,
                  problems.c_str(), functions.c_str());
    } else {
      std::printf("%s (%s, %s): %zu functions, %d flow graphs, %d basic blocks, %d instructions, %d calls\n", file->executable_name.c_str(),
                  file->architecture.c_str(), file->executable_id.c_str(), file->functions.size(), file->flow_graphs, file->basic_blocks, file->instructions,
                  file->call_edges);
      for (const std::string& p : file->problems) std::printf("problem: %s\n", p.c_str());
    }
    return file->problems.empty() ? 0 : 1;
  }
  if (args.action != "export") return report(Error{Errc::InvalidArgument, "bindiff takes: export, read"});
  if (args.output.empty()) return report(Error{Errc::InvalidArgument, "export needs -o, the .BinExport to write"});
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto opened = open_compared(store, args.target, args.program, *languages, *install.selected->profile, *guids);
  if (!opened) return report(opened.error());
  if (auto r = bindiff::write_binexport(*opened->model, args.output); !r) return report(r.error());
  return 0;
}

}  // namespace geryon::cli
