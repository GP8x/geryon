// libFuzzer harness for the SARIF log reader (libs/formats/sarif): the input is a log as a static
// analyzer writes one, read and walked whole (every result's message, locations, code flow steps
// and properties, and its rule). Seed it with SARIF files: GCC's -fanalyzer
// -fdiagnostics-format=sarif-file, clang's, and Ghidra's exports (tools/oracle/sarif-check.py keeps
// those under its work directory).

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "geryon/formats/sarif.hh"

namespace sarif = geryon::formats::sarif;

namespace {

std::size_t seen = 0;

void walk(const sarif::Location& l) {
  seen += l.logical.size() + (l.address ? 1 : 0) + (l.region ? 1 : 0) + (l.artifact ? 1 : 0);
  if (l.message) seen += l.message->size();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  const auto log = sarif::read(text);
  if (!log) return 0;
  for (const sarif::Run& run : log->runs) {
    for (const sarif::Result& r : run.results) {
      seen += r.message.size() + sarif::level_of(run, r).size();
      if (const sarif::Rule* rule = run.rule_of(r)) seen += rule->id.size();
      for (const sarif::Location& l : r.locations) walk(l);
      for (const sarif::Location& l : r.related) walk(l);
      for (const sarif::CodeFlow& f : r.code_flows) {
        for (const auto& thread : f.threads) {
          for (const sarif::FlowStep& s : thread) walk(s.location);
        }
      }
      for (const sarif::Property& p : r.properties) seen += p.name.size() + p.value.size();
    }
  }
  return seen == static_cast<std::size_t>(-1) ? 1 : 0;
}
