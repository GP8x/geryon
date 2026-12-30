// libFuzzer harness for what the data type tools read from outside: a C header, parsed in Ghidra's
// mode and in the standards mode into an archive (the user's own header, which may be anyone's),
// and an AI's answer about a type, read against a structure, a union and an enum.
//
// The first byte picks which (and, for a header, whether the standards mode predefines its set);
// the rest is the input.

#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/actions.hh"
#include "geryon/ai/type_action.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/compat/compat.hh"
#include "geryon/cparse/parse_job.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"

using namespace geryon;
using nlohmann::json;

namespace {

std::unique_ptr<edit::Editor> empty_archive() {
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  if (!store) return nullptr;
  auto editor = edit::Editor::open_archive(*store, "fuzz", edit::ArchiveKind::File, profile);
  return editor ? std::move(*editor) : nullptr;
}

/// A directory of the process's own for the header.
const std::filesystem::path& work_dir() {
  static const std::filesystem::path dir = [] {
    std::filesystem::path d = std::filesystem::temp_directory_path() / ("geryon-types-fuzz-" + std::to_string(::getpid()));
    std::filesystem::create_directories(d);
    return d;
  }();
  return dir;
}

/// A structure (with undefined bytes), a union and an enum, as Ask AI's context has them.
const std::vector<json>& snapshots() {
  static const std::vector<json> all = [] {
    std::vector<json> out;
    auto ed = empty_archive();
    if (ed == nullptr) return out;
    auto changes = changeset::from_json(R"({"changeset": 1, "label": "Types", "items": [
      {"op": "type_define", "kind": "struct", "path": "/T/point", "members": [{"type": "int", "name": "x"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "char"}]},
      {"op": "type_define", "kind": "union", "path": "/T/u", "members": [{"type": "int", "name": "i"}, {"type": "float"}]},
      {"op": "type_define", "kind": "enum", "path": "/T/mode", "length": 4, "values": [{"name": "A", "value": 0}, {"name": "B", "value": -1}]}]})");
    if (!changes || !changeset::apply_to_archive(*ed, *changes)) return out;
    for (const char* path : {"/T/point", "/T/u", "/T/mode"}) {
      ai::TypeSubject subject;
      subject.types = &ed->types();
      subject.id = ed->types().listed_named(path)->id;
      subject.path = path;
      out.push_back(ai::type_context(subject, {})["type"]);
    }
    return out;
  }();
  return all;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) return 0;
  const std::string_view text(reinterpret_cast<const char*>(data + 1), size - 1);
  switch (data[0] % 3) {
    case 0:
    case 1: {
      const std::filesystem::path header = work_dir() / "fuzz.h";
      {
        std::ofstream out(header, std::ios::binary | std::ios::trunc);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
      }
      cparse::ParseJob job;
      job.more_files = {header.string()};
      job.working_dir = work_dir();
      job.mode = data[0] % 3 == 0 ? cparse::ParseMode::Ghidra : cparse::ParseMode::Standard;
      // The standards mode with no predefined set, or the archive's default one.
      if ((data[0] & 0x80) == 0) job.standard.predefined = "none";
      auto ed = empty_archive();
      if (ed == nullptr) return 0;
      // Ghidra's preprocessor grinds through some inputs for as long as Java would (a macro calling
      // itself); what's sought here is a crash, so a parse is canceled after a second.
      std::atomic<bool> stop{false};
      const auto started = std::chrono::steady_clock::now();
      cparse::ParseMonitor monitor;
      monitor.cancel = &stop;
      monitor.progress = [&](const cparse::ParseProgress&) {
        if (std::chrono::steady_clock::now() - started > std::chrono::seconds(1)) stop = true;
      };
      (void)cparse::parse_into(*ed, job, "fuzz", &monitor);
      break;
    }
    case 2: {
      auto answer = ai::answer_json(text);
      if (!answer) return 0;
      (void)ai::check_shape(ai::type_action(), *answer);
      for (const json& type : snapshots()) {
        const ai::ReadAnswer read = ai::read_type_answer(*answer, type);
        for (const ai::Proposal& p : read.proposals) (void)ai::proposal_from_json(ai::proposal_to_json(p, "", ""));
      }
      break;
    }
  }
  return 0;
}
