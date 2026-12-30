#pragma once

#include <map>
#include <string>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/decomp/process.hh"

namespace geryon::lang {
class SleighDisassembler;
}
namespace geryon::program {
class Program;
}

namespace geryon::decomp {

/// The language's and compiler spec's p-code snippets, compiled as PcodeInjectLibrary does: in
/// the order the specs give them, so their temporaries land where Ghidra's do.
class InjectLibrary {
 public:
  struct Parameter {
    std::string name;
    int size = 0;  ///< 0: any
  };
  struct Payload {
    std::vector<Parameter> inputs, outputs;
    int param_shift = 0;
    int snippet = -1;  ///< in the disassembler that compiled it; none: computed
    bool falls_through = true;
    std::string error;  ///< why it didn't compile
  };

  [[nodiscard]] static Result<InjectLibrary> load(const program::Program& program, const lang::SleighDisassembler& sleigh);
  [[nodiscard]] const Payload* find(Queries::Inject kind, const std::string& name) const;
  /// The functions call-fixups are for: <target name=...> by name, with the fixup's name.
  [[nodiscard]] const std::map<std::string, std::string>& call_fixup_targets() const { return call_fixup_targets_; }
  /// Where the language's own computed payloads have their temporaries.
  [[nodiscard]] std::uint64_t computed_unique_base() const { return computed_unique_base_; }

 private:
  std::uint64_t computed_unique_base_ = 0;
  std::map<std::pair<Queries::Inject, std::string>, Payload> payloads_;
  std::map<std::string, std::string> call_fixup_targets_;
};

}  // namespace geryon::decomp
