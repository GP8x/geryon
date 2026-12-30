#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/decomp/marshal.hh"
#include "geryon/decomp/process.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"

namespace geryon::decomp {

class TypeEncoder;

/// Ghidra's DecompileDebug: stands between a decompile and what answers it, writing each answer
/// down, so the function can be decompiled again from the file alone. Attach it to a bug report,
/// or replay it in a console decompiler.
class DebugDump final : public Queries {
 public:
  DebugDump(Queries& inner, const listing::ListingModel& model, const Ids& ids, const TypeEncoder& types, program::InstructionReader& instructions,
            const program::Function& function);

  /// The stored types referred to, for the type encoder to fill in.
  [[nodiscard]] std::set<std::int64_t>& referenced() { return types_used_; }
  /// The whole file. `core_types` and `options` are XML already.
  [[nodiscard]] std::string finish(std::string_view core_types, std::string_view options);

  void trace(std::string_view query) override { inner_.trace(query); }
  [[nodiscard]] std::optional<std::vector<std::uint8_t>> bytes(program::Address a, int size) override;
  [[nodiscard]] Result<void> comments(program::Address a, int types, Encoder& result) override;
  [[nodiscard]] Result<void> pcode(program::Address a, Encoder& result) override;
  [[nodiscard]] Result<void> pcode_inject(std::string_view name, Inject kind, Decoder& params, Encoder& result) override;
  [[nodiscard]] Result<void> cpool_ref(const std::vector<std::uint64_t>& refs, Encoder& result) override;
  [[nodiscard]] Result<void> mapped_symbols(program::Address a, Encoder& result) override;
  [[nodiscard]] Result<void> external_ref(program::Address a, Encoder& result) override;
  [[nodiscard]] Result<void> namespace_path(std::uint64_t id, Encoder& result) override;
  [[nodiscard]] Result<bool> name_used(std::string_view name, std::uint64_t first, std::uint64_t last) override;
  [[nodiscard]] Result<void> register_by_name(std::string_view name, Encoder& result) override { return inner_.register_by_name(name, result); }
  [[nodiscard]] std::string register_name(program::Address a, int size) override { return inner_.register_name(a, size); }
  [[nodiscard]] Result<void> tracked_registers(program::Address a, Encoder& result) override;
  [[nodiscard]] std::string user_op_name(int index) override { return inner_.user_op_name(index); }
  [[nodiscard]] Result<void> data_type(std::string_view name, std::int64_t id, Encoder& result) override;
  [[nodiscard]] std::string code_label(program::Address a) override;
  [[nodiscard]] std::optional<StringData> string_data(program::Address a, int max_chars, std::string_view type_name, std::uint64_t type_id) override;

 private:
  /// Bytes by the 16 that hold them (ByteChunk).
  struct Chunk {
    std::array<std::uint8_t, 16> value{};
    int min = 16, max = 0;
  };
  void record_bytes(program::Address a, std::span<const std::uint8_t> data);
  void record_mapped(std::uint64_t scope, std::string xml);
  void change_points(program::Address a);
  [[nodiscard]] std::string xml(const Encoder& result, bool format = true) const;
  [[nodiscard]] std::string dump_bytes() const;
  [[nodiscard]] std::string dump_types();
  [[nodiscard]] std::string dump_database() const;
  [[nodiscard]] std::string dump_context() const;
  [[nodiscard]] std::string dump_strings() const;
  [[nodiscard]] bool read_only(program::Address a) const;
  /// Whether a scope is the global one, as Ghidra collapses libraries into it.
  [[nodiscard]] std::uint64_t collapsed(std::uint64_t scope) const;

  Queries& inner_;
  const listing::ListingModel& model_;
  const Ids& ids_;
  const TypeEncoder& types_;
  program::InstructionReader& instructions_;
  const program::Function& function_;
  std::map<program::Address, Chunk> bytes_;
  std::vector<std::pair<std::uint64_t, std::optional<std::string>>> database_;  ///< by scope, in order
  std::set<std::int64_t> types_used_;
  std::vector<std::string> tracked_, constants_, overrides_, injects_;
  std::set<program::Address> change_points_;
  std::map<program::Address, StringData> strings_;
  std::string comments_;
  std::map<std::string, std::string> extensions_;
};

}  // namespace geryon::decomp
