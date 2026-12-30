#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/address.hh"

namespace geryon::decomp {

class TypeEncoder;
struct PoolParam;

/// A DataType as a language's constant pool makes them up: stored, or only for the record.
struct PoolType {
  enum class Kind { Undefined, Void, Core, Stored, Pointer, Function };
  Kind kind = Kind::Undefined;
  std::string name;  ///< a core type's, a function's
  std::int64_t stored = 0;
  int pointer_size = 0;  ///< 0: the default
  std::shared_ptr<PoolType> target;  ///< a pointer's, or a function's return
  std::string convention;
  std::vector<PoolParam> params;  ///< a function's

  [[nodiscard]] static PoolType core(std::string name);
  [[nodiscard]] static PoolType void_type();
  [[nodiscard]] static PoolType pointer_to(PoolType target);
  [[nodiscard]] static PoolType stored_type(std::int64_t id);
};

/// A pair would need PoolType whole inside its own definition, which clang won't have.
struct PoolParam {
  std::string name;
  PoolType type;
};

/// ConstantPool.Record.
struct PoolRecord {
  std::string tag = "primitive", token;
  std::optional<std::uint64_t> value;
  std::optional<std::string> bytes;
  PoolType type;
};

/// What a language computes where others have specs (its PcodeInjectLibrary subclass and
/// ConstantPool): payloads the specs mark dynamic, which read the file the program came from.
class ComputedPayloads {
 public:
  virtual ~ComputedPayloads() = default;

  /// Whether the program's language has any, and the unique space they take ahead of the specs'.
  [[nodiscard]] static bool applies(const program::Program& program);
  [[nodiscard]] static std::uint64_t unique_span(const program::Program& program);
  [[nodiscard]] static Result<std::unique_ptr<ComputedPayloads>> open(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh, std::uint64_t unique_base);

  /// A callother's payload, by the op's name.
  [[nodiscard]] virtual Result<std::vector<lang::PcodeOpData>> callother(std::string_view name, const lang::SnippetSite& site, program::Address base) const = 0;
  /// `<model>@@inject_uponentry`: the parameters moved to where the code wants them.
  [[nodiscard]] virtual Result<std::vector<lang::PcodeOpData>> parameters(program::Address base) const = 0;
  /// getRecord and Record.encode: a <cpoolrec>.
  [[nodiscard]] Result<void> constant(const std::vector<std::uint64_t>& refs, const TypeEncoder& types, Encoder& result);

 protected:
  ComputedPayloads(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh) : model_(model), sleigh_(sleigh) {}
  [[nodiscard]] virtual Result<PoolRecord> record(const std::vector<std::uint64_t>& refs) const = 0;
  /// Stored types by path ("/a/b/C"), for what's named by one.
  [[nodiscard]] std::optional<std::int64_t> type_at(const std::string& path) const;
  void index_types();

  const listing::ListingModel& model_;
  const lang::SleighDisassembler& sleigh_;

 private:
  void encode(const PoolType& type, const TypeEncoder& types, Encoder& e);

  std::map<std::string, std::int64_t, std::less<>> types_by_path_;
  std::uint64_t temporary_ids_ = 0;
};

/// The JVM's (PcodeInjectLibraryJava, ConstantPoolJava), from the class file the loader keeps in
/// the "constantPool" space.
[[nodiscard]] bool is_jvm(const program::Program& program);
inline constexpr std::uint64_t kJvmUniqueSpan = 13 * 0x100;
[[nodiscard]] Result<std::unique_ptr<ComputedPayloads>> open_jvm(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh, std::uint64_t unique_base);

/// Dalvik's (PcodeInjectLibraryDex, ConstantPoolDex), from the .dex at the start of memory.
[[nodiscard]] bool is_dalvik(const program::Program& program);
[[nodiscard]] Result<std::unique_ptr<ComputedPayloads>> open_dalvik(const listing::ListingModel& model, const lang::SleighDisassembler& sleigh);

}  // namespace geryon::decomp
