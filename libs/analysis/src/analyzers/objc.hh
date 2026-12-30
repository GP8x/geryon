#pragma once

// What the two Objective-C analyzers share: the program's memory as the Objective-C readers read
// it, the format checks (Objc1Constants.isObjectiveC, Objc2Constants.isObjectiveC2) and the Java
// exceptions their code throws and catches.

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/formats/objc/objc.hh"

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
}

namespace geryon::analysis::objc {

/// One of Java's exceptions, by its class's simple name, where the analyzers catch some and not
/// others.
class JavaError : public std::runtime_error {
 public:
  JavaError(std::string java_class, const std::string& message) : std::runtime_error(message), type(std::move(java_class)) {}
  std::string type;
};

/// A database failure in an edit: the analyzer's error, never one of Java's.
class EditFailure : public std::runtime_error {
 public:
  explicit EditFailure(Error e) : std::runtime_error(e.message), error(std::move(e)) {}
  Error error;
};

/// MemoryByteProvider's view of the program's memory over the default space.
class ProgramMemory final : public formats::objc::Memory {
 public:
  explicit ProgramMemory(listing::ListingModel& model);
  [[nodiscard]] bool contains(std::uint64_t offset) const override;
  [[nodiscard]] std::vector<std::uint8_t> bytes(std::uint64_t offset, std::size_t length) const override;
  [[nodiscard]] std::optional<std::uint64_t> max_offset() const override { return max_; }

 private:
  listing::ListingModel& model_;
  std::optional<std::uint64_t> max_;
};

/// Memory.getBlocks: name, start and length of each in the default space, in address order.
[[nodiscard]] std::vector<formats::objc::Block> blocks(const program::Program& p);

/// Program.getExecutableFormat.
[[nodiscard]] std::string executable_format(const program::Program& p);

/// Objc2Constants.isObjectiveC2: a Mach-O, DYLD Cache or extracted DYLD component with a block
/// whose name starts "__objc_".
[[nodiscard]] bool is_objc2(const program::Program& p);

/// Objc1Constants.isObjectiveC: a Mach-O with a block of one of getObjectiveCSectionNames' names
/// other than __data. Java's quirk: that list tests the fields' values for the prefix their names
/// have ("OBJC_SECTION_"), so it holds only that one value, and only a block named OBJC_SECTION_
/// makes a program Objective-C 1.
[[nodiscard]] bool is_objc1(const program::Program& p);

/// The block of that name (Memory.getBlock: the first so named).
[[nodiscard]] const formats::objc::Block* block_named(const std::vector<formats::objc::Block>& blocks, std::string_view name);

}  // namespace geryon::analysis::objc

namespace geryon::analysis {
class Analyzer;
/// ObjcMessageAnalyzer, from objc_message.cc.
void add_objc_message_analyzer(std::vector<std::unique_ptr<Analyzer>>& out);
}  // namespace geryon::analysis
