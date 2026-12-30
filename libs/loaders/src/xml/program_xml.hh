#pragma once

// ProgramXmlMgr: the XML Input Format's probe (getProgramInfo) and its read, each section
// handed to its manager in document order, as Ghidra's does.

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/changeset/changeset.hh"
#include "geryon/loaders/loader.hh"
#include "xml_address.hh"
#include "xml_document.hh"

namespace geryon::loaders::xml {

/// ProgramInfo, as the probe reads it.
struct ProgramInfo {
  std::optional<std::string> program_name, exe_path, exe_format, image_base;
  std::optional<std::string> user, tool, normalized_tool, timestamp, version;
  std::optional<std::string> language, compiler_spec;  ///< LANGUAGE_PROVIDER's, when it named one
  std::optional<std::string> processor_name, family, address_model, endian;
  int dtd_version = 0;

  [[nodiscard]] bool ida_pro() const;
  /// isOldXml: no program_dtd version of 1 or more, unless INFO_SOURCE's VERSION is "2.1 Dev".
  [[nodiscard]] bool old_xml() const { return dtd_version < 1 && version != std::optional<std::string>("2.1 Dev"); }
};

/// getProgramInfo over a parse: none for a file with no PROGRAM before PROCESSOR (or the end).
/// What the parse failed with, or the language check threw, is a JavaError.
[[nodiscard]] std::optional<ProgramInfo> probe(std::shared_ptr<const Document> doc, const lang::LanguageRegistry& languages);

/// XmlProgramOptions: what each section's option says, and the overwrite flags Add to Program has.
struct XmlOptions {
  bool memory_blocks = true, memory_contents = true, instructions = true, data = true, symbols = true, equates = true, comments = true,
       properties = true, bookmarks = true, trees = true, references = true, functions = true, registers = true, relocations = true,
       entry_points = true, external_libraries = true;
  bool overwrite_memory = false, overwrite_data = true, overwrite_symbols = true, overwrite_properties = true, overwrite_bookmarks = true,
       overwrite_references = true;
  bool add_to = false;
};

/// The options' names, in getOptions' order (the overwrite ones only for Add to Program).
[[nodiscard]] std::vector<Option> xml_options(bool load_into);
/// setOptions: OptionException's message for a value that isn't a boolean or a name it doesn't know.
[[nodiscard]] Result<XmlOptions> read_options(const std::vector<Option>& options);

/// XmlMessageLog: appendMsg prefixes "Line #N - ", N the next unread event's line (none at the end).
class XmlLog {
 public:
  void set_parser(PullParser* parser) { parser_ = parser; }
  void append(std::string message);
  /// appendException: the message, then printStackTrace's lines without the frames.
  void append_exception(const JavaError& e);
  [[nodiscard]] MessageLog& log() { return log_; }

 private:
  PullParser* parser_ = nullptr;
  MessageLog log_;
};

/// What every section reads and writes through.
struct Context {
  ProgramSink& sink;
  const Language& language;
  const LoadRequest& request;
  XmlOptions options;
  XmlLog& log;
  PullParser* parser = nullptr;
  /// The XML's folder, where its MEMORY_CONTENTS files are (file.getParent()).
  std::string directory;
  const ProgramInfo& info;
  /// The program's address factory, the overlays its blocks make included.
  Addresses& addresses;
  /// AddressMap.getImageBase's offset, in the default space.
  std::uint64_t image_base = 0;
  /// Program.getName: what a new tree's root module is called.
  std::string program_name;
  /// The files MEMORY_CONTENTS read, attached to the sink by these names, and their sizes.
  std::map<std::string, std::uint64_t> attachments = {};

  /// An item applied now, its error a JavaError of `type` with the op's message.
  changeset::Value apply(std::string op, changeset::Value::Object fields, std::string_view type = "java.lang.IllegalArgumentException");
  /// The same, its error given back for the section to log or throw.
  Result<changeset::Value> try_apply(std::string op, changeset::Value::Object fields);
};

/// ProgramXmlMgr.read: the pre-steps, every section in document order, the second symbol pass if
/// asked for, and the default tree. A JavaError is what Java's read throws.
void read_program(Context& ctx, std::shared_ptr<const Document> doc, const std::function<std::shared_ptr<const Document>()>& reparse);

}  // namespace geryon::loaders::xml
