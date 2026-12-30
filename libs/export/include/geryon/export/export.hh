#pragma once

// Export: a program, or part of it, written to a file in a format Ghidra reads
// back (GZF), Ghidra writes (Original File, raw bytes, Intel HEX) or Geryon adds (S-records, the
// listing as it shows as text or HTML, every function decompiled to C).
// Written beside the destination and renamed into place, so a failed or canceled export leaves
// whatever was there; streamed, never built whole in memory.

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address_set.hh"

namespace geryon::decomp {
class DecompilerPool;
struct DecompileSetup;
}
namespace geryon::edit {
class Editor;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
struct Function;
}

namespace geryon::exporting {

struct Format {
  std::string_view id;         ///< "gzf", "original", "raw", "ihex", "srec", "text", "html"
  std::string_view name;       ///< "Ghidra Zip File (GZF)"
  std::string_view about;      ///< what it's for, a line
  std::string_view extension;  ///< ".gzf"
  bool ghidra_reads = false;   ///< Ghidra imports it back (GZF, XML)
  bool selection = false;      ///< it can take a part of the program
};
[[nodiscard]] const std::vector<Format>& formats();
[[nodiscard]] const Format* format(std::string_view id);

/// Text and HTML: the listing's colors as CSS colors ("#rrggbb"), by listing::Style's value; a
/// style with none takes the foreground.
struct Palette {
  std::string background, foreground;
  std::vector<std::string> styles;
  /// The decompiler's syntax colors, in ClangToken's *_COLOR order.
  std::vector<std::string> code;
  /// Print-friendly: dark text on white, the light theme's hues darkened for paper. What the
  /// CLI and scripts use, and the window when asked.
  [[nodiscard]] static Palette print();
};

/// What's exported.
struct Source {
  const program::Program* program = nullptr;
  listing::ListingModel* model = nullptr;
  /// HTML, PDF: the window's theme, used when the "theme" option is "current".
  std::optional<Palette> palette;
  /// GZF: the buffer file of the program as it's to be exported (a saved item's db.N.gbf, or a
  /// copy of the latest commit).
  std::function<Result<std::filesystem::path>()> buffer_file;
  /// C: the program's decompilers, opened when first wanted; the exporter queues its
  /// functions at Batch priority, so what the window asks for goes first.
  std::function<Result<decomp::DecompilerPool*>()> decompiler;
  /// C: a function's own decompiler options, if it has any; else the pool's.
  std::function<std::shared_ptr<const decomp::DecompileSetup>(const program::Function&)> decompile_setup;
  /// C: an editor of the program, which the types header is written through (Export C Header's
  /// writer). Nothing is changed through it.
  std::function<Result<edit::Editor*>()> editor;
};

struct Request {
  std::string format;
  std::filesystem::path out;
  std::optional<program::AddressSet> within;  ///< a selection, for the formats that take one
  /// The format's options by their export.<format>.* names without the prefix ("modified",
  /// "record_size", "align"): "true"/"false", numbers.
  std::map<std::string, std::string> options;
  /// Told how far it is, 0 to 1; false stops it.
  std::function<bool(double)> progress;
};

struct Report {
  std::uint64_t bytes = 0;          ///< written
  std::vector<std::string> notes;   ///< what the user should know (a patch lost at a relocation)
};

[[nodiscard]] Result<Report> run(const Source& source, const Request& request);

}  // namespace geryon::exporting
