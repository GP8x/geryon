// The Metadata table each save rewrites (ProgramDB.getMetadata, MetadataManager.saveData): what
// a project shows of a program without opening it.

#include <ctime>
#include <map>

#include "geryon/db/layout.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/symbols.hh"
#include "records.hh"

namespace geryon::edit {

namespace {

using namespace detail;

int records_in(const db::Writer& writer, std::string_view table) {
  const db::TableInfo* t = writer.find_table(table);
  return t == nullptr ? 0 : t->record_count;
}

/// java.util.Date.toString, in local time.
std::string java_date(std::int64_t millis) {
  const std::time_t seconds = static_cast<std::time_t>(millis / 1000);
  std::tm local{};
  localtime_r(&seconds, &local);
  char buf[64];
  const std::size_t n = std::strftime(buf, sizeof buf, "%a %b %d %H:%M:%S %Z %Y", &local);
  return std::string(buf, n);
}

}  // namespace

std::vector<std::pair<std::string, std::optional<std::string>>> Editor::metadata() const {
  const auto types_in = [&]() {
    int types = 0;
    for (std::string_view t : {"Built-in datatypes", "Composite Data Types", "Arrays", "Typedefs", "Function Definitions", "Pointers",
                               "Enumeration Data Types"}) {
      types += records_in(*writer_, t);
    }
    return types;
  };
  if (program_ == nullptr) {
    // DataTypeArchiveDB.getMetadata: its name and what it holds.
    return {{"Data Type Archive Name", archive_name_},
            {"# of Data Types", std::to_string(types_in())},
            {"# of Data Type Categories", std::to_string(records_in(*writer_, "Categories") + 1)}};
  }
  const program::Program& p = *program_;
  const compat::Profile& profile = p.profile();
  const auto date_type = compat::Profile::lookup(profile.option_types, "DATE_TYPE");
  std::vector<std::pair<std::string, std::optional<std::string>>> entries;
  const auto put = [&](std::string key, std::optional<std::string> value) { entries.emplace_back(std::move(key), std::move(value)); };
  put("Program Name", p.name());
  put("Language ID", p.language_id() + " (" + p.language_version() + ")");
  put("Compiler ID", p.compiler_spec_id());
  put("Processor", p.language().processor);
  put("Endian", p.big_endian() ? "Big" : "Little");
  put("Address Size", std::to_string(p.addresses().default_space()->bits));
  std::optional<program::Address> low, high;
  std::uint64_t bytes = 0;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (!low || b.start < *low) low = b.start;
    if (!high || b.end() > *high) high = b.end();
    bytes += b.length;
  }
  put("Minimum Address", low ? std::optional(program::ghidra_address_string(*low)) : std::nullopt);
  put("Maximum Address", high ? std::optional(program::ghidra_address_string(*high)) : std::nullopt);
  put("# of Bytes", std::to_string(bytes));
  put("# of Memory Blocks", std::to_string(p.blocks().size()));
  put("# of Instructions", std::to_string(records_in(*writer_, "Instructions")));
  put("# of Defined Data", std::to_string(records_in(*writer_, "Data")));
  put("# of Functions", std::to_string(records_in(*writer_, "Function Data")));
  put("# of Symbols", std::to_string(records_in(*writer_, "Symbols")));
  put("# of Data Types", std::to_string(types_in()));
  put("# of Data Type Categories", std::to_string(records_in(*writer_, "Categories") + 1));
  // Program Information, first tier only, as Options.getValueAsString gives them, over the
  // defaults that ProgramDB, the analysis manager and the loaders register.
  std::map<std::string, std::string> info = {{"Analyzed", "false"},
                                             {"Should Ask To Analyze", "true"},
                                             {"Created With Ghidra Version", "3.0 or earlier"},
                                             {"Date Created", java_date(0)},
                                             {"Executable Format", "unknown"},
                                             {"Executable Location", "unknown"},
                                             {"Preferred Root Namespace Category", ""}};
  // getCompiler registers "Compiler". The analysis manager calls it as it starts, where
  // NoReturnFunctionAnalyzer.canAnalyze checks noReturnFunctionConstraints.xml: only ELF's and
  // PE's constraints name a compiler (rustc); Mach-O's only an id, and other formats have none.
  const std::string format = p.option("Program Information", "Executable Format").value_or("");
  if (format == "Executable and Linking Format (ELF)" || format == "Portable Executable (PE)") info["Compiler"] = "unknown";
  for (const program::StoredOption& o : p.options()) {
    if (o.list != "Program Information" || o.name.find('.') != std::string::npos) continue;
    if (date_type && o.type == *date_type) {
      info[o.name] = java_date(std::strtoll(o.value.c_str(), nullptr, 10));
    } else {
      info[o.name] = o.value;
    }
  }
  for (auto& [name, value] : info) put(name, value);
  return entries;
}

Result<void> Editor::update_metadata() {
  const compat::Profile& profile = (*profile_);
  const auto entries = metadata();
  const std::string table(profile.metadata_layout.name);
  return step(
      "Update Metadata",
      [&]() -> Result<void> {
        if (writer_->find_table(table) == nullptr) {
          std::vector<int> indexed;
          auto schema = db::schema_of(profile.metadata_layout, indexed);
          if (!schema) return std::unexpected(schema.error());
          if (auto r = writer_->create_table(table, std::move(*schema), indexed); !r) return r;
        } else if (auto r = writer_->clear(table); !r) {
          return r;
        }
        std::int64_t id = 1;
        for (const auto& [key, value] : entries) {
          db::Record r;
          r.key = long_value(id++);
          r.values = {string_value(key), value ? string_value(*value) : null_of(FieldKind::String)};
          if (auto w = writer_->put(table, r); !w) return w;
        }
        return {};
      },
      true);
}

}  // namespace geryon::edit
