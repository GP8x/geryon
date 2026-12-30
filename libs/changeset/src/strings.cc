#include "geryon/changeset/strings.hh"

#include <algorithm>

namespace geryon::changeset {

ChangeSet make_strings(const std::vector<search::Match>& candidates, std::string label, const MakeStringOptions& options) {
  ChangeSet cs;
  cs.label = std::move(label);
  cs.origin = "strings";
  for (const search::Match& m : candidates) {
    const std::string& type = m.field;
    const bool found = type == "string" || type == "unicode" || type == "unicode32" || type == "PascalString" || type == "PascalString255" ||
                       type == "PascalUnicode";
    if (found) {
      // String Search's: MakeStringsTask, with the panel's options.
      Item make;
      make.op = "make_string";
      make.fields = {{"address", Value::text(m.address.str())}, {"type", Value::text(type)}, {"length", Value::integer(static_cast<std::int64_t>(m.length))},
                     {"alignment", Value::integer(std::max(1, options.alignment))}};
      if (options.offset != 0) make.fields.push_back({"offset", Value::integer(options.offset)});
      if (options.auto_label) make.fields.push_back({"auto_label", Value::boolean(true)});
      if (options.alignment_nulls) make.fields.push_back({"alignment_nulls", Value::boolean(true)});
      if (options.truncate) make.fields.push_back({"truncate", Value::boolean(true)});
      if (options.char_array) make.fields.push_back({"char_array", Value::boolean(true)});
      cs.items.push_back(std::move(make));
      continue;
    }
    // Encoded Strings' (EncodedStringsDialog.createStrings): a charset's own type (UTF-8's
    // string-utf8), else a string with the charset as a setting; CLEAR_ALL_DEFAULT_CONFLICT_DATA.
    Item make;
    make.op = "create_data";
    const std::string made = type == "UTF-8"                                              ? "string-utf8"
                             : type == "UTF-16" || type == "UTF-16LE" || type == "UTF-16BE" ? "unicode"
                             : type == "UTF-32" || type == "UTF-32LE" || type == "UTF-32BE" ? "unicode32"
                                                                                            : "string";
    make.fields = {{"address", Value::text(m.address.str())}, {"type", Value::text(made)}, {"clear", Value::text("default")},
                   {"length", Value::integer(static_cast<std::int64_t>(m.length))}};
    cs.items.push_back(std::move(make));
    if (made == "string" && type != "US-ASCII") {
      Item setting;
      setting.op = "data_setting";
      setting.fields = {{"address", Value::text(m.address.str())}, {"name", Value::text("charset")}, {"value", Value::text(type)}};
      cs.items.push_back(std::move(setting));
    }
  }
  return cs;
}

}  // namespace geryon::changeset
