#include "geryon/listing/dump.hh"

#include "geryon/base/json_line.hh"
#include "geryon/listing/model.hh"

namespace geryon::listing {

long dump_layouts(ListingModel& model, std::FILE* out, bool extended) {
  JsonLine l(out);
  long n = 0;
  if (extended) {
    // Every field in every format, all data open, the divider at gaps, as
    // OracleListing's extended=1. What each format offers comes first.
    Formats formats = model.formats();
    for (int m = 0; m < Formats::Count; ++m) {
      const auto model_id = static_cast<Formats::Model>(m);
      formats.add_all_fields(model_id);
      l.raw("{").key("t").str("palette").key("m").str(formats[model_id].name).key("n").raw("[");
      bool first = true;
      for (const std::string& name : available_fields(model_id)) {
        l.raw(first ? "" : ",").str(name);
        first = false;
      }
      l.raw("]}");
      l.end();
    }
    model.set_formats(std::move(formats));
    model.open_all_data();
  }
  for (auto a = model.first(); a; a = model.after(*a)) {
    const std::optional<Layout> layout = model.layout(*a, extended && model.is_gap(*a));
    if (!layout) continue;
    l.raw("{").key("t").str("layout").key("a").str(a->str()).key("f").raw("[");
    for (std::size_t i = 0; i < layout->fields.size(); ++i) {
      const Field& f = layout->fields[i];
      l.raw(i ? ",[" : "[").str(f.name).raw(",").num(f.row).raw(",").num(f.x).raw(",").num(f.width).raw(",");
      l.str(f.text()).raw("]");
    }
    if (extended) {
      const auto before = model.before(*a);
      l.raw(layout->fields.empty() ? "[" : ",[").str("(before)").raw(",0,0,0,").str(before ? before->str() : std::string()).raw("]");
    }
    l.raw("]}");
    l.end();
    ++n;
  }
  return n;
}

}  // namespace geryon::listing
