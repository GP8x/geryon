#include "geryon/ui_core/overlay_settings.hh"

#include <algorithm>

namespace geryon::ui {

const std::vector<BuiltinLayer>& builtin_layers() {
  // From the bottom up: entropy and the heat maps under everything, what's chosen (the selection)
  // on top.
  static const std::vector<BuiltinLayer> all = {
      {"entropy", "Entropy", "overlay.entropy", 5, false, true,
       "How random the bytes are (Shannon entropy, 0 to 8 bits a byte) in chunks of overlays.entropy.chunk: compressed or encrypted data near 8, code "
       "near 6, text near 4.5."},
      {"heat_loops", "Loop depth heat map", "overlay.heat_loops", 10, false, true,
       "How deeply loops nest, each block by its innermost loop's depth and a function by its deepest.", "Loop depth"},
      {"heat_calls", "Calls heat map", "overlay.heat_calls", 20, false, true, "How many calls each block or function makes.", "Calls"},
      {"heat_instructions", "Instructions heat map", "overlay.heat_instructions", 30, false, true, "How many instructions each block or function has.",
       "Instructions"},
      {"coverage", "Coverage", "overlay.coverage", 40, true, true,
       "What the imported coverage sets (drcov, module+offset, address lists) say ran, combined by their expression, else all of them."},
      {"bookmarks", "Bookmarks", "overlay.bookmarks", 50, false, false, "Every bookmark's code unit."},
      {"colors", "Background colors", "overlay.colors", 55, false, false,
       "What's been given a background color (Set Background Color), so range stepping walks it; the listing paints the colors itself."},
      {"ai_reviewed", "Reviewed AI work", "ai.reviewed", 60, false, false, "What an AI changed that has been reviewed."},
      {"ai_unreviewed", "Unreviewed AI work", "ai.unreviewed", 70, false, false, "What an AI changed that nobody has reviewed."},
      {"patched", "Patched bytes", "overlay.patched", 75, false, true,
       "The patched bytes, as the Patches panel lists them; a function's column counts its patched bytes."},
      {"unsaved", "Unsaved changes", "listing.unsaved", 77, false, false,
       "What has changed since the program was last saved, which the listing's marker margin and overview bar always mark (Ghidra's Changes: Unsaved "
       "marker)."},
      {"highlight", "Highlight", "overlay.highlight", 80, true, false,
       "The program's highlight, as Ghidra's Select > Program Highlight sets it from the selection."},
      {"diff_other", "Other differences", "overlay.diff_other", 81, true, false,
       "Where Program Diff found the programs' references, equates, bookmarks, properties or source map differ, not ignored."},
      {"diff_comments", "Comment differences", "overlay.diff_comments", 82, true, false, "Where Program Diff found the programs' comments differ, not ignored."},
      {"diff_symbols", "Symbol differences", "overlay.diff_symbols", 83, true, false,
       "Where Program Diff found the programs' labels, functions or function tags differ, not ignored."},
      {"diff_code", "Code differences", "overlay.diff_code", 84, true, false,
       "Where Program Diff found the programs' bytes, code units or program context differ, not ignored."},
      {"ai_highlight", "AI highlight", "overlay.ai_highlight", 85, true, false,
       "What the AI's highlight tool points at in the listing, leaving the selection and the Program Highlight alone."},
      {"search", "Search hits", "overlay.search", 90, true, false, "What the Search panel's last search of the program found."},
      {"selection", "Selection", "code.selection", 100, true, false,
       "The listing's selection, in the decompiler, the graphs and the overview bar (the listing draws its own)."},
  };
  return all;
}

const BuiltinLayer* builtin_layer(std::string_view id) {
  const auto& all = builtin_layers();
  const auto it = std::ranges::find(all, id, &BuiltinLayer::id);
  return it == all.end() ? nullptr : &*it;
}

std::string overlay_show_key(std::string_view id) { return "overlays." + std::string(id) + ".show"; }
std::string overlay_order_key(std::string_view id) { return "overlays." + std::string(id) + ".order"; }

Result<void> register_overlay_settings(settings::Registry& registry) {
  using settings::Spec;
  using settings::Type;
  const auto add = [&](std::string_view key, Type type, settings::Value def, std::string doc) {
    Spec s;
    s.key = std::string(key);
    s.type = type;
    s.default_value = std::move(def);
    s.category = "Overlays";
    s.doc = std::move(doc);
    s.scopes = settings::kSystemAndUser;
    return s;
  };
  for (const BuiltinLayer& l : builtin_layers()) {
    std::string doc(l.doc);
    if (!doc.empty()) doc[0] = static_cast<char>(doc[0] - 'A' + 'a');
    const std::string what = "Shows " + doc;
    if (auto r = registry.add(add(overlay_show_key(l.id), Type::Bool, l.show, what)); !r) {
      return r;
    }
    Spec order = add(overlay_order_key(l.id), Type::Int, std::int64_t{l.order},
                     "Where the " + std::string(l.name) + " overlay draws among the others: the lowest at the bottom, the highest on top. Its color comes from "
                         "the theme (" + std::string(l.token) + " in a theme file).");
    order.min = 0;
    order.max = 1000;
    order.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(order)); !r) return r;
  }
  {
    Spec s = add(keys::overlays_opacity.name, Type::Float, 0.14,
                 "How opaque the topmost overlay's color is over code and graph blocks, from 0.05 to 1; a heat map's weaker values fainter still. "
                 "The overlays under it show as bars at the left.");
    s.min = 0.05;
    s.max = 1;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  if (auto r = registry.add(add(keys::overlays_margin.name, Type::Bool, true,
                                "Marks the listing's rows in its marker margin with the color of the topmost overlay over them, and a coverage set's "
                                "frontier blocks with a triangle."));
      !r) {
    return r;
  }
  if (auto r = registry.add(add(keys::overlays_overview.name, Type::Bool, true, "Shows the overlays down the middle of the listing's overview bar, the topmost over the rest."));
      !r) {
    return r;
  }
  {
    Spec s = add(keys::overlays_heat_by.name, Type::Enum, std::string("block"),
                 "What the heat maps color in the listing, the decompiler and the function graph: each block by its own count (block), or each function "
                 "whole by its total (function). The function table and the call graphs always go by function.");
    s.enum_values = {"block", "function"};
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  if (auto r = registry.add(add(keys::overlays_heat_log.name, Type::Bool, true,
                                "The instructions and calls heat maps grow with the logarithm of a count, so a few very big blocks or functions don't leave "
                                "the rest faint; off, in proportion to it. Loop depth always goes in proportion."));
      !r) {
    return r;
  }
  {
    Spec s = add(keys::overlays_entropy_chunk.name, Type::Int, std::int64_t{1024},
                 "The bytes the Entropy overlay measures together, from each memory block's start (Ghidra's choices are 256, 512 and 1024).");
    s.min = 64;
    s.max = 65536;
    s.ghidra_option = "Entropy.Chunk Size";
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s = add(keys::overlays_coverage_measure.name, Type::Enum, std::string("instructions"),
                 "What the function table's Coverage column counts: the share of a function's instructions that ran (instructions), or of its "
                 "basic blocks (blocks).");
    s.enum_values = {"instructions", "blocks"};
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  if (auto r = registry.add(add(keys::overlays_coverage_frontier.name, Type::Bool, true,
                                "Marks coverage's frontier blocks, those that ran with a successor that didn't, in the function graph (a dashed border) "
                                "and the listing's marker margin."));
      !r) {
    return r;
  }
  {
    Spec s = add(keys::overlays_bookmark_types.name, Type::List, settings::StringList{},
                 "The bookmark types the Bookmarks overlay marks (Analysis, Error, Info, Note, Warning, a script's own …); empty for every type "
                 "(Ghidra's navigation marker per bookmark type).");
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s = add(keys::overlays_columns_hidden.name, Type::List, settings::StringList{},
                 "Overlays whose column the function table leaves out, by the layer's id (coverage, heat_instructions, a script's own …); the "
                 "others show while their layer is on.");
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s = add(keys::overlays_import_format.name, Type::Enum, std::string("auto"),
                 "How Import Coverage reads a file: auto tells drcov, Tenet traces, module+offset text and address lists apart by their first lines; "
                 "the others read it as that format.");
    s.enum_values = {"auto", "drcov", "tenet", "module+offset", "addresses"};
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s = add(keys::overlays_import_max_mb.name, Type::Int, std::int64_t{256},
                 "The biggest coverage file Import Coverage reads, in megabytes: it's read whole, and what it holds takes about twice that again.");
    s.min = 1;
    s.max = 16384;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

}  // namespace geryon::ui
