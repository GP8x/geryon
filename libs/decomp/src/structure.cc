#include "geryon/decomp/structure.hh"

namespace geryon::decomp {

std::string encode_structure_graph(const Ids& ids, std::size_t blocks, const StructureEdges& edges) {
  // BlockGraph.addEdge: the target's in-edge names the source and where the edge sits among the
  // source's out-edges, which grow in turn.
  struct InEdge {
    graph::Vertex from = 0;
    std::size_t rev = 0;
  };
  std::vector<std::vector<InEdge>> in(blocks);
  std::vector<std::size_t> out_count(blocks, 0);
  for (const auto& [from, to] : edges) {
    if (from >= blocks || to >= blocks) continue;
    in[to].push_back({from, out_count[from]++});
  }
  Encoder e(ids);
  e.open("block");
  e.signed_integer("index", 0);  // setIndices: the graph's own index
  for (std::size_t i = 0; i < blocks; ++i) {
    e.open("bhead");
    e.signed_integer("index", static_cast<std::int64_t>(i));
    // PcodeBlock.typeToName names a copy "plain", "a trick for the decompiler c-side": a plain
    // block is what the decompiler can collapse a copy of. One read as a copy has nothing
    // under it, and the first condition negated or loop tested kills the process.
    e.string("type", "plain");
    e.close("bhead");
  }
  for (std::size_t i = 0; i < blocks; ++i) {
    e.open("block");
    e.signed_integer("index", static_cast<std::int64_t>(i));
    e.signed_integer("altindex", 0);  // BlockCopy's, never set on the way in
    for (const InEdge& edge : in[i]) {
      e.open("edge");
      e.signed_integer("end", edge.from);
      e.signed_integer("rev", static_cast<std::int64_t>(edge.rev));
      e.close("edge");
    }
    e.close("block");
  }
  e.close("block");
  return e.bytes();
}

namespace {

struct Reader {
  Decoder& d;
  int block, bhead;
  graph::Structure& out;

  // BlockGraph.decodeBody: the children's heads, then the children in that order; a goto's
  // targets and every block's edges follow, and aren't needed here.
  Result<int> read(graph::Structure::Kind kind, int parent, int depth) {
    if (depth > 10000) return fail(Errc::Parse, "the structure is nested too deeply");
    if (auto opened = d.open("block"); !opened) return std::unexpected(opened.error());
    const int at = static_cast<int>(out.nodes.size());
    out.nodes.push_back({kind, graph::kNoVertex, parent, {}});
    if (kind == graph::Structure::Kind::Copy) {
      auto alt = d.read_signed("altindex");
      if (!alt) return std::unexpected(alt.error());
      if (*alt < 0) return fail(Errc::Parse, "a block copy without its block");
      out.nodes[static_cast<std::size_t>(at)].vertex = static_cast<graph::Vertex>(*alt);
    }
    std::vector<graph::Structure::Kind> heads;
    std::size_t next = 0;
    for (;;) {
      const int id = d.peek();
      if (id == 0) break;
      if (id == bhead) {
        d.open();
        auto type = d.read_string("type");
        if (!type) return std::unexpected(type.error());
        const auto k = graph::kind_by_name(*type);
        if (!k) return fail(Errc::Parse, "an unknown kind of block: " + *type);
        heads.push_back(*k);
        d.close();
      } else if (id == block) {
        if (next >= heads.size()) return fail(Errc::Parse, "a block without its head");
        auto child = read(heads[next++], at, depth + 1);
        if (!child) return child;
        out.nodes[static_cast<std::size_t>(at)].children.push_back(*child);
      } else {
        d.open();
        d.close();
      }
    }
    d.close();
    return at;
  }
};

}  // namespace

Result<graph::Structure> decode_structure(const Ids& ids, std::string_view packed) {
  graph::Structure out;
  if (packed.empty()) return fail(Errc::Parse, "the decompiler gave no structure");
  Decoder d(ids, nullptr, packed);
  Reader reader{d, ids.element("block"), ids.element("bhead"), out};
  // The answer's root is a plain BlockGraph.
  if (auto root = reader.read(graph::Structure::Kind::Graph, -1, 0); !root) return std::unexpected(root.error());
  return out;
}

}  // namespace geryon::decomp
