/* ###
 * Geryon oracle script. Not part of Ghidra.
 */
// Dumps each function's flow graph as Ghidra's Function Graph builds it, for checking
// analysis::function_flow_graph: FunctionGraphFactory.createVertices (BasicBlockModel's blocks
// over the body, as getCodeBlocksContaining gives them; isEntry; the vertex type's exit) and
// createdEdges (each destination whose block is a vertex, keeping its flow type, an edge equal
// to another of the same ends and type kept once, as JUNG keeps it).
//
// Usage (headless): -postScript OracleFlowGraph.java out=<dir> list=<file of sha256s> [max=N]
// Output: <out>/<sha256>.jsonl, a record per function:
//   {"f": entry, "blocks": [[min, max], ...], "flows": [...], "entries": [...], "exits": [...],
//    "edges": ["i>j:TYPE", ...] (sorted)}
// Functions whose entry has no instruction are left out, as the Function Graph shows none.
//@category Geryon

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.FlowType;

public class OracleFlowGraph extends GhidraScript {

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();

	private static String a(Address addr) {
		return addr.getAddressSpace().getName() + ":" + Long.toUnsignedString(addr.getOffset(), 16);
	}

	// FunctionGraphFactory.isEntry: nothing flows in, or a call does.
	private boolean isEntry(CodeBlock block) throws Exception {
		boolean source = true;
		CodeBlockReferenceIterator it = block.getSources(monitor);
		while (it.hasNext()) {
			source = false;
			if (it.next().getFlowType().isCall()) {
				return true;
			}
		}
		return source;
	}

	@Override
	public void run() throws Exception {
		String outDir = null, list = null;
		int max = Integer.MAX_VALUE;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.startsWith("list=")) {
				list = arg.substring(5);
			}
			else if (arg.startsWith("max=")) {
				max = Integer.parseInt(arg.substring(4));
			}
		}
		if (outDir == null || list == null) {
			throw new IllegalArgumentException("out=<dir> and list=<file> are required");
		}
		String sha = currentProgram.getExecutableSHA256();
		Set<String> wanted = new HashSet<>(Files.readAllLines(Paths.get(list)));
		if (!wanted.contains(sha)) {
			return;
		}
		List<Function> functions = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			functions.add(f);
		}
		int stride = Math.max(1, functions.size() / max);
		try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, sha + ".jsonl")))) {
			for (int n = 0; n < functions.size(); n += stride) {
				Function f = functions.get(n);
				BasicBlockModel model = new BasicBlockModel(currentProgram);
				CodeBlock[] atEntry = model.getCodeBlocksContaining(f.getEntryPoint(), monitor);
				if (atEntry == null || atEntry.length == 0) {
					continue;
				}
				List<CodeBlock> blocks = new ArrayList<>();
				Map<CodeBlock, Integer> index = new HashMap<>();
				CodeBlockIterator it = model.getCodeBlocksContaining(f.getBody(), monitor);
				while (it.hasNext()) {
					CodeBlock b = it.next();
					index.put(b, blocks.size());
					blocks.add(b);
				}
				List<List<String>> ranges = new ArrayList<>();
				List<String> flows = new ArrayList<>();
				List<Boolean> entries = new ArrayList<>();
				TreeSet<String> edges = new TreeSet<>();
				boolean[] out_edges = new boolean[blocks.size()];
				for (int i = 0; i < blocks.size(); i++) {
					CodeBlock b = blocks.get(i);
					ranges.add(List.of(a(b.getMinAddress()), a(b.getMaxAddress())));
					flows.add(b.getFlowType().getName());
					entries.add(isEntry(b) || b.getFirstStartAddress().equals(f.getEntryPoint()));
					CodeBlockReferenceIterator dest = b.getDestinations(monitor);
					while (dest.hasNext()) {
						CodeBlockReference r = dest.next();
						Integer j = index.get(r.getDestinationBlock());
						if (j == null) {
							continue;
						}
						FlowType type = r.getFlowType();
						if (edges.add(i + ">" + j + ":" + type.getName())) {
							out_edges[i] = true;
						}
					}
				}
				List<Boolean> exits = new ArrayList<>();
				for (int i = 0; i < blocks.size(); i++) {
					exits.add(blocks.get(i).getFlowType().isTerminal() || !out_edges[i]);
				}
				Map<String, Object> rec = new LinkedHashMap<>();
				rec.put("f", a(f.getEntryPoint()));
				rec.put("blocks", ranges);
				rec.put("flows", flows);
				rec.put("entries", entries);
				rec.put("exits", exits);
				rec.put("edges", new ArrayList<>(edges));
				out.println(gson.toJson(rec));
			}
		}
	}
}
