/* ###
 * Geryon oracle script. Not part of Ghidra.
 */
// Dumps what Ghidra's code block models give, for checking analysis::make_block_model and
// the selections: for each model (Simple Block, Basic Block, Multiple Entry, Overlapped Code,
// Isolated Entry, Partitioned Code), without externals and with them, every block of
// getCodeBlocks in order, and every Nth block's name, starts, ranges, flow type, sources and
// destinations (each the other block's first start, the flow type, the referent and the
// reference); with externals, the block at every Nth external address too. Then, from a sample
// of addresses: getCodeBlockAt, getFirstCodeBlockContaining and getCodeBlocksContaining of each
// model; Select Subroutine and Select Dead Subroutines of each subroutine model (and Dead
// Subroutines of all memory, as the action takes it with nothing selected), each with a new
// model as the block model service gives one; and Forward and Reverse Scoped Flow, as
// SelectByScopedFlowPlugin computes them, or what it throws.
//
// A model is asked in the order written: what it has found decides some of what it finds, so
// geryon-cli asks in the same order.
//
// Usage (headless): -postScript OracleBlockModels.java out=<dir> list=<file of sha256s> [max=N]
// Output: <out>/<sha256>.jsonl, records of kind "order", "block", "external", "at", "subroutine",
// "dead" and "scoped". Programs not listed are skipped.
//@category Geryon

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import edu.uci.ics.jung.graph.DirectedSparseGraph;
import ghidra.app.script.GhidraScript;
import ghidra.graph.GDirectedGraph;
import ghidra.graph.GraphAlgorithms;
import ghidra.graph.jung.JungToGDirectedGraphAdapter;
import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.block.graph.CodeBlockEdge;
import ghidra.program.model.block.graph.CodeBlockVertex;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class OracleBlockModels extends GhidraScript {

	private static final String[] MODELS = { "Simple Block", "Basic Block", "Multiple Entry",
		"Overlapped Code", "Isolated Entry", "Partitioned Code" };
	private static final String[] SUBROUTINE_MODELS =
		{ "Multiple Entry", "Overlapped Code", "Isolated Entry", "Partitioned Code" };
	private static final int MAX_STARTS = 40;

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
	private PrintWriter out;

	private static String a(Address addr) {
		if (addr == null) {
			return null;
		}
		return addr.getAddressSpace().getName() + ":" + Long.toUnsignedString(addr.getOffset(), 16);
	}

	private CodeBlockModel model(String name, boolean externals) {
		switch (name) {
			case "Simple Block":
				return new SimpleBlockModel(currentProgram, externals);
			case "Basic Block":
				return new BasicBlockModel(currentProgram, externals);
			case "Multiple Entry":
				return new MultEntSubModel(currentProgram, externals);
			case "Overlapped Code":
				return new OverlapCodeSubModel(currentProgram, externals);
			case "Isolated Entry":
				return new IsolatedEntrySubModel(currentProgram, externals);
			default:
				return new PartitionCodeSubModel(currentProgram, externals);
		}
	}

	private static List<String> ranges(AddressSetView set) {
		List<String> list = new ArrayList<>();
		for (AddressRange r : set.getAddressRanges()) {
			list.add(a(r.getMinAddress()) + "-" + a(r.getMaxAddress()));
		}
		return list;
	}

	private static List<String> starts(CodeBlock b) {
		List<String> list = new ArrayList<>();
		for (Address s : b.getStartAddresses()) {
			list.add(a(s));
		}
		return list;
	}

	private List<List<String>> refs(CodeBlockReferenceIterator it, boolean sources)
			throws Exception {
		List<List<String>> list = new ArrayList<>();
		while (it.hasNext()) {
			CodeBlockReference r = it.next();
			Address other = sources ? r.getSourceAddress() : r.getDestinationAddress();
			list.add(Arrays.asList(a(other), r.getFlowType().getName(), a(r.getReferent()),
				a(r.getReference())));
		}
		return list;
	}

	// Asked in this order: the name, the flow type, the sources, the destinations.
	private void describe(Map<String, Object> rec, CodeBlock b) throws Exception {
		if (b == null) {
			rec.put("none", true);
			return;
		}
		rec.put("name", b.getName());
		rec.put("starts", starts(b));
		rec.put("ranges", ranges(b));
		rec.put("flow", b.getFlowType().getName());
		rec.put("sources", refs(b.getSources(monitor), true));
		rec.put("dests", refs(b.getDestinations(monitor), false));
	}

	private void write(Map<String, Object> rec) {
		out.println(gson.toJson(rec));
	}

	private Map<String, Object> record(String kind, String model) {
		Map<String, Object> rec = new LinkedHashMap<>();
		rec.put("kind", kind);
		if (model != null) {
			rec.put("model", model);
		}
		return rec;
	}

	private void listBlocks(String name, boolean externals, int max, List<Address> externalAddrs) {
		Map<String, Object> rec = record("order", name);
		rec.put("ext", externals);
		try {
			CodeBlockModel m = model(name, externals);
			List<CodeBlock> blocks = new ArrayList<>();
			CodeBlockIterator it = m.getCodeBlocks(monitor);
			while (it.hasNext()) {
				blocks.add(it.next());
			}
			List<String> firsts = new ArrayList<>();
			for (CodeBlock b : blocks) {
				firsts.add(b == null ? null : a(b.getFirstStartAddress()));
			}
			rec.put("count", blocks.size());
			rec.put("starts", firsts);
			write(rec);
			int stride = Math.max(1, blocks.size() / max);
			for (int i = 0; i < blocks.size(); i += stride) {
				Map<String, Object> block = record("block", name);
				block.put("ext", externals);
				block.put("i", i);
				try {
					describe(block, blocks.get(i));
				}
				catch (Exception e) {
					block.put("error", e.toString());
				}
				write(block);
			}
			if (externals) {
				stride = Math.max(1, externalAddrs.size() / max);
				for (int i = 0; i < externalAddrs.size(); i += stride) {
					Map<String, Object> ext = record("external", name);
					ext.put("a", a(externalAddrs.get(i)));
					try {
						describe(ext, m.getCodeBlockAt(externalAddrs.get(i), monitor));
					}
					catch (Exception e) {
						ext.put("error", e.toString());
					}
					write(ext);
				}
			}
		}
		catch (Exception e) {
			Map<String, Object> error = record("error", name);
			error.put("ext", externals);
			error.put("error", e.toString());
			write(error);
		}
	}

	private static String first(CodeBlock b) {
		return b == null ? null : a(b.getFirstStartAddress());
	}

	// SelectByFlowPlugin.selectSubroutines and selectDeadSubroutines.
	private AddressSet selectSubroutines(CodeBlockModel cbm, AddressSetView start, boolean dead)
			throws Exception {
		AddressSet set = new AddressSet();
		ReferenceManager rm = currentProgram.getReferenceManager();
		CodeBlockIterator iter = cbm.getCodeBlocksContaining(start, monitor);
		while (iter.hasNext()) {
			CodeBlock block = iter.next();
			if (!dead) {
				set.add(block);
				continue;
			}
			block.getName();
			boolean referenced = false;
			for (Address s : block.getStartAddresses()) {
				ReferenceIterator refs = rm.getReferencesTo(s);
				while (refs.hasNext()) {
					if (refs.next().isMemoryReference()) {
						referenced = true;
						break;
					}
				}
				if (referenced) {
					break;
				}
			}
			if (!referenced) {
				set.add(block);
			}
		}
		return set;
	}

	// SelectByScopedFlowPlugin.makeSelectionFromVertex.
	private AddressSet scopedFlow(Function function, Address location, boolean forward)
			throws Exception {
		DirectedSparseGraph<CodeBlockVertex, CodeBlockEdge> graph = new DirectedSparseGraph<>();
		List<CodeBlockVertex> vertices = new ArrayList<>();
		CodeBlockModel blockModel = new BasicBlockModel(currentProgram);
		CodeBlockIterator iterator = blockModel.getCodeBlocksContaining(function.getBody(), monitor);
		while (iterator.hasNext()) {
			vertices.add(new CodeBlockVertex(iterator.next()));
		}
		for (CodeBlockVertex v : vertices) {
			graph.addVertex(v);
		}
		Map<CodeBlock, CodeBlockVertex> blockToVertex = new HashMap<>();
		for (CodeBlockVertex v : vertices) {
			blockToVertex.put(v.getCodeBlock(), v);
		}
		for (CodeBlockVertex start : vertices) {
			CodeBlockReferenceIterator destinations = start.getCodeBlock().getDestinations(monitor);
			while (destinations.hasNext()) {
				CodeBlockVertex end = blockToVertex.get(destinations.next().getDestinationBlock());
				if (end != null) {
					graph.addEdge(new CodeBlockEdge(start, end), start, end);
				}
			}
		}
		CodeBlockVertex from = null;
		for (CodeBlockVertex v : graph.getVertices()) {
			if (v.getCodeBlock().contains(location)) {
				from = v;
				break;
			}
		}
		if (from == null) {
			throw new IllegalStateException("supplied location is not within supplied function");
		}
		GDirectedGraph<CodeBlockVertex, CodeBlockEdge> dg = new JungToGDirectedGraphAdapter<>(graph);
		Set<CodeBlockVertex> dominated = forward ? GraphAlgorithms.findDominance(dg, from, monitor)
				: GraphAlgorithms.findPostDominance(dg, from, monitor);
		AddressSet set = new AddressSet();
		for (CodeBlockVertex v : dominated) {
			set.add(v.getCodeBlock());
		}
		return set;
	}

	@Override
	public void run() throws Exception {
		String outDir = null, list = null;
		int max = 400;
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
		Listing listing = currentProgram.getListing();
		TreeSet<Address> externalSet = new TreeSet<>();
		for (Symbol s : currentProgram.getSymbolTable().getExternalSymbols()) {
			externalSet.add(s.getAddress());
		}
		List<Address> externalAddrs = new ArrayList<>(externalSet);

		// Function entries; jumps, delay slots and what jumps go to; pointers.
		List<Address> entries = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			entries.add(f.getEntryPoint());
		}
		List<Address> jumps = new ArrayList<>();
		List<Address> targets = new ArrayList<>();
		ReferenceManager rm = currentProgram.getReferenceManager();
		for (Instruction in : listing.getInstructions(true)) {
			if (in.getDelaySlotDepth() > 0 || in.isInDelaySlot() || in.getFlowType().isJump()) {
				jumps.add(in.getMinAddress());
			}
			ReferenceIterator refs = rm.getReferencesTo(in.getMinAddress());
			while (refs.hasNext()) {
				if (refs.next().getReferenceType().isJump()) {
					targets.add(in.getMinAddress());
					break;
				}
			}
		}
		List<Address> pointers = new ArrayList<>();
		for (Data d : listing.getDefinedData(true)) {
			if (d.isPointer()) {
				pointers.add(d.getMinAddress());
			}
		}
		List<Address> samples = new ArrayList<>();
		for (List<Address> group : List.of(entries, jumps, targets, pointers)) {
			int stride = Math.max(1, group.size() / MAX_STARTS);
			for (int i = 0; i < group.size(); i += stride) {
				samples.add(group.get(i));
			}
		}

		try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, sha + ".jsonl")))) {
			out = w;
			for (String name : MODELS) {
				listBlocks(name, false, max, externalAddrs);
				listBlocks(name, true, max, externalAddrs);
			}
			for (String name : MODELS) {
				CodeBlockModel m = model(name, false);
				for (Address s : samples) {
					Map<String, Object> rec = record("at", name);
					rec.put("a", a(s));
					try {
						rec.put("at", first(m.getCodeBlockAt(s, monitor)));
						rec.put("first", first(m.getFirstCodeBlockContaining(s, monitor)));
						List<String> all = new ArrayList<>();
						for (CodeBlock b : m.getCodeBlocksContaining(s, monitor)) {
							all.add(first(b));
						}
						rec.put("all", all);
					}
					catch (Exception e) {
						rec.put("error", e.toString());
					}
					write(rec);
				}
			}
			for (String name : SUBROUTINE_MODELS) {
				for (Address s : samples) {
					Map<String, Object> rec = record("subroutine", name);
					rec.put("a", a(s));
					try {
						rec.put("ranges",
							ranges(selectSubroutines(model(name, false), new AddressSet(s), false)));
					}
					catch (Exception e) {
						rec.put("error", e.toString());
					}
					write(rec);
				}
			}
			for (String name : SUBROUTINE_MODELS) {
				Map<String, Object> all = record("dead", name);
				all.put("a", "memory");
				try {
					all.put("ranges", ranges(
						selectSubroutines(model(name, false), currentProgram.getMemory(), true)));
				}
				catch (Exception e) {
					all.put("error", e.toString());
				}
				write(all);
				for (Address s : samples) {
					Map<String, Object> rec = record("dead", name);
					rec.put("a", a(s));
					try {
						rec.put("ranges",
							ranges(selectSubroutines(model(name, false), new AddressSet(s), true)));
					}
					catch (Exception e) {
						rec.put("error", e.toString());
					}
					write(rec);
				}
			}
			for (Address s : samples) {
				for (boolean forward : new boolean[] { true, false }) {
					Map<String, Object> rec = record("scoped", null);
					rec.put("dir", forward ? "forward" : "reverse");
					rec.put("a", a(s));
					Function f = currentProgram.getFunctionManager().getFunctionContaining(s);
					if (f == null || listing.getInstructionAt(s) == null) {
						rec.put("invalid", true);
					}
					else {
						try {
							rec.put("ranges", ranges(scopedFlow(f, s, forward)));
						}
						catch (Exception e) {
							rec.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
						}
					}
					write(rec);
				}
			}
		}
	}
}
