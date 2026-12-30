/* ###
 * Geryon oracle script. Not part of Ghidra.
 */
// Dumps the Graph menu's graphs as Ghidra builds them (ProgramGraphPlugin), for checking
// analysis::block_flow_graph, code_flow_graph, call_graph and data_reference_graph: Block Flow,
// Code Flow, Calls Using Model with each subroutine model (Calls is Isolated Entry's), and Data
// References to and from, to only and from only; over the whole program, over a function from a
// location in it, over a selection of one function and over a range across functions, with the
// default Program Graph options and with each changed (Graph Entry Point Nexus, Max Code Lines
// Displayed, Max Reference Depth).
//
// BlockGraphTask and DataReferenceGraphTask want a tool and a display, so Ghidra's own code is run
// headless around them: the block graphs through BlockGraphTask itself (its private
// getGraphScopeAndGenerateGraphTitle, then its createGraph, by reflection), with its
// BlockModelGraphDisplayListener made without its constructor (which wants the tool) over a
// stand-in GraphDisplay that holds the graph, for the vertex the task focuses and those it
// selects; the data graphs through DataReferenceGraphTask's constructor (where it decides what to
// graph) and DataReferenceGraph, run as the task's run() runs it. A subclass of BlockGraphTask
// notes each edge's flow type, where Ghidra gives the edge no type (Geryon's names it), and the
// data graph's start vertices are listed, for those Ghidra leaves uncolored.
//
// Usage (headless): -postScript OracleProgramGraphs.java out=<dir> list=<file of sha256s>
//                   [functions=N] [whole=true|false]
// Output: <out>/<sha256>.jsonl, a record per case: what it is ("case", "graph", "model",
// "selection", "location" and the options) and Ghidra's graph ("title", "type", "vertices" as
// [id, attributes], "edges" as [id, source, target, attributes], attributes as [key, value] in
// the order Ghidra's HashMaps give them, "focus", "selected", "flows", "centers"), or "error".
//@category Geryon

import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.plugin.core.graph.AddressBasedGraphDisplayListener;
import ghidra.app.script.GhidraScript;
import ghidra.framework.plugintool.PluginTool;
import ghidra.graph.*;
import ghidra.graph.program.*;
import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.service.graph.*;

public class OracleProgramGraphs extends GhidraScript {

	private static final String[][] BLOCK_GRAPHS = { { "block", "Simple Block" },
		{ "code", "Simple Block" }, { "call", "Isolated Entry" }, { "call", "Multiple Entry" },
		{ "call", "Overlapped Code" }, { "call", "Partitioned Code" } };

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
	private PrintWriter out;
	private int caseId = 0;

	// BlockGraphTask, noting the flow type of each edge's last flow (setEdgeAttributes is called
	// for every flow between the two vertices).
	static class Recorder extends BlockGraphTask {
		final Map<String, String> flows = new HashMap<>();

		Recorder(ProgramGraphType graphType, boolean nexus, PluginTool tool,
				ProgramSelection selection, ProgramLocation location, CodeBlockModel model) {
			super(graphType, nexus, false, false, tool, selection, location, model, null);
		}

		@Override
		protected void setEdgeAttributes(AttributedEdge edge, CodeBlockReference ref) {
			super.setEdgeAttributes(edge, ref);
			flows.put(edge.getId(), ref.getFlowType().getName());
		}
	}

	private static String a(Address addr) {
		if (addr == null) {
			return null;
		}
		return addr.getAddressSpace().getName() + ":" + Long.toUnsignedString(addr.getOffset(), 16);
	}

	private static List<Object> attributes(Attributed item) {
		List<Object> list = new ArrayList<>();
		for (Map.Entry<String, String> e : item.entrySet()) {
			list.add(Arrays.asList(e.getKey(), e.getValue()));
		}
		return list;
	}

	private static void describe(Map<String, Object> rec, AttributedGraph g) {
		rec.put("type", g.getGraphType().getName());
		List<Object> vertices = new ArrayList<>();
		for (AttributedVertex v : g.vertexSet()) {
			vertices.add(Arrays.asList(v.getId(), attributes(v)));
		}
		List<Object> edges = new ArrayList<>();
		for (AttributedEdge e : g.edgeSet()) {
			edges.add(Arrays.asList(e.getId(), g.getEdgeSource(e).getId(),
				g.getEdgeTarget(e).getId(), attributes(e)));
		}
		rec.put("vertices", vertices);
		rec.put("edges", edges);
	}

	private CodeBlockModel model(String name) {
		// BlockModelService.getNewModelByName(name, program, true): externals included.
		switch (name) {
			case "Simple Block":
				return new SimpleBlockModel(currentProgram, true);
			case "Multiple Entry":
				return new MultEntSubModel(currentProgram, true);
			case "Overlapped Code":
				return new OverlapCodeSubModel(currentProgram, true);
			case "Isolated Entry":
				return new IsolatedEntrySubModel(currentProgram, true);
			default:
				return new PartitionCodeSubModel(currentProgram, true);
		}
	}

	private static Object field(Class<?> c, Object o, String name) throws Exception {
		Field f = c.getDeclaredField(name);
		f.setAccessible(true);
		return f.get(o);
	}

	private static void set(Class<?> c, Object o, String name, Object value) throws Exception {
		Field f = c.getDeclaredField(name);
		f.setAccessible(true);
		f.set(o, value);
	}

	// BlockModelGraphDisplayListener without its constructor, which wants the tool, over a display
	// that only holds the graph.
	private BlockModelGraphDisplayListener listener(CodeBlockModel model, AttributedGraph graph)
			throws Exception {
		Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
		Field theUnsafe = unsafeClass.getDeclaredField("theUnsafe");
		theUnsafe.setAccessible(true);
		Object unsafe = theUnsafe.get(null);
		Method allocate = unsafeClass.getMethod("allocateInstance", Class.class);
		BlockModelGraphDisplayListener l = (BlockModelGraphDisplayListener) allocate.invoke(unsafe,
			BlockModelGraphDisplayListener.class);
		GraphDisplay display = (GraphDisplay) Proxy.newProxyInstance(getClass().getClassLoader(),
			new Class<?>[] { GraphDisplay.class },
			(proxy, method, args) -> method.getName().equals("getGraph") ? graph : null);
		set(BlockModelGraphDisplayListener.class, l, "blockModel", model);
		set(AddressBasedGraphDisplayListener.class, l, "program", currentProgram);
		set(AddressBasedGraphDisplayListener.class, l, "symbolTable",
			currentProgram.getSymbolTable());
		set(AddressBasedGraphDisplayListener.class, l, "graphDisplay", display);
		return l;
	}

	private static AddressSet selectionOf(Map<String, Object> rec, AddressSetView set) {
		List<Object> ranges = new ArrayList<>();
		for (AddressRange r : set.getAddressRanges()) {
			ranges.add(Arrays.asList(a(r.getMinAddress()), a(r.getMaxAddress())));
		}
		rec.put("selection", ranges);
		return new AddressSet(set);
	}

	private Map<String, Object> record(String graph, String model) {
		Map<String, Object> rec = new LinkedHashMap<>();
		rec.put("case", caseId++);
		rec.put("graph", graph);
		if (model != null) {
			rec.put("model", model);
		}
		return rec;
	}

	// ProgramGraphPlugin.graph: BlockGraphTask's run() up to the display, then what it tells it.
	@SuppressWarnings("unchecked")
	private void blockCase(String graph, String modelName, AddressSetView selection,
			Address location, boolean nexus, int lines) {
		Map<String, Object> rec = record(graph, modelName);
		AddressSet sel = selectionOf(rec, selection);
		rec.put("location", a(location));
		rec.put("nexus", nexus);
		rec.put("lines", lines);
		try {
			ProgramGraphType type = graph.equals("block") ? new BlockFlowGraphType()
					: graph.equals("code") ? new CodeFlowGraphType() : new CallGraphType();
			CodeBlockModel model = model(modelName);
			ProgramLocation loc =
				location == null ? null : new ProgramLocation(currentProgram, location);
			Recorder task = new Recorder(type, nexus, null, new ProgramSelection(sel), loc, model);
			task.setCodeLimitPerBlock(lines);
			Method scope = BlockGraphTask.class.getDeclaredMethod("getGraphScopeAndGenerateGraphTitle");
			scope.setAccessible(true);
			set(BlockGraphTask.class, task, "graphScope", scope.invoke(task));
			String title = (String) field(BlockGraphTask.class, task, "graphTitle");
			Method create = BlockGraphTask.class.getDeclaredMethod("createGraph", String.class);
			create.setAccessible(true);
			AttributedGraph g = (AttributedGraph) create.invoke(task, title);
			rec.put("title", title);
			describe(rec, g);
			Map<String, String> untyped = new TreeMap<>();
			for (AttributedEdge e : g.edgeSet()) {
				if (e.getEdgeType() == null) {
					untyped.put(e.getId(), task.flows.get(e.getId()));
				}
			}
			rec.put("flows", untyped);
			BlockModelGraphDisplayListener l = listener(model, g);
			AttributedVertex focus = location == null ? null : l.getVertex(location);
			rec.put("focus", focus == null ? null : focus.getId());
			List<String> selected = new ArrayList<>();
			if (!sel.isEmpty()) {
				Method vertices = BlockModelGraphDisplayListener.class
						.getDeclaredMethod("getVertices", AddressSetView.class);
				vertices.setAccessible(true);
				Set<AttributedVertex> set = (Set<AttributedVertex>) vertices.invoke(l, sel);
				for (AttributedVertex v : set) {
					selected.add(v.getId());
				}
			}
			Collections.sort(selected);
			rec.put("selected", selected);
		}
		catch (Throwable e) {
			Throwable cause = e instanceof java.lang.reflect.InvocationTargetException
					? e.getCause() : e;
			rec.put("error", cause.toString());
		}
		out.println(gson.toJson(rec));
		out.flush();
	}

	// ProgramGraphPlugin.graphData: DataReferenceGraphTask's constructor, and its run() up to the
	// display (which wants the tool for its listener).
	private void dataCase(DataReferenceGraph.Directions direction, AddressSetView selection,
			Address location, int depth) {
		Map<String, Object> rec = record("data", null);
		AddressSet sel = selectionOf(rec, selection);
		rec.put("location", a(location));
		rec.put("direction", direction == DataReferenceGraph.Directions.BOTH_WAYS ? "both"
				: direction == DataReferenceGraph.Directions.TO_ONLY ? "to" : "from");
		rec.put("depth", depth);
		try {
			DataReferenceGraphTask task = new DataReferenceGraphTask(false, false, null,
				new ProgramSelection(sel), new ProgramLocation(currentProgram, location), null,
				depth, 10, direction);
			AddressSet addresses =
				(AddressSet) field(DataReferenceGraphTask.class, task, "addresses");
			rec.put("title", field(DataReferenceGraphTask.class, task, "graphTitle"));
			DataReferenceGraph graph = new DataReferenceGraph(currentProgram, depth);
			List<String> centers = new ArrayList<>();
			for (CodeUnit unit : currentProgram.getListing().getCodeUnits(addresses, true)) {
				AttributedVertex centerVertex =
					graph.graphFrom(unit.getAddress(), direction, monitor);
				centerVertex.setAttribute("Color", "Orange");
				centers.add(centerVertex.getId());
			}
			describe(rec, graph);
			rec.put("centers", centers);
			AttributedVertex focus = graph.getVertex(graph.makeName(location));
			rec.put("focus", focus == null ? null : focus.getId());
			rec.put("selected", new ArrayList<>());
		}
		catch (Throwable e) {
			rec.put("error", e.toString());
		}
		out.println(gson.toJson(rec));
		out.flush();
	}

	private static <T> List<T> spread(List<T> list, int n) {
		List<T> picked = new ArrayList<>();
		int stride = Math.max(1, list.size() / Math.max(1, n));
		for (int i = 0; i < list.size() && picked.size() < n; i += stride) {
			picked.add(list.get(i));
		}
		return picked;
	}

	// An instruction inside the function past its entry, else the entry.
	private Address inside(Function f) {
		int count = 0;
		Address last = f.getEntryPoint();
		for (Instruction in : currentProgram.getListing().getInstructions(f.getBody(), true)) {
			last = in.getMinAddress();
			if (++count == 3) {
				break;
			}
		}
		return last;
	}

	@Override
	public void run() throws Exception {
		String outDir = null, list = null;
		int nFunctions = 6;
		boolean whole = true;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.startsWith("list=")) {
				list = arg.substring(5);
			}
			else if (arg.startsWith("functions=")) {
				nFunctions = Integer.parseInt(arg.substring(10));
			}
			else if (arg.startsWith("whole=")) {
				whole = Boolean.parseBoolean(arg.substring(6));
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
		FunctionManager fm = currentProgram.getFunctionManager();
		List<Function> functions = new ArrayList<>();
		for (Function f : fm.getFunctions(true)) {
			functions.add(f);
		}
		List<Function> picked = spread(functions, nFunctions);
		// A location outside every function, for the whole program's graphs; none if there's none.
		Address outside = null;
		for (Data d : listing.getDefinedData(true)) {
			if (fm.getFunctionContaining(d.getMinAddress()) == null) {
				outside = d.getMinAddress();
				break;
			}
		}
		// A range across functions: from one picked function's entry to the end of a later one's.
		AddressSet across = new AddressSet();
		if (picked.size() >= 2) {
			Function first = picked.get(picked.size() / 2 - 1);
			Function last = functions.get(Math.min(functions.size() - 1,
				functions.indexOf(first) + 3));
			if (last.getBody().getMaxAddress().compareTo(first.getEntryPoint()) > 0 &&
				last.getEntryPoint().getAddressSpace() == first.getEntryPoint().getAddressSpace()) {
				across.add(first.getEntryPoint(), last.getBody().getMaxAddress());
			}
		}
		AddressSet none = new AddressSet();

		try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, sha + ".jsonl")))) {
			out = w;
			for (String[] g : BLOCK_GRAPHS) {
				boolean nexusToo = g[0].equals("block") || g[1].equals("Isolated Entry");
				if (whole) {
					blockCase(g[0], g[1], none, outside, false, 10);
					if (nexusToo) {
						blockCase(g[0], g[1], none, outside, true, 10);
					}
				}
				for (int i = 0; i < picked.size(); i++) {
					Function f = picked.get(i);
					blockCase(g[0], g[1], none, i % 2 == 0 ? f.getEntryPoint() : inside(f), false,
						10);
				}
				if (!picked.isEmpty()) {
					Function f = picked.get(picked.size() - 1);
					blockCase(g[0], g[1], f.getBody(), f.getEntryPoint(), false, 10);
				}
				if (!across.isEmpty()) {
					blockCase(g[0], g[1], across, across.getMinAddress(), false, 10);
					if (nexusToo) {
						blockCase(g[0], g[1], across, across.getMinAddress(), true, 10);
					}
				}
				if (g[0].equals("code")) {
					for (int lines : new int[] { 3, 0 }) {
						if (!picked.isEmpty()) {
							blockCase(g[0], g[1], none, picked.get(0).getEntryPoint(), false,
								lines);
						}
						if (!across.isEmpty()) {
							blockCase(g[0], g[1], across, across.getMinAddress(), false, lines);
						}
					}
				}
			}

			// Data References: from function entries, instructions that refer to data, data of
			// each kind (a structure from inside it), an undefined byte and an exported entry.
			List<Address> starts = new ArrayList<>();
			for (Function f : spread(picked, 3)) {
				starts.add(f.getEntryPoint());
			}
			List<Address> referring = new ArrayList<>();
			ReferenceManager rm = currentProgram.getReferenceManager();
			for (Instruction in : listing.getInstructions(true)) {
				for (Reference r : rm.getReferencesFrom(in.getMinAddress())) {
					if (!r.getReferenceType().isFlow()) {
						referring.add(in.getMinAddress());
						break;
					}
				}
			}
			starts.addAll(spread(referring, 4));
			List<Address> pointers = new ArrayList<>(), strings = new ArrayList<>(),
					composites = new ArrayList<>(), other = new ArrayList<>();
			for (Data d : listing.getDefinedData(true)) {
				if (d.isPointer()) {
					pointers.add(d.getMinAddress());
				}
				else if (d.hasStringValue()) {
					strings.add(d.getMinAddress());
				}
				else if (d.getNumComponents() > 1 && d.getLength() > 1) {
					composites.add(d.getMinAddress().add(1));
				}
				else {
					other.add(d.getMinAddress());
				}
			}
			starts.addAll(spread(pointers, 2));
			starts.addAll(spread(strings, 2));
			starts.addAll(spread(composites, 1));
			starts.addAll(spread(other, 1));
			for (Address e : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
				if (listing.getCodeUnitContaining(e) != null) {
					starts.add(e);
					break;
				}
			}
			Address undefined = null;
			for (ghidra.program.model.mem.MemoryBlock b : currentProgram.getMemory().getBlocks()) {
				if (b.isInitialized() && b.isLoaded()) {
					Data d = listing.getUndefinedDataAt(b.getEnd());
					if (d != null) {
						undefined = b.getEnd();
						break;
					}
				}
			}
			if (undefined != null) {
				starts.add(undefined);
			}
			DataReferenceGraph.Directions[] directions = { DataReferenceGraph.Directions.BOTH_WAYS,
				DataReferenceGraph.Directions.TO_ONLY, DataReferenceGraph.Directions.FROM_ONLY };
			for (Address s : starts) {
				for (DataReferenceGraph.Directions d : directions) {
					dataCase(d, none, s, 1);
				}
			}
			for (Address s : spread(starts, 4)) {
				for (DataReferenceGraph.Directions d : directions) {
					dataCase(d, none, s, 2);
				}
			}
			for (Address s : spread(starts, 3)) {
				dataCase(DataReferenceGraph.Directions.TO_ONLY, none, s, 0);
				dataCase(DataReferenceGraph.Directions.FROM_ONLY, none, s, 0);
			}
			if (!strings.isEmpty()) {
				dataCase(DataReferenceGraph.Directions.BOTH_WAYS, none, strings.get(0), 0);
			}
			// Selections that hold the location: a function's body, and a run of data.
			if (!picked.isEmpty()) {
				Function f = picked.get(0);
				for (DataReferenceGraph.Directions d : directions) {
					dataCase(d, f.getBody(), f.getEntryPoint(), 1);
				}
				// One that doesn't hold it: the code unit at the location alone.
				dataCase(DataReferenceGraph.Directions.BOTH_WAYS, f.getBody(),
					pointers.isEmpty() ? f.getEntryPoint() : pointers.get(0), 1);
			}
			if (pointers.size() >= 4) {
				Address first = pointers.get(pointers.size() / 2);
				Address end = listing.getDataContaining(pointers.get(pointers.size() / 2 + 3))
						.getMaxAddress();
				AddressSet run = new AddressSet();
				if (end.getAddressSpace() == first.getAddressSpace() && end.compareTo(first) > 0) {
					run.add(first, end);
				}
				if (!run.isEmpty() && run.getNumAddresses() < 4096) {
					for (DataReferenceGraph.Directions d : directions) {
						dataCase(d, run, first, 1);
					}
				}
			}
			if (!across.isEmpty()) {
				dataCase(DataReferenceGraph.Directions.BOTH_WAYS, across, across.getMinAddress(), 1);
			}
		}
	}
}
