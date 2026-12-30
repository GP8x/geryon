/* ###
 * Geryon oracle script. Not part of Ghidra.
 */
// Dumps the decompiler's p-code graphs as Ghidra builds them, for checking
// decomp::pcode_control_flow_graph, pcode_data_flow_graph, pcode_combined_graph and
// pcode_selected_graph: Graph Control Flow (PCodeCfgGraphTask, CONTROL_FLOW_GRAPH), Graph Data
// Flow (PCodeDfgGraphTask) and the scripts' Combined (PCodeCombinedGraphTask, from
// GraphASTAndFlowScript) and Selected (SelectedPCodeDfgGraphTask, from GraphSelectedASTScript).
//
// The tasks want a tool and a graph display, which headless has neither of, so Ghidra's own code
// is run around them: each task is made with no tool or broker (their constructors only keep
// them), and its graph built by reflection, as run() builds it: PCodeCfgGraphTask's
// createControlFlowGraph into an AttributedGraph of a PCodeCfgGraphType (its constructor is
// protected), and the data flow tasks' buildGraph into their protected `graph`. The title is
// run()'s description, written as run() writes it. The vertex a control flow graph focuses is
// found as setGraphLocation finds it, by a PCodeCfgDisplayListener made without its constructor
// (which wants the tool) over a stand-in display that holds the graph.
//
// Every function is decompiled as GraphASTScript does (new DecompileOptions(), the "decompile"
// style; DecompInterface's defaults otherwise), and for `stages` functions spread over the
// program, under each other simplification style for its control flow graph too: each of those
// with a DecompInterface of its own, as GraphASTScript makes one each time it runs, since the
// decompiler's root actions other than "decompile" keep something of what they were run on (a
// second normalize of a function in one process finds a call's output the first doesn't).
//
// Usage (headless): -postScript OraclePcodeGraphs.java out=<dir> list=<file of sha256s>
//                   [selected=N] [stages=N] [max=N] [timeout=S]
// Output: <out>/<sha256>.jsonl, a record per case: "case", "graph" (cfg, dfg, combined,
// selected), "function" (its entry), "name", "style", "location" (cfg's), "at" (selected's), and
// Ghidra's graph ("title", "type", "vertices" as [id, attributes], "edges" as [id, source,
// target, attributes], attributes in the order Ghidra's HashMaps give them, "focus"), with
// "cbranches" for a control flow graph (each CBRANCH block's index, where it goes, its
// successors as [index, start, whether it holds where the CBRANCH goes], its instruction's flows
// and fall-through); or "error".
//@category Geryon

import java.io.PrintWriter;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.core.decompile.actions.*;
import ghidra.app.plugin.core.graph.AddressBasedGraphDisplayListener;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.service.graph.*;
import ghidra.util.task.TaskMonitor;

public class OraclePcodeGraphs extends GhidraScript {

	// GraphASTScript's choices, less "decompile" (every function has it) and "jumptable".
	private static final String[] STAGES = { "firstpass", "register", "paramid", "normalize" };

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
	private PrintWriter out;
	private int caseId = 0;

	private static String a(Address addr) {
		if (addr == null) {
			return null;
		}
		var space = addr.getAddressSpace();
		long off = addr.getOffset();
		return space.getName() + ":" +
			(space.isStackSpace() ? Long.toString(off) : Long.toUnsignedString(off, 16));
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

	private static void set(Class<?> c, Object o, String name, Object value) throws Exception {
		Field f = c.getDeclaredField(name);
		f.setAccessible(true);
		f.set(o, value);
	}

	private static Object allocate(Class<?> c) throws Exception {
		Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
		Field theUnsafe = unsafeClass.getDeclaredField("theUnsafe");
		theUnsafe.setAccessible(true);
		Object unsafe = theUnsafe.get(null);
		Method allocate = unsafeClass.getMethod("allocateInstance", Class.class);
		return allocate.invoke(unsafe, c);
	}

	private static <T> List<T> spread(List<T> list, int n) {
		List<T> picked = new ArrayList<>();
		int stride = Math.max(1, list.size() / Math.max(1, n));
		for (int i = 0; i < list.size() && picked.size() < n; i += stride) {
			picked.add(list.get(i));
		}
		return picked;
	}

	private Map<String, Object> record(String graph, Function f, String style) {
		Map<String, Object> rec = new LinkedHashMap<>();
		rec.put("case", caseId++);
		rec.put("graph", graph);
		rec.put("function", a(f.getEntryPoint()));
		rec.put("name", f.getName());
		rec.put("style", style);
		return rec;
	}

	private void write(Map<String, Object> rec) {
		out.println(gson.toJson(rec));
		out.flush();
	}

	private static Throwable cause(Throwable e) {
		return e instanceof java.lang.reflect.InvocationTargetException ? e.getCause() : e;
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

	// PCodeCfgAction: the task with Ghidra's code limit (its options are read under names nothing
	// sets, so it's 10), its graph, the focus setGraphLocation would give it.
	private void cfgCase(HighFunction high, Function f, String style, Address location) {
		Map<String, Object> rec = record("cfg", f, style);
		rec.put("location", a(location));
		try {
			PCodeCfgGraphTask task = new PCodeCfgGraphTask(null, null, true, 10, location, high,
				PCodeCfgGraphTask.PcodeGraphSubType.CONTROL_FLOW_GRAPH);
			Constructor<PCodeCfgGraphType> type = PCodeCfgGraphType.class.getDeclaredConstructor();
			type.setAccessible(true);
			AttributedGraph g = new AttributedGraph("PCode Graph", type.newInstance());
			Method create = PCodeCfgGraphTask.class.getDeclaredMethod("createControlFlowGraph",
				AttributedGraph.class, TaskMonitor.class);
			create.setAccessible(true);
			create.invoke(task, g, monitor);
			rec.put("title", "AST Control Flow for " + high.getFunction().getName());
			describe(rec, g);
			PCodeCfgDisplayListener l =
				(PCodeCfgDisplayListener) allocate(PCodeCfgDisplayListener.class);
			GraphDisplay display = (GraphDisplay) Proxy.newProxyInstance(
				getClass().getClassLoader(), new Class<?>[] { GraphDisplay.class },
				(proxy, method, args) -> method.getName().equals("getGraph") ? g : null);
			set(PCodeCfgDisplayListener.class, l, "hfunction", high);
			set(PCodeCfgDisplayListener.class, l, "graphType",
				PCodeCfgGraphTask.PcodeGraphSubType.CONTROL_FLOW_GRAPH);
			set(AddressBasedGraphDisplayListener.class, l, "program", currentProgram);
			set(AddressBasedGraphDisplayListener.class, l, "symbolTable",
				currentProgram.getSymbolTable());
			set(AddressBasedGraphDisplayListener.class, l, "graphDisplay", display);
			try {
				AttributedVertex focus = l.getVertex(location);
				rec.put("focus", focus == null ? null : focus.getId());
			}
			catch (Throwable e) {
				// setGraphLocation's own failure, after the graph is shown.
				rec.put("focus", null);
				rec.put("focus_error", e.toString());
			}
			List<Object> cbranches = new ArrayList<>();
			for (PcodeBlockBasic b : high.getBasicBlocks()) {
				if (b == null) {
					continue;
				}
				PcodeOp last = null;
				Iterator<PcodeOp> it = b.getIterator();
				while (it.hasNext()) {
					last = it.next();
				}
				if (last == null || last.getOpcode() != PcodeOp.CBRANCH) {
					continue;
				}
				Varnode destination = last.getInput(0);
				List<Object> starts = new ArrayList<>();
				for (int i = 0; i < b.getOutSize(); i++) {
					PcodeBlock out = b.getOut(i);
					boolean holds = destination != null && out instanceof PcodeBlockBasic &&
						((PcodeBlockBasic) out).contains(destination.getAddress());
					starts.add(Arrays.asList(Integer.toString(out.getIndex()), a(out.getStart()), holds));
				}
				Address at = last.getSeqnum().getTarget();
				Instruction in = currentProgram.getListing().getInstructionAt(at);
				List<String> flows = new ArrayList<>();
				String fall = null;
				if (in != null) {
					for (Address flow : in.getFlows()) {
						flows.add(a(flow));
					}
					fall = a(in.getFallThrough());
				}
				Varnode dest = last.getInput(0);
				cbranches.add(Arrays.asList(b.getIndex(), dest == null ? null : a(dest.getAddress()),
					starts, flows, fall));
			}
			rec.put("cbranches", cbranches);
		}
		catch (Throwable e) {
			rec.put("error", cause(e).toString());
		}
		write(rec);
	}

	// PCodeDfgGraphTask.buildAndDisplayGraph up to the display: buildGraph over its `graph`.
	private void dfgCase(String graph, PCodeDfgGraphTask task, HighFunction high, Function f,
			Address at) {
		Map<String, Object> rec = record(graph, f, "decompile");
		if (at != null) {
			rec.put("at", a(at));
		}
		try {
			AttributedGraph g = new AttributedGraph("Data Flow Graph", new PCodeDfgGraphType());
			set(PCodeDfgGraphTask.class, task, "graph", g);
			Method build = PCodeDfgGraphTask.class.getDeclaredMethod("buildGraph");
			build.setAccessible(true);
			build.invoke(task);
			rec.put("title", "AST Data Flow Graph For " + high.getFunction().getName());
			describe(rec, g);
			rec.put("focus", null);
		}
		catch (Throwable e) {
			rec.put("error", cause(e).toString());
		}
		write(rec);
	}

	private void failed(Function f, String style, String why, String... graphs) {
		for (String graph : graphs) {
			Map<String, Object> rec = record(graph, f, style);
			rec.put("error", "decompile: " + why);
			write(rec);
		}
	}

	@Override
	public void run() throws Exception {
		String outDir = null, list = null;
		int nSelected = 2, nStages = 3, max = 0, timeout = 60;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.startsWith("list=")) {
				list = arg.substring(5);
			}
			else if (arg.startsWith("selected=")) {
				nSelected = Integer.parseInt(arg.substring(9));
			}
			else if (arg.startsWith("stages=")) {
				nStages = Integer.parseInt(arg.substring(7));
			}
			else if (arg.startsWith("max=")) {
				max = Integer.parseInt(arg.substring(4));
			}
			else if (arg.startsWith("timeout=")) {
				timeout = Integer.parseInt(arg.substring(8));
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
			if (!f.isExternal()) {
				functions.add(f);
			}
		}
		if (max > 0 && functions.size() > max) {
			functions = spread(functions, max);
		}
		Set<Function> staged = new HashSet<>(spread(functions, nStages));

		DecompInterface ifc = new DecompInterface();
		try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, sha + ".jsonl")))) {
			out = w;
			ifc.setOptions(new DecompileOptions());
			if (!ifc.openProgram(currentProgram)) {
				throw new IllegalStateException("decompiler: " + ifc.getLastMessage());
			}
			for (int i = 0; i < functions.size(); i++) {
				Function f = functions.get(i);
				monitor.checkCancelled();
				ifc.setSimplificationStyle("decompile");
				DecompileResults res = ifc.decompileFunction(f, timeout, monitor);
				HighFunction high = res.getHighFunction();
				if (high == null) {
					String why = res.isTimedOut() ? "timeout" : String.valueOf(res.getErrorMessage());
					failed(f, "decompile", why, "cfg", "dfg", "combined");
				}
				else {
					cfgCase(high, f, "decompile", i % 2 == 0 ? f.getEntryPoint() : inside(f));
					dfgCase("dfg", new PCodeDfgGraphTask(null, null, high), high, f, null);
					dfgCase("combined", new PCodeCombinedGraphTask(null, null, high), high, f, null);
					// Selected at a few of the function's op addresses: its first, one in the middle,
					// and the busiest.
					TreeMap<Address, Integer> counts = new TreeMap<>();
					for (Iterator<PcodeOpAST> it = high.getPcodeOps(); it.hasNext();) {
						counts.merge(it.next().getSeqnum().getTarget(), 1, Integer::sum);
					}
					List<Address> addrs = new ArrayList<>(counts.keySet());
					LinkedHashSet<Address> picks = new LinkedHashSet<>();
					if (!addrs.isEmpty() && nSelected > 0) {
						picks.add(addrs.get(0));
						if (nSelected > 1) {
							picks.add(addrs.get(addrs.size() / 2));
						}
						if (nSelected > 2) {
							Address busiest = addrs.get(0);
							for (Map.Entry<Address, Integer> e : counts.entrySet()) {
								if (e.getValue() > counts.get(busiest)) {
									busiest = e.getKey();
								}
							}
							picks.add(busiest);
						}
					}
					for (Address at : picks) {
						dfgCase("selected", new SelectedPCodeDfgGraphTask(null, null, high, at), high,
							f, at);
					}
				}
				if (staged.contains(f)) {
					for (String style : STAGES) {
						DecompInterface fresh = new DecompInterface();
						DecompileResults sres;
						try {
							fresh.setOptions(new DecompileOptions());
							fresh.setSimplificationStyle(style);
							if (!fresh.openProgram(currentProgram)) {
								throw new IllegalStateException("decompiler: " + fresh.getLastMessage());
							}
							sres = fresh.decompileFunction(f, timeout, monitor);
						}
						finally {
							fresh.dispose();
						}
						HighFunction shigh = sres.getHighFunction();
						if (shigh == null) {
							failed(f, style, sres.isTimedOut() ? "timeout" : String.valueOf(sres.getErrorMessage()),
								"cfg");
						}
						else {
							cfgCase(shigh, f, style, f.getEntryPoint());
						}
					}
				}
			}
		}
		finally {
			ifc.dispose();
		}
	}
}
