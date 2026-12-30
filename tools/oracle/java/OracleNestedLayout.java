/* ###
 * Geryon oracle script. Not part of Ghidra.
 */
// Dumps each function's Nested Code layout grid as Ghidra's own DecompilerNestedLayout makes it,
// for checking graph::nested and the structureGraph exchange: its
// buildCurrentFunctionGraph (the block graph given to the decompiler, in its order), the
// decompiler's structureGraph, its DecompilerBlock tree's assignCoordinates (each block's row and
// column) and labelEdges. Ghidra's private code is run by reflection over stand-in vertices and
// edges (a block each, the Function Graph's edges as OracleFlowGraph.java makes them), with a
// layout object made without its constructor, which needs a whole Function Graph. Ghidra's
// decoding puts a multi-goto's targets in it as children; they're taken out again.
//
// Usage (headless): -postScript OracleNestedLayout.java out=<dir> list=<file of sha256s> [max=N]
// Output: <out>/<sha256>.nested.jsonl, a record per function:
//   {"f": entry, "tree": "graph(list(0,whiledo(1,2)),...)", "cells": [[row, col], ...],
//    "labels": {"i>j:TYPE": label, ...}}
// or {"f": entry, "error": message} when the decompiler gives no structure.
//@category Geryon

import java.io.PrintWriter;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.plugin.core.functiongraph.graph.FGEdge;
import ghidra.app.plugin.core.functiongraph.graph.layout.DecompilerNestedLayout;
import ghidra.app.plugin.core.functiongraph.graph.vertex.FGVertex;
import ghidra.app.script.GhidraScript;
import ghidra.graph.VisualGraph;
import ghidra.graph.viewer.layout.GridLocationMap;
import ghidra.graph.viewer.layout.GridPoint;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.BlockCopy;
import ghidra.program.model.pcode.BlockGraph;
import ghidra.program.model.pcode.BlockMultiGoto;
import ghidra.program.model.pcode.PcodeBlock;
import ghidra.util.task.TaskMonitor;

public class OracleNestedLayout extends GhidraScript {

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();

	private static String a(Address addr) {
		return addr.getAddressSpace().getName() + ":" + Long.toUnsignedString(addr.getOffset(), 16);
	}

	private static Object zero(Class<?> type) {
		if (type == boolean.class) {
			return false;
		}
		if (type == int.class) {
			return 0;
		}
		if (type == long.class) {
			return 0L;
		}
		if (type == double.class) {
			return 0.0;
		}
		if (type == float.class) {
			return 0.0f;
		}
		return null;
	}

	/** A block as a Function Graph vertex: only what the layout asks of one. */
	private static final class VertexStandIn implements InvocationHandler {
		final int index;
		final CodeBlock block;

		VertexStandIn(int index, CodeBlock block) {
			this.index = index;
			this.block = block;
		}

		@Override
		public Object invoke(Object proxy, Method m, Object[] args) {
			switch (m.getName()) {
				case "containsAddress":
					return block.contains((Address) args[0]);
				case "getVertexAddress":
					return block.getMinAddress();
				case "equals":
					return proxy == args[0];
				case "hashCode":
					return System.identityHashCode(proxy);
				case "toString":
					return "v" + index;
				default:
					return zero(m.getReturnType());
			}
		}
	}

	/** An edge as the Function Graph's: its ends, and the label the layout gives it. */
	private static final class EdgeStandIn implements InvocationHandler {
		final FGVertex start, end;
		final String key;
		String label;

		EdgeStandIn(FGVertex start, FGVertex end, String key) {
			this.start = start;
			this.end = end;
			this.key = key;
		}

		@Override
		public Object invoke(Object proxy, Method m, Object[] args) {
			switch (m.getName()) {
				case "getStart":
					return start;
				case "getEnd":
					return end;
				case "setLabel":
					label = (String) args[0];
					return null;
				case "getLabel":
					return label;
				case "equals":
					return proxy == args[0];
				case "hashCode":
					return System.identityHashCode(proxy);
				case "toString":
					return key;
				default:
					return zero(m.getReturnType());
			}
		}
	}

	private static Object allocate(Class<?> type) throws Exception {
		Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
		Field f = unsafeClass.getDeclaredField("theUnsafe");
		f.setAccessible(true);
		Object unsafe = f.get(null);
		Method allocate = unsafeClass.getMethod("allocateInstance", Class.class);
		return allocate.invoke(unsafe, type);
	}

	private static Field field(Class<?> type, String name) throws NoSuchFieldException {
		for (Class<?> c = type; c != null; c = c.getSuperclass()) {
			try {
				Field f = c.getDeclaredField(name);
				f.setAccessible(true);
				return f;
			}
			catch (NoSuchFieldException e) {
				// up the hierarchy
			}
		}
		throw new NoSuchFieldException(name);
	}

	private void tree(PcodeBlock b, Map<Object, Integer> indexOf, StringBuilder out) {
		if (b instanceof BlockCopy copy) {
			Integer i = indexOf.get(copy.getRef());
			out.append(i == null ? "?" : i.toString());
			return;
		}
		out.append(PcodeBlock.typeToName(b.getType())).append('(');
		if (b instanceof BlockGraph g) {
			for (int i = 0; i < g.getSize(); i++) {
				if (i != 0) {
					out.append(',');
				}
				tree(g.getBlock(i), indexOf, out);
			}
		}
		out.append(')');
	}

	private static void trimMultiGotos(BlockGraph g, Field listField) throws Exception {
		if (g instanceof BlockMultiGoto) {
			@SuppressWarnings("unchecked")
			List<PcodeBlock> list = (List<PcodeBlock>) listField.get(g);
			while (list.size() > 1) {
				list.remove(list.size() - 1);
			}
		}
		for (int i = 0; i < g.getSize(); i++) {
			if (g.getBlock(i) instanceof BlockGraph child) {
				trimMultiGotos(child, listField);
			}
		}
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

		Class<DecompilerNestedLayout> layoutClass = DecompilerNestedLayout.class;
		DecompilerNestedLayout layout = layoutClass.cast(allocate(layoutClass));
		Field functionField = field(layoutClass, "function");
		Method build = layoutClass.getDeclaredMethod("buildCurrentFunctionGraph", Program.class,
			VisualGraph.class, TaskMonitor.class);
		build.setAccessible(true);
		Class<?> blockGraphClass =
			Class.forName(layoutClass.getName() + "$DecompilerBlockGraph");
		Constructor<?> rootMaker =
			blockGraphClass.getDeclaredConstructor(layoutClass, blockGraphClass, BlockGraph.class);
		rootMaker.setAccessible(true);
		Method assign =
			layoutClass.getDeclaredMethod("assignCoordinates", VisualGraph.class, blockGraphClass);
		assign.setAccessible(true);
		Method label = layoutClass.getDeclaredMethod("labelEdges", VisualGraph.class,
			GridLocationMap.class, blockGraphClass);
		label.setAccessible(true);
		Field rootField = field(layoutClass, "blockGraphRoot");
		Field listField = field(BlockGraph.class, "list");

		DecompInterface ifc = new DecompInterface();
		ifc.setOptions(new DecompileOptions());
		if (!ifc.openProgram(currentProgram)) {
			throw new IllegalStateException("decompiler: " + ifc.getLastMessage());
		}
		List<Function> functions = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			functions.add(f);
		}
		int stride = Math.max(1, functions.size() / max);
		try (PrintWriter out = new PrintWriter(
			Files.newBufferedWriter(Paths.get(outDir, sha + ".nested.jsonl")))) {
			for (int n = 0; n < functions.size(); n += stride) {
				monitor.checkCancelled();
				Function f = functions.get(n);
				BasicBlockModel model = new BasicBlockModel(currentProgram);
				CodeBlock[] atEntry = model.getCodeBlocksContaining(f.getEntryPoint(), monitor);
				if (atEntry == null || atEntry.length == 0) {
					continue;
				}
				// The Function Graph's vertices, a block each, in the body's order.
				List<CodeBlock> blocks = new ArrayList<>();
				List<FGVertex> vertices = new ArrayList<>();
				Map<CodeBlock, Integer> index = new HashMap<>();
				Map<Object, Integer> indexOf = new HashMap<>();
				CodeBlockIterator it = model.getCodeBlocksContaining(f.getBody(), monitor);
				while (it.hasNext()) {
					CodeBlock b = it.next();
					int i = blocks.size();
					FGVertex v = (FGVertex) Proxy.newProxyInstance(getClass().getClassLoader(),
						new Class<?>[] { FGVertex.class }, new VertexStandIn(i, b));
					index.put(b, i);
					indexOf.put(v, i);
					blocks.add(b);
					vertices.add(v);
				}
				// Its edges: each destination in the function, one of each flow type (JUNG's).
				List<FGEdge> edges = new ArrayList<>();
				List<EdgeStandIn> stands = new ArrayList<>();
				Map<FGVertex, List<FGEdge>> outEdges = new HashMap<>();
				Set<String> made = new HashSet<>();
				for (int i = 0; i < blocks.size(); i++) {
					CodeBlockReferenceIterator dest = blocks.get(i).getDestinations(monitor);
					while (dest.hasNext()) {
						CodeBlockReference r = dest.next();
						Integer j = index.get(r.getDestinationBlock());
						if (j == null) {
							continue;
						}
						String key = i + ">" + j + ":" + r.getFlowType().getName();
						if (!made.add(key)) {
							continue;
						}
						EdgeStandIn stand = new EdgeStandIn(vertices.get(i), vertices.get(j), key);
						FGEdge e = (FGEdge) Proxy.newProxyInstance(getClass().getClassLoader(),
							new Class<?>[] { FGEdge.class }, stand);
						edges.add(e);
						stands.add(stand);
						outEdges.computeIfAbsent(vertices.get(i), k -> new ArrayList<>()).add(e);
					}
				}
				InvocationHandler graphHandler = (proxy, m, args) -> {
					switch (m.getName()) {
						case "getVertices":
							return vertices;
						case "getEdges":
							return edges;
						case "getOutEdges":
							return outEdges.getOrDefault(args[0], List.of());
						case "equals":
							return proxy == args[0];
						case "hashCode":
							return System.identityHashCode(proxy);
						default:
							return zero(m.getReturnType());
					}
				};
				VisualGraph<?, ?> graph = (VisualGraph<?, ?>) Proxy.newProxyInstance(
					getClass().getClassLoader(), new Class<?>[] { VisualGraph.class }, graphHandler);

				Map<String, Object> rec = new LinkedHashMap<>();
				rec.put("f", a(f.getEntryPoint()));
				functionField.set(layout, f);
				BlockGraph ingraph = (BlockGraph) build.invoke(layout, currentProgram, graph, monitor);
				BlockGraph outgraph = ingraph == null ? null : ifc.structureGraph(ingraph, 0, monitor);
				if (outgraph == null || outgraph.getSize() == 0) {
					rec.put("error", ifc.getLastMessage());
					out.println(gson.toJson(rec));
					continue;
				}
				// BlockMap.resolveGotoReferences adds a multi-goto's targets to it as children
				// (addBlock, where addGotoTarget was meant), so they'd be laid out twice. The
				// decompiler gives one child, its switch; that's the structure checked.
				trimMultiGotos(outgraph, listField);
				StringBuilder text = new StringBuilder();
				tree(outgraph, indexOf, text);
				Object root = rootMaker.newInstance(layout, null, outgraph);
				rootField.set(layout, root);
				@SuppressWarnings("unchecked")
				GridLocationMap<FGVertex, FGEdge> grid =
					(GridLocationMap<FGVertex, FGEdge>) assign.invoke(layout, graph, root);
				List<List<Integer>> cells = new ArrayList<>();
				for (FGVertex v : vertices) {
					GridPoint p = grid.gridPoint(v);
					cells.add(List.of(p.row, p.col));
				}
				label.invoke(layout, graph, grid, root);
				Map<String, String> labels = new TreeMap<>();
				for (EdgeStandIn s : stands) {
					if (s.label != null) {
						labels.put(s.key, s.label);
					}
				}
				rec.put("tree", text.toString());
				rec.put("cells", cells);
				rec.put("labels", labels);
				out.println(gson.toJson(rec));
			}
		}
		finally {
			ifc.dispose();
		}
	}
}
