/* ###
 * Geryon oracle script. Not part of Ghidra.
 */
// Dumps Display as Graph's type graphs and the Data Graph's explorations as Ghidra makes them, for
// checking analysis::type_graph and analysis::DataExploration.
//
// The type graphs are TypeGraphTask's own: the task is run over a stand-in GraphDisplayProvider
// whose display keeps the graph it's given, for every type Display as Graph is offered on (under
// its typedefs a composite or a pointer), or a sample spread over them.
//
// The Data Graph's DegController wants a tool and builds Swing vertices that can't be made
// headless (DockingUtils throws a HeadlessException), so its exploration is run here as a
// stand-in: DegController's methods transcribed (addDestinationVertex, getOutgoingReferenceAddresses,
// showAllOutgoingReferencesRecursively, showAllIncommingReferences, doAddIncomingVertices) over a
// graph whose vertices are the code units themselves (CodeUnitDB's equals, as DataDegVertex's and
// CodeDegVertex's are) and whose edges are pairs of them, calling the program as they do. Each case
// runs twice: as Ghidra has it (MAX_REFS of 50 at a time, a NullPointerException from a reference
// no code unit holds), and as Ghidra means it (no cap; such a reference left out), which is what
// Geryon's must equal; how Ghidra's differs is noted.
//
// Usage (headless): -postScript OracleDataGraphs.java out=<dir> list=<file of sha256s>
//                   [types=N] [starts=N]
// Output: <out>/<sha256>.jsonl, a record per case: "kind" "type" with the type's "path" and
// Ghidra's graph ("title", "type", "vertices" as [id, attributes], "edges" as [id, source, target,
// attributes], attributes in the order Ghidra's HashMaps give them); or "kind" "data" with the
// "start", the "ops" done and the graph ("vertices" as [address, "data" or "code"], "edges" as
// [from, to], sorted), with "capped" and "ghidra_error" where Ghidra's own differs.
//@category Geryon

import java.io.PrintWriter;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.plugin.core.datamgr.actions.TypeGraphTask;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.XReferenceUtils;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.service.graph.*;
import ghidra.util.task.TaskMonitor;

public class OracleDataGraphs extends GhidraScript {

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
	private PrintWriter out;
	private int caseId = 0;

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

	private static <T> List<T> spread(List<T> list, int n) {
		List<T> picked = new ArrayList<>();
		int stride = Math.max(1, list.size() / Math.max(1, n));
		for (int i = 0; i < list.size() && picked.size() < n; i += stride) {
			picked.add(list.get(i));
		}
		return picked;
	}

	// --- Display as Graph -------------------------------------------------------------------------

	private void typeCase(DataType dt) {
		Map<String, Object> rec = new LinkedHashMap<>();
		rec.put("case", caseId++);
		rec.put("kind", "type");
		rec.put("path", dt.getPathName());
		try {
			AttributedGraph[] shown = new AttributedGraph[1];
			String[] title = new String[1];
			GraphDisplay display = (GraphDisplay) Proxy.newProxyInstance(
				getClass().getClassLoader(), new Class<?>[] { GraphDisplay.class },
				(proxy, method, args) -> {
					if (method.getName().equals("setGraph")) {
						shown[0] = (AttributedGraph) args[0];
						title[0] = (String) args[2];
					}
					return null;
				});
			GraphDisplayProvider provider = (GraphDisplayProvider) Proxy.newProxyInstance(
				getClass().getClassLoader(), new Class<?>[] { GraphDisplayProvider.class },
				(proxy, method, args) -> method.getName().equals("getGraphDisplay") ? display
						: null);
			new TypeGraphTask(dt, provider).run(TaskMonitor.DUMMY);
			AttributedGraph g = shown[0];
			rec.put("title", title[0]);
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
		catch (Throwable e) {
			rec.put("error", e.toString());
		}
		out.println(gson.toJson(rec));
		out.flush();
	}

	// --- The Data Graph's exploration (DegController, transcribed) ----------------------------

	private static final int MAX_REFS = 50;

	private class Explorer {
		final boolean meant;
		final int maxRefs;
		final Listing listing = currentProgram.getListing();
		// Each vertex (a code unit) and its source, in the order they came.
		final Map<CodeUnit, CodeUnit> vertices = new LinkedHashMap<>();
		final Set<List<CodeUnit>> edges = new LinkedHashSet<>();
		boolean capped;

		Explorer(Data root, boolean meant) {
			this.meant = meant;
			this.maxRefs = meant ? Integer.MAX_VALUE : MAX_REFS;
			vertices.put(root, null);
		}

		// addDestinationVertex: the new vertex, or null where there was one.
		CodeUnit addDestinationVertex(CodeUnit source, Address a) {
			CodeUnit cu = listing.getCodeUnitContaining(a);
			if (cu == null) {
				return null;
			}
			if (!vertices.containsKey(cu)) {
				vertices.put(cu, source);
				edges.add(List.of(source, cu));
				return cu;
			}
			edges.add(List.of(source, cu));
			return null;
		}

		Set<Address> getOutgoingReferenceAddresses(Data data) {
			Set<Address> destinations = new HashSet<>();
			ReferenceManager referenceManager = currentProgram.getReferenceManager();
			Address fromAddress = data.getAddress();
			Reference[] referencesFrom = referenceManager.getReferencesFrom(fromAddress);
			for (Reference reference : referencesFrom) {
				destinations.add(reference.getToAddress());
			}
			Object value = data.getValue();
			if (value instanceof Address address) {
				destinations.add(address);
			}
			return destinations;
		}

		void doAddOutGoingReferences(CodeUnit source, Data data, List<CodeUnit> added) {
			for (Address address : getOutgoingReferenceAddresses(data)) {
				CodeUnit v = addDestinationVertex(source, address);
				if (v != null) {
					added.add(v);
				}
			}
		}

		boolean showAllOutgoingReferencesRecursively(CodeUnit source, Data data,
				List<CodeUnit> added) {
			if (data.getNumComponents() == 0) {
				doAddOutGoingReferences(source, data, added);
			}
			for (int i = 0; i < data.getNumComponents(); i++) {
				if (added.size() >= maxRefs) {
					return false;
				}
				Data subData = data.getComponent(i);
				if (!showAllOutgoingReferencesRecursively(source, subData, added)) {
					return false;
				}
			}
			return true;
		}

		List<CodeUnit> showAllOutgoingReferences(Data source) {
			List<CodeUnit> added = new ArrayList<>();
			if (!showAllOutgoingReferencesRecursively(source, source, added)) {
				capped = true;
			}
			return added;
		}

		List<CodeUnit> showAllIncommingReferences(Data target) {
			List<CodeUnit> added = new ArrayList<>();
			int max = meant ? -1 : MAX_REFS + 1;
			List<Reference> refs = XReferenceUtils.getXReferences(target, max);
			if (meant || refs.size() < MAX_REFS) {
				int offcutMax = meant ? -1 : MAX_REFS + 1 - refs.size();
				refs.addAll(XReferenceUtils.getOffcutXReferences(target, offcutMax));
			}
			if (refs.size() > maxRefs) {
				capped = true;
				refs = refs.subList(0, maxRefs);
			}
			for (Reference reference : refs) {
				Address fromAddress = reference.getFromAddress();
				CodeUnit cu = listing.getCodeUnitContaining(fromAddress);
				if (cu == null) {
					if (meant) {
						continue;
					}
					// createVertex makes a CodeDegVertex of the null and its label throws.
					throw new NullPointerException("no code unit at " + fromAddress);
				}
				if (!vertices.containsKey(cu)) {
					vertices.put(cu, target);
					edges.add(List.of(cu, target));
					added.add(cu);
					continue;
				}
				edges.add(List.of(cu, target));
			}
			return added;
		}

		// Depth 2: the same again from each data vertex the first step added, as by hand.
		void again(List<CodeUnit> added, boolean outgoing) {
			for (CodeUnit cu : added) {
				if (cu instanceof Data d) {
					if (outgoing) {
						showAllOutgoingReferences(d);
					}
					else {
						showAllIncommingReferences(d);
					}
				}
			}
		}

		void run(Data root, List<String> ops) {
			for (String op : ops) {
				switch (op) {
					case "out" -> showAllOutgoingReferences(root);
					case "in" -> showAllIncommingReferences(root);
					case "out2" -> again(showAllOutgoingReferences(root), true);
					case "in2" -> again(showAllIncommingReferences(root), false);
					default -> {
						// row:<path>: addOutGoingReferences from that component.
						Data sub = root;
						String rest = op.substring(4);
						if (!rest.isEmpty()) {
							for (String p : rest.split("\\.")) {
								sub = sub.getComponent(Integer.parseInt(p));
							}
						}
						doAddOutGoingReferences(root, sub, new ArrayList<>());
					}
				}
			}
		}

		List<Object> vertexList() {
			List<List<String>> list = new ArrayList<>();
			for (CodeUnit cu : vertices.keySet()) {
				list.add(Arrays.asList(a(cu.getMinAddress()), cu instanceof Data ? "data" : "code"));
			}
			list.sort(Comparator.comparing((List<String> l) -> l.get(0)).thenComparing(l -> l.get(1)));
			return new ArrayList<>(list);
		}

		List<Object> edgeList() {
			List<List<String>> list = new ArrayList<>();
			for (List<CodeUnit> e : edges) {
				list.add(Arrays.asList(a(e.get(0).getMinAddress()), a(e.get(1).getMinAddress())));
			}
			list.sort(Comparator.comparing((List<String> l) -> l.get(0)).thenComparing(l -> l.get(1)));
			return new ArrayList<>(list);
		}
	}

	private void dataCase(Address start, List<String> ops) {
		Map<String, Object> rec = new LinkedHashMap<>();
		rec.put("case", caseId++);
		rec.put("kind", "data");
		rec.put("start", a(start));
		rec.put("ops", ops);
		try {
			Data data = currentProgram.getListing().getDataContaining(start);
			if (data == null) {
				rec.put("error", "no data");
				out.println(gson.toJson(rec));
				return;
			}
			// getTopLevelData.
			while (data.getParent() != null) {
				data = data.getParent();
			}
			Explorer meant = new Explorer(data, true);
			meant.run(data, ops);
			List<Object> vertices = meant.vertexList(), edges = meant.edgeList();
			rec.put("vertices", vertices);
			rec.put("edges", edges);
			Explorer ghidra = new Explorer(data, false);
			try {
				ghidra.run(data, ops);
				if (ghidra.capped) {
					rec.put("capped", true);
				}
			}
			catch (Throwable e) {
				rec.put("ghidra_error", e.toString());
			}
			if (!ghidra.vertexList().equals(vertices) || !ghidra.edgeList().equals(edges)) {
				rec.put("ghidra_vertices", ghidra.vertices.size());
				rec.put("ghidra_edges", ghidra.edges.size());
			}
		}
		catch (Throwable e) {
			rec.put("error", e.toString());
		}
		out.println(gson.toJson(rec));
		out.flush();
	}

	// The first leaf of a data item that has references out, as a row's pointer button shows.
	private int[] rowWithReferences(Data data) {
		if (data.getNumComponents() == 0) {
			if (data.isPointer() ||
				currentProgram.getReferenceManager().hasReferencesFrom(data.getAddress())) {
				return data.getComponentPath();
			}
			return null;
		}
		for (int i = 0; i < data.getNumComponents() && i < 4096; i++) {
			int[] found = rowWithReferences(data.getComponent(i));
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	@Override
	public void run() throws Exception {
		String outDir = null, list = null;
		int nTypes = 200, nStarts = 12;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.startsWith("list=")) {
				list = arg.substring(5);
			}
			else if (arg.startsWith("types=")) {
				nTypes = Integer.parseInt(arg.substring(6));
			}
			else if (arg.startsWith("starts=")) {
				nStarts = Integer.parseInt(arg.substring(7));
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
		try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, sha + ".jsonl")))) {
			out = w;
			// Every type Display as Graph is offered on, by path, or a spread of them.
			List<DataType> offered = new ArrayList<>();
			Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
			while (it.hasNext()) {
				DataType dt = it.next();
				DataType base = dt instanceof TypeDef td ? td.getBaseDataType() : dt;
				if (base instanceof Composite || base instanceof Pointer) {
					offered.add(dt);
				}
			}
			offered.sort(Comparator.comparing(DataType::getPathName));
			for (DataType dt : nTypes <= 0 ? offered : spread(offered, nTypes)) {
				typeCase(dt);
			}

			// The Data Graph: from pointers, strings, structures (one from inside it), unions,
			// arrays, other data, and undefined bytes something refers to.
			Listing listing = currentProgram.getListing();
			List<Address> pointers = new ArrayList<>(), strings = new ArrayList<>(),
					structures = new ArrayList<>(), unions = new ArrayList<>(),
					arrays = new ArrayList<>(), other = new ArrayList<>();
			for (Data d : listing.getDefinedData(true)) {
				DataType t = d.getBaseDataType();
				if (d.isPointer()) {
					pointers.add(d.getMinAddress());
				}
				else if (d.hasStringValue()) {
					strings.add(d.getMinAddress());
				}
				else if (t instanceof Structure && d.getNumComponents() > 1) {
					structures.add(d.getMinAddress());
				}
				else if (t instanceof Union) {
					unions.add(d.getMinAddress());
				}
				else if (t instanceof Array) {
					arrays.add(d.getMinAddress());
				}
				else {
					other.add(d.getMinAddress());
				}
			}
			List<Address> undefined = new ArrayList<>();
			ReferenceManager rm = currentProgram.getReferenceManager();
			AddressIterator dests = rm.getReferenceDestinationIterator(
				currentProgram.getMemory().getLoadedAndInitializedAddressSet(), true);
			while (dests.hasNext() && undefined.size() < 64) {
				Address d = dests.next();
				CodeUnit cu = listing.getCodeUnitAt(d);
				if (cu instanceof Data data && !data.isDefined()) {
					undefined.add(d);
				}
			}
			int each = Math.max(1, nStarts / 6);
			List<Address> starts = new ArrayList<>();
			starts.addAll(spread(pointers, each + 1));
			starts.addAll(spread(strings, each));
			List<Address> structs = spread(structures, each + 1);
			starts.addAll(structs);
			if (!structs.isEmpty()) {
				Data s = listing.getDataAt(structs.get(0));
				if (s != null && s.getNumComponents() > 1) {
					starts.add(s.getComponent(1).getAddress());
				}
			}
			starts.addAll(spread(unions, each));
			starts.addAll(spread(arrays, each));
			starts.addAll(spread(other, each));
			starts.addAll(spread(undefined, 1));
			for (Address s : starts) {
				dataCase(s, List.of("out"));
				dataCase(s, List.of("in"));
				Data d = listing.getDataContaining(s);
				while (d != null && d.getParent() != null) {
					d = d.getParent();
				}
				int[] row = d == null ? null : rowWithReferences(d);
				if (row != null) {
					StringBuilder sb = new StringBuilder("row:");
					for (int i = 0; i < row.length; i++) {
						sb.append(i == 0 ? "" : ".").append(row[i]);
					}
					dataCase(s, List.of(sb.toString()));
				}
				dataCase(s, List.of("out2"));
				dataCase(s, List.of("in", "out"));
				dataCase(s, List.of("in2"));
			}
		}
	}
}
