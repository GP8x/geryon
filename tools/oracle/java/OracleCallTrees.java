/* ###
 * Geryon oracle script. Not part of Ghidra.
 */
// Dumps what Ghidra's Function Call Trees and Function Call Graph show, for checking
// analysis::calls: every function's getCallingFunctions and getCalledFunctions (the sets the
// Function Call Graph's FcgProvider and its bow tie are made of), then the Call Trees' children.
// The trees are Ghidra's own nodes: IncomingCallsRootNode and OutgoingCallsRootNode made by
// reflection (their constructors are the package's), and each node's generateChildren, which
// needs neither a tree nor a provider, called on the nodes it gives. From every Nth function, a
// level of nodes at a time, each function's children once per direction and options: to `depth`
// levels with Ghidra's default options as it means them (Filter Non-calls on; CallTreeOptions'
// own default is off), and to two levels with non-calls shown, and with every option the
// other way (non-calls, duplicates, Filter Thunks, Show Namespace).
//
// Usage (headless): -postScript OracleCallTrees.java out=<dir> list=<file of sha256s> [max=N] [depth=N]
// Output: <out>/<sha256>.jsonl: {"kind": "fcg", "f", "calling", "called"} per function, then
// {"kind": "tree", "dir": "in"|"out", "opts", "f", "children": [[class, function, name, source,
// call, target], ...]} per node opened, or "error" where generateChildren throws. Programs not
// listed are skipped.
//@category Geryon

import java.io.PrintWriter;
import java.lang.reflect.Constructor;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import docking.widgets.tree.GTreeNode;
import ghidra.app.plugin.core.calltree.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

public class OracleCallTrees extends GhidraScript {

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
	private PrintWriter out;

	private static String a(Address addr) {
		if (addr == null) {
			return null;
		}
		return addr.getAddressSpace().getName() + ":" + Long.toUnsignedString(addr.getOffset(), 16);
	}

	private static List<String> entries(Set<Function> functions) {
		List<String> list = new ArrayList<>();
		for (Function f : functions) {
			list.add(a(f.getEntryPoint()));
		}
		Collections.sort(list);
		return list;
	}

	private static List<Object> node(GTreeNode n) {
		CallNode c = (CallNode) n;
		String kind = n instanceof ExternalCallNode ? "ext"
				: n instanceof DeadEndNode ? "dead" : n instanceof IncomingCallNode ? "in" : "out";
		Function f = c.getRemoteFunction();
		Address target = n instanceof DeadEndNode ? ((DeadEndNode) n).getRemoteAddress()
				: f == null ? null : f.getEntryPoint();
		return Arrays.asList(kind, f == null ? null : a(f.getEntryPoint()), n.getName(),
			a(c.getSourceAddress()), c.isCallReference(), a(target));
	}

	private CallTreeOptions options(String name) throws Exception {
		Constructor<CallTreeOptions> make = CallTreeOptions.class.getDeclaredConstructor();
		make.setAccessible(true);
		CallTreeOptions defaults = make.newInstance();
		// withFilterReferences last: CallTreeOptions.copy() leaves Filter Non-calls out.
		switch (name) {
			case "default":
				return defaults.withFilterReferences(true);
			case "refs":
				return defaults.withFilterReferences(false);
			default:
				return defaults.withFilterDuplicates(false)
						.withFilterThunks(true)
						.withShowNamespace(true)
						.withFilterReferences(false);
		}
	}

	private CallNode root(Program program, Function f, boolean incoming, CallTreeOptions options)
			throws Exception {
		Class<?> type = incoming ? IncomingCallsRootNode.class : OutgoingCallsRootNode.class;
		Constructor<?> make = type.getDeclaredConstructor(Program.class, Function.class,
			Address.class, CallTreeOptions.class);
		make.setAccessible(true);
		return (CallNode) make.newInstance(program, f, f.getEntryPoint(), options);
	}

	private void trees(List<Function> roots, String opts, int depth, boolean incoming)
			throws Exception {
		CallTreeOptions options = options(opts);
		Set<Function> done = new HashSet<>();
		List<CallNode> level = new ArrayList<>();
		for (Function f : roots) {
			level.add(root(currentProgram, f, incoming, options));
		}
		for (int d = 0; d < depth && !level.isEmpty(); d++) {
			List<CallNode> next = new ArrayList<>();
			for (CallNode n : level) {
				Function f = n.getRemoteFunction();
				if (!done.add(f)) {
					continue;
				}
				Map<String, Object> rec = new LinkedHashMap<>();
				rec.put("kind", "tree");
				rec.put("dir", incoming ? "in" : "out");
				rec.put("opts", opts);
				rec.put("f", a(f.getEntryPoint()));
				try {
					List<List<Object>> children = new ArrayList<>();
					for (GTreeNode child : n.generateChildren(monitor)) {
						children.add(node(child));
						if (child instanceof IncomingCallNode || child instanceof OutgoingCallNode) {
							next.add((CallNode) child);
						}
					}
					rec.put("children", children);
				}
				catch (Exception e) {
					rec.put("error", e.toString());
				}
				out.println(gson.toJson(rec));
			}
			level = next;
		}
	}

	@Override
	public void run() throws Exception {
		String outDir = null, list = null;
		int max = 60, depth = 3;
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
			else if (arg.startsWith("depth=")) {
				depth = Integer.parseInt(arg.substring(6));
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
		List<Function> memory = new ArrayList<>();
		List<Function> all = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			memory.add(f);
			all.add(f);
		}
		for (Function f : currentProgram.getFunctionManager().getExternalFunctions()) {
			all.add(f);
		}
		int stride = Math.max(1, memory.size() / Math.max(1, max));
		List<Function> roots = new ArrayList<>();
		for (int i = 0; i < memory.size(); i += stride) {
			roots.add(memory.get(i));
		}
		try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, sha + ".jsonl")))) {
			out = w;
			for (Function f : all) {
				Map<String, Object> rec = new LinkedHashMap<>();
				rec.put("kind", "fcg");
				rec.put("f", a(f.getEntryPoint()));
				rec.put("calling", entries(f.getCallingFunctions(monitor)));
				rec.put("called", entries(f.getCalledFunctions(monitor)));
				out.println(gson.toJson(rec));
			}
			for (String opts : new String[] { "default", "refs", "all" }) {
				int levels = opts.equals("default") ? depth : Math.min(depth, 2);
				trees(roots, opts, levels, true);
				trees(roots, opts, levels, false);
			}
		}
	}
}
