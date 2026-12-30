// Ghidra's instruction correlation of the functions two programs share, for
// tools/oracle/correlate-check.py (the correlation equal to Ghidra's).
// The program the run processes is the left (HashedFunctionAddressCorrelation's source); the
// right is the program of its name in the folder `other` of the same project. Functions pair up
// by their full name where it's unique in each program (no externals, no thunks, each with an
// instruction at its entry). One JSON line a pair, in <out>/<name>.jsonl: the entries, the
// instruction counts and every matched pair, as "space:hex". A program with no namesake in
// `other` writes nothing.
//
// Usage (headless, -process -readOnly): -postScript CorrelatePairs.java other=<folder> out=<dir>
//@category Geryon

import java.io.File;
import java.io.PrintWriter;
import java.util.*;
import java.util.Map.Entry;

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.correlate.HashedFunctionAddressCorrelation;
import ghidra.program.model.listing.*;

public class CorrelatePairs extends GhidraScript {

	private static String addr(Address a) {
		return a.getAddressSpace().getName() + ":" + Long.toHexString(a.getOffset());
	}

	private static Map<String, List<Function>> byName(Program p) {
		Map<String, List<Function>> out = new TreeMap<>();
		for (Function f : p.getFunctionManager().getFunctions(true)) {
			if (f.isExternal() || f.isThunk()) {
				continue;
			}
			if (p.getListing().getInstructionAt(f.getEntryPoint()) == null) {
				continue;
			}
			out.computeIfAbsent(f.getName(true), k -> new ArrayList<>()).add(f);
		}
		return out;
	}

	@Override
	public void run() throws Exception {
		String other = null;
		String out = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("other=")) {
				other = a.substring(6);
			}
			else if (a.startsWith("out=")) {
				out = a.substring(4);
			}
		}
		if (other == null || out == null) {
			throw new IllegalArgumentException("usage: CorrelatePairs.java other=<folder> out=<dir>");
		}
		String name = currentProgram.getDomainFile().getName();
		DomainFile file = state.getProject().getProjectData().getFile(other + "/" + name);
		if (file == null) {
			return;
		}
		File dir = new File(out);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		Program right = (Program) file.getReadOnlyDomainObject(this, DomainFile.DEFAULT_VERSION, monitor);
		try (PrintWriter w = new PrintWriter(new File(dir, name + ".jsonl"), "UTF-8")) {
			Map<String, List<Function>> lefts = byName(currentProgram);
			Map<String, List<Function>> rights = byName(right);
			for (Entry<String, List<Function>> e : lefts.entrySet()) {
				List<Function> r = rights.get(e.getKey());
				if (e.getValue().size() != 1 || r == null || r.size() != 1) {
					continue;
				}
				Function fa = e.getValue().get(0);
				Function fb = r.get(0);
				HashedFunctionAddressCorrelation c = new HashedFunctionAddressCorrelation(fa, fb, monitor);
				StringBuilder sb = new StringBuilder();
				sb.append("{\"name\":\"").append(e.getKey().replace("\\", "\\\\").replace("\"", "\\\""));
				sb.append("\",\"a\":\"").append(addr(fa.getEntryPoint()));
				sb.append("\",\"b\":\"").append(addr(fb.getEntryPoint()));
				sb.append("\",\"total_a\":").append(c.getTotalInstructionsInFirst());
				sb.append(",\"total_b\":").append(c.getTotalInstructionsInSecond());
				sb.append(",\"pairs\":[");
				boolean first = true;
				Iterator<Entry<Address, Address>> it = c.getFirstToSecondIterator();
				while (it.hasNext()) {
					Entry<Address, Address> p = it.next();
					sb.append(first ? "" : ",").append("[\"").append(addr(p.getKey())).append("\",\"").append(addr(p.getValue())).append("\"]");
					first = false;
				}
				sb.append("]}");
				w.println(sb);
			}
		}
		finally {
			right.release(this);
		}
	}
}
