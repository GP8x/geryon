// Ghidra's Pinning of the functions two programs share, for tools/oracle/pin-check.py, which checks
// that Geryon's Pinning equals it. The program the run processes is the left; the right is the
// program of its name in the folder `other` of the same project. Functions pair up as
// CorrelatePairs.java pairs them. Each is decompiled with the default options and its syntax tree,
// and Pinning.makePinning runs as the Decompiler Diff View runs it (constants matched loosely,
// sizes collapsed only between languages of different sizes, symmetry broken). One JSON line a
// pair, in <out>/<name>.jsonl: the entries and each pinned vertex as "o:<space:hex>:<time>" for an
// op, "v:<unique id>" for a varnode, left then right.
//
// Usage (headless, -process -readOnly): -postScript PinPairs.java other=<folder> out=<dir>
//@category Geryon

import java.io.File;
import java.io.PrintWriter;
import java.util.*;
import java.util.Map.Entry;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.features.codecompare.graphanalysis.DataVertex;
import ghidra.features.codecompare.graphanalysis.Pinning;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;

public class PinPairs extends GhidraScript {

	private static String addr(Address a) {
		return a.getAddressSpace().getName() + ":" + Long.toHexString(a.getOffset());
	}

	private static String id(DataVertex v) {
		if (v.getOp() != null) {
			SequenceNumber sq = v.getOp().getSeqnum();
			return "o:" + addr(sq.getTarget()) + ":" + sq.getTime();
		}
		return "v:" + v.getVarnode().getUniqueId();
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

	private DecompInterface decompiler(Program p) {
		DecompInterface d = new DecompInterface();
		DecompileOptions options = new DecompileOptions();
		options.grabFromProgram(p);
		d.setOptions(options);
		d.toggleSyntaxTree(true);
		d.toggleCCode(true);
		d.setSimplificationStyle("decompile");
		if (!d.openProgram(p)) {
			throw new IllegalStateException("decompiler: " + d.getLastMessage());
		}
		return d;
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
			throw new IllegalArgumentException("usage: PinPairs.java other=<folder> out=<dir>");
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
		DecompInterface dl = decompiler(currentProgram);
		DecompInterface dr = decompiler(right);
		boolean sizeCollapse = currentProgram.getLanguage().getLanguageDescription().getSize() != right
				.getLanguage().getLanguageDescription().getSize();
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
				HighFunction ha = dl.decompileFunction(fa, 60, monitor).getHighFunction();
				HighFunction hb = dr.decompileFunction(fb, 60, monitor).getHighFunction();
				if (ha == null || hb == null) {
					continue;
				}
				Pinning pin = Pinning.makePinning(ha, hb, false, sizeCollapse, true, monitor);
				List<String> pairs = new ArrayList<>();
				for (Entry<DataVertex, DataVertex> p : pin.getPinMap().entrySet()) {
					pairs.add("[\"" + id(p.getKey()) + "\",\"" + id(p.getValue()) + "\"]");
				}
				Collections.sort(pairs);
				StringBuilder sb = new StringBuilder();
				sb.append("{\"name\":\"").append(e.getKey().replace("\\", "\\\\").replace("\"", "\\\""));
				sb.append("\",\"a\":\"").append(addr(fa.getEntryPoint()));
				sb.append("\",\"b\":\"").append(addr(fb.getEntryPoint()));
				sb.append("\",\"pins\":[").append(String.join(",", pairs)).append("]}");
				w.println(sb);
			}
		}
		finally {
			dl.dispose();
			dr.dispose();
			right.release(this);
		}
	}
}
