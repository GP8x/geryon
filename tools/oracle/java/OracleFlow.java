// Dumps what Ghidra's flow selections give from a sample of addresses, for checking Geryon's
// port: FollowFlow from and to each, following every flow and Select by Flow's default
// limited set, and Select Forward Refs and Back Refs.
//
// Usage (headless): -postScript OracleFlow.java out=<dir> list=<file of sha256s>
// Output: <out>/<sha256>.jsonl, one {"a":...,"kind":...,"ranges":[...]} record per case. Programs
// not listed are skipped. Starts are every Nth function's entry and every Nth defined pointer.
//@category Geryon

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.FollowFlow;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;

public class OracleFlow extends GhidraScript {

	private static final int MAX_STARTS = 60;
	// Select by Flow's default options: conditional and unconditional jumps only.
	private static final FlowType[] LIMITED = { RefType.COMPUTED_CALL, RefType.CONDITIONAL_CALL,
		RefType.UNCONDITIONAL_CALL, RefType.COMPUTED_JUMP, RefType.INDIRECTION };

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();

	private static String a(Address addr) {
		return addr.getAddressSpace().getName() + ":" + Long.toUnsignedString(addr.getOffset(), 16);
	}

	private void write(PrintWriter out, Address start, String kind, AddressSetView set) {
		List<String> ranges = new ArrayList<>();
		for (AddressRange r : set.getAddressRanges()) {
			ranges.add(a(r.getMinAddress()) + "-" + a(r.getMaxAddress()));
		}
		java.util.Map<String, Object> rec = new java.util.LinkedHashMap<>();
		rec.put("a", a(start));
		rec.put("kind", kind);
		rec.put("ranges", ranges);
		out.println(gson.toJson(rec));
	}

	private AddressSet forwardRefs(AddressSetView start) {
		AddressSet out = new AddressSet();
		var units = currentProgram.getListing().getCodeUnits(start, true);
		while (units.hasNext()) {
			for (Reference r : units.next().getReferencesFrom()) {
				if (r.getToAddress().isMemoryAddress()) {
					out.addRange(r.getToAddress(), r.getToAddress());
				}
			}
		}
		return out;
	}

	private AddressSet backRefs(AddressSetView start) {
		AddressSet out = new AddressSet();
		var refs = currentProgram.getReferenceManager();
		var targets = refs.getReferenceDestinationIterator(start, true);
		while (targets.hasNext()) {
			var it = refs.getReferencesTo(targets.next());
			while (it.hasNext()) {
				Address from = it.next().getFromAddress();
				if (from.isMemoryAddress()) {
					out.addRange(from, from);
				}
			}
		}
		return out;
	}

	@Override
	public void run() throws Exception {
		String outDir = null, list = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.startsWith("list=")) {
				list = arg.substring(5);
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
		List<Address> functions = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			functions.add(f.getEntryPoint());
		}
		// A jump into the middle of code, and pointers: places entries don't reach.
		List<Address> others = new ArrayList<>();
		for (Instruction in : currentProgram.getListing().getInstructions(true)) {
			if (in.getDelaySlotDepth() > 0 || in.isInDelaySlot() || in.getFlowType().isJump()) {
				others.add(in.getMinAddress());
			}
		}
		for (Data d : currentProgram.getListing().getDefinedData(true)) {
			if (d.isPointer()) {
				others.add(d.getMinAddress());
			}
		}
		List<Address> starts = new ArrayList<>();
		int stride = Math.max(1, functions.size() / MAX_STARTS);
		for (int i = 0; i < functions.size(); i += stride) {
			starts.add(functions.get(i));
		}
		stride = Math.max(1, others.size() / MAX_STARTS);
		for (int i = 0; i < others.size(); i += stride) {
			starts.add(others.get(i));
		}
		try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, sha + ".jsonl")))) {
			for (Address start : starts) {
				AddressSet one = new AddressSet(start);
				write(out, start, "all_from", new FollowFlow(currentProgram, one, null).getFlowAddressSet(monitor));
				write(out, start, "all_to", new FollowFlow(currentProgram, one, null).getFlowToAddressSet(monitor));
				write(out, start, "limited_from", new FollowFlow(currentProgram, one, LIMITED).getFlowAddressSet(monitor));
				write(out, start, "limited_to", new FollowFlow(currentProgram, one, LIMITED).getFlowToAddressSet(monitor));
				write(out, start, "forward_refs", forwardRefs(one));
				write(out, start, "back_refs", backRefs(one));
			}
		}
	}
}
