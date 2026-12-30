// Ghidra's Program Diff of two programs of one project, for diff-check.py.
//
// Run by analyzeHeadless with -process on the first program and "other=<path>" naming the second
// in the same project. Prints, for each of ProgramDiffFilter's primary types in its bit order,
// "DIFF <bit> <ranges>", the differences getDifferences finds of that type alone; then the
// memory ProgramMemoryComparator finds in common and in one alone ("MEM in_common|only_a|only_b
// <ranges>", only_b as the first program's addresses), and "WARN <text>" where ProgramDiff warns.
// Ranges are "<space>:<hex>-<space>:<hex>" joined by commas, as OracleDump writes addresses.
//@category Oracle

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramDiff;
import ghidra.program.util.ProgramDiffFilter;
import ghidra.util.task.TaskMonitor;
import ghidra.program.util.DiffUtility;

public class OracleProgramDiff extends GhidraScript {

	private static String a(Address addr) {
		var space = addr.getAddressSpace();
		long off = addr.getOffset();
		return space.getName() + ":" +
			(space.isStackSpace() ? Long.toString(off) : Long.toUnsignedString(off, 16));
	}

	private static String ranges(AddressSetView set) {
		StringBuilder out = new StringBuilder();
		for (AddressRange r : set) {
			if (out.length() > 0) {
				out.append(',');
			}
			out.append(a(r.getMinAddress())).append('-').append(a(r.getMaxAddress()));
		}
		return out.toString();
	}

	@Override
	protected void run() throws Exception {
		String other = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("other=")) {
				other = arg.substring("other=".length());
			}
		}
		if (other == null) {
			throw new IllegalArgumentException("other=<path> is needed");
		}
		DomainFile file = state.getProject().getProjectData().getFile(other);
		if (file == null) {
			throw new IllegalArgumentException("no " + other + " in the project");
		}
		Program p2 = (Program) file.getDomainObject(this, false, false, monitor);
		try {
			ProgramDiff diff = new ProgramDiff(currentProgram, p2);
			for (int type : ProgramDiffFilter.getPrimaryTypes()) {
				long start = System.currentTimeMillis();
				AddressSetView set = diff.getDifferences(new ProgramDiffFilter(type), TaskMonitor.DUMMY);
				println("DIFF " + Integer.numberOfTrailingZeros(type) + " " + ranges(set));
				println("TIME " + Integer.numberOfTrailingZeros(type) + " " + (System.currentTimeMillis() - start));
			}
			println("MEM in_common " + ranges(diff.getAddressesInCommon()));
			println("MEM only_a " + ranges(diff.getAddressesOnlyInOne()));
			println("MEM only_b " + ranges(DiffUtility.getCompatibleAddressSet(diff.getAddressesOnlyInTwo(), currentProgram)));
			String warnings = diff.getWarnings();
			if (warnings != null && !warnings.isEmpty()) {
				println("WARN " + warnings.replace('\n', ' '));
			}
		}
		finally {
			p2.release(this);
		}
	}
}
