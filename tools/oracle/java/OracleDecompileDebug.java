// Geryon test oracle: writes Ghidra's Debug Function Decompilation XML for one function, to see
// what its callback answered (a -postScript, on a read-only project, for chasing a difference).
// Arguments: entry=<address> out=<file>, and the program given with -process.
//@category Geryon

import java.io.File;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class OracleDecompileDebug extends GhidraScript {

	@Override
	public void run() throws Exception {
		String entry = null;
		String out = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("entry=")) {
				entry = arg.substring(6);
			}
			else if (arg.startsWith("out=")) {
				out = arg.substring(4);
			}
		}
		if (entry == null || out == null) {
			throw new IllegalArgumentException("usage: OracleDecompileDebug.java entry=<address> out=<file>");
		}
		Function f = getFunctionAt(currentProgram.getAddressFactory().getAddress(entry));
		if (f == null) {
			throw new IllegalArgumentException("no function at " + entry);
		}
		DecompInterface d = new DecompInterface();
		d.setOptions(new DecompileOptions());
		d.toggleCCode(true);
		d.toggleSyntaxTree(false);
		d.setSimplificationStyle("decompile");
		d.openProgram(currentProgram);
		d.enableDebug(new File(out));
		DecompileResults res = d.decompileFunction(f, 60, monitor);
		println(res.getDecompiledFunction() != null ? res.getDecompiledFunction().getC() : res.getErrorMessage());
		d.dispose();
	}
}
