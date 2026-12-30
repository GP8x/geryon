// Geryon import oracle: the FSRL a program stores (Program Information's FSRL option), and
// the paths its external libraries are linked to, as Ghidra reads them, for
// tools/oracle/import-scenarios.py to compare a container member's origin and links.
//
// Run as a -preScript of a read-only -process -recursive pass over a project.
//@category Geryon

import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.ExternalManager;

public class GeryonPrintFsrl extends GhidraScript {

	@Override
	public void run() throws Exception {
		String path = currentProgram.getDomainFile().getPathname();
		String fsrl = currentProgram.getOptions("Program Information").getString("FSRL", null);
		println("GERYON-FSRL " + path + " " + fsrl);
		// Its libraries and where each is linked to (ExternalManager.getExternalLibraryPath).
		ExternalManager externals = currentProgram.getExternalManager();
		for (String library : externals.getExternalLibraryNames()) {
			println("GERYON-FSRL " + path + " library " + library + " -> " + externals.getExternalLibraryPath(library));
		}
	}
}
