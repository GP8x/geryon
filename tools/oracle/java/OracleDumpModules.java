// Geryon test oracle: a dump's modules marked up as their PEs, as the Dump File Loader's
// "Analyze Embedded Executables (interactive)" does, for a check that analyzeHeadless can't make
// (headless skips the option, and the GUI asks which modules in a dialog).
//
// Run by tools/oracle/import-check.py through analyzeHeadless as a -preScript in a minidump's
// import, before OracleDump. For each module named, in the order the program tree's root lists
// them, does what ModuleToPeHelper.queryModules does for a module the dialog returned: the root's
// fragment of that name, if it isn't empty, loaded by a DumpPeShim from a
// ProgramInsertByteProvider over it, its exceptions ignored. DumpPeShim.load is protected, so it is
// called by reflection.
//
// Arguments: modules=NAME|NAME|... (the fragments' names; '|' can't be in a Windows path)
//@category Geryon

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.file.formats.dump.cmd.DumpPeShim;
import ghidra.file.formats.dump.cmd.ProgramInsertByteProvider;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Group;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramFragment;
import ghidra.program.model.listing.ProgramModule;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

public class OracleDumpModules extends GhidraScript {

	@Override
	public void run() throws Exception {
		List<String> wanted = List.of();
		for (String a : getScriptArgs()) {
			if (a.startsWith("modules=")) {
				wanted = Arrays.asList(a.substring("modules=".length()).split("\\|"));
			}
		}
		Method load = DumpPeShim.class.getDeclaredMethod("load", ByteProvider.class, LoadSpec.class,
			List.class, Program.class, ProgramFragment.class, TaskMonitor.class, MessageLog.class);
		load.setAccessible(true);
		ProgramModule root = currentProgram.getListing().getDefaultRootModule();
		// The dialog lists the root's children; what it returns keeps that order.
		for (Group child : root.getChildren()) {
			if (!wanted.contains(child.getName()) || !(child instanceof ProgramFragment mod)) {
				continue;
			}
			if (mod.isEmpty()) {
				continue;
			}
			try {
				ByteProvider provider =
					new ProgramInsertByteProvider(currentProgram.getMemory(), mod);
				DumpPeShim shim = new DumpPeShim((ProgramDB) currentProgram);
				load.invoke(shim, provider, null, null, currentProgram, mod, monitor,
					new MessageLog());
			}
			catch (InvocationTargetException e) {
				// queryModules: "Ignore"
				Msg.error(null, e.getCause() != null ? e.getCause().getMessage() : e.getMessage());
			}
		}
	}
}
