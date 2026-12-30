// Geryon analysis oracle: Load PDB on the program being processed, as PdbPlugin's Load PDB
// File does it (pdb.LoadPdbTask): the program's PDB applied with the new parser, default reader and
// applicator options and the Control asked, in the analysis queue as the GUI's scheduleWorker runs it
// (its changes then analyzed), Disassemble Entry Points and Demangler Microsoft scheduled once where on.
//
// Run by tools/oracle/analysis-check.py --load-pdb as a -preScript of a -noanalysis -process pass,
// after OracleAnalyzers.java has set which analyzers are on.
// Script arguments: pdbfiles=<file of "program path<TAB>pdb path" lines>, control=ALL|DATA_TYPES_ONLY|
// PUBLIC_SYMBOLS_ONLY.
//@category Geryon

import java.io.File;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.MicrosoftDemanglerAnalyzer;
import ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer;
import ghidra.app.plugin.core.disassembler.EntryPointAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.pdb.pdbapplicator.PdbApplicatorControl;
import ghidra.app.util.pdb.pdbapplicator.PdbApplicatorOptions;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbReaderOptions;
import ghidra.framework.cmd.BackgroundCommand;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class GeryonLoadPdb extends GhidraScript {

	@Override
	public void run() throws Exception {
		Map<String, String> pdbs = new HashMap<>();
		PdbApplicatorControl control = PdbApplicatorControl.ALL;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("pdbfiles=")) {
				for (String line : Files.readAllLines(new File(arg.substring(9)).toPath())) {
					String[] parts = line.split("\t", 2);
					if (parts.length == 2) {
						pdbs.put(parts[0], parts[1]);
					}
				}
			}
			else if (arg.startsWith("control=")) {
				control = PdbApplicatorControl.valueOf(arg.substring(8));
			}
		}
		String pdb = pdbs.get(currentProgram.getDomainFile().getPathname());
		if (pdb == null) {
			println("GERYON-LOAD-PDB none for " + currentProgram.getDomainFile().getPathname());
			return;
		}
		File pdbFile = new File(pdb);
		Program program = currentProgram;
		PdbApplicatorControl chosen = control;
		MessageLog log = new MessageLog();
		// The GUI's scheduleWorker puts the worker in the analysis queue, where an analysis session is
		// active (the PDB applicator needs one) and what it changes is analyzed; headless would run
		// it at once with no session. So it goes in the queue as a command, and analysis starts.
		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
		BackgroundCommand<Program> worker = new BackgroundCommand<>("Load PDB", false, true, false) {
			@Override
			public boolean applyTo(Program p, TaskMonitor currentMonitor) {
				try {
					PdbReaderOptions readerOptions = new PdbReaderOptions();
					PdbApplicatorOptions applicatorOptions = new PdbApplicatorOptions();
					applicatorOptions.setProcessingControl(chosen);
					if (!PdbUniversalAnalyzer.doAnalysis(program, pdbFile, readerOptions,
						applicatorOptions, log, currentMonitor)) {
						return false;
					}
				}
				catch (CancelledException e) {
					return false;
				}
				// scheduleAdditionalAnalysis: new analyzers, as LoadPdbTask makes them.
				AddressSetView addrs = program.getMemory();
				Options analysisProperties = program.getOptions(Program.ANALYSIS_PROPERTIES);
				if (chosen == PdbApplicatorControl.ALL &&
					analysisProperties.getBoolean(EntryPointAnalyzer.NAME, false)) {
					manager.scheduleOneTimeAnalysis(new EntryPointAnalyzer(), addrs);
				}
				if (chosen != PdbApplicatorControl.DATA_TYPES_ONLY &&
					analysisProperties.getBoolean(MicrosoftDemanglerAnalyzer.NAME, false)) {
					manager.scheduleOneTimeAnalysis(new MicrosoftDemanglerAnalyzer(), addrs);
				}
				return true;
			}
		};
		// AutoAnalysisManager.schedule is package-private: what scheduleWorker's queueing calls.
		java.lang.reflect.Method schedule =
			AutoAnalysisManager.class.getDeclaredMethod("schedule", BackgroundCommand.class, int.class);
		schedule.setAccessible(true);
		schedule.invoke(manager, worker, 0);
		manager.startAnalysis(monitor);
		println("GERYON-LOAD-PDB done " + program.getDomainFile().getPathname() + "\n" + log.toString());
	}
}
