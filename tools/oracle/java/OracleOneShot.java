// Geryon test oracle: an analyzer run once more after auto-analysis, as Analysis > One Shot
// runs it (AutoAnalysisManager.scheduleOneTimeAnalysis over memory), and what it changes analyzed
// by the analyzers that are on. Run by tools/oracle/analysis-check.py --then as a -postScript of
// the analysis run.
//
// Arguments: analyzer=NAME
//@category Geryon

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.Analyzer;

public class OracleOneShot extends GhidraScript {

	@Override
	public void run() throws Exception {
		String name = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("analyzer=")) {
				name = a.substring("analyzer=".length());
			}
		}
		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
		Analyzer analyzer = name == null ? null : manager.getAnalyzer(name);
		if (analyzer == null) {
			throw new IllegalArgumentException("no analyzer is called " + name);
		}
		manager.scheduleOneTimeAnalysis(analyzer, currentProgram.getMemory());
		manager.startAnalysis(monitor);
	}
}
