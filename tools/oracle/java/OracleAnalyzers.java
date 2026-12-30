// Leaves on only the analyzers a file names, one to a line, for tools/oracle/analysis-check.py.
// Each runs on one thread: on two, what the constant analyzers find depends on which gets there
// first, which says nothing about Geryon.
//@category Oracle

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.PdbUniversalAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.framework.preferences.Preferences;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

public class OracleAnalyzers extends GhidraScript {
	@Override
	public void run() throws Exception {
		String file = null;
		String pdbFiles = null;
		String optionsFile = null;
		for (String arg : getScriptArgs()) {
			// Each program's PDB, as "<project path>\t<file>" lines: given to PDB Universal as its
			// "PDB File" option, where the import's staged directory (gone now) would have held it.
			if (arg.startsWith("pdbfiles=")) {
				pdbFiles = arg.substring(9);
			}
			if (arg.startsWith("options=")) {
				optionsFile = arg.substring(8);
			}
			if (arg.startsWith("on=")) {
				file = arg.substring(3);
			}
			// Where DWARF looks for external debug files, as ExternalDebugFilesService reads it:
			// set for this JVM only (headless never stores preferences).
			if (arg.startsWith("debugfiles=")) {
				Preferences.setProperty("ExternalDebugFiles.providers", arg.substring(11));
			}
			// Function ID's databases added and those not used (FidFileManager's preferences,
			// paths ';' between them), for this JVM only: read when Function ID first runs.
			if (arg.startsWith("fidadded=")) {
				Preferences.setProperty("FID.USER.ADDED", arg.substring(9));
			}
			if (arg.startsWith("fidinactive=")) {
				Preferences.setProperty("FID.INACTIVE", arg.substring(12));
			}
			// PDB Universal's symbol storage, with no servers after it (PdbPlugin's preferences),
			// for this JVM only.
			if (arg.startsWith("pdbstore=")) {
				Preferences.setProperty("PdbSymbolServer.Symbol_Storage_Directory", arg.substring(9));
				Preferences.setProperty("PdbSymbolServer.Symbol_Search_Path", "");
			}
		}
		Set<String> wanted = new HashSet<>(Files.readAllLines(Path.of(file)));
		if (pdbFiles != null) {
			String me = currentProgram.getDomainFile().getPathname();
			for (String line : Files.readAllLines(Path.of(pdbFiles))) {
				String[] parts = line.split("\t", 2);
				if (parts.length == 2 && parts[0].equals(me)) {
					PdbUniversalAnalyzer.setPdbFileOption(currentProgram, new File(parts[1]));
				}
			}
		}
		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
		manager.registerOptions();
		Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
		for (String name : options.getOptionNames()) {
			if (name.endsWith(".Max Threads")) {
				options.setInt(name, 1);
			}
			if (name.contains(".")) {
				continue;
			}
			if (options.getType(name) == ghidra.framework.options.OptionType.BOOLEAN_TYPE) {
				options.setBoolean(name, wanted.contains(name));
			}
		}
		// Analyzer options asked for, "Analyzer.Option=value" a line, each as its registered type
		// takes it (an enum by its constant's name).
		if (optionsFile != null) {
			for (String line : Files.readAllLines(Path.of(optionsFile))) {
				int eq = line.indexOf('=');
				if (eq < 0) {
					continue;
				}
				String name = line.substring(0, eq);
				String value = line.substring(eq + 1);
				switch (options.getType(name)) {
					case BOOLEAN_TYPE -> options.setBoolean(name, Boolean.parseBoolean(value));
					case INT_TYPE -> options.setInt(name, Integer.parseInt(value));
					case LONG_TYPE -> options.setLong(name, Long.parseLong(value));
					case DOUBLE_TYPE -> options.setDouble(name, Double.parseDouble(value));
					case FLOAT_TYPE -> options.setFloat(name, Float.parseFloat(value));
					case ENUM_TYPE -> options.setEnum(name, enumValue(options.getEnum(name, null), value));
					default -> options.setString(name, value);
				}
			}
		}
	}

	@SuppressWarnings({ "unchecked", "rawtypes" })
	private static Enum enumValue(Enum<?> current, String name) {
		return Enum.valueOf((Class) current.getDeclaringClass(), name);
	}
}
