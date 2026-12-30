// Creates empty programs as Ghidra's ProgramDB constructor makes them, for comparing with the
// programs Geryon creates (tools/oracle/import-check.py).
//
// Arguments: specs=<file>, one program a line: name<TAB>language id<TAB>compiler spec id.
// Each is saved into the project's root folder under its name.
//@category Geryon

import java.io.File;
import java.nio.file.Files;

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFolder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;

public class OracleNewProgram extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String specs = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("specs=")) {
				specs = arg.substring("specs=".length());
			}
		}
		if (specs == null) {
			throw new IllegalArgumentException("specs=<file> is required");
		}
		DomainFolder root = state.getProject().getProjectData().getRootFolder();
		for (String line : Files.readAllLines(new File(specs).toPath())) {
			if (line.isBlank()) {
				continue;
			}
			String[] parts = line.split("\t");
			Language language =
				DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(parts[1]));
			CompilerSpec cspec = language.getCompilerSpecByID(new CompilerSpecID(parts[2]));
			ProgramDB program = new ProgramDB(parts[0], language, cspec, this);
			try {
				root.createFile(parts[0], program, monitor);
			}
			finally {
				program.release(this);
			}
			println("created " + parts[0]);
		}
	}
}
