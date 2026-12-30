// Geryon DB oracle: packs the current program's stored database into a Ghidra zip
// file (.gzf), as File > Export > Ghidra Zip File does (DomainFile.packFile), named by the
// program's SHA-256, so parity.py checks packed programs as well as the shipped .gdt files.
//
// Run by tools/oracle/db/make-gzf.py: analyzeHeadless <project> -process -readOnly
//   -noanalysis -postScript ExportGzf.java <out-dir>
//@category Geryon

import java.io.File;

import ghidra.app.script.GhidraScript;

public class ExportGzf extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: ExportGzf.java <out-dir>");
		}
		File dir = new File(args[0]);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		File out = new File(dir, currentProgram.getExecutableSHA256() + ".gzf");
		if (!out.exists()) {
			currentProgram.getDomainFile().packFile(out, monitor);
		}
	}
}
