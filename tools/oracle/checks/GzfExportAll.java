// Packs each program a headless run processes as Ghidra's GZF exporter does, for
// tools/oracle/gzf-check.py (GZF read by Ghidra and by Geryon both ways).
// Files are named by the program's path in the project, its slashes as "__": <out>/<path>.gzf.
//
// Usage (headless, -process -readOnly): -postScript GzfExportAll.java out=<dir>
//@category Geryon

import java.io.File;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.GzfExporter;

public class GzfExportAll extends GhidraScript {

	@Override
	public void run() throws Exception {
		String out = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("out=")) {
				out = a.substring(4);
			}
		}
		if (out == null) {
			throw new IllegalArgumentException("usage: GzfExportAll.java out=<dir>");
		}
		File dir = new File(out);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		String name = currentProgram.getDomainFile().getPathname().substring(1).replace("/", "__");
		GzfExporter exporter = new GzfExporter();
		// Packing locks the program, which it can't while the script's transaction is open.
		end(false);
		try {
			if (!exporter.export(new File(dir, name + ".gzf"), currentProgram, null, monitor)) {
				throw new IllegalStateException("export failed: " + exporter.getMessageLog());
			}
		}
		finally {
			start();
		}
	}
}
