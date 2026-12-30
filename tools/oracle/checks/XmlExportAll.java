// Exports each program a headless run processes to Ghidra's XML, as File > Export > XML does with
// its default options, for tools/oracle/xml-check.py. Files are named by
// the program's path in the project, its slashes as "__": <out>/<path>.xml and its .bytes.
//
// Usage (headless, -process -recursive -readOnly): -postScript XmlExportAll.java out=<dir>
//@category Geryon

import java.io.File;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.XmlExporter;

public class XmlExportAll extends GhidraScript {

	@Override
	public void run() throws Exception {
		String out = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("out=")) {
				out = a.substring(4);
			}
		}
		if (out == null) {
			throw new IllegalArgumentException("usage: XmlExportAll.java out=<dir>");
		}
		File dir = new File(out);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		XmlExporter exporter = new XmlExporter();
		// The exporter's options exist only once asked for; then they're its defaults.
		exporter.setOptions(exporter.getOptions(null));
		String name = currentProgram.getDomainFile().getPathname().substring(1).replace("/", "__");
		File file = new File(dir, name + ".xml");
		if (!exporter.export(file, currentProgram, null, monitor)) {
			throw new IllegalStateException("export failed: " + exporter.getMessageLog());
		}
	}
}
