// Geryon corpus tool: exports the program to Ghidra's XML Input Format, as File > Export
// > XML does with its default options, for the xml corpus family's samples.
//
// Run by tools/corpus/build.py through analyzeHeadless as a -postScript of each import (analysed
// or not): writes <out>/<program name>.xml and its .bytes beside it.
//
// Arguments: out=DIR
//@category Geryon

import java.io.File;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.XmlExporter;

public class OracleExportXml extends GhidraScript {

	@Override
	public void run() throws Exception {
		String out = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("out=")) {
				out = a.substring(4);
			}
		}
		if (out == null) {
			throw new IllegalArgumentException("usage: OracleExportXml.java out=<dir>");
		}
		File dir = new File(out);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		XmlExporter exporter = new XmlExporter();
		// The exporter's options exist only once asked for; then they're its defaults.
		exporter.setOptions(exporter.getOptions(null));
		File file = new File(dir, currentProgram.getName() + ".xml");
		if (!exporter.export(file, currentProgram, null, monitor)) {
			throw new IllegalStateException("export failed: " + exporter.getMessageLog());
		}
	}
}
