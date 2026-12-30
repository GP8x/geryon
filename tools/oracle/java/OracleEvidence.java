// Geryon test oracle: Ghidra's Find Uses of a data type, for
// tools/oracle/types/evidence-check.py. For each type named: the functions
// DecompilerDataTypeReferenceFinder decompiles for it (its private filterFunctions, by
// reflection; thunks and externals left out, as nothing is found in them), and for a structure's
// or union's defined members (the first `fields`), each reference its decompiler search finds
// (findReferences with a FieldMatcher by name, or by offset for an unnamed one): the function, the
// address and the line. Each type is a JSON line.
//
// Run through analyzeHeadless -process on a copy of a project, -noanalysis, -readOnly.
// Arguments: out=PATH types=FILE (a type's path a line) [fields=N]
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.extension.datatype.finder.DecompilerDataTypeReferenceFinder;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.DataTypeReference;
import ghidra.app.services.FieldMatcher;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

public class OracleEvidence extends GhidraScript {

	private static String quote(String s) {
		if (s == null) {
			return "null";
		}
		StringBuilder b = new StringBuilder("\"");
		for (char c : s.toCharArray()) {
			switch (c) {
				case '"': b.append("\\\""); break;
				case '\\': b.append("\\\\"); break;
				case '\n': b.append("\\n"); break;
				case '\r': b.append("\\r"); break;
				case '\t': b.append("\\t"); break;
				default:
					if (c < 0x20) {
						b.append(String.format("\\u%04x", (int) c));
					}
					else {
						b.append(c);
					}
			}
		}
		return b.append('"').toString();
	}

	@Override
	public void run() throws Exception {
		String out = null;
		String typesFile = null;
		int maxFields = 12;
		for (String a : getScriptArgs()) {
			if (a.startsWith("out=")) {
				out = a.substring(4);
			}
			else if (a.startsWith("types=")) {
				typesFile = a.substring(6);
			}
			else if (a.startsWith("fields=")) {
				maxFields = Integer.parseInt(a.substring(7));
			}
		}
		if (out == null || typesFile == null) {
			throw new IllegalArgumentException("usage: OracleEvidence.java out=<file> types=<file> [fields=N]");
		}
		Program program = currentProgram;
		DataTypeManager dtm = program.getDataTypeManager();
		DecompilerDataTypeReferenceFinder finder = new DecompilerDataTypeReferenceFinder();
		Method filter = DecompilerDataTypeReferenceFinder.class.getDeclaredMethod("filterFunctions", Program.class,
			DataType.class, TaskMonitor.class);
		filter.setAccessible(true);
		try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(out)), StandardCharsets.UTF_8)) {
			for (String path : Files.readAllLines(new File(typesFile).toPath(), StandardCharsets.UTF_8)) {
				if (path.isBlank()) {
					continue;
				}
				DataType dt = dtm.getDataType(path);
				StringBuilder line = new StringBuilder("{\"type\":" + quote(path));
				if (dt == null) {
					w.write(line.append(",\"error\":\"no type\"}\n").toString());
					continue;
				}
				@SuppressWarnings("unchecked")
				Set<Function> functions = (Set<Function>) filter.invoke(finder, program, dt, monitor);
				TreeSet<Long> entries = new TreeSet<>();
				for (Function f : functions) {
					if (!f.isThunk() && !f.isExternal()) {
						entries.add(f.getEntryPoint().getOffset());
					}
				}
				line.append(",\"functions\":[");
				boolean first = true;
				for (long e : entries) {
					line.append(first ? "" : ",").append(e);
					first = false;
				}
				line.append("],\"refs\":[");
				first = true;
				if (dt instanceof Composite composite) {
					int n = 0;
					for (DataTypeComponent c : composite.getDefinedComponents()) {
						if (n++ >= maxFields || c.getLength() == 0 || c.isBitFieldComponent()) {
							continue;
						}
						String name = c.getFieldName();
						FieldMatcher matcher = name != null ? new FieldMatcher(dt, name) : new FieldMatcher(dt, c.getOffset());
						List<DataTypeReference> refs = new ArrayList<>();
						finder.findReferences(program, matcher, refs::add, monitor);
						for (DataTypeReference r : refs) {
							if (r.getFunction() == null || r.getAddress() == null) {
								continue;
							}
							int lineNumber = r.getContext() != null ? r.getContext().getLineNumber() : -1;
							String text = r.getContext() != null ? r.getContext().getPlainText() : null;
							line.append(first ? "" : ",");
							first = false;
							line.append("[" + c.getOffset() + "," + c.getLength() + "," + c.getOrdinal() + "," +
								r.getFunction().getEntryPoint().getOffset() + "," + r.getAddress().getOffset() + "," + lineNumber + "," +
								quote(name) + "," + quote(text) + "]");
						}
					}
				}
				w.write(line.append("]}\n").toString());
			}
		}
	}
}
