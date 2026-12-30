// Geryon test oracle: Export C Header as Ghidra's Data Type Manager runs it, for
// tools/oracle/types/export-check.py. Each line of `export` names "<archive.gdt> <out.h>" and,
// optionally, built-ins by name ("byte,dword,float4") resolved into the program first, so that
// the preamble (the program's built-ins) has them. The archive is opened read-only, its root
// category's types listed in the Data Types tree's order (sub-categories first, by name case
// aside, then types by DataTypeNameComparator, arrays and pointers hidden as the tree's filter
// hides them by default), and written by DataTypeWriter over the program's manager, C comments
// and the default annotation handler, as ExportToHeaderAction's task writes them.
//
// Run through analyzeHeadless as a -preScript of an import; the program is the import's.
// Arguments: export=PATH
//@category Geryon

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;

public class OracleExport extends GhidraScript {

	@Override
	public void run() throws Exception {
		String list = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("export=")) {
				list = a.substring(7);
			}
		}
		if (list == null) {
			throw new IllegalArgumentException("usage: OracleExport.java export=<list>");
		}
		DataTypeManager programTypes = currentProgram.getDataTypeManager();
		for (String line : Files.readAllLines(new File(list).toPath())) {
			if (line.isBlank()) {
				continue;
			}
			String[] parts = line.trim().split("\\s+");
			File archive = new File(parts[0]);
			File out = new File(parts[1]);
			if (parts.length > 2) {
				int tx = programTypes.startTransaction("Built-ins");
				try {
					for (String name : parts[2].split(",")) {
						DataType builtIn = findBuiltIn(name);
						if (builtIn == null) {
							throw new IllegalArgumentException("no built-in " + name);
						}
						programTypes.resolve(builtIn, null);
					}
				}
				finally {
					programTypes.endTransaction(tx, true);
				}
			}
			FileDataTypeManager dtm = FileDataTypeManager.openFileArchive(archive, false);
			try {
				List<DataType> types = new ArrayList<>();
				collect(dtm.getRootCategory(), types);
				try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
					DataTypeWriter writer = new DataTypeWriter(programTypes, w, false);
					writer.write(types, monitor, false);
				}
			}
			finally {
				dtm.close();
			}
		}
	}

	private static DataType findBuiltIn(String name) {
		List<DataType> found = new ArrayList<>();
		BuiltInDataTypeManager.getDataTypeManager().findDataTypes(name, found);
		for (DataType dt : found) {
			if (dt.getName().equals(name)) {
				return dt;
			}
		}
		return null;
	}

	/** CategoryNode.generateChildren in the order the tree sorts them, recursively. */
	private static void collect(Category category, List<DataType> out) {
		Category[] subs = category.getCategories();
		List<Category> sorted = new ArrayList<>(Arrays.asList(subs));
		sorted.sort((a, b) -> a.getName().compareToIgnoreCase(b.getName()));
		for (Category sub : sorted) {
			collect(sub, out);
		}
		List<DataType> types = new ArrayList<>();
		for (DataType dt : category.getDataTypes()) {
			if (dt instanceof Pointer || dt instanceof Array) {
				continue; // DtFilterState: arrays and pointers hidden
			}
			types.add(dt);
		}
		types.sort((a, b) -> DataTypeNameComparator.INSTANCE.compare(a.getName(), b.getName()));
		out.addAll(types);
	}
}
