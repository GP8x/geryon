// The names of the functions in Ghidra's Function ID databases: real Microsoft-mangled names,
// for tools/oracle/demangle-check.py --fid.
//@category Oracle

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.FidDB;
import ghidra.feature.fid.db.FidFile;
import ghidra.feature.fid.db.FidFileManager;
import ghidra.feature.fid.db.FunctionRecord;

public class OracleFidNames extends GhidraScript {
	@Override
	public void run() throws Exception {
		String out = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				out = arg.substring(4);
			}
		}
		TreeSet<String> names = new TreeSet<>();
		for (FidFile file : FidFileManager.getInstance().getFidFiles()) {
			try (FidDB db = file.getFidDB(false)) {
				for (FunctionRecord record : db.findFunctionsByNameSubstring("")) {
					names.add(record.getName());
				}
			}
		}
		try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8)) {
			for (String name : names) {
				writer.println(name);
			}
		}
	}
}
