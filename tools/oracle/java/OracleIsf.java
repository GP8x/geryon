// A program's data types as Ghidra's Export Data Types (ISF) writes them, for the ISF oracle:
// IsfDataTypeWriter over the program's manager, every type (or those named by path in
// types=…, comma-separated), its symbols with them; out=FILE. An exception is written to FILE.err.
//@category Oracle

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonObject;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.ISF.IsfDataTypeWriter;

public class OracleIsf extends GhidraScript {
	@Override
	public void run() throws Exception {
		Map<String, String> args = new HashMap<>();
		for (String arg : getScriptArgs()) {
			int eq = arg.indexOf('=');
			if (eq > 0) {
				args.put(arg.substring(0, eq), arg.substring(eq + 1));
			}
		}
		DataTypeManager dtm = currentProgram.getDataTypeManager();
		List<DataType> types = new ArrayList<>();
		if (args.containsKey("types")) {
			for (String path : args.get("types").split(",")) {
				DataType dt = dtm.getDataType(path);
				if (dt != null) {
					types.add(dt);
				}
			}
		}
		File out = new File(args.get("out"));
		try (FileWriter w = new FileWriter(out, StandardCharsets.UTF_8)) {
			IsfDataTypeWriter writer = new IsfDataTypeWriter(dtm, types, w);
			try {
				JsonObject root = writer.getRootObject(monitor);
				writer.write(root);
			}
			catch (Exception e) {
				try (PrintWriter p = new PrintWriter(args.get("out") + ".err", StandardCharsets.UTF_8)) {
					e.printStackTrace(p);
				}
			}
			finally {
				writer.close();
			}
		}
	}
}
