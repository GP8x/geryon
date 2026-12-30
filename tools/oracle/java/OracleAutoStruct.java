// Geryon test oracle: Auto Create Structure as Ghidra runs it, for
// tools/oracle/types/autostruct-check.py. For each pointer-sized parameter of the program's
// functions (not external, not thunks; ListingStructureVariableAction's isEnabledForContext), in
// order, FillOutStructureCmd's work as it runs from the listing (the parameter's storage,
// computeHighVariable), each on the program opened afresh (read-only: changed in memory and let
// go, as an aborted transaction in a script isn't rolled back until the script ends):
// FillOutStructureHelper.processStructure
// (createNew false, createClass true), the pointer resolved, the variable retyped unless it's
// `this` (its InvalidInputException logged and passed over, as commitVariable does). Each is a JSON
// line: the structure's path, length and defined components, and the function's name and
// parameter types after it, as geryon-cli auto-struct writes them.
//
// Run through analyzeHeadless -process on a copy of a project, -noanalysis.
// Arguments: out=PATH [limit=N]
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.decompiler.util.FillOutStructureHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.InvalidInputException;

public class OracleAutoStruct extends GhidraScript {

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
		int limit = 0;
		for (String a : getScriptArgs()) {
			if (a.startsWith("out=")) {
				out = a.substring(4);
			}
			else if (a.startsWith("limit=")) {
				limit = Integer.parseInt(a.substring(6));
			}
		}
		if (out == null) {
			throw new IllegalArgumentException("usage: OracleAutoStruct.java out=<file> [limit=N]");
		}
		int pointerSize = currentProgram.getDefaultPointerSize();
		// The parameters, as they are before any run.
		List<Object[]> jobs = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (f.isExternal() || f.isThunk()) {
				continue;
			}
			Parameter[] params = f.getParameters();
			for (int i = 0; i < params.length; i++) {
				DataType dt = params[i].getDataType();
				if (dt == null || dt.getLength() > pointerSize || params[i].getVariableStorage().isUnassignedStorage()) {
					continue;
				}
				jobs.add(new Object[] { f.getEntryPoint(), i, params[i].getVariableStorage().getMinAddress() });
			}
			if (limit > 0 && jobs.size() >= limit) {
				break;
			}
		}
		try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(out)), StandardCharsets.UTF_8)) {
			for (Object[] job : jobs) {
				Address entry = (Address) job[0];
				int index = (Integer) job[1];
				Address storage = (Address) job[2];
				Program program = (Program) currentProgram.getDomainFile().getReadOnlyDomainObject(this, DomainFile.DEFAULT_VERSION, monitor);
				Function f = program.getFunctionManager().getFunctionAt(entry);
				StringBuilder line = new StringBuilder("{\"entry\":" + entry.getOffset() + ",\"param\":" + index);
				FillOutStructureHelper helper = new FillOutStructureHelper(program, monitor);
				DecompInterface decomp = helper.setUpDecompiler(new DecompileOptions());
				int tx = program.startTransaction("Fill Out Structure");
				try {
					HighVariable var = helper.computeHighVariable(storage, f, decomp);
					if (var == null) {
						line.append(",\"result\":\"novar\"");
					}
					else {
						Namespace before = f.getParentNamespace();
						Structure s = helper.processStructure(var, f, false, true, decomp);
						if (s == null) {
							line.append(",\"result\":\"none\"");
						}
						else {
							DataType pointer = program.getDataTypeManager()
									.addDataType(new PointerDataType(s), DataTypeConflictHandler.DEFAULT_HANDLER);
							if (!DecompilerUtils.isThisParameter(var, f)) {
								try {
									HighFunctionDBUtil.updateDBVariable(var.getSymbol(), null, pointer, SourceType.USER_DEFINED);
								}
								catch (InvalidInputException e) {
									// commitVariable: Msg.error, and on.
								}
							}
							Structure made = (Structure) ((Pointer) pointer).getDataType();
							line.append(",\"result\":\"ok\",\"structure\":" + quote(made.getPathName()) + ",\"length\":" + made.getLength());
							line.append(",\"fields\":[");
							boolean first = true;
							for (DataTypeComponent c : made.getDefinedComponents()) {
								line.append(first ? "" : ",");
								first = false;
								line.append("[" + c.getOffset() + "," + c.getLength() + "," + quote(c.getDataType().getPathName()) + "," +
									quote(c.getFieldName()) + "," + quote(c.getComment()) + "]");
							}
							line.append("],\"class\":" + (!f.getParentNamespace().equals(before)));
							line.append(",\"params\":[");
							first = true;
							for (Parameter p : f.getParameters()) {
								line.append(first ? "" : ",");
								first = false;
								line.append(quote(p.getDataType().getPathName()));
							}
							line.append("],\"name\":" + quote(f.getName(true)));
						}
					}
				}
				catch (Exception e) {
					line.append(",\"result\":" + quote("error: " + e.getMessage()));
				}
				finally {
					program.endTransaction(tx, true);
					decomp.dispose();
					program.release(this);
				}
				w.write(line.append("}\n").toString());
			}
		}
	}
}
