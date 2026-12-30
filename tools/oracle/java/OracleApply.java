// Function Comparison's applies as Ghidra makes them: each item of a list
// applies another function's name or signature (FunctionUtility) to a function of this program,
// or a variable of its decompile to one of this one's as the Decompiler Diff View's token applies
// do (HighFunctionDBUtil.updateDBVariable, RenameLabelCmd), in a transaction of its own that a
// failure rolls back, as the apply actions' withTransaction does. The other function is of the
// program at `from=` (a path in this project, opened read-only), or of this one.
//
// Args: ops=<file of JSON lines> [from=<project path>]
//   {n, op: function_apply, entry, what: name|signature|signature_types, other}
//   {n, op: high_apply, entry, what: name|type|skeleton, name|global, other, other_name|other_global}
//@category Oracle

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.cmd.label.RenameLabelCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighCodeSymbol;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.DataTypeCleaner;
import ghidra.program.util.FunctionUtility;

public class OracleApply extends GhidraScript {

	private static Address address(Program program, String text) {
		// Offsets are as the dumps write them, in bytes: the factory would take them as words.
		int colon = text.lastIndexOf(':');
		AddressSpace space = colon < 0 ? program.getAddressFactory().getDefaultAddressSpace()
				: program.getAddressFactory().getAddressSpace(text.substring(0, colon));
		if (space == null) {
			return null;
		}
		return space.getAddress(Long.parseUnsignedLong(text.substring(colon + 1), 16));
	}

	private static Function function(Program program, String text) throws Exception {
		Address at = address(program, text);
		Function f = at == null ? null : program.getFunctionManager().getFunctionAt(at);
		if (f == null) {
			throw new Exception("no function at " + text + " in " + program.getName());
		}
		return f;
	}

	// As the decompiler view has it: the defaults, its C and its syntax tree.
	private HighFunction decompile(Program program, Function function) throws Exception {
		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.setOptions(new DecompileOptions());
			decompiler.toggleCCode(true);
			decompiler.toggleSyntaxTree(true);
			decompiler.setSimplificationStyle("decompile");
			decompiler.openProgram(program);
			DecompileResults results = decompiler.decompileFunction(function, 20, monitor);
			HighFunction high = results.getHighFunction();
			if (high == null) {
				throw new Exception("the decompile failed");
			}
			if (System.getenv("GERYON_TRACE_GLOBALS") != null) {
				System.out.println("C " + results.getDecompiledFunction().getC());
				for (ghidra.app.decompiler.ClangToken t : ghidra.app.decompiler.component.DecompilerUtils
						.getTokens(results.getCCodeMarkup(), high.getFunction().getBody())) {
					if (t instanceof ghidra.app.decompiler.ClangVariableToken v) {
						HighSymbol hs = v.getHighSymbol(high);
						System.out.println("TOKEN " + t.getText() + " " + (hs == null ? null : hs.getClass().getSimpleName() + ":" + hs.getName()));
					}
				}
			}
			return high;
		}
		finally {
			decompiler.dispose();
		}
	}

	// A local or parameter by its name, or a global (HighCodeSymbol) by where it is.
	private static HighSymbol symbol(HighFunction high, Program program, JsonObject op, String nameKey,
			String globalKey) throws Exception {
		if (op.has(globalKey)) {
			// The token's symbol: the global there of the name the C shows.
			Address at = address(program, op.get(globalKey).getAsString());
			String name = op.has(nameKey) ? op.get(nameKey).getAsString() : null;
			HighSymbol any = null;
			for (java.util.Iterator<HighSymbol> it = high.getGlobalSymbolMap().getSymbols(); it.hasNext();) {
				HighSymbol s = it.next();
				if (System.getenv("GERYON_TRACE_GLOBALS") != null) {
					System.out.println("GLOBAL " + s.getClass().getSimpleName() + " " + s.getName() + " " + s.getStorage());
				}
				if (s.getStorage().isMemoryStorage() && s.getStorage().getMinAddress().equals(at)) {
					if (name == null || s.getName().equals(name)) {
						return s;
					}
					any = s;
				}
			}
			// The name was the decompile's before the list's earlier items: by where it is, then.
			if (any != null) {
				return any;
			}
			throw new Exception("the decompiler has no global " + name + " at " + at);
		}
		String name = op.get(nameKey).getAsString();
		for (java.util.Iterator<HighSymbol> it = high.getLocalSymbolMap().getSymbols(); it.hasNext();) {
			HighSymbol s = it.next();
			if (s.getName().equals(name)) {
				return s;
			}
		}
		throw new Exception("the decompiler has no variable " + name);
	}

	// ApplyLocalNameFromMatchedTokensAction, ApplyGlobalNameFromMatchedTokensAction,
	// ApplyVariableTypeFromMatchedTokensAction and ApplyEmptyVariableTypeFromMatchedTokensAction.
	private void applyVariable(JsonObject op, Program other) throws Exception {
		Function target = function(currentProgram, op.get("entry").getAsString());
		Function source = function(other, op.get("other").getAsString());
		HighFunction here = decompile(currentProgram, target);
		HighFunction there = decompile(other, source);
		HighSymbol active = symbol(here, currentProgram, op, "name", "global");
		HighSymbol theirs = symbol(there, other, op, "other_name", "other_global");
		String what = op.get("what").getAsString();
		if (what.equals("name") && active.isGlobal()) {
			Symbol activeSymbol = null;
			if (active instanceof HighCodeSymbol code) {
				activeSymbol = code.getCodeSymbol();
				if (activeSymbol == null) {
					activeSymbol = currentProgram.getSymbolTable()
							.getPrimarySymbol(code.getStorage().getMinAddress());
				}
			}
			if (activeSymbol == null) {
				throw new Exception("Failed to find memory storage for target global");
			}
			RenameLabelCmd cmd = new RenameLabelCmd(activeSymbol, theirs.getName(),
				theirs.getNamespace(), SourceType.IMPORTED);
			if (!cmd.applyTo(currentProgram) || !cmd.getStatusMsg().isEmpty()) {
				throw new Exception(cmd.getStatusMsg());
			}
			return;
		}
		if (what.equals("name")) {
			HighFunctionDBUtil.updateDBVariable(active, theirs.getName(), null, SourceType.IMPORTED);
			return;
		}
		DataType dt = theirs.getDataType();
		if (System.getenv("GERYON_TRACE_GLOBALS") != null) {
			System.out.println("APPLY " + active.getClass().getSimpleName() + " " + active.getName() + " " + active.getStorage() +
				" global=" + active.isGlobal() + " type " + (dt == null ? null : dt.getPathName()) + " data " +
				currentProgram.getListing().getDataAt(active.getStorage().getMinAddress()));
		}
		if (what.equals("skeleton")) {
			DataTypeCleaner cleaner = new DataTypeCleaner(currentProgram.getDataTypeManager(), true);
			try {
				DataType resolved = cleaner.clean(dt);
				resolved = currentProgram.getDataTypeManager().resolve(resolved, null);
				HighFunctionDBUtil.updateDBVariable(active, null, resolved, SourceType.IMPORTED);
			}
			finally {
				cleaner.close();
			}
			return;
		}
		DataType resolved = currentProgram.getDataTypeManager().resolve(dt, null);
		HighFunctionDBUtil.updateDBVariable(active, null, resolved, SourceType.IMPORTED);
	}

	private void apply(JsonObject op, Program other) throws Exception {
		String kind = op.get("op").getAsString();
		if (kind.equals("high_apply")) {
			applyVariable(op, other);
			return;
		}
		if (!kind.equals("function_apply")) {
			throw new Exception("no op " + kind);
		}
		Function target = function(currentProgram, op.get("entry").getAsString());
		Function source = function(other, op.get("other").getAsString());
		switch (op.get("what").getAsString()) {
			case "name" -> FunctionUtility.applyNameAndNamespace(target, source);
			case "signature" -> FunctionUtility.applySignature(target, source, true, null);
			case "signature_types" -> FunctionUtility.applySignature(target, source, false, null);
			default -> throw new Exception("no apply " + op.get("what").getAsString());
		}
	}

	@Override
	protected void run() throws Exception {
		String ops = null;
		String from = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("ops=")) {
				ops = arg.substring(4);
			}
			else if (arg.startsWith("from=")) {
				from = arg.substring(5);
			}
		}
		Program other = currentProgram;
		if (from != null) {
			DomainFile file = state.getProject().getProjectData().getFile(from);
			if (file == null) {
				throw new Exception("no program " + from + " in the project");
			}
			other = (Program) file.getReadOnlyDomainObject(this, DomainFile.DEFAULT_VERSION, monitor);
		}
		// The script's own transaction ends here, so that each item has one it can roll back.
		end(true);
		try {
			for (String line : Files.readAllLines(Path.of(ops), StandardCharsets.UTF_8)) {
				if (line.isBlank()) {
					continue;
				}
				JsonObject op = JsonParser.parseString(line).getAsJsonObject();
				int tx = currentProgram.startTransaction(op.get("op").getAsString());
				boolean ok = false;
				try {
					apply(op, other);
					ok = true;
				}
				catch (Exception e) {
					println("failed " + op.get("n").getAsInt() + " " + e.getMessage());
				}
				finally {
					currentProgram.endTransaction(tx, ok);
				}
			}
		}
		finally {
			start();
			if (other != currentProgram) {
				other.release(this);
			}
		}
	}
}
