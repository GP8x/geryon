// Geryon test oracle: gives the current program the markup that changes what the decompiler
// is told and that the corpus has next to none of: equates of every kind, a stack depth change at
// a call, compiler spec extensions, call fixups and union facets.
//
// Run by tools/oracle/decomp-markup.py as a -postScript, ahead of OracleDecompile. Writes how much
// of each it placed to <out>/<sha256>/markup.json, so a program that offered none is noticed.
//@category Geryon

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import com.google.gson.Gson;

import ghidra.app.cmd.function.CallDepthChangeInfo;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.SpecExtension;
import ghidra.program.database.symbol.EquateManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.DynamicHash;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.UnionFacetSymbol;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.EquateTable;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class OracleDecompileMarkup extends GhidraScript {

	private static final int MANY = 40;

	private final Map<String, Integer> placed = new TreeMap<>();
	private EquateTable table;

	private void count(String what) {
		placed.merge(what, 1, Integer::sum);
	}

	private Equate equate(String name, long value) throws Exception {
		Equate e = table.getEquate(name);
		if (e == null) {
			return table.createEquate(name, value);
		}
		return e.getValue() == value ? e : null;
	}

	private void place(String kind, String name, long value, Address at, int operand)
			throws Exception {
		Equate e = equate(name, value);
		if (e != null) {
			e.addReference(at, operand);
			count(kind);
		}
	}

	/** What each constant operand can be: every format the decompiler prints, and names. */
	private void operandEquates() throws Exception {
		List<Object[]> operands = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (f.isThunk() || f.isExternal()) {
				continue;
			}
			for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
				// What C will show: an immediate that isn't a frame's size or an offset in it.
				Register first = i.getNumOperands() > 0 ? i.getRegister(0) : null;
				if (first != null && first.equals(currentProgram.getCompilerSpec().getStackPointer())) {
					continue;
				}
				for (int op = 0; op < i.getNumOperands(); ++op) {
					Scalar s = i.getScalar(op);
					if (s != null && (i.getOperandType(op) & OperandType.DYNAMIC) == 0 &&
						s.getValue() > 1 && s.getValue() < 0x7fffffffL) {
						operands.add(new Object[] { i.getAddress(), op, s.getValue() });
					}
				}
			}
		}
		EnumDataType made = new EnumDataType(CategoryPath.ROOT, "MARK_ENUM", 4);
		for (int n = 0; n < operands.size() && n < MANY; ++n) {
			if (n % 8 == 6) {
				long value = (Long) operands.get(n)[2];
				if (!made.contains("MARK_E_" + Long.toHexString(value))) {
					made.add("MARK_E_" + Long.toHexString(value), value);
				}
			}
		}
		Enum stored = made.getCount() == 0 ? null : (Enum) currentProgram.getDataTypeManager()
				.addDataType(made, DataTypeConflictHandler.DEFAULT_HANDLER);
		for (int n = 0; n < operands.size() && n < MANY; ++n) {
			Address at = (Address) operands.get(n)[0];
			int op = (Integer) operands.get(n)[1];
			long value = (Long) operands.get(n)[2];
			String hex = Long.toHexString(value);
			switch (n % 8) {
				case 0 -> place("named", "MARK_EQ_" + hex, value, at, op);
				case 1 -> place("hex", "0x" + hex, value, at, op);
				case 2 -> place("dec", Long.toString(value), value, at, op);
				case 3 -> place("oct", Long.toOctalString(value) + "o", value, at, op);
				case 4 -> place("bin", Long.toBinaryString(value) + "b", value, at, op);
				case 5 -> {
					if (value >= 0x20 && value < 0x7f) {
						place("char", "'" + (char) value + "'", value, at, op);
					}
				}
				case 6 -> place("enum",
					EquateManager.formatNameForEquate(stored.getUniversalID(), value), value, at,
					op);
				default -> place("missing enum", EquateManager.DATATYPE_TAG +
					EquateManager.FORMAT_DELIMITER + 12345 + EquateManager.FORMAT_DELIMITER +
					value, value, at, op);
			}
		}
	}

	/** What the Set Equate action of the decompiler stores, and Force Union's. */
	private void fromTheDecompiler() throws Exception {
		DecompInterface decompiler = new DecompInterface();
		decompiler.setOptions(new DecompileOptions());
		decompiler.toggleSyntaxTree(true);
		decompiler.openProgram(currentProgram);
		List<Function> functions = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (!f.isThunk() && !f.isExternal()) {
				functions.add(f);
			}
		}
		for (Function f : functions) {
			DecompileResults r = decompiler.decompileFunction(f, 60, monitor);
			HighFunction high = r.getHighFunction();
			if (high == null) {
				continue;
			}
			Iterator<PcodeOpAST> ops = high.getPcodeOps();
			int here = 0;
			while (ops.hasNext()) {
				PcodeOpAST op = ops.next();
				for (int slot = 0; slot < op.getNumInputs(); ++slot) {
					Varnode vn = op.getInput(slot);
					if (vn.isConstant() && vn.getOffset() > 1 && vn.getOffset() < 0x7fffffffL &&
						op.getOpcode() != PcodeOp.INDIRECT && here < 2) {
						DynamicHash hash = new DynamicHash(vn, high);
						Address at = hash.getAddress();
						Equate e = hash.getHash() == 0 || at == null || at == Address.NO_ADDRESS
								? null
								: equate("MARK_HASH_" + Long.toHexString(vn.getOffset()),
									vn.getOffset());
						if (e != null) {
							e.addReference(hash.getHash(), at);
							count("hashed");
							here += 1;
						}
					}
					HighVariable variable = vn.getHigh();
					DataType type = variable != null ? variable.getDataType() : null;
					if (type != null && UnionFacetSymbol.isUnionType(type) &&
						placed.getOrDefault("facet", 0) < 6) {
						DynamicHash hash = new DynamicHash(op, slot, high);
						Address at = hash.getAddress();
						if (hash.getHash() != 0 && at != null && at != Address.NO_ADDRESS) {
							try {
								HighFunctionDBUtil.writeUnionFacet(f, type, 1, at, hash.getHash(),
									placed.getOrDefault("facet", 0) % 2 == 0,
									SourceType.USER_DEFINED);
								count("facet");
							}
							catch (Exception e) {
								println("no facet at " + at + ": " + e.getMessage());
							}
						}
					}
				}
			}
		}
		decompiler.dispose();
	}

	/** The calls from a function to others that have bodies. */
	private List<Object[]> calls() {
		List<Object[]> out = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (f.isThunk() || f.isExternal()) {
				continue;
			}
			for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
				if (!i.getFlowType().isCall()) {
					continue;
				}
				for (Reference r : i.getReferencesFrom()) {
					Function to = getFunctionAt(r.getToAddress());
					if (r.getReferenceType().isCall() && to != null && to != f) {
						out.add(new Object[] { i.getAddress(), to });
					}
				}
			}
		}
		return out;
	}

	private void stackDepthChanges() throws Exception {
		int extra = currentProgram.getCompilerSpec().getDefaultCallingConvention().getExtrapop();
		int n = 0;
		for (Object[] call : calls()) {
			if (n++ % 3 == 0 && n < 30) {
				CallDepthChangeInfo.setStackDepthChange(currentProgram, (Address) call[0],
					extra + 8 * (n % 2 + 1));
				count("stack depth");
			}
		}
	}

	private void extensions() throws Exception {
		if (!currentProgram.getLanguageID().getIdAsString().startsWith("x86:LE:64")) {
			return;
		}
		SpecExtension specs = new SpecExtension(currentProgram);
		specs.addReplaceCompilerSpecExtension("<callfixup name=\"mark_stop\"><pcode><body>" +
			"<![CDATA[ RAX = 1; return [RSP]; ]]></body></pcode></callfixup>", monitor);
		specs.addReplaceCompilerSpecExtension("<callfixup name=\"mark_fall\"><pcode><body>" +
			"<![CDATA[ RAX = 7; ]]></body></pcode></callfixup>", monitor);
		specs.addReplaceCompilerSpecExtension(
			"<prototype name=\"__markcall\" extrapop=\"8\" stackshift=\"8\">" +
				"<input><pentry minsize=\"1\" maxsize=\"8\"><register name=\"RDX\"/></pentry>" +
				"<pentry minsize=\"1\" maxsize=\"8\"><register name=\"RCX\"/></pentry></input>" +
				"<output><pentry minsize=\"1\" maxsize=\"8\"><register name=\"RAX\"/></pentry>" +
				"</output><unaffected><register name=\"RSP\"/><register name=\"RBP\"/>" +
				"</unaffected></prototype>",
			monitor);
		Language language = currentProgram.getLanguage();
		for (int index = 0; index < language.getNumberOfUserDefinedOpNames(); ++index) {
			String op = language.getUserDefinedOpName(index);
			if (op.equals("syscall") || op.equals("swi")) {
				specs.addReplaceCompilerSpecExtension("<callotherfixup targetop=\"" + op +
					"\"><pcode><body><![CDATA[ RAX = 9; ]]></body></pcode></callotherfixup>",
					monitor);
				count("callother");
			}
		}
		PrototypeModel model = currentProgram.getCompilerSpec().getCallingConvention("__markcall");
		if (model == null) {
			throw new IllegalStateException("the prototype extension did not install");
		}
		int n = 0;
		for (Object[] call : calls()) {
			Function to = (Function) call[1];
			if (to.isThunk() || to.isExternal()) {
				continue;
			}
			switch (n++) {
				case 0 -> {
					to.setCallFixup("mark_stop");
					count("no-return fixup");
				}
				case 1 -> {
					to.setCallFixup("mark_fall");
					count("fixup");
				}
				case 2 -> {
					to.setCallingConvention("__markcall");
					count("prototype");
				}
				default -> {
				}
			}
		}
	}

	@Override
	public void run() throws Exception {
		String outDir = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
		}
		if (outDir == null) {
			throw new IllegalArgumentException("usage: OracleDecompileMarkup.java out=<dir>");
		}
		table = currentProgram.getEquateTable();
		operandEquates();
		fromTheDecompiler();
		stackDepthChanges();
		extensions();
		File dir = new File(outDir, currentProgram.getExecutableSHA256());
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		Files.write(new File(dir, "markup.json").toPath(),
			new Gson().toJson(placed).getBytes(StandardCharsets.UTF_8));
		println("markup: " + placed);
	}
}
