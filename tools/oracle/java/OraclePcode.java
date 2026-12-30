// Dumps every instruction's raw p-code for Geryon's oracle: pure Sleigh
// (getPcode(false)) and, where it differs, with the listing's overrides (getPcode(true)).
//
// Usage (headless): -postScript OraclePcode.java out=<golden-dir>
// Output: <out>/<sha256>/pcode.jsonl.gz, one {"t":"pcode", ...} record per instruction.
//
// Each op is "<out> = <OPCODE> <in> <in> ..." ("- =" without an output); a varnode is
// "<space>:<hex offset>:<size>". A LOAD/STORE's space operand is written as "space:<name>",
// since the constant holding it is Java's space ID and means nothing elsewhere.
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

public class OraclePcode extends GhidraScript {

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

	@Override
	public void run() throws Exception {
		String outDir = null;
		String names = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.startsWith("names=")) {
				names = arg.substring(6);
			}
		}
		if (outDir == null) {
			throw new IllegalArgumentException("out=<dir> is required");
		}
		File dir = new File(outDir, snapshotSha(names));
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		File file = new File(dir, "pcode.jsonl.gz");
		File tmp = new File(dir, "pcode.jsonl.gz.tmp");
		try (Writer w = new OutputStreamWriter(new GZIPOutputStream(new FileOutputStream(tmp)),
			StandardCharsets.UTF_8)) {
			InstructionIterator it = currentProgram.getListing().getInstructions(true);
			while (it.hasNext() && !monitor.isCancelled()) {
				Instruction insn = it.next();
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("t", "pcode");
				r.put("a", insn.getAddress().getAddressSpace().getName() + ":" +
					Long.toUnsignedString(insn.getAddress().getOffset(), 16));
				List<String> raw = ops(insn.getPcode(false));
				r.put("raw", raw);
				List<String> ovr = ops(insn.getPcode(true));
				if (!ovr.equals(raw)) {
					r.put("ovr", ovr);
				}
				w.write(gson.toJson(r));
				w.write('\n');
			}
		}
		if (!tmp.renameTo(file)) {
			throw new IllegalStateException("cannot write " + file);
		}
	}

	private List<String> ops(PcodeOp[] ops) {
		List<String> out = new ArrayList<>();
		for (PcodeOp op : ops) {
			StringBuilder b = new StringBuilder();
			b.append(op.getOutput() == null ? "-" : vn(op.getOutput())).append(" = ").append(op.getMnemonic());
			for (int i = 0; i < op.getNumInputs(); i++) {
				Varnode in = op.getInput(i);
				b.append(' ');
				int code = op.getOpcode();
				if (i == 0 && (code == PcodeOp.LOAD || code == PcodeOp.STORE) && in.isConstant()) {
					AddressSpace space = currentProgram.getAddressFactory().getAddressSpace((int) in.getOffset());
					b.append("space:").append(space == null ? "?" : space.getName());
				}
				else {
					b.append(vn(in));
				}
			}
			out.add(b.toString());
		}
		return out;
	}

	private static String vn(Varnode v) {
		if (v == null) {
			return "null";
		}
		return v.getAddress().getAddressSpace().getName() + ":0x" + Long.toHexString(v.getOffset()) + ":" +
			v.getSize();
	}

	/**
	 * The snapshot's directory name: the sha256 the corpus knows the program's file by, from
	 * names=FILE ("name\tsha256" lines) for an import whose Executable SHA256 isn't its file's
	 * (an XML import takes the exported program's), else the program's own.
	 */
	private String snapshotSha(String names) throws java.io.IOException {
		if (names != null) {
			for (String line : java.nio.file.Files.readAllLines(java.nio.file.Paths.get(names))) {
				int tab = line.indexOf('\t');
				if (tab > 0 && line.substring(0, tab).equals(currentProgram.getName())) {
					return line.substring(tab + 1);
				}
			}
		}
		return currentProgram.getExecutableSHA256();
	}
}
