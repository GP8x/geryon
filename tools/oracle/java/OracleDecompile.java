// Geryon test oracle: decompiles every function of the current program with
// Ghidra's default decompiler options and writes <out>/<sha256>/decomp.jsonl.gz.
//
// Run by tools/oracle/make-golden.py as a -postScript after analysis. Uses Ghidra's own
// ParallelDecompiler, so several decompiler processes work at once. Each record is
// {"t":"decomp","entry":..,"name":..,"status":"ok|error|timeout","c"|"error":..}; the C text
// is normalised to \n line endings without trailing whitespace. Timing goes only into the
// meta file, so the JSONL itself stays deterministic.
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompileConfigurer;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;

public class OracleDecompile extends GhidraScript {

	@Override
	public void run() throws Exception {
		String outDir = null;
		int timeout = 60;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.startsWith("timeout=")) {
				timeout = Integer.parseInt(arg.substring(8));
			}
		}
		if (outDir == null) {
			throw new IllegalArgumentException("usage: OracleDecompile.java out=<dir> [timeout=<s>]");
		}
		File dir = new File(outDir, currentProgram.getExecutableSHA256());
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}

		DecompileConfigurer configurer = d -> {
			DecompileOptions options = new DecompileOptions();
			d.setOptions(options);
			d.toggleCCode(true);
			d.toggleSyntaxTree(false);
			d.setSimplificationStyle("decompile");
		};
		DecompilerCallback<Map<String, Object>> callback =
			new DecompilerCallback<>(currentProgram, configurer) {
				@Override
				public Map<String, Object> process(DecompileResults res, TaskMonitor m) {
					Function f = res.getFunction();
					Map<String, Object> r = new LinkedHashMap<>();
					r.put("t", "decomp");
					r.put("entry", a(f.getEntryPoint()));
					r.put("name", f.getName(true));
					if (res.decompileCompleted() && res.getDecompiledFunction() != null) {
						r.put("status", "ok");
						r.put("c", normalise(res.getDecompiledFunction().getC()));
					}
					else {
						r.put("status", res.isTimedOut() ? "timeout" : "error");
						r.put("error", res.getErrorMessage());
					}
					return r;
				}
			};
		callback.setTimeout(timeout);

		long start = System.currentTimeMillis();
		List<Map<String, Object>> results;
		try {
			results = new ArrayList<>(ParallelDecompiler.decompileFunctions(callback, currentProgram,
				currentProgram.getMemory(), monitor));
		}
		finally {
			callback.dispose();
		}
		results.removeIf(r -> r == null);
		results.sort(Comparator.comparing((Map<String, Object> r) -> (String) r.get("entry")));

		Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
		File tmp = new File(dir, "decomp.jsonl.gz.tmp");
		int ok = 0;
		try (Writer w = new OutputStreamWriter(new GZIPOutputStream(new FileOutputStream(tmp)),
			StandardCharsets.UTF_8)) {
			for (Map<String, Object> r : results) {
				if ("ok".equals(r.get("status"))) {
					ok++;
				}
				w.write(gson.toJson(r));
				w.write('\n');
			}
		}
		if (!tmp.renameTo(new File(dir, "decomp.jsonl.gz"))) {
			throw new IllegalStateException("cannot finish " + tmp);
		}
		Map<String, Object> meta = new LinkedHashMap<>();
		meta.put("functions", results.size());
		meta.put("ok", ok);
		meta.put("ms", System.currentTimeMillis() - start);
		try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, "decomp.meta.json")),
			StandardCharsets.UTF_8)) {
			w.write(gson.toJson(meta) + "\n");
		}
	}

	private static String normalise(String c) {
		StringBuilder sb = new StringBuilder();
		for (String line : c.replace("\r\n", "\n").split("\n", -1)) {
			sb.append(line.stripTrailing()).append('\n');
		}
		return sb.toString().stripTrailing() + "\n";
	}

	private static String a(Address addr) {
		var space = addr.getAddressSpace();
		long off = addr.getOffset();
		return space.getName() + ":" +
			(space.isStackSpace() ? Long.toString(off) : Long.toUnsignedString(off, 16));
	}
}
