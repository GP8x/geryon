// What Ghidra's demanglers make of names, one to a line, for tools/oracle/demangle-check.py.
//@category Oracle

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.plugin.core.analysis.rust.demangler.RustDemangler;
import ghidra.app.plugin.core.analysis.rust.demangler.RustDemanglerFormat;
import ghidra.app.plugin.core.analysis.rust.demangler.RustDemanglerLegacy;
import ghidra.app.plugin.core.analysis.rust.demangler.RustDemanglerOptions;
import ghidra.app.plugin.core.analysis.rust.demangler.RustDemanglerV0;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.demangler.DemangledFunction;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemangledParameter;
import ghidra.app.util.demangler.DemangledString;
import ghidra.app.util.demangler.DemangledVariable;
import ghidra.app.util.demangler.DemanglerOptions;
import ghidra.app.util.demangler.MangledContext;
import ghidra.app.util.demangler.gnu.GnuDemangler;
import ghidra.app.util.demangler.gnu.GnuDemanglerOptions;
import ghidra.app.util.demangler.microsoft.MicrosoftDemangler;
import ghidra.app.util.demangler.microsoft.MicrosoftDemanglerOptions;
import ghidra.app.util.demangler.microsoft.MicrosoftMangledContext;
import ghidra.app.util.demangler.microsoft.MsCInterpretation;

public class OracleDemangle extends GhidraScript {
	@Override
	public void run() throws Exception {
		String names = null;
		String out = null;
		int bits = 0;
		boolean function = false;
		String rust = null;
		boolean rustAll = false;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("names=")) {
				names = arg.substring(6);
			}
			else if (arg.startsWith("out=")) {
				out = arg.substring(4);
			}
			else if (arg.startsWith("microsoft=")) {
				bits = Integer.parseInt(arg.substring(10));
			}
			else if (arg.equals("function=true")) {
				function = true;
			}
			else if (arg.startsWith("rust=")) {
				rust = arg.substring(5);
			}
			else if (arg.equals("rustall=true")) {
				rustAll = true;
			}
		}
		if (rust != null) {
			rust(names, out, RustDemanglerFormat.valueOf(rust), rustAll);
			return;
		}
		if (bits != 0) {
			microsoft(names, out, bits, function);
			return;
		}
		GnuDemangler demangler = new GnuDemangler();
		GnuDemanglerOptions options = new GnuDemanglerOptions();
		options.setDemangleOnlyKnownPatterns(false);
		Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
		try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8)) {
			for (String name : Files.readAllLines(Path.of(names), StandardCharsets.UTF_8)) {
				writer.println(gson.toJson(describe(demangler, name, options)));
			}
		}
	}

	private void microsoft(String names, String out, int bits, boolean function) throws Exception {
		MicrosoftDemangler demangler = new MicrosoftDemangler();
		MicrosoftDemanglerOptions options = new MicrosoftDemanglerOptions();
		options.setInterpretation(function ? MsCInterpretation.FUNCTION : MsCInterpretation.NON_FUNCTION);
		Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
		try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8)) {
			for (String name : Files.readAllLines(Path.of(names), StandardCharsets.UTF_8)) {
				MangledContext context = new MicrosoftMangledContext(currentProgram, options, name, null) {
					@Override
					public int getArchitectureSize() {
						return bits;
					}
				};
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("m", name);
				try {
					fill(r, demangler.demangle(context));
				}
				catch (Throwable e) {
					if (!(e instanceof ghidra.app.util.demangler.DemangledException de && de.isInvalidMangledName())) {
						r.put("e", true);
					}
				}
				writer.println(gson.toJson(r));
			}
		}
	}

	/**
	 * Demangler Rust's view of each name: RustDemanglerLegacy's and RustDemanglerV0's own text
	 * (escaped, so a lone surrogate shows) or the message of what they throw, then what
	 * RustDemangler.demangle makes of it with the analyzer's options in this format, or the
	 * message AbstractDemanglerAnalyzer would log.
	 */
	private void rust(String names, String out, RustDemanglerFormat format, boolean all)
			throws Exception {
		RustDemangler demangler = new RustDemangler();
		RustDemanglerOptions options = new RustDemanglerOptions(format, false);
		options.setDoDisassembly(true);
		options.setApplyCallingConvention(true);
		options.setDemangleOnlyKnownPatterns(!all);
		Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
		try (PrintWriter writer = new PrintWriter(out, StandardCharsets.UTF_8)) {
			for (String name : Files.readAllLines(Path.of(names), StandardCharsets.UTF_8)) {
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("m", name);
				try {
					DemangledObject d =
						demangler.demangle(demangler.createMangledContext(name, options, null, null));
					fill(r, d);
					if (d instanceof DemangledFunction f) {
						r.put("cc", f.getCallingConvention());
					}
				}
				catch (Throwable e) {
					r.put("e", e.getMessage());
				}
				try {
					r.put("legacy", escaped(RustDemanglerLegacy.demangle(name)));
				}
				catch (Throwable e) {
					r.put("legacy_x", e.getMessage());
				}
				try {
					r.put("v0", escaped(RustDemanglerV0.demangle(name)));
				}
				catch (Throwable e) {
					r.put("v0_x", e.getMessage());
				}
				try {
					r.put("v0alt", escaped(RustDemanglerV0.demangleAlternate(name)));
				}
				catch (Throwable e) {
					r.put("v0alt_x", e.getMessage());
				}
				writer.println(gson.toJson(r));
			}
		}
	}

	private static String escaped(String s) {
		if (s == null) {
			return null;
		}
		StringBuilder b = new StringBuilder();
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c >= 0x20 && c < 0x7f && c != '\\') {
				b.append(c);
			}
			else {
				b.append(String.format("\\u%04x", (int) c));
			}
		}
		return b.toString();
	}

	private Map<String, Object> describe(GnuDemangler demangler, String name, DemanglerOptions options) {
		Map<String, Object> r = new LinkedHashMap<>();
		r.put("m", name);
		try {
			MangledContext context = demangler.createMangledContext(name, options, null, null);
			fill(r, demangler.demangle(context));
		}
		catch (Throwable e) {
			if (e instanceof ghidra.app.util.demangler.DemangledException de && de.isInvalidMangledName()) {
				return r;
			}
			r.put("e", true);
		}
		return r;
	}

	private void fill(Map<String, Object> r, DemangledObject d) {
			if (d == null) {
				return;
			}
			r.put("k", d.getClass().getSimpleName());
			r.put("name", d.getName());
			r.put("ns", d.getNamespace() == null ? null : d.getNamespace().getNamespaceString());
			r.put("nsname", d.getNamespaceName());
			r.put("orig", d.getOriginalDemangled());
			r.put("raw", d.getRawDemangled());
			r.put("sig", d.getSignature(false));
			r.put("const", d.isConst());
			if (d instanceof DemangledFunction f) {
				r.put("ret", f.getReturnType() == null ? null : f.getReturnType().getSignature());
				List<String> params = new ArrayList<>();
				for (DemangledParameter p : f.getParameters()) {
					params.add(p.getType().getSignature());
				}
				r.put("params", params);
			}
			if (d instanceof DemangledString s) {
				r.put("text", s.getString());
			}
			if (d instanceof DemangledVariable v && v.getDataType() != null) {
				r.put("type", v.getDataType().getSignature());
			}
	}
}
