// Geryon test oracle: Add To Program, as Ghidra's dialog does it, for a check that
// analyzeHeadless can't make.
//
// Run by tools/oracle/import-check.py through analyzeHeadless in a base file's import, before
// OracleDump: as a -preScript for the import phase, a -postScript after analysis. Loads `file`
// into the current program as AddToProgramDialog.okCallback and ImporterUtilities
// .addContentToProgram do (the loaders that can load into it, the chosen one's spec in the
// program's language and compiler spec, its options checked as validateFormInput checks them
// and loaded as okCallback loads them, loadInto) and writes <out>/<the program's
// sha256>/addto.json: the file, the loaders offered, the one used, the outcome, and the
// loader's MessageLog.
//
// Arguments: file=PATH out=DIR [loader=NAME] [arg=-loader-name=value ...] [option=Name=value ...]
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.app.util.opinion.LoaderMap;
import ghidra.app.util.opinion.LoaderService;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.util.exception.CancelledException;

public class OracleAddTo extends GhidraScript {

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

	@Override
	public void run() throws Exception {
		String file = null;
		String out = null;
		String loaderName = null;
		List<String[]> loaderArgs = new ArrayList<>();
		List<String[]> named = new ArrayList<>();
		for (String a : getScriptArgs()) {
			int eq = a.indexOf('=');
			if (eq <= 0) {
				continue;
			}
			String key = a.substring(0, eq);
			String value = a.substring(eq + 1);
			switch (key) {
				case "file" -> file = value;
				case "out" -> out = value;
				case "loader" -> loaderName = value;
				case "arg" -> loaderArgs.add(split(value, value.indexOf('=', 1)));
				case "option" -> named.add(split(value, value.indexOf('=')));
				default -> throw new IllegalArgumentException("unknown argument " + key);
			}
		}
		if (file == null || out == null) {
			throw new IllegalArgumentException("usage: OracleAddTo.java file=<path> out=<dir> [loader=] [arg=] [option=]");
		}
		Map<String, Object> r = new LinkedHashMap<>();
		r.put("file", file);
		MessageLog log = new MessageLog();
		FileSystemService fs = FileSystemService.getInstance();
		FSRL fsrl = fs.getLocalFSRL(new File(file));
		try (ByteProvider bp = fs.getByteProvider(fsrl, false, monitor)) {
			// ImporterUtilities.showAddToProgramDialog
			LoaderMap map = LoaderService.getSupportedLoadSpecs(bp,
				l -> l.supportsLoadIntoProgram(currentProgram), monitor);
			List<String> offered = new ArrayList<>();
			Loader loader = null;
			for (Loader l : map.keySet()) {
				offered.add(l.getName());
				if (loader == null && (loaderName == null || l.getName().equals(loaderName))) {
					loader = l;
				}
			}
			r.put("offered", offered);
			if (loader == null) {
				r.put("outcome", "no loader");
				write(out, r);
				return;
			}
			r.put("loader", loader.getName());
			// ImporterDialog.getSelectedLoadSpec
			Collection<LoadSpec> specs = map.get(loader);
			long imageBase = specs != null && !specs.isEmpty() ? specs.iterator().next().getDesiredImageBase() : 0;
			LanguageCompilerSpecPair pair = new LanguageCompilerSpecPair(currentProgram.getLanguageID(),
				currentProgram.getCompilerSpec().getCompilerSpecID());
			LoadSpec spec = new LoadSpec(loader, imageBase, pair, false);
			// validateFormInput checks getOptions: the options dialog's, else the defaults with the
			// program. okCallback loads the options dialog's, else the defaults asked with no
			// program. The arguments given stand for the options dialog, which starts from the
			// defaults with the program.
			boolean edited = !loaderArgs.isEmpty() || !named.isEmpty();
			List<Option> checked = loader.getDefaultOptions(bp, spec, currentProgram, true, false);
			for (String[] a : loaderArgs) {
				set(checked.stream().filter(x -> x.getArg() != null && x.getArg().equalsIgnoreCase(a[0])).findFirst(), a);
			}
			for (String[] a : named) {
				set(checked.stream().filter(x -> x.getName().equals(a[0])).findFirst(), a);
			}
			String wrong = loader.validateOptions(bp, spec, checked, currentProgram);
			if (wrong != null) {
				r.put("outcome", "invalid");
				r.put("message", wrong);
				write(out, r);
				return;
			}
			List<Option> options = edited ? checked : loader.getDefaultOptions(bp, spec, null, true, false);
			Loader.ImporterSettings settings = new Loader.ImporterSettings(bp, bp.getName(),
				state.getProject(), currentProgram.getDomainFile().getPathname(), false, spec,
				options, this, log, monitor);
			try {
				loader.loadInto(currentProgram, settings);
				r.put("outcome", "loaded");
			}
			catch (CancelledException e) {
				r.put("outcome", "cancelled");
			}
			catch (IOException e) {
				// "Error Importing File"
				r.put("outcome", "IOException");
				r.put("class", e.getClass().getName());
				r.put("message", e.getMessage());
			}
			catch (RuntimeException e) {
				// Task.monitoredRun's "Task Error"
				r.put("outcome", "RuntimeException");
				r.put("class", e.getClass().getName());
				r.put("message", e.getMessage());
			}
		}
		r.put("log", log.toString());
		write(out, r);
	}

	private void set(java.util.Optional<Option> option, String[] a) {
		Option o = option.orElseThrow(() -> new IllegalArgumentException("no option for " + a[0]));
		if (!o.parseAndSetValueByType(a[1], currentProgram.getAddressFactory())) {
			throw new IllegalArgumentException("bad value " + a[1] + " for " + a[0]);
		}
	}

	private static String[] split(String text, int at) {
		if (at <= 0) {
			throw new IllegalArgumentException("expected name=value, got " + text);
		}
		return new String[] { text.substring(0, at), text.substring(at + 1) };
	}

	private void write(String out, Map<String, Object> r) throws Exception {
		File dir = new File(out, currentProgram.getExecutableSHA256());
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, "addto.json")),
			StandardCharsets.UTF_8)) {
			w.write(gson.toJson(r) + "\n");
		}
	}
}
