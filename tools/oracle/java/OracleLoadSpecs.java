// Geryon test oracle: the loaders and load specs Ghidra finds for files, as
// LoaderService.getSupportedLoadSpecs gives them (every loader, the fallback ones only where
// nothing else takes a file), for import-check.py --specs.
//
// Run by tools/oracle/import-check.py through analyzeHeadless as a -preScript of any import: it
// reads the files named one to a line in `files`, and writes <out>/specs.jsonl, a line a file:
// {"file", "loaders": [{"name", "specs": [{"language", "compiler", "preferred", "base"}]}]}.
//
// Arguments: files=PATH out=DIR
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.app.util.opinion.LoaderMap;
import ghidra.app.util.opinion.LoaderService;
import ghidra.formats.gfilesystem.FileSystemService;

public class OracleLoadSpecs extends GhidraScript {

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

	@Override
	public void run() throws Exception {
		String files = null;
		String out = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("files=")) {
				files = a.substring(6);
			}
			else if (a.startsWith("out=")) {
				out = a.substring(4);
			}
		}
		if (files == null || out == null) {
			throw new IllegalArgumentException("usage: OracleLoadSpecs.java files=<list> out=<dir>");
		}
		File dir = new File(out);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		FileSystemService fs = FileSystemService.getInstance();
		try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, "specs.jsonl")),
			StandardCharsets.UTF_8)) {
			for (String path : Files.readAllLines(new File(files).toPath())) {
				if (path.isBlank()) {
					continue;
				}
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("file", path);
				List<Map<String, Object>> loaders = new ArrayList<>();
				try (ByteProvider bp = fs.getByteProvider(fs.getLocalFSRL(new File(path)), false, monitor)) {
					LoaderMap map = LoaderService.getSupportedLoadSpecs(bp, l -> true, monitor);
					for (Loader loader : map.keySet()) {
						Map<String, Object> l = new LinkedHashMap<>();
						l.put("name", loader.getName());
						List<Map<String, Object>> specs = new ArrayList<>();
						for (LoadSpec s : map.get(loader)) {
							Map<String, Object> m = new LinkedHashMap<>();
							m.put("language", s.getLanguageCompilerSpec() == null ? null
									: s.getLanguageCompilerSpec().languageID.getIdAsString());
							m.put("compiler", s.getLanguageCompilerSpec() == null ? null
									: s.getLanguageCompilerSpec().compilerSpecID.getIdAsString());
							m.put("preferred", s.isPreferred());
							m.put("base", Long.toHexString(s.getDesiredImageBase()));
							specs.add(m);
						}
						l.put("specs", specs);
						loaders.add(l);
					}
				}
				r.put("loaders", loaders);
				w.write(gson.toJson(r) + "\n");
			}
		}
	}
}
