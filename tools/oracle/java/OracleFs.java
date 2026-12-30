// Geryon test oracle: what Ghidra's file systems find in files, as
// FileSystemService.probeFileForFilesystem opens them, for import-check.py --fs.
//
// Run by tools/oracle/import-check.py through analyzeHeadless as a -preScript of any import: it
// reads the files named one to a line in `files`, and writes <out>/fs.jsonl, a line a file:
// {"file", "type", "error" (when mounting failed), "entries": [{"path", "name", "fsrl", "directory",
// "size", "sha256"} or {..., "error"}]}, each directory's listing in getListing's order, a
// directory's files after it.
//
// Arguments: files=PATH out=DIR
//@category Geryon

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FileSystemRef;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;

public class OracleFs extends GhidraScript {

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
			throw new IllegalArgumentException("usage: OracleFs.java files=<list> out=<dir>");
		}
		File dir = new File(out);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		FileSystemService service = FileSystemService.getInstance();
		try (Writer w = new OutputStreamWriter(new FileOutputStream(new File(dir, "fs.jsonl")),
			StandardCharsets.UTF_8)) {
			for (String path : Files.readAllLines(new File(files).toPath())) {
				if (path.isBlank()) {
					continue;
				}
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("file", path);
				List<Map<String, Object>> entries = new ArrayList<>();
				FSRL fsrl = service.getLocalFSRL(new File(path));
				String error = null;
				try (FileSystemRef ref = service.probeFileForFilesystem(fsrl, monitor, null)) {
					if (ref == null) {
						r.put("type", null);
					}
					else {
						GFileSystem fs = ref.getFilesystem();
						r.put("type", fs.getFSRL().getProtocol());
						walk(fs, null, entries);
					}
				}
				catch (Throwable e) {
					// A mount that fails: the file's error, and nothing in it. An Error too: an array
					// a crafted header sizes past the heap is an OutOfMemoryError.
					r.put("type", null);
					entries.clear();
					error = e.toString();
				}
				if (error != null) {
					r.put("error", error);
				}
				r.put("entries", entries);
				w.write(gson.toJson(r) + "\n");
			}
		}
	}

	private void walk(GFileSystem fs, GFile dir, List<Map<String, Object>> entries)
			throws Exception {
		for (GFile f : fs.getListing(dir)) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("path", f.getPath());
			m.put("name", f.getName());
			m.put("fsrl", f.getFSRL().toString());
			m.put("directory", f.isDirectory());
			if (!f.isDirectory()) {
				try (ByteProvider bp = fs.getByteProvider(f, monitor)) {
					MessageDigest sha = MessageDigest.getInstance("SHA-256");
					long length = bp.length();
					for (long at = 0; at < length; at += 1 << 20) {
						sha.update(bp.readBytes(at, (int) Math.min(1 << 20, length - at)));
					}
					m.put("size", length);
					m.put("sha256", HexFormat.of().formatHex(sha.digest()));
				}
				catch (Throwable e) {
					m.put("error", e.toString());
				}
			}
			entries.add(m);
			if (f.isDirectory()) {
				walk(fs, f, entries);
			}
		}
	}
}
