// Function ID databases made and read by Ghidra, for tools/oracle/fid-check.py:
//   mode=populate fidb=F folder=/x family= version= variant= language= [specs=] [sources=]
//                 [common=FILE] out=RESULT.json
//     a new packed database at F, a library populated from the project folder's programs as
//     IngestTask does, and FidPopulateResult as JSON;
//   mode=dump fidb=F out=DUMP.jsonl
//     the database by content, keys resolved, as geryon-cli fid dump writes it.
// The databases are opened without FidFileManager, so Ghidra's preferences aren't touched.
//@category Oracle

import java.io.File;
import java.io.PrintWriter;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import db.DBLongIterator;
import db.Table;
import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.FidDB;
import ghidra.feature.fid.db.FidFile;
import ghidra.feature.fid.db.FidFileManager;
import ghidra.feature.fid.db.FidFilter;
import ghidra.feature.fid.db.FunctionRecord;
import ghidra.feature.fid.db.LibraryRecord;
import ghidra.feature.fid.service.FidPopulateResult;
import ghidra.feature.fid.service.FidService;
import ghidra.feature.fid.service.Location;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.program.database.ProgramContentHandler;

public class OracleFid extends GhidraScript {
	private final Map<String, String> args = new HashMap<>();

	@Override
	public void run() throws Exception {
		for (String arg : getScriptArgs()) {
			int eq = arg.indexOf('=');
			if (eq > 0) {
				args.put(arg.substring(0, eq), arg.substring(eq + 1));
			}
		}
		File fidb = new File(args.get("fidb"));
		if ("populate".equals(args.get("mode"))) {
			populate(fidb);
		}
		else {
			dump(fidb);
		}
	}

	private static FidFile fidFile(File file) throws Exception {
		Constructor<FidFile> c =
			FidFile.class.getDeclaredConstructor(FidFileManager.class, File.class, boolean.class);
		c.setAccessible(true);
		return c.newInstance(FidFileManager.getInstance(), file, false);
	}

	private void findPrograms(List<DomainFile> programs, DomainFolder folder) {
		for (DomainFile file : folder.getFiles()) {
			if (file.getContentType().equals(ProgramContentHandler.PROGRAM_CONTENT_TYPE)) {
				programs.add(file);
			}
		}
		for (DomainFolder sub : folder.getFolders()) {
			findPrograms(programs, sub);
		}
	}

	private static String q(String s) {
		if (s == null) {
			return "null";
		}
		StringBuilder b = new StringBuilder("\"");
		for (char c : s.toCharArray()) {
			if (c == '"' || c == '\\') {
				b.append('\\').append(c);
			}
			else if (c < 0x20) {
				b.append(String.format("\\u%04x", (int) c));
			}
			else {
				b.append(c);
			}
		}
		return b.append('"').toString();
	}

	private static String hex(long v) {
		return String.format("0x%016x", v);
	}

	private void populate(File file) throws Exception {
		Method create = FidDB.class.getDeclaredMethod("createNewFidDatabase", File.class);
		create.setAccessible(true);
		create.invoke(null, file);
		List<DomainFile> programs = new ArrayList<>();
		findPrograms(programs, state.getProject().getProjectData().getFolder(args.get("folder")));
		List<String> common = null;
		if (args.containsKey("common")) {
			common = new ArrayList<>();
			for (String line : Files.readAllLines(new File(args.get("common")).toPath())) {
				if (!line.isEmpty()) {
					common.add(line);
				}
			}
		}
		FidFilter filter = new FidFilter(args.get("language"), args.getOrDefault("specs", ""),
			args.getOrDefault("sources", ""));
		FidPopulateResult result;
		try (FidDB db = fidFile(file).getFidDB(true)) {
			result = new FidService().createNewLibraryFromPrograms(db, args.get("family"),
				args.get("version"), args.get("variant"), programs, null, filter, null, common,
				monitor);
			db.saveDatabase("Saving", monitor);
		}
		try (PrintWriter w = new PrintWriter(args.get("out"), StandardCharsets.UTF_8)) {
			if (result == null) {
				w.println("{\"library\": null, \"programs\": " + programs.size() + "}");
				return;
			}
			StringBuilder b = new StringBuilder("{\"library\": ");
			b.append(q(result.getLibraryRecord().toString()));
			b.append(", \"programs\": ").append(programs.size());
			b.append(", \"counts\": {");
			boolean first = true;
			for (FidPopulateResult.Disposition d : FidPopulateResult.Disposition.values()) {
				b.append(first ? "" : ", ").append(q(d.name())).append(": ")
						.append(result.getFailures().get(d));
				first = false;
			}
			b.append("}, \"failures\": [");
			first = true;
			for (Map.Entry<Location, FidPopulateResult.Disposition> e : result.getResults()
					.entrySet()) {
				Location l = e.getKey();
				b.append(first ? "" : ", ").append("{\"path\": ")
						.append(q(l.getDomainFile().getPathname())).append(", \"name\": ")
						.append(q(l.getFunctionName())).append(", \"entry\": ")
						.append(q(hex(l.getFunctionEntryPoint().getOffset())))
						.append(", \"disposition\": ").append(q(e.getValue().name())).append("}");
				first = false;
			}
			b.append("], \"unresolved\": [");
			first = true;
			for (Location l : result.getUnresolvedSymbols()) {
				b.append(first ? "" : ", ").append(q(l.getFunctionName()));
				first = false;
			}
			b.append("], \"most_called\": [");
			first = true;
			for (FidPopulateResult.Count c : result.getMaxChildReferences()) {
				b.append(first ? "" : ", ").append("{\"name\": ").append(q(c.name))
						.append(", \"count\": ").append(c.count).append(", \"very_common\": ")
						.append(c.isVeryCommon).append("}");
				first = false;
			}
			b.append("]}");
			w.println(b);
		}
	}

	private static Table table(FidDB db, boolean superior) throws Exception {
		Field relations = FidDB.class.getDeclaredField("relationsTable");
		relations.setAccessible(true);
		Object r = relations.get(db);
		Field t = r.getClass().getDeclaredField(superior ? "superiorTable" : "inferiorTable");
		t.setAccessible(true);
		return (Table) t.get(r);
	}

	private static String flags(FunctionRecord r) {
		List<String> out = new ArrayList<>();
		if (r.hasTerminator()) {
			out.add("terminator");
		}
		if (r.autoPass()) {
			out.add("auto-pass");
		}
		if (r.autoFail()) {
			out.add("auto-fail");
		}
		if (r.isForceSpecific()) {
			out.add("force-specific");
		}
		if (r.isForceRelation()) {
			out.add("force-relation");
		}
		return String.join(",", out);
	}

	private void dump(File file) throws Exception {
		try (FidDB db = fidFile(file).getFidDB(false);
				PrintWriter w = new PrintWriter(args.get("out"), StandardCharsets.UTF_8)) {
			Map<Long, String> libraries = new HashMap<>();
			for (LibraryRecord l : db.getAllLibraries()) {
				libraries.put(l.getLibraryID(), l.toString());
				String specs = l.getGhidraCompilerSpecID();
				String sources = l.getGhidraSourceLanguageID();
				w.println("{\"kind\": \"library\", \"library\": " + q(l.toString()) +
					", \"ghidra_version\": " + q(l.getGhidraVersion()) + ", \"language\": " +
					q(l.getGhidraLanguageID().getIdAsString()) + ", \"language_version\": " +
					l.getGhidraLanguageVersion() + ", \"language_minor_version\": " +
					l.getGhidraLanguageMinorVersion() + ", \"specs\": " + q(specs) +
					", \"sources\": " + q(sources) + "}");
			}
			List<FunctionRecord> all = db.findFunctionsByNameSubstring("");
			Set<Long> full = new HashSet<>();
			Map<Long, FunctionRecord> byProduct = new HashMap<>();
			for (FunctionRecord f : all) {
				w.println("{\"kind\": \"function\", \"library\": " +
					q(libraries.get(f.getLibraryID())) + ", \"name\": " + q(f.getName()) +
					", \"path\": " + q(f.getDomainPath()) + ", \"entry\": " +
					q(hex(f.getEntryPoint())) + ", \"code_units\": " + f.getCodeUnitSize() +
					", \"full_hash\": " + q(hex(f.getFullHash())) +
					", \"specific_additional\": " + f.getSpecificHashAdditionalSize() +
					", \"specific_hash\": " + q(hex(f.getSpecificHash())) + ", \"flags\": " +
					q(flags(f)) + "}");
				full.add(f.getFullHash());
				byProduct.put(f.getID() * 1099511628211L, f);
			}
			for (boolean superior : new boolean[] { true, false }) {
				DBLongIterator keys = table(db, superior).longKeyIterator();
				while (keys.hasNext()) {
					long key = keys.next();
					int found = 0;
					for (long h : full) {
						FunctionRecord f = byProduct.get(key ^ h);
						if (f == null) {
							continue;
						}
						w.println("{\"kind\": " + q(superior ? "superior" : "inferior") +
							", \"library\": " + q(libraries.get(f.getLibraryID())) +
							", \"name\": " + q(f.getName()) + ", \"path\": " +
							q(f.getDomainPath()) + ", \"entry\": " + q(hex(f.getEntryPoint())) +
							", \"full_hash\": " + q(hex(f.getFullHash())) +
							", \"other_full_hash\": " + q(hex(h)) + "}");
						found++;
					}
					if (found == 0) {
						w.println("{\"kind\": " + q(superior ? "superior" : "inferior") +
							", \"unresolved\": " + q(hex(key)) + "}");
					}
				}
			}
		}
	}
}
