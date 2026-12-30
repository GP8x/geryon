// Program Diff's Apply as Ghidra makes it, for merge-check.py: the differences
// between this program and `other=` (a path in this project, opened read-only), every kind found
// first as the Diff window has them before an Apply, then ProgramMergeManager.merge of those
// within the op's ranges (all the memory both have without), the merge filter its settings.
//
// Args: op=<file of one JSON line> other=<project path>
//   {op: diff_apply, from, within: [{address, end}], program_context: ignore|replace, …,
//    labels: ignore|replace|merge|merge_primary, …}
// Prints "MERGED <true|false>" and each line of the messages as "MSG <text>".
//@category Oracle

import java.nio.file.Files;
import java.nio.file.Path;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramDiffFilter;
import ghidra.program.util.ProgramMergeFilter;
import ghidra.program.util.ProgramMergeManager;
import ghidra.util.task.TaskMonitor;

public class OracleMerge extends GhidraScript {

	private static Address address(Program program, String text) {
		// Offsets are as the dumps write them, in bytes.
		int colon = text.lastIndexOf(':');
		AddressSpace space = colon < 0 ? program.getAddressFactory().getDefaultAddressSpace()
				: program.getAddressFactory().getAddressSpace(text.substring(0, colon));
		if (space == null) {
			return null;
		}
		return space.getAddress(Long.parseUnsignedLong(text.substring(colon + 1), 16));
	}

	private static int choice(JsonObject op, String name, int fallback) {
		JsonElement e = op.get(name);
		if (e == null) {
			return fallback;
		}
		switch (e.getAsString()) {
			case "ignore":
				return ProgramMergeFilter.IGNORE;
			case "replace":
				return ProgramMergeFilter.REPLACE;
			case "merge":
			case "merge_primary":
				return ProgramMergeFilter.MERGE;
			default:
				throw new IllegalArgumentException("no setting " + e.getAsString());
		}
	}

	@Override
	protected void run() throws Exception {
		String opFile = null;
		String other = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("op=")) {
				opFile = arg.substring("op=".length());
			}
			else if (arg.startsWith("other=")) {
				other = arg.substring("other=".length());
			}
		}
		JsonObject op = JsonParser.parseString(Files.readString(Path.of(opFile)).trim()).getAsJsonObject();
		DomainFile file = state.getProject().getProjectData().getFile(other);
		if (file == null) {
			throw new IllegalArgumentException("no " + other + " in the project");
		}
		Program p2 = (Program) file.getDomainObject(this, false, false, monitor);
		try {
			ProgramMergeManager merger = new ProgramMergeManager(currentProgram, p2);
			// Every kind first, as the Diff window's differences are before an Apply.
			merger.setDiffFilter(new ProgramDiffFilter(ProgramDiffFilter.ALL_DIFFS));
			merger.getFilteredDifferences(TaskMonitor.DUMMY);

			// DiffApplySettingsOptionManager.getDefaultApplyFilter's defaults.
			ProgramMergeFilter filter = new ProgramMergeFilter();
			filter.setFilter(ProgramMergeFilter.PROGRAM_CONTEXT, choice(op, "program_context", ProgramMergeFilter.REPLACE));
			filter.setFilter(ProgramMergeFilter.BYTES, choice(op, "bytes", ProgramMergeFilter.REPLACE));
			filter.setFilter(ProgramMergeFilter.CODE_UNITS, choice(op, "code_units", ProgramMergeFilter.REPLACE));
			filter.setFilter(ProgramMergeFilter.REFERENCES, choice(op, "references", ProgramMergeFilter.REPLACE));
			filter.setFilter(ProgramMergeFilter.PLATE_COMMENTS, choice(op, "plate_comments", ProgramMergeFilter.MERGE));
			filter.setFilter(ProgramMergeFilter.PRE_COMMENTS, choice(op, "pre_comments", ProgramMergeFilter.MERGE));
			filter.setFilter(ProgramMergeFilter.EOL_COMMENTS, choice(op, "eol_comments", ProgramMergeFilter.MERGE));
			filter.setFilter(ProgramMergeFilter.REPEATABLE_COMMENTS, choice(op, "repeatable_comments", ProgramMergeFilter.MERGE));
			filter.setFilter(ProgramMergeFilter.POST_COMMENTS, choice(op, "post_comments", ProgramMergeFilter.MERGE));
			String labels = op.has("labels") ? op.get("labels").getAsString() : "merge_primary";
			filter.setFilter(ProgramMergeFilter.SYMBOLS, choice(op, "labels", ProgramMergeFilter.MERGE));
			filter.setFilter(ProgramMergeFilter.PRIMARY_SYMBOL,
				labels.equals("merge_primary") ? ProgramMergeFilter.REPLACE : ProgramMergeFilter.IGNORE);
			filter.setFilter(ProgramMergeFilter.BOOKMARKS, choice(op, "bookmarks", ProgramMergeFilter.REPLACE));
			filter.setFilter(ProgramMergeFilter.PROPERTIES, choice(op, "properties", ProgramMergeFilter.REPLACE));
			filter.setFilter(ProgramMergeFilter.FUNCTIONS, choice(op, "functions", ProgramMergeFilter.REPLACE));
			filter.setFilter(ProgramMergeFilter.FUNCTION_TAGS, choice(op, "function_tags", ProgramMergeFilter.MERGE));
			filter.setFilter(ProgramMergeFilter.SOURCE_MAP, choice(op, "source_map", ProgramMergeFilter.IGNORE));

			// ProgramDiffPlugin's apply set: what's asked for, of the memory both have.
			AddressSet set = new AddressSet();
			if (op.has("within")) {
				for (JsonElement e : op.getAsJsonArray("within")) {
					JsonObject r = e.getAsJsonObject();
					set.add(address(currentProgram, r.get("address").getAsString()),
						address(currentProgram, r.get("end").getAsString()));
				}
				set = set.intersect(merger.getAddressesInCommon());
			}
			else {
				set.add(merger.getAddressesInCommon());
			}

			int tx = currentProgram.startTransaction("Apply Differences");
			boolean merged = false;
			try {
				merged = merger.merge(set, filter, TaskMonitor.DUMMY);
			}
			finally {
				currentProgram.endTransaction(tx, true);
			}
			println("MERGED " + merged);
			String messages = merger.getErrorMessage() + merger.getInfoMessage();
			for (String line : messages.split("\n")) {
				if (!line.isEmpty()) {
					println("MSG " + line);
				}
			}
		}
		finally {
			p2.release(this);
		}
	}
}
