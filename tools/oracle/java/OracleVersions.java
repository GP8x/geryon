// Versions of a program under a local project's version control, as Ghidra makes them, for the
// version reader's tests and Program Diff's version source.
//
// Run by analyzeHeadless with -process on a program of a copy of a corpus project (never the
// corpus itself). The program is copied beside itself as `name=` (version control won't take a
// file that's open, as the script's own is), the copy added to version control (version 1), and
// then a change checked in at a time: each renames the copy's first function that isn't external
// or a thunk to versioned_<n> and sets a plate comment at its entry.
// Args: name=<copy's name> checkins=<n> (default 2). Prints "VERSION <n> <comment>" for each.
//@category Oracle

import ghidra.app.script.GhidraScript;
import ghidra.framework.data.CheckinHandler;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

public class OracleVersions extends GhidraScript {

	@Override
	protected void run() throws Exception {
		int checkins = 2;
		String name = currentProgram.getName() + "_versioned";
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("checkins=")) {
				checkins = Integer.parseInt(arg.substring("checkins=".length()));
			}
			else if (arg.startsWith("name=")) {
				name = arg.substring("name=".length());
			}
		}
		DomainFile original = currentProgram.getDomainFile();
		DomainFile file = original.copyTo(original.getParent(), TaskMonitor.DUMMY).setName(name);
		// Version 1: the copy as it is, kept checked out.
		file.addToVersionControl("the corpus program", true, TaskMonitor.DUMMY);
		println("VERSION " + file.getLatestVersion() + " added " + file.getPathname());
		for (int n = 2; n <= checkins + 1; n++) {
			Program p = (Program) file.getDomainObject(this, false, false, TaskMonitor.DUMMY);
			try {
				Function f = null;
				for (Function g : p.getFunctionManager().getFunctions(true)) {
					if (!g.isExternal() && !g.isThunk()) {
						f = g;
						break;
					}
				}
				int tx = p.startTransaction("version " + n);
				try {
					if (f != null) {
						f.setName("versioned_" + n, SourceType.USER_DEFINED);
						p.getListing().setComment(f.getEntryPoint(), CommentType.PLATE, "made for version " + n);
					}
				}
				finally {
					p.endTransaction(tx, true);
				}
				p.save("version " + n, TaskMonitor.DUMMY);
			}
			finally {
				p.release(this);
			}
			final String comment = "check-in " + n;
			file.checkin(new CheckinHandler() {
				@Override
				public boolean keepCheckedOut() {
					return true;
				}

				@Override
				public String getComment() {
					return comment;
				}

				@Override
				public boolean createKeepFile() {
					return false;
				}
			}, TaskMonitor.DUMMY);
			println("VERSION " + file.getLatestVersion() + " " + comment);
		}
	}
}
