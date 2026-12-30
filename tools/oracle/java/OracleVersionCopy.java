// A versioned program's older versions as Ghidra reads them, saved as private programs beside it,
// for the version reader's check: DomainFile.getReadOnlyDomainObject(version) of
// each version asked for, then DomainFolder.createFile as <name>_v<version>.
//
// Run by analyzeHeadless with -process on any program of the project (it's left alone).
// Args: file=<the versioned file's path> versions=<n>,<n>…  Prints "COPIED <version> <path>".
//@category Oracle

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainObject;
import ghidra.util.task.TaskMonitor;

public class OracleVersionCopy extends GhidraScript {

	@Override
	protected void run() throws Exception {
		String path = null;
		String versions = "1";
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("file=")) {
				path = arg.substring("file=".length());
			}
			else if (arg.startsWith("versions=")) {
				versions = arg.substring("versions=".length());
			}
		}
		DomainFile file = state.getProject().getProjectData().getFile(path);
		if (file == null) {
			throw new IllegalArgumentException("no " + path);
		}
		for (String v : versions.split(",")) {
			int version = Integer.parseInt(v.trim());
			DomainObject old = file.getReadOnlyDomainObject(this, version, TaskMonitor.DUMMY);
			try {
				DomainFile copy = file.getParent().createFile(file.getName() + "_v" + version, old, TaskMonitor.DUMMY);
				println("COPIED " + version + " " + copy.getPathname());
			}
			finally {
				old.release(this);
			}
		}
	}
}
