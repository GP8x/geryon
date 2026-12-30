// Geryon import oracle: Load Libraries on the program being processed, as File > Load
// Libraries' OK does it (LoadLibrariesOptionsDialog.okCallback): the program's first file bytes and
// the spec it was imported with (ImporterUtilities), the dialog's library options with Only Load
// Libraries and Load Libraries From Disk on, the loader's load, and the libraries saved. The open
// program is linked in memory; the headless run saves it.
//
// Run by tools/oracle/import-check.py --layout --load-libraries as a -preScript of a -process pass.
// Script argument: depth=N, the Recursive Library Load Depth (Ghidra's dialog leaves it at 1).
//@category Geryon

import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadResults;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.framework.model.DomainObject;
import ghidra.plugin.importer.ImporterUtilities;
import ghidra.program.database.mem.FileBytes;

public class GeryonLoadLibraries extends GhidraScript {

	@Override
	public void run() throws Exception {
		Integer depth = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("depth=")) {
				depth = Integer.parseInt(arg.substring(6));
			}
		}
		List<FileBytes> all = currentProgram.getMemory().getAllFileBytes();
		if (all.isEmpty()) {
			throw new IllegalStateException("Program does not have file bytes associated with it.");
		}
		ByteProvider provider = new FileBytesProvider(all.get(0));
		LoadSpec loadSpec = ImporterUtilities.getLoadSpec(currentProgram, monitor);
		if (loadSpec == null) {
			throw new IllegalStateException("Program does not support library loading.");
		}
		// LoadLibrariesOptionsDialog.getLoadLibraryOptions.
		List<Option> options = new ArrayList<>();
		for (Option option : loadSpec.getLoader()
				.getDefaultOptions(provider, loadSpec, null, false, false)) {
			switch (option.getName()) {
				case "Only Load Libraries":
				case "Load Libraries From Disk":
					option.setValue(true);
				case "Link Existing Project Libraries":
				case "Project Library Search Folder":
				case "Library Search Paths":
				case "Library Destination Folder":
				case "Mirror Library Disk Layout":
					options.add(option);
					break;
				case "Recursive Library Load Depth":
					if (depth != null) {
						option.setValue(depth);
						options.add(option);
					}
					break;
				default:
					break;
			}
		}
		MessageLog log = new MessageLog();
		Object consumer = new Object();
		ImporterSettings settings = new ImporterSettings(provider,
			currentProgram.getDomainFile().getName(), state.getProject(),
			currentProgram.getDomainFile().getParent().getPathname(), false, loadSpec, options,
			consumer, log, monitor);
		try (LoadResults<? extends DomainObject> results = loadSpec.getLoader().load(settings)) {
			results.save(monitor);
		}
		println("GERYON-LOAD-LIBRARIES done\n" + log.toString());
	}
}
