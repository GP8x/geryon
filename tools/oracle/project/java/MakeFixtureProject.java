// Geryon project oracle: turns a freshly imported project into a fixture that exercises
// what corpus projects don't: names with Latin-1 letters and allowed symbols, nested
// and empty folders, renamed, moved, copied and deleted files, a read-only file, file and
// folder links (relative, absolute and external URL), a data type archive, and program
// user data. Run by tools/oracle/project/make-fixtures.py as a -postScript on the import.
//@category Geryon

import ghidra.app.script.GhidraScript;
import ghidra.framework.data.FolderLinkContentHandler;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.ProjectData;
import ghidra.program.database.DataTypeArchiveDB;
import ghidra.program.database.ProgramLinkContentHandler;
import ghidra.program.model.listing.ProgramUserData;
import ghidra.program.model.util.StringPropertyMap;

public class MakeFixtureProject extends GhidraScript {

	@Override
	public void run() throws Exception {
		ProjectData data = state.getProject().getProjectData();
		DomainFolder root = data.getRootFolder();
		DomainFile program = currentProgram.getDomainFile();

		// Per-user data for the imported program lands in the "user" file system.
		ProgramUserData userData = currentProgram.getProgramUserData();
		int tx = userData.startTransaction();
		try {
			StringPropertyMap map = userData.getStringProperty("Geryon", "fixture", true);
			map.add(currentProgram.getMinAddress(), "user data");
		}
		finally {
			userData.endTransaction(tx);
		}

		DomainFolder names = root.createFolder("Names");
		DomainFolder unicode = names.createFolder("Ünïcødé");
		names.createFolder("Latin-1 ßæøÿ ¿¡ñ");
		names.createFolder("!#$%&,;^{} =");
		names.createFolder("with space");
		DomainFolder symbols = names.createFolder("a+b=c (1) [x] ~@-_.");
		names.createFolder("UPPER_lower__x");
		root.createFolder("Empty");
		DomainFolder deep = root.createFolder("deep").createFolder("a").createFolder("b").createFolder("c");

		DomainFile copy1 = program.copyTo(unicode, monitor);
		copy1.setName("prögram copy");
		DomainFile copy2 = program.copyTo(symbols, monitor);
		copy2.setReadOnly(true);
		DomainFile copy3 = program.copyTo(deep, monitor);
		copy3 = copy3.moveTo(root.getFolder("deep"));
		DomainFile doomed = program.copyTo(deep, monitor);
		doomed.delete();

		DomainFolder links = root.createFolder("Links");
		program.copyToAsLink(links, true);
		copy2.copyToAsLink(links, false);
		deep.copyToAsLink(links, true);
		links.createLinkFile("ghidra://example.invalid/repo/folder/prog", "external program",
			ProgramLinkContentHandler.INSTANCE);
		links.createLinkFile("ghidra://example.invalid/repo/folder", "external folder",
			FolderLinkContentHandler.INSTANCE);

		DomainFolder archives = root.createFolder("Archives");
		DataTypeArchiveDB archive = new DataTypeArchiveDB(archives, "types", this);
		try {
			archive.save("fixture", monitor);
		}
		finally {
			archive.release(this);
		}
	}
}
