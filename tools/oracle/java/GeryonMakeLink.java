// Geryon import oracle: a folder link made in the project as Ghidra makes one, for the
// import-at-save scenarios that save through a link (tools/oracle/import-scenarios.py). The
// folder it points to is made first; with "broken", it's deleted after, leaving the link broken.
//
// Run as a -preScript of a read-only -process pass over any program in the project.
// Script arguments: link=/path/of/link target=/folder [broken]
//@category Geryon

import ghidra.app.script.GhidraScript;
import ghidra.framework.data.FolderLinkContentHandler;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.ProjectData;

public class GeryonMakeLink extends GhidraScript {

	@Override
	public void run() throws Exception {
		String link = null;
		String target = null;
		boolean broken = false;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("link=")) {
				link = arg.substring(5);
			}
			else if (arg.startsWith("target=")) {
				target = arg.substring(7);
			}
			else if (arg.equals("broken")) {
				broken = true;
			}
		}
		if (link == null || target == null) {
			throw new IllegalArgumentException("link=/path target=/folder [broken]");
		}
		ProjectData data = state.getProject().getProjectData();
		DomainFolder folder = data.getRootFolder();
		for (String part : target.split("/")) {
			if (part.isEmpty()) {
				continue;
			}
			DomainFolder next = folder.getFolder(part);
			folder = next != null ? next : folder.createFolder(part);
		}
		int slash = link.lastIndexOf('/');
		DomainFolder parent = slash <= 0 ? data.getRootFolder() : data.getFolder(link.substring(0, slash));
		parent.createLinkFile(data, target, false, link.substring(slash + 1), FolderLinkContentHandler.INSTANCE);
		if (broken) {
			folder.delete();
		}
		println("GERYON-MAKE-LINK done");
	}
}
