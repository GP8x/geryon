// Writes a program's per-user data (ProgramUserData) as Ghidra's GUI would: a file and a
// directory source path transform (UserDataPathTransformer) and the last location
// (ProgramStartingLocationPlugin), for Geryon's reader of udf_<fileID>.
// Args: file=<source path> target=<path> dir=<from/> to=<to/> at=<address>
// @category Geryon

import java.util.HashMap;
import java.util.Map;

import ghidra.app.script.GhidraScript;
import ghidra.framework.options.SaveState;
import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.database.sourcemap.UserDataPathTransformer;
import ghidra.program.model.listing.ProgramUserData;
import ghidra.program.model.sourcemap.SourcePathTransformer;
import ghidra.program.util.ProgramLocation;
import ghidra.util.xml.XmlUtilities;

public class MakeUserData extends GhidraScript {
	@Override
	protected void run() throws Exception {
		Map<String, String> args = new HashMap<>();
		for (String a : getScriptArgs()) {
			int eq = a.indexOf('=');
			args.put(a.substring(0, eq), a.substring(eq + 1));
		}
		SourcePathTransformer t = UserDataPathTransformer.getPathTransformer(currentProgram);
		if (args.containsKey("file")) {
			t.addFileTransform(new SourceFile(args.get("file")), args.get("target"));
		}
		if (args.containsKey("dir")) {
			t.addDirectoryTransform(args.get("dir"), args.get("to"));
		}
		if (args.containsKey("at")) {
			ProgramUserData data = currentProgram.getProgramUserData();
			ProgramLocation loc = new ProgramLocation(currentProgram, toAddr(args.get("at")));
			SaveState saveState = new SaveState("Last_Location");
			loc.saveState(saveState);
			int tx = data.startTransaction();
			try {
				data.setStringProperty("LAST_PROGRAM_LOCATION", XmlUtilities.toString(saveState.saveToXml()));
			}
			finally {
				data.endTransaction(tx);
			}
		}
		println("user data written");
	}
}
