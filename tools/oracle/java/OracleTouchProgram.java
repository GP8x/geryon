// Changes a program a little, so that Ghidra saves a new version of it (tools/oracle/db/resave-check.py).
//@category Geryon

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;

public class OracleTouchProgram extends GhidraScript {
	@Override
	protected void run() throws Exception {
		currentProgram.getListing()
				.setComment(currentProgram.getMinAddress(), CommentType.REPEATABLE, "touched by the oracle");
	}
}
