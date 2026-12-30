// Lowers the program's stored language minor version by one, for tools/oracle/edit-check.py
// --upgrade: the program then reads as one an older Ghidra 12 saved, which Ghidra upgrades
// as it opens it for writing and Geryon natively (geryon-cli project set-language). ProgramDB
// writes "Language Version" only as it's made or its language set, so the record stays as put.
//@category Geryon
import db.DBHandle;
import db.DBRecord;
import db.StringField;
import db.Table;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;

public class OracleLowerVersion extends GhidraScript {

	@Override
	public void run() throws Exception {
		DBHandle handle = ((ProgramDB) currentProgram).getDBHandle();
		Table table = handle.getTable("Program");
		DBRecord record = table.getRecord(new StringField("Language Version"));
		String version = record.getString(0);
		String[] parts = version.split("\\.");
		int minor = Integer.parseInt(parts[1]);
		if (minor == 0) {
			println("upgrade-check: " + version + " has no older minor version");
			return;
		}
		String older = parts[0] + "." + (minor - 1);
		int tx = currentProgram.startTransaction("Lower the language version");
		try {
			record.setString(0, older);
			table.putRecord(record);
		}
		finally {
			currentProgram.endTransaction(tx, true);
		}
		println("upgrade-check: Language Version " + version + " -> " + older);
	}
}
