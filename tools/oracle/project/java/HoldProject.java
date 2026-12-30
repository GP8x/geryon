// Geryon project oracle: keeps headless Ghidra's project open (and so locked) until a
// release file appears, so check-lock.py can watch Geryon detect Ghidra's lock.
// Usage: -postScript HoldProject.java <release-file> [<max seconds>]
//@category Geryon

import java.io.File;

import ghidra.app.script.GhidraScript;

public class HoldProject extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		File release = new File(args[0]);
		long deadline = System.currentTimeMillis() + 1000L * (args.length > 1 ? Long.parseLong(args[1]) : 120);
		println("HOLDING");
		while (!release.exists() && System.currentTimeMillis() < deadline) {
			Thread.sleep(100);
		}
	}
}
