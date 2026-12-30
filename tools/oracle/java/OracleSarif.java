// SARIF results placed by Ghidra, for tools/oracle/sarif-check.py:
//   mode=export out=F.sarif      the program as Ghidra's SARIF exporter writes it
//   mode=place log=F.sarif out=R.jsonl
//     each result's locations as SarifUtils.locationToAddress places them (without overlay spaces
//     made: a location that would need one is "error"), a line per result.
//@category Oracle

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.contrastsecurity.sarif.Location;
import com.contrastsecurity.sarif.Result;
import com.contrastsecurity.sarif.Run;
import com.contrastsecurity.sarif.SarifSchema210;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import sarif.SarifUtils;
import sarif.export.SarifExporter;
import sarif.io.SarifGsonIO;

public class OracleSarif extends GhidraScript {
	@Override
	public void run() throws Exception {
		Map<String, String> args = new HashMap<>();
		for (String arg : getScriptArgs()) {
			int eq = arg.indexOf('=');
			if (eq > 0) {
				args.put(arg.substring(0, eq), arg.substring(eq + 1));
			}
		}
		if ("export".equals(args.get("mode"))) {
			new SarifExporter().export(new File(args.get("out")), currentProgram, null, monitor);
			return;
		}
		SarifSchema210 log = new SarifGsonIO().readSarif(new File(args.get("log")));
		try (PrintWriter w = new PrintWriter(args.get("out"), StandardCharsets.UTF_8)) {
			int r = 0;
			for (Run run : log.getRuns()) {
				SarifUtils.validateRun(run);
				SarifUtils.setPopulating(true);
				try {
					int i = 0;
					for (Result result : run.getResults()) {
						StringBuilder b = new StringBuilder("{\"run\": " + r + ", \"index\": " + i + ", \"addresses\": [");
						List<Location> locations = result.getLocations();
						if (locations != null) {
							boolean first = true;
							for (Location loc : locations) {
								String text;
								try {
									Address a = SarifUtils.locationToAddress(loc, currentProgram, false);
									text = a == null ? "null" : "\"" + a.toString() + "\"";
								}
								catch (NullPointerException e) {
									// A physical location with no address: Ghidra's slip.
									text = "\"npe\"";
								}
								catch (Exception e) {
									// An overlay space it would make.
									text = "\"error\"";
								}
								b.append(first ? "" : ", ").append(text);
								first = false;
							}
						}
						w.println(b.append("]}"));
						i++;
					}
				}
				finally {
					SarifUtils.setPopulating(false);
				}
				r++;
			}
		}
	}
}
