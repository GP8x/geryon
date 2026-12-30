// Renders byte strings through Ghidra's StringDataInstance, for tools/oracle/string-check.py
// (the cross-check of Geryon's string rendering in every charset).
//
// Usage (headless): -postScript StringRender.java in=<cases.jsonl> out=<results.jsonl>
// Each case: {"id", "charset", "layout" (FIXED_LEN, NULL_TERMINATED_UNBOUNDED, PASCAL_255,
// PASCAL_64k), "hex", "big_endian"}. Each result: {"id", "repr", "value" (code points, or
// null), "label"}.
//@category Geryon

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;

import ghidra.app.script.GhidraScript;
import ghidra.docking.settings.SettingsImpl;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.CharsetSettingsDefinition;
import ghidra.program.model.data.DataTypeDisplayOptions;
import ghidra.program.model.data.PascalString255DataType;
import ghidra.program.model.data.PascalStringDataType;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.TerminatedStringDataType;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.util.NumericUtilities;

public class StringRender extends GhidraScript {

	@Override
	public void run() throws Exception {
		String in = null;
		String out = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("in=")) {
				in = arg.substring(3);
			}
			else if (arg.startsWith("out=")) {
				out = arg.substring(4);
			}
		}
		Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
		try (BufferedReader r = new BufferedReader(new FileReader(in)); Writer w = new FileWriter(out)) {
			String line;
			while ((line = r.readLine()) != null) {
				if (line.isBlank()) {
					continue;
				}
				JsonObject c = gson.fromJson(line, JsonObject.class);
				byte[] bytes = NumericUtilities.convertStringToBytes(c.get("hex").getAsString());
				if (bytes == null) {
					bytes = new byte[0];
				}
				AbstractStringDataType dt = switch (c.get("layout").getAsString()) {
					case "NULL_TERMINATED_UNBOUNDED" -> TerminatedStringDataType.dataType;
					case "PASCAL_255" -> PascalString255DataType.dataType;
					case "PASCAL_64k" -> PascalStringDataType.dataType;
					default -> StringDataType.dataType;
				};
				SettingsImpl settings = new SettingsImpl();
				CharsetSettingsDefinition.CHARSET.setCharset(settings, c.get("charset").getAsString());
				ByteMemBufferImpl buf = new ByteMemBufferImpl(currentProgram.getMinAddress(), bytes,
					c.get("big_endian").getAsBoolean());
				StringDataInstance sdi = new StringDataInstance(dt, settings, buf, bytes.length);
				Map<String, Object> res = new LinkedHashMap<>();
				res.put("id", c.get("id").getAsInt());
				res.put("repr", sdi.getStringRepresentation());
				String value = sdi.getStringValue();
				List<Integer> cps = null;
				if (value != null) {
					cps = new ArrayList<>();
					for (int i = 0; i < value.length(); i++) {
						cps.add((int) value.charAt(i));  // UTF-16 units, so lone surrogates survive
					}
				}
				res.put("value", cps);
				res.put("label", value == null ? null
						: StringDataInstance.makeStringLabel("s_", value, DataTypeDisplayOptions.DEFAULT));
				w.write(gson.toJson(res));
				w.write('\n');
			}
		}
	}
}
