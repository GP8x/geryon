// Encodes values through Ghidra's DataType.encodeRepresentation, for tools/oracle/value-check.py
// (Edit Value accepts what Patch Data accepts and gives the same bytes).
//
// Usage (headless): -postScript ValueEncode.java in=<cases.jsonl> out=<results.jsonl>
// Each case: {"id", "type" (a built-in's name), "settings" {name: number or string}, "hex" (the
// memory from the data's start), "big_endian", "length" (the data's; -1 for the type's),
// "texts" [...]}. Each result: {"id", "encodable", "type_length", "char_size", "repr",
// "results" [one per text, then one for repr: {"hex"} or {"error"}]}.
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
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.script.GhidraScript;
import ghidra.docking.settings.SettingsImpl;
import ghidra.program.model.data.BuiltInDataTypeManager;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.util.NumericUtilities;

public class ValueEncode extends GhidraScript {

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
		DataTypeManager builtins = BuiltInDataTypeManager.getDataTypeManager();
		DataTypeManager dtm = currentProgram.getDataTypeManager();
		try (BufferedReader r = new BufferedReader(new FileReader(in));
				Writer w = new FileWriter(out)) {
			String line;
			while ((line = r.readLine()) != null) {
				if (line.isBlank()) {
					continue;
				}
				JsonObject c = gson.fromJson(line, JsonObject.class);
				Map<String, Object> res = new LinkedHashMap<>();
				res.put("id", c.get("id").getAsInt());
				DataType dt = builtins.getDataType(CategoryPath.ROOT, c.get("type").getAsString());
				if (dt == null) {
					res.put("missing", true);
					w.write(gson.toJson(res));
					w.write('\n');
					continue;
				}
				dt = dt.clone(dtm);
				byte[] bytes = NumericUtilities.convertStringToBytes(c.get("hex").getAsString());
				if (bytes == null) {
					bytes = new byte[0];
				}
				SettingsImpl settings = new SettingsImpl();
				settings.setDefaultSettings(dt.getDefaultSettings());
				for (Map.Entry<String, JsonElement> e : c.getAsJsonObject("settings").entrySet()) {
					if (e.getValue().getAsJsonPrimitive().isNumber()) {
						settings.setLong(e.getKey(), e.getValue().getAsLong());
					}
					else {
						settings.setString(e.getKey(), e.getValue().getAsString());
					}
				}
				ByteMemBufferImpl buf = new ByteMemBufferImpl(currentProgram.getMinAddress(), bytes,
					c.get("big_endian").getAsBoolean());
				int length = c.get("length").getAsInt();
				if (length < 0) {
					length = dt.getLength();
				}
				res.put("encodable", dt.isEncodable());
				res.put("type_length", dt.getLength());
				res.put("length", length);
				res.put("char_size", dtm.getDataOrganization().getCharSize());
				String repr;
				try {
					repr = dt.getRepresentation(buf, settings, length);
				}
				catch (Throwable t) {
					repr = null;
				}
				res.put("repr", repr);
				List<String> texts = new ArrayList<>();
				for (JsonElement t : c.getAsJsonArray("texts")) {
					texts.add(t.getAsString());
				}
				if (repr != null) {
					texts.add(repr);
				}
				List<Map<String, String>> results = new ArrayList<>();
				for (String text : texts) {
					Map<String, String> one = new LinkedHashMap<>();
					try {
						byte[] enc = dt.encodeRepresentation(text, buf, settings, length);
						one.put("hex", NumericUtilities.convertBytesToString(enc));
					}
					catch (Throwable t) {
						one.put("error", t.getClass().getSimpleName() + ": " + t.getMessage());
					}
					results.add(one);
				}
				res.put("results", results);
				w.write(gson.toJson(res));
				w.write('\n');
			}
		}
	}
}
