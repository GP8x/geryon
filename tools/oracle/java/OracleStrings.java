// Dumps what Ghidra's String Search finds, for tools/oracle/strings-check.py: StringSearcher (all
// char sizes, as the Search > For Strings dialog has it) and PascalStringSearcher under a few
// option sets, each found string with CombinedStringSearcher's length filter and its Is Word under
// StringModel.sng. Then Encoded Strings in a few charsets over the loaded blocks' undefined
// addresses: UndefinedStringIterator, StringInfo and TrigramStringValidator as
// EncodedStringsTableModel uses them, EncodedStringsRow.matches restated (it's package-private)
// with the dialog's default options, and without and with Exclude invalid strings.
//
// Usage (headless): -postScript OracleStrings.java out=<dir> list=<file of sha256s>
// Output: <out>/<sha256>.jsonl, one {"case","a","length","type","word"} record per string, an
// Encoded case's with its "text", and one {"case","stats"} record per Encoded case.
// Programs not listed are skipped.
//@category Geryon

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.lang.Character.UnicodeScript;
import java.util.EnumSet;
import java.util.TreeMap;

import generic.jar.ResourceFile;
import ghidra.app.plugin.core.string.NGramUtils;
import ghidra.app.plugin.core.strings.StringInfo;
import ghidra.app.plugin.core.strings.TrigramStringValidator;
import ghidra.app.plugin.core.strings.UndefinedStringIterator;
import ghidra.app.services.StringValidatorQuery;
import ghidra.docking.settings.Settings;
import ghidra.docking.settings.SettingsImpl;
import ghidra.framework.Application;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.util.charset.CharsetInfoManager;
import ghidra.program.model.data.CharsetSettingsDefinition;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.StringUTF8DataType;
import ghidra.program.model.data.Unicode32DataType;
import ghidra.program.model.data.UnicodeDataType;
import ghidra.app.plugin.core.string.StringAndScores;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.util.string.AbstractStringSearcher;
import ghidra.program.util.string.FoundString;
import ghidra.program.util.string.PascalStringSearcher;
import ghidra.program.util.string.StringSearcher;

public class OracleStrings extends GhidraScript {

	// name, minimum length, alignment, null termination required, Pascal
	private static final Object[][] CASES = {
		{ "c5a1n", 5, 1, true, false },
		{ "c4a1", 4, 1, false, false },
		{ "c5a2n", 5, 2, true, false },
		{ "c6a4", 6, 4, false, false },
		{ "p5a1", 5, 1, false, true },
		{ "p4a2", 4, 2, false, true },
	};

	private static final String[] ENCODED = { "Shift_JIS", "UTF-16", "windows-1251", "GBK", "UTF-8" };

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();

	private void encoded(PrintWriter out, String name, String charsetName, TrigramStringValidator validator)
			throws Exception {
		// EncodedStringsDialog.updateOptions, with its defaults.
		AbstractStringDataType stringDT = switch (charsetName) {
			case "US-ASCII" -> StringDataType.dataType;
			case "UTF-8" -> StringUTF8DataType.dataType;
			case "UTF-16" -> UnicodeDataType.dataType;
			case "UTF-32" -> Unicode32DataType.dataType;
			default -> null;
		};
		Settings settings = SettingsImpl.NO_SETTINGS;
		if (stringDT == null) {
			stringDT = StringDataType.dataType;
			settings = new SettingsImpl();
			CharsetSettingsDefinition.CHARSET.setCharset(settings, charsetName);
		}
		int charSize = CharsetInfoManager.getInstance().getCharsetCharSize(charsetName);
		int min = 5;
		int align = currentProgram.getDataTypeManager().getDataOrganization().getSizeAlignment(charSize);
		AddressSetView addrs = currentProgram.getListing()
				.getUndefinedRanges(currentProgram.getMemory().getLoadedAndInitializedAddressSet(), false, monitor);
		int total = 0, length = 0, codec = 0, ctrl = 0, required = 0, other = 0, latin = 0, common = 0, invalid = 0;
		Map<String, Integer> scriptCounts = new TreeMap<>();
		UndefinedStringIterator it = new UndefinedStringIterator(currentProgram, addrs, charSize, align, true, false,
			stringDT, settings, monitor);
		for (StringDataInstance sdi : it) {
			StringInfo info = StringInfo.fromString(sdi.getStringValue());
			boolean valid = true;
			if (validator != null) {
				valid = validator.getStringValidityScore(new StringValidatorQuery(info.stringValue(), info))
						.isScoreAboveThreshold();
			}
			// EncodedStringsRow.matches: no required script; Latin, Common and any other allowed.
			total++;
			String str = info.stringValue();
			if (str.length() < min) {
				length++;
				continue;
			}
			if (info.hasCodecError()) {
				codec++;
				continue;
			}
			if (info.hasNonStdCtrlChars()) {
				ctrl++;
				continue;
			}
			for (UnicodeScript script : info.scripts()) {
				scriptCounts.merge(script.name(), 1, Integer::sum);
			}
			if (validator != null && !valid) {
				invalid++;
				continue;
			}
			Map<String, Object> rec = new LinkedHashMap<>();
			rec.put("case", name);
			rec.put("a", a(sdi.getAddress()));
			rec.put("length", sdi.getDataLength());
			rec.put("type", charsetName);
			rec.put("word", false);
			rec.put("text", str);
			out.println(gson.toJson(rec));
		}
		Map<String, Object> stats = new LinkedHashMap<>();
		stats.put("total", total);
		stats.put("length", length);
		stats.put("codec_errors", codec);
		stats.put("control", ctrl);
		stats.put("invalid", invalid);
		stats.put("scripts", scriptCounts);
		Map<String, Object> rec = new LinkedHashMap<>();
		rec.put("case", name);
		rec.put("stats", stats);
		out.println(gson.toJson(rec));
	}

	private static String a(Address addr) {
		return addr.getAddressSpace().getName() + ":" + Long.toUnsignedString(addr.getOffset(), 16);
	}

	@Override
	public void run() throws Exception {
		String outDir = null, list = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.startsWith("list=")) {
				list = arg.substring(5);
			}
		}
		if (outDir == null || list == null) {
			throw new IllegalArgumentException("out=<dir> and list=<file> are required");
		}
		String sha = currentProgram.getExecutableSHA256();
		Set<String> wanted = new HashSet<>(Files.readAllLines(Paths.get(list)));
		if (!wanted.contains(sha)) {
			return;
		}
		NGramUtils.startNewSession("StringModel.sng", false);
		try (PrintWriter out =
			new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, sha + ".jsonl.part")))) {
			for (Object[] c : CASES) {
				String name = (String) c[0];
				int min = (Integer) c[1];
				int align = (Integer) c[2];
				boolean nullTerminated = (Boolean) c[3];
				boolean pascal = (Boolean) c[4];
				AbstractStringSearcher searcher = pascal
						? new PascalStringSearcher(currentProgram, min, align, false)
						: new StringSearcher(currentProgram, min, align, true, nullTerminated);
				searcher.search(null, found -> write(out, name, min, found), true, monitor);
			}
			ResourceFile model = Application.getModuleDataFile("Base", "stringngrams/StringModel.sng");
			TrigramStringValidator validator = TrigramStringValidator.read(model);
			for (String charset : ENCODED) {
				encoded(out, "e-" + charset, charset, null);
			}
			encoded(out, "ev-Shift_JIS", "Shift_JIS", validator);
		}
		Files.move(Paths.get(outDir, sha + ".jsonl.part"), Paths.get(outDir, sha + ".jsonl"));
	}

	private void write(PrintWriter out, String name, int min, FoundString found) {
		String value = found.getString(currentProgram.getMemory());
		// CombinedStringSearcher.passesLengthFilter
		if (value == null || value.length() < min) {
			return;
		}
		// CombinedStringSearcher.setIsWordStatus
		boolean word = false;
		StringAndScores scored = new StringAndScores(value, NGramUtils.isLowerCaseModel());
		if (scored.getScoredStringLength() >= NGramUtils.getMinimumStringLength()) {
			NGramUtils.scoreString(scored);
			word = scored.isScoreAboveThreshold();
		}
		Map<String, Object> rec = new LinkedHashMap<>();
		rec.put("case", name);
		rec.put("a", a(found.getAddress()));
		rec.put("length", found.getLength());
		rec.put("type", found.getDataType().getName());
		rec.put("word", word);
		out.println(gson.toJson(rec));
	}
}
