// Dumps a program's listing as Ghidra's CodeBrowser lays it out with its default field
// formats, for Geryon's listing parity.
//
// Usage (headless): -postScript OracleListing.java out=<golden-dir> [extended=1 list=<file>]
// With extended=1 the formats have every field (Add All, as the field header's), all data is open,
// and gap addresses get their divider, for fields-check.py: it writes fields.jsonl.gz, which starts
// with what each format offers, and each layout ends with a "(before)" field, the nearest address
// before it with a layout. list= names the sha256s to dump; the others are skipped.
// option=Name=value (repeatable) sets a Listing Fields option over the default first, or with
// Name/Entry=value one entry of a custom option's saved state (fields-check.py's variants).
// Output: <out>/<sha256>/listing.jsonl.gz, one {"t":"layout", ...} record per address that
// has a layout, in address order: {"t":"layout","a":"<space>:<hex>","f":[[field, row, x, width,
// text], ...]}. `row` numbers the layout's rows from 0 (fields sharing a row share it); x and
// width are the default format's. The text is each field's whole content with its own line
// breaks: fields are made very wide while dumping, so nothing clips or wraps by pixel width
// (which would depend on Java's font metrics); a viewer wraps it as its own font needs.
//@category Geryon

import java.awt.Rectangle;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.zip.GZIPOutputStream;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import org.jdom2.Element;

import docking.widgets.fieldpanel.Layout;
import docking.widgets.fieldpanel.field.Field;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.viewer.field.FieldFactory;
import ghidra.app.util.viewer.field.ListingField;
import ghidra.app.util.viewer.field.SeparatorFieldFactory;
import ghidra.app.util.viewer.format.FieldFormatModel;
import ghidra.app.util.viewer.format.FormatManager;
import ghidra.app.util.viewer.listingpanel.ProgramBigListingModel;
import ghidra.app.util.viewer.util.AddressIndexMap;
import ghidra.framework.options.CustomOption;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.SaveState;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.address.Address;

public class OracleListing extends GhidraScript {

	/** "Name=value", by the option's type; "Name/Entry=value", an entry of a custom option. */
	private static void applyOption(ToolOptions fieldOptions, String text) throws Exception {
		int eq = text.indexOf('=');
		String name = text.substring(0, eq);
		String value = text.substring(eq + 1);
		int slash = name.indexOf('/');
		if (slash >= 0) {
			String option = name.substring(0, slash);
			String entry = name.substring(slash + 1);
			CustomOption current = fieldOptions.getCustomOption(option, null);
			if (current == null) {
				throw new IllegalArgumentException("no custom option " + option);
			}
			SaveState state = new SaveState();
			current.writeState(state);
			Element element = state.saveToXml();
			boolean found = false;
			for (Object child : element.getChildren()) {
				Element e = (Element) child;
				if (entry.equals(e.getAttributeValue("NAME"))) {
					e.setAttribute("VALUE", value);
					found = true;
				}
			}
			if (!found) {
				throw new IllegalArgumentException("no entry " + entry + " in " + option);
			}
			CustomOption changed = current.getClass().getDeclaredConstructor().newInstance();
			changed.readState(new SaveState(element));
			fieldOptions.setCustomOption(option, changed);
			return;
		}
		OptionType type = fieldOptions.getType(name);
		switch (type) {
			case BOOLEAN_TYPE:
				fieldOptions.setBoolean(name, Boolean.parseBoolean(value));
				break;
			case INT_TYPE:
				fieldOptions.setInt(name, Integer.parseInt(value));
				break;
			case STRING_TYPE:
				fieldOptions.setString(name, value);
				break;
			case ENUM_TYPE: {
				Enum<?> current = fieldOptions.getEnum(name, null);
				fieldOptions.setEnum(name, enumOf(current.getDeclaringClass(), value));
				break;
			}
			default:
				throw new IllegalArgumentException("can't set " + name + " of type " + type);
		}
	}

	@SuppressWarnings({ "unchecked", "rawtypes" })
	private static Enum enumOf(Class cls, String value) {
		// By its name, else by what it shows (Underline References' "Hidden").
		for (Object e : cls.getEnumConstants()) {
			if (((Enum) e).name().equals(value) || e.toString().equals(value)) {
				return (Enum) e;
			}
		}
		return Enum.valueOf(cls, value);
	}

	private final Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

	@Override
	public void run() throws Exception {
		String outDir = null;
		boolean extended = false;
		Set<String> wanted = null;
		String names = null;
		List<String> options = new ArrayList<>();
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("out=")) {
				outDir = arg.substring(4);
			}
			else if (arg.equals("extended=1")) {
				extended = true;
			}
			else if (arg.startsWith("list=")) {
				wanted = new HashSet<>(Files.readAllLines(Paths.get(arg.substring(5))));
			}
			else if (arg.startsWith("names=")) {
				names = arg.substring(6);
			}
			else if (arg.startsWith("option=")) {
				options.add(arg.substring(7));
			}
		}
		if (outDir == null) {
			throw new IllegalArgumentException("out=<dir> is required");
		}
		String sha = snapshotSha(names);
		if (wanted != null && !wanted.contains(sha)) {
			return;
		}
		File dir = new File(outDir, sha);
		if (!dir.isDirectory() && !dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		String fileName = extended ? "fields.jsonl.gz" : "listing.jsonl.gz";
		File file = new File(dir, fileName);
		File tmp = new File(dir, fileName + ".tmp");
		// The CodeBrowser's default formats and options, without a tool.
		ToolOptions fieldOptions = new ToolOptions("Listing Fields");
		FormatManager formats = new FormatManager(new ToolOptions("Listing Display"), fieldOptions);
		// A variant's options, over the defaults the factories registered.
		for (String option : options) {
			applyOption(fieldOptions, option);
		}
		// The rows' own factories: a model's getFactorys() are the prototypes it offers for
		// adding fields, not the ones it lays out with.
		Map<FieldFactory, int[]> placement = new HashMap<>();
		List<Object> palettes = new ArrayList<>();
		for (int m = 0; m < formats.getNumModels(); m++) {
			FieldFormatModel format = formats.getModel(m);
			if (extended) {
				List<String> offered = new ArrayList<>();
				for (FieldFactory f : format.getAllFactories()) {
					offered.add(f.getFieldName());
				}
				Map<String, Object> rec = new LinkedHashMap<>();
				rec.put("t", "palette");
				rec.put("m", format.getName());
				rec.put("n", offered);
				palettes.add(rec);
				format.addAllFactories();
			}
			for (int row = 0; row < format.getNumRows(); row++) {
				for (FieldFactory f : format.getFactorys(row)) {
					placement.put(f, new int[] { f.getStartX(), f.getWidth() });
					if (!(f instanceof SeparatorFieldFactory)) { // its text follows its width
						f.setWidth(1 << 20);
					}
				}
			}
		}
		ProgramBigListingModel model = new ProgramBigListingModel(currentProgram, formats);
		AddressIndexMap gaps = extended ? new AddressIndexMap(model.getAddressSet()) : null;
		if (extended) {
			model.openAllData(currentProgram.getMemory(), monitor);
		}
		try (Writer w = new OutputStreamWriter(new GZIPOutputStream(new FileOutputStream(tmp)),
			StandardCharsets.UTF_8)) {
			for (Object palette : palettes) {
				w.write(gson.toJson(palette));
				w.write('\n');
			}
			for (Address a = currentProgram.getMinAddress(); a != null && !monitor.isCancelled(); a =
				model.getAddressAfter(a)) {
				Layout layout = model.getLayout(a, gaps != null && gaps.isGapAddress(a));
				if (layout == null) {
					continue;
				}
				// Rows: the distinct tops of the layout's fields.
				TreeSet<Integer> tops = new TreeSet<>();
				for (int i = 0; i < layout.getNumFields(); i++) {
					tops.add(layout.getFieldBounds(i).y);
				}
				List<Integer> rowTops = new ArrayList<>(tops);
				List<Object> fields = new ArrayList<>();
				for (int i = 0; i < layout.getNumFields(); i++) {
					Field f = layout.getField(i);
					Rectangle r = layout.getFieldBounds(i);
					FieldFactory factory = f instanceof ListingField lf ? lf.getFieldFactory() : null;
					String name = factory != null ? factory.getFieldName() : f.getClass().getSimpleName();
					int[] xw = factory != null ? placement.get(factory) : null;
					fields.add(List.of(name, rowTops.indexOf(r.y), xw != null ? xw[0] : f.getStartX(),
						xw != null ? xw[1] : f.getWidth(), f.getTextWithLineSeparators()));
				}
				if (extended) {
					// As far back as something shows: not all array elements have a line.
					Address before = model.getAddressBefore(a);
					while (before != null && model.getLayout(before, false) == null) {
						before = model.getAddressBefore(before);
					}
					fields.add(List.of("(before)", 0, 0, 0, before == null ? "" : text(before)));
				}
				Map<String, Object> rec = new LinkedHashMap<>();
				rec.put("t", "layout");
				rec.put("a", text(a));
				rec.put("f", fields);
				w.write(gson.toJson(rec));
				w.write('\n');
			}
		}
		if (!tmp.renameTo(file)) {
			throw new IllegalStateException("cannot write " + file);
		}
	}

	private static String text(Address a) {
		return a.getAddressSpace().getName() + ":" + Long.toUnsignedString(a.getOffset(), 16);
	}

	/**
	 * The snapshot's directory name: the sha256 the corpus knows the program's file by, from
	 * names=FILE ("name\tsha256" lines) for an import whose Executable SHA256 isn't its file's
	 * (an XML import takes the exported program's), else the program's own.
	 */
	private String snapshotSha(String names) throws java.io.IOException {
		if (names != null) {
			for (String line : java.nio.file.Files.readAllLines(java.nio.file.Paths.get(names))) {
				int tab = line.indexOf('\t');
				if (tab > 0 && line.substring(0, tab).equals(currentProgram.getName())) {
					return line.substring(tab + 1);
				}
			}
		}
		return currentProgram.getExecutableSHA256();
	}
}
