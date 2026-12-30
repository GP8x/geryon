// Geryon DB oracle: dumps Ghidra databases with Ghidra's own db package, in the JSON
// lines format geryon-cli `db dump` writes (tools/oracle/db/README.md).
//
// It sits in package `db` to reach the package-private master table, table records and
// schemas: the dump must reflect what Ghidra's reader decodes, not a public view of it.
//
// Usage: java -cp <classes>:<Ghidra jars> db.GeryonDbDump --install <ghidra> --list <file>
//        [--threads N]
// Each list line is "<input>\t<output>"; an input is a buffer file, a project item
// directory (~NNNNNNNN.db) or a packed database (.gdt, .gzf). One status line per input
// goes to stdout: "ok\t<input>" or "fail\t<input>\t<message>".

package db;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import db.buffers.DataBuffer;
import db.buffers.LocalBufferFile;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.store.local.ItemDeserializer;

public class GeryonDbDump {

	private static final int INLINE_BINARY = 64;
	// Master-table columns (TableRecord).
	private static final int STORED_KEY_TYPE = 3;
	private static final int STORED_FIELD_TYPES = 4;
	private static final int STORED_FIELD_NAMES = 5;

	public static void main(String[] args) throws Exception {
		String install = null;
		String list = null;
		int threads = 2;
		for (int i = 0; i + 1 < args.length; i += 2) {
			switch (args[i]) {
				case "--install" -> install = args[i + 1];
				case "--list" -> list = args[i + 1];
				case "--threads" -> threads = Integer.parseInt(args[i + 1]);
				default -> throw new IllegalArgumentException("unknown option " + args[i]);
			}
		}
		if (install == null || list == null) {
			throw new IllegalArgumentException("usage: --install <ghidra> --list <file> [--threads N]");
		}
		Application.initializeApplication(new GhidraApplicationLayout(new File(install)),
			new ApplicationConfiguration());

		List<String[]> jobs = new ArrayList<>();
		for (String line : Files.readAllLines(new File(list).toPath(), StandardCharsets.UTF_8)) {
			if (!line.isEmpty()) {
				jobs.add(line.split("\t", 2));
			}
		}
		ExecutorService pool = Executors.newFixedThreadPool(threads);
		List<Future<String>> results = new ArrayList<>();
		for (String[] job : jobs) {
			results.add(pool.submit(() -> dumpOne(new File(job[0]), new File(job[1]))));
		}
		for (Future<String> f : results) {
			System.out.println(f.get());
		}
		pool.shutdown();
		System.out.flush();
		System.exit(0);
	}

	private static String dumpOne(File in, File out) {
		File unpacked = null;
		try {
			File bufferFile = in;
			if (in.isDirectory()) {
				bufferFile = currentBufferFile(in);
			}
			else if (isPacked(in)) {
				unpacked = File.createTempFile("geryon-db-", ".gbf");
				ItemDeserializer d = new ItemDeserializer(in);
				try (OutputStream os = new FileOutputStream(unpacked)) {
					d.saveItem(os, null);
				}
				finally {
					d.dispose();
				}
				bufferFile = unpacked;
			}
			LocalBufferFile bf = new LocalBufferFile(bufferFile, true);
			DBHandle h = new DBHandle(bf);
			try (OutputStream os = new BufferedOutputStream(new FileOutputStream(out), 1 << 16)) {
				dump(h, bf, os);
			}
			finally {
				h.close();
			}
			return "ok\t" + in;
		}
		catch (Throwable t) {
			return "fail\t" + in + "\t" + String.valueOf(t).replace('\n', ' ');
		}
		finally {
			if (unpacked != null) {
				unpacked.delete();
			}
		}
	}

	/** The highest-numbered db.N.gbf, as Ghidra's versioned item opens the current one. */
	private static File currentBufferFile(File dir) throws IOException {
		File best = null;
		int bestVersion = -1;
		File[] files = dir.listFiles();
		if (files != null) {
			for (File f : files) {
				String n = f.getName();
				if (n.startsWith("db.") && n.endsWith(".gbf")) {
					try {
						int v = Integer.parseInt(n.substring(3, n.length() - 4));
						if (v > bestVersion) {
							bestVersion = v;
							best = f;
						}
					}
					catch (NumberFormatException e) {
						// not a version file
					}
				}
			}
		}
		if (best == null) {
			throw new IOException(dir + " holds no db.N.gbf buffer file");
		}
		return best;
	}

	private static boolean isPacked(File f) throws IOException {
		byte[] head = new byte[4];
		try (InputStream is = new FileInputStream(f)) {
			return is.read(head) == 4 && (head[0] & 0xff) == 0xac && (head[1] & 0xff) == 0xed &&
				head[2] == 0 && head[3] == 5;
		}
	}

	private static void dump(DBHandle h, LocalBufferFile bf, OutputStream os) throws IOException {
		Line l = new Line(os);
		l.raw("{\"t\":\"db\",\"buffer_size\":").num(bf.getBufferSize());
		l.raw(",\"buffers\":").num(bf.getIndexCount()).raw(",\"free\":[");
		int[] free = bf.getFreeIndexes();
		Arrays.sort(free);
		for (int i = 0; i < free.length; i++) {
			l.raw(i > 0 ? "," : "").num(free[i]);
		}
		l.raw("],\"file_params\":{");
		String[] names = bf.getParameterNames();
		Arrays.sort(names);
		for (int i = 0; i < names.length; i++) {
			l.raw(i > 0 ? "," : "").str(names[i]).raw(":").num(bf.getParameter(names[i]));
		}
		l.raw("},\"db_params\":[");
		DBParms parms = h.getDBParms();
		for (int i = 0;; i++) {
			int v;
			try {
				v = parms.get(i);
			}
			catch (IndexOutOfBoundsException e) {
				break;
			}
			l.raw(i > 0 ? "," : "").num(v);
		}
		l.raw("],\"database_id\":").num(h.getDatabaseId()).raw("}").end();

		for (TableRecord tr : h.getMasterTable().getTableRecords()) {
			Schema s = tr.getSchema();
			l.raw("{\"t\":\"table\",\"num\":").num(tr.getTableNum()).raw(",\"name\":").str(tr.getName());
			l.raw(",\"index_column\":").num(tr.getIndexedColumn()).raw(",\"root\":").num(tr.getRootBufferId());
			l.raw(",\"max_key\":").num(tr.getMaxKey()).raw(",\"records\":").num(tr.getRecordCount());
			// The schema as stored in the master table, before any decoding.
			DBRecord stored = tr.getRecord();
			l.raw(",\"stored\":{\"key_type\":").num(stored.getByteValue(STORED_KEY_TYPE) & 0xff);
			l.raw(",\"field_types\":").str(hex(stored.getBinaryData(STORED_FIELD_TYPES)));
			l.raw(",\"field_names\":").str(stored.getString(STORED_FIELD_NAMES)).raw("}");
			l.raw(",\"schema\":{\"version\":").num(s.getVersion()).raw(",\"key\":");
			fieldType(l, s.getKeyName(), s.getKeyFieldType());
			l.raw("},\"columns\":[");
			Field[] fields = s.getFields();
			String[] fieldNames = s.getFieldNames();
			for (int c = 0; c < fields.length; c++) {
				l.raw(c > 0 ? "," : "");
				fieldType(l, fieldNames[c], fields[c]);
				l.raw(",\"sparse\":").raw(s.isSparseColumn(c) ? "true" : "false").raw("}");
			}
			l.raw("]}}").end();

			long scanned = 0;
			try {
				Table table = new Table(h, tr);
				RecordIterator it = table.iterator();
				while (it.hasNext()) {
					DBRecord r = it.next();
					l.raw("{\"t\":\"rec\",\"table\":").num(tr.getTableNum()).raw(",\"key\":");
					value(l, r.getKeyField());
					l.raw(",\"v\":[");
					for (int c = 0; c < r.getColumnCount(); c++) {
						l.raw(c > 0 ? "," : "");
						value(l, r.getFieldValue(c));
					}
					l.raw("]}").end();
					++scanned;
				}
				if (scanned != tr.getRecordCount()) {
					l.raw("{\"t\":\"error\",\"table\":").num(tr.getTableNum()).raw(",\"message\":");
					l.str("scanned " + scanned + " records, the master table says " + tr.getRecordCount());
					l.raw("}").end();
				}
			}
			catch (Exception e) {
				l.discard();
				l.raw("{\"t\":\"error\",\"table\":").num(tr.getTableNum()).raw(",\"message\":");
				l.str(String.valueOf(e)).raw("}").end();
			}
		}

		// Every chained buffer, decoded by Ghidra's ChainedBuffer (DBBuffer).
		for (int id : chainedBufferHeads(bf)) {
			try {
				DBBuffer b = h.getBuffer(id);
				MessageDigest md = MessageDigest.getInstance("SHA-256");
				byte[] chunk = new byte[1 << 20];
				int length = b.length();
				for (int off = 0; off < length; off += chunk.length) {
					int n = Math.min(chunk.length, length - off);
					b.get(off, chunk, 0, n);
					md.update(chunk, 0, n);
				}
				l.raw("{\"t\":\"chained\",\"id\":").num(id).raw(",\"length\":").num(length);
				l.raw(",\"sha256\":").str(hex(md.digest())).raw("}").end();
			}
			catch (Exception e) {
				l.discard();
				l.raw("{\"t\":\"error\",\"chained\":").num(id).raw(",\"message\":");
				l.str(String.valueOf(e)).raw("}").end();
			}
		}
	}

	private static final byte INDEX_NODE = 8;
	private static final byte DATA_NODE = 9;

	/**
	 * First buffers of all chained buffers, from the raw buffers: in-use type 8 buffers
	 * whose length field isn't -1 (later index buffers hold -1 there), and type 9 buffers
	 * no head's live index slots name. Same rule as geryon's chained_buffer_heads().
	 */
	private static List<Integer> chainedBufferHeads(LocalBufferFile bf) throws IOException {
		int n = bf.getIndexCount();
		int bufferSize = bf.getBufferSize();
		DataBuffer[] buffers = new DataBuffer[n];
		List<Integer> candidates = new ArrayList<>();
		for (int id = 1; id < n; id++) {
			DataBuffer b = bf.get(new DataBuffer(), id);
			if (b.isEmpty()) {
				continue;
			}
			buffers[id] = b;
			byte type = b.getByte(0);
			if (type == DATA_NODE || (type == INDEX_NODE && b.getInt(1) != -1)) {
				candidates.add(id);
			}
		}
		int dataSpace = bufferSize - 1;
		int perIndexBuffer = (bufferSize - 9) / 4;
		boolean[] inside = new boolean[Math.max(n, 0)];
		for (int id : candidates) {
			DataBuffer index = buffers[id];
			if (index.getByte(0) != INDEX_NODE) {
				continue;
			}
			long size = index.getInt(1) & 0x7fffffffL;
			if (size == 0) {
				continue;
			}
			long remaining = Math.min(((size - 1) / dataSpace) + 1, n);
			for (int hops = 0; index != null && remaining > 0 && hops < n; hops++) {
				for (int slot = 0; slot < perIndexBuffer && remaining > 0; slot++, remaining--) {
					int dataId = index.getInt(9 + 4 * slot);
					if (dataId >= 0 && dataId < n) {
						inside[dataId] = true;
					}
				}
				if (remaining == 0) {
					break;
				}
				int next = index.getInt(5);
				if (next < 0 || next >= n) {
					break;
				}
				inside[next] = true;
				index = buffers[next];
			}
		}
		List<Integer> heads = new ArrayList<>();
		for (int id : candidates) {
			if (!inside[id]) {
				heads.add(id);
			}
		}
		return heads;
	}

	private static void fieldType(Line l, String name, Field f) {
		l.raw("{\"name\":").str(name).raw(",\"type\":").str(typeName(f));
	}

	/** Named from the Java field classes, independently of the stored type byte. */
	private static String typeName(Field f) {
		if (f instanceof IndexField idx) {
			return "index(" + typeName(idx.getIndexedField()) + "," + typeName(idx.getPrimaryKey()) +
				(f instanceof LegacyIndexField ? ",legacy)" : ")");
		}
		if (f instanceof ByteField) {
			return "byte";
		}
		if (f instanceof ShortField) {
			return "short";
		}
		if (f instanceof IntField) {
			return "int";
		}
		if (f instanceof LongField) {
			return "long";
		}
		if (f instanceof StringField) {
			return "string";
		}
		if (f instanceof FixedField10) { // which is a kind of BinaryField
			return "fixed10";
		}
		if (f instanceof BinaryField) {
			return "binary";
		}
		if (f instanceof BooleanField) {
			return "boolean";
		}
		return "?" + f.getClass().getSimpleName();
	}

	private static void value(Line l, Field f) throws IOException {
		if (f.isNull()) {
			l.raw("null");
			return;
		}
		if (f instanceof IndexField idx) {
			l.raw("[");
			value(l, idx.getIndexedField());
			l.raw(",");
			value(l, idx.getPrimaryKey());
			l.raw("]");
		}
		else if (f instanceof StringField) {
			byte[] b = f.getBinaryData();
			String s = strictUtf8(b);
			if (s != null) {
				l.str(s);
			}
			else {
				l.raw("{\"hex\":").str(hex(b)).raw("}");
			}
		}
		else if (f instanceof FixedField10) { // which is a kind of BinaryField
			l.str(hex(f.getBinaryData()));
		}
		else if (f instanceof BinaryField) {
			byte[] b = f.getBinaryData();
			if (b.length <= INLINE_BINARY) {
				l.str(hex(b));
			}
			else {
				l.raw("{\"len\":").num(b.length).raw(",\"sha256\":").str(sha256(b)).raw("}");
			}
		}
		else if (f instanceof BooleanField) {
			l.num(f.getBinaryData()[0] & 0xff);
		}
		else {
			l.num(f.getLongValue());
		}
	}

	private static String strictUtf8(byte[] b) {
		try {
			return StandardCharsets.UTF_8.newDecoder()
					.onMalformedInput(CodingErrorAction.REPORT)
					.onUnmappableCharacter(CodingErrorAction.REPORT)
					.decode(ByteBuffer.wrap(b))
					.toString();
		}
		catch (CharacterCodingException e) {
			return null;
		}
	}

	private static String hex(byte[] b) {
		StringBuilder sb = new StringBuilder(b.length * 2);
		for (byte x : b) {
			sb.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
		}
		return sb.toString();
	}

	private static String sha256(byte[] b) {
		try {
			return hex(MessageDigest.getInstance("SHA-256").digest(b));
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}

	/** One JSON line, escaped as geryon-cli escapes it so equal dumps are equal bytes. */
	private static final class Line {
		private final OutputStream os;
		private final StringBuilder sb = new StringBuilder();

		Line(OutputStream os) {
			this.os = os;
		}

		Line raw(String s) {
			sb.append(s);
			return this;
		}

		Line num(long v) {
			sb.append(v);
			return this;
		}

		Line str(String s) {
			sb.append('"');
			for (int i = 0; i < s.length(); i++) {
				char c = s.charAt(i);
				if (c == '"' || c == '\\') {
					sb.append('\\').append(c);
				}
				else if (c < 0x20) {
					sb.append("\\u00").append(Character.forDigit(c >> 4, 16))
							.append(Character.forDigit(c & 0xf, 16));
				}
				else {
					sb.append(c);
				}
			}
			sb.append('"');
			return this;
		}

		void discard() {
			sb.setLength(0);
		}

		void end() throws IOException {
			sb.append('\n');
			os.write(sb.toString().getBytes(StandardCharsets.UTF_8));
			sb.setLength(0);
		}
	}
}
