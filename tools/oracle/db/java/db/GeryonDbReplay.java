// Geryon DB oracle: replays an operation log with Ghidra's own db package, so a database
// Geryon wrote can be compared with one Ghidra wrote from the same operations, and so Ghidra
// can go on editing a file Geryon wrote. The format is in tools/oracle/db/README.md.
//
// It sits in package `db` for ChainedBuffer and the buffer manager.
//
// Usage: java -cp <classes>:<Ghidra jars> db.GeryonDbReplay --install <ghidra> --check <file>...
//        java -cp ... db.GeryonDbReplay --install <ghidra> --replay <log> --out <file>
//             [--input <file>] [--block-size N]
//        java -cp ... db.GeryonDbReplay --install <ghidra> --item <dir> --replay <log> --out <file>
//             --take-snapshot     applies the log to an item, leaving a recovery snapshot behind
//        java -cp ... db.GeryonDbReplay --install <ghidra> --item <dir> --recover --out <file>
//             opens an item recovering its snapshot, as Ghidra does after a crash
// --check prints "consistent\t<file>" or "inconsistent\t<file>", from DBHandle.isConsistent.

package db;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import db.buffers.LocalBufferFile;
import db.buffers.LocalManagedBufferFile;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.store.db.PrivateDatabase;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;

public class GeryonDbReplay {

	private static final int UNDOS = 50;

	private DBHandle dbh;
	private long transaction = -1;
	private final Map<Integer, Integer> chained = new HashMap<>();
	private final HexFormat hex = HexFormat.of();

	private static Field typeOf(String code) throws IOException {
		return Field.getField((byte) Integer.parseInt(code));
	}

	private Field value(Field type, String token) throws IOException {
		boolean isNull = token.equals("n");
		long number = token.startsWith("i") ? Long.parseLong(token.substring(1)) : 0;
		byte[] bytes = token.startsWith("x") ? hex.parseHex(token.substring(1)) : null;
		if (type instanceof LongField) {
			return new LongField(number);
		}
		if (type instanceof IntField) {
			return new IntField((int) number);
		}
		if (type instanceof ShortField) {
			return new ShortField((short) number);
		}
		if (type instanceof ByteField) {
			return new ByteField((byte) number);
		}
		if (type instanceof BooleanField) {
			return new BooleanField(number != 0);
		}
		if (type instanceof StringField) {
			return new StringField(isNull ? null : new String(bytes, StandardCharsets.UTF_8));
		}
		if (type instanceof FixedField10) { // which is a kind of BinaryField
			return new FixedField10(bytes);
		}
		if (type instanceof BinaryField) {
			return new BinaryField(isNull ? null : bytes);
		}
		throw new IOException("unknown field type");
	}

	private void createTable(String[] op) throws IOException {
		String name = op[1];
		Field key = typeOf(op[2]);
		String[] columns = op[3].equals("-") ? new String[0] : op[3].split(",");
		Field[] fields = new Field[columns.length];
		String[] names = new String[columns.length];
		List<Integer> sparse = new ArrayList<>();
		for (int i = 0; i < columns.length; ++i) {
			boolean isSparse = columns[i].endsWith("s");
			fields[i] = typeOf(isSparse ? columns[i].substring(0, columns[i].length() - 1) : columns[i]);
			names[i] = "c" + i;
			if (isSparse) {
				sparse.add(i);
			}
		}
		int[] sparseColumns = sparse.stream().mapToInt(i -> i).toArray();
		Schema schema = new Schema(0, key, "K", fields, names, sparseColumns.length == 0 ? null : sparseColumns);
		int[] indexed = null;
		if (!op[4].equals("-")) {
			String[] parts = op[4].split(",");
			indexed = new int[parts.length];
			for (int i = 0; i < parts.length; ++i) {
				indexed[i] = Integer.parseInt(parts[i]);
			}
		}
		dbh.createTable(name, schema, indexed);
	}

	private void put(String[] op) throws IOException {
		Table table = dbh.getTable(op[1]);
		Schema schema = table.getSchema();
		DBRecord record = schema.createRecord(value(schema.getKeyFieldType(), op[2]));
		Field[] fields = schema.getFields();
		for (int i = 0; i < fields.length; ++i) {
			String token = op[3 + i];
			if (schema.isSparseColumn(i) && token.equals("n")) {
				record.setField(i, null);
			}
			else {
				record.setField(i, value(fields[i], token));
			}
		}
		table.putRecord(record);
	}

	private void apply(String[] op) throws IOException {
		switch (op[0]) {
			case "T":
				createTable(op);
				break;
			case "B":
				transaction = dbh.startTransaction();
				break;
			case "C":
				dbh.endTransaction(transaction, true);
				break;
			case "A":
				dbh.endTransaction(transaction, false);
				break;
			case "U":
				if (!dbh.undo()) {
					throw new IOException("nothing to undo");
				}
				break;
			case "R":
				if (!dbh.redo()) {
					throw new IOException("nothing to redo");
				}
				break;
			case "S":
				break; // a Save, which Geryon's undo survives; here it would end the history
			case "P":
				put(op);
				break;
			case "D": {
				Table table = dbh.getTable(op[1]);
				table.deleteRecord(value(table.getSchema().getKeyFieldType(), op[2]));
				break;
			}
			case "G": {
				Table table = dbh.getTable(op[1]);
				Field key = table.getSchema().getKeyFieldType();
				if (key instanceof LongField) {
					table.deleteRecords(value(key, op[2]).getLongValue(), value(key, op[3]).getLongValue());
				}
				else {
					table.deleteRecords(value(key, op[2]), value(key, op[3]));
				}
				break;
			}
			case "E":
				dbh.getTable(op[1]).deleteAll();
				break;
			case "X":
				dbh.deleteTable(op[1]);
				break;
			case "M":
				try {
					dbh.setTableName(op[1], op[2]);
				}
				catch (DuplicateNameException e) {
					throw new IOException(e);
				}
				break;
			case "H": {
				ChainedBuffer b = new ChainedBuffer(Integer.parseInt(op[2]), op[3].equals("1"), dbh.getBufferMgr());
				chained.put(Integer.parseInt(op[1]), b.getId());
				break;
			}
			case "W": {
				ChainedBuffer b = new ChainedBuffer(dbh.getBufferMgr(), chained.get(Integer.parseInt(op[1])));
				b.put(Integer.parseInt(op[2]), hex.parseHex(op[3]));
				break;
			}
			case "Z": {
				ChainedBuffer b = new ChainedBuffer(dbh.getBufferMgr(), chained.get(Integer.parseInt(op[1])));
				b.setSize(Integer.parseInt(op[2]), true);
				break;
			}
			case "Y": {
				ChainedBuffer b = new ChainedBuffer(dbh.getBufferMgr(), chained.get(Integer.parseInt(op[1])));
				b.delete();
				break;
			}
			case "K": {
				ChainedBuffer b = new ChainedBuffer(dbh.getBufferMgr(), chained.get(Integer.parseInt(op[1])));
				chained.put(Integer.parseInt(op[3]), b.split(Integer.parseInt(op[2])).getId());
				break;
			}
			case "J": {
				ChainedBuffer b = new ChainedBuffer(dbh.getBufferMgr(), chained.get(Integer.parseInt(op[1])));
				b.append(new ChainedBuffer(dbh.getBufferMgr(), chained.get(Integer.parseInt(op[2]))));
				break;
			}
			default:
				throw new IOException("unknown operation " + op[0]);
		}
	}

	private void replay(File log) throws IOException {
		dbh.setMaxUndos(UNDOS);
		long line = 0;
		try (BufferedReader in = Files.newBufferedReader(log.toPath(), StandardCharsets.US_ASCII)) {
			for (String text = in.readLine(); text != null; text = in.readLine()) {
				++line;
				try {
					apply(text.split(" "));
				}
				catch (IOException | RuntimeException e) {
					throw new IOException("line " + line + ": " + e, e);
				}
			}
		}
	}

	private static boolean consistent(File file) throws Exception {
		LocalBufferFile source = new LocalBufferFile(file, true);
		DBHandle handle = new DBHandle(source);
		try {
			return handle.isConsistent(TaskMonitor.DUMMY);
		}
		finally {
			handle.close();
		}
	}

	public static void main(String[] args) throws Exception {
		String install = null;
		String log = null;
		String out = null;
		String input = null;
		int blockSize = 16384;
		String item = null;
		boolean takeSnapshot = false;
		boolean recover = false;
		List<String> check = new ArrayList<>();
		for (int i = 0; i < args.length; ++i) {
			switch (args[i]) {
				case "--install":
					install = args[++i];
					break;
				case "--replay":
					log = args[++i];
					break;
				case "--out":
					out = args[++i];
					break;
				case "--input":
					input = args[++i];
					break;
				case "--block-size":
					blockSize = Integer.parseInt(args[++i]);
					break;
				case "--item":
					item = args[++i];
					break;
				case "--take-snapshot":
					takeSnapshot = true;
					break;
				case "--recover":
					recover = true;
					break;
				case "--check":
					while (i + 1 < args.length) {
						check.add(args[++i]);
					}
					break;
				default:
					throw new IllegalArgumentException(args[i]);
			}
		}
		GhidraApplicationLayout layout = new GhidraApplicationLayout(new File(install));
		ApplicationConfiguration configuration = new ApplicationConfiguration();
		Application.initializeApplication(layout, configuration);

		for (String file : check) {
			System.out.println((consistent(new File(file)) ? "consistent\t" : "inconsistent\t") + file);
		}
		if (log == null && !recover) {
			return;
		}
		GeryonDbReplay replay = new GeryonDbReplay();
		if (item != null) {
			LocalManagedBufferFile file = new PrivateDatabase(new File(item)).openBufferFileForUpdate();
			replay.dbh = new DBHandle(file, recover, TaskMonitor.DUMMY);
		}
		else {
			replay.dbh = input != null ? new DBHandle(new LocalBufferFile(new File(input), true))
					: new DBHandle(blockSize - 5);
		}
		if (log != null) {
			replay.replay(new File(log));
		}
		if (takeSnapshot && !replay.dbh.takeRecoverySnapshot(null, TaskMonitor.DUMMY)) {
			throw new IOException("no recovery snapshot");
		}
		File target = new File(out);
		target.delete();
		replay.dbh.saveAs(new LocalBufferFile(target, replay.dbh.getBufferSize()), false, TaskMonitor.DUMMY);
		replay.dbh.close(takeSnapshot);
	}
}
