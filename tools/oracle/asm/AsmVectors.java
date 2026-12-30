// Test vectors for Geryon's assembler port, from Ghidra 12.2's own classes: MaskedLong,
// AssemblyPatternBlock and Java's HashSet iteration order. Run with Ghidra's jars:
//
//   java -cp "$GHIDRA/Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling.jar:$GHIDRA/Ghidra/Framework/Generic/lib/Generic.jar" \
//       tools/oracle/asm/AsmVectors.java > tests/data/asm/vectors.txt
//
// Deterministic (fixed seeds). Each line: a kind, its inputs, " = ", what Java gave.

import java.lang.reflect.*;
import java.util.*;

import ghidra.app.plugin.assembler.sleigh.expr.MaskedLong;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.app.plugin.processors.sleigh.ContextOp;

public class AsmVectors {
	static Random rnd = new Random(20261125);

	static String h(long v) { return Long.toHexString(v); }

	static long randMask() {
		switch (rnd.nextInt(8)) {
			case 0: return -1L;
			case 1: return 0L;
			case 2: { int k = rnd.nextInt(65); return k == 64 ? -1L : ~(-1L << k); }
			case 3: { int k = rnd.nextInt(64); return -1L << k; }
			case 4: { int a = rnd.nextInt(64), b = rnd.nextInt(64); int lo = Math.min(a, b), hi = Math.max(a, b);
				long m = (hi == 63 ? -1L : ~(-1L << (hi + 1))) & (-1L << lo); return m; }
			case 5: return 0xffL << (8 * rnd.nextInt(8));
			default: return rnd.nextLong();
		}
	}
	static long randVal() {
		switch (rnd.nextInt(5)) {
			case 0: return rnd.nextInt(256);
			case 1: return -rnd.nextInt(256);
			case 2: return 1L << rnd.nextInt(64);
			default: return rnd.nextLong();
		}
	}
	static int randN() {
		int[] picks = {0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 127, -1};
		return rnd.nextBoolean() ? picks[rnd.nextInt(picks.length)] : rnd.nextInt(70);
	}

	static String res(java.util.concurrent.Callable<Object> f) {
		try {
			Object o = f.call();
			if (o instanceof MaskedLong m) return "R " + h(m.getMask()) + " " + h(m.longValue());
			if (o instanceof Boolean b) return "B " + (b ? 1 : 0);
			if (o instanceof Integer i) return "I " + i;
			if (o instanceof String s) return "S " + s;
			if (o == null) return "N";
			if (o instanceof AssemblyPatternBlock b) return "P " + block(b);
			if (o instanceof byte[] a) return "X " + hex(a);
			return "?" + o;
		}
		catch (Throwable t) {
			return "E " + t.getClass().getSimpleName();
		}
	}

	static String hex(byte[] a) {
		if (a.length == 0) return "-";
		StringBuilder sb = new StringBuilder();
		for (byte b : a) sb.append(String.format("%02x", b & 0xff));
		return sb.toString();
	}
	static String block(AssemblyPatternBlock b) {
		return b.getOffset() + " " + hex(b.getMask()) + " " + hex(b.getVals());
	}

	static Constructor<AssemblyPatternBlock> blockCtor;
	static AssemblyPatternBlock randBlock() throws Exception {
		int off = rnd.nextInt(4), len = rnd.nextInt(7);
		byte[] m = new byte[len], v = new byte[len];
		boolean masked = rnd.nextInt(8) != 0;
		for (int i = 0; i < len; i++) {
			int k = rnd.nextInt(4);
			m[i] = (byte) (k == 0 ? 0 : k == 1 ? 0xff : rnd.nextInt(256));
			v[i] = (byte) rnd.nextInt(256);
			if (masked) v[i] &= m[i];
		}
		return blockCtor.newInstance(off, m, v);
	}
	static ContextOp randCop() throws Exception {
		ContextOp c = new ContextOp();
		int lo = rnd.nextInt(32), hi = lo + rnd.nextInt(32 - lo);
		int mask = (int) (((hi == 31 ? -1L : ~(-1L << (hi + 1))) & (-1L << lo)) & 0xffffffffL);
		set(c, "num", rnd.nextInt(3));
		set(c, "mask", mask);
		set(c, "shift", rnd.nextInt(32));
		return c;
	}
	static void set(Object o, String f, int v) throws Exception {
		Field fl = ContextOp.class.getDeclaredField(f);
		fl.setAccessible(true);
		fl.setInt(o, v);
	}
	static int get(Object o, String f) throws Exception {
		Field fl = ContextOp.class.getDeclaredField(f);
		fl.setAccessible(true);
		return fl.getInt(o);
	}
	static String cop(ContextOp c) throws Exception {
		return get(c, "num") + " " + Integer.toHexString(get(c, "mask")) + " " + get(c, "shift");
	}

	public static void main(String[] args) throws Exception {
		blockCtor = AssemblyPatternBlock.class.getDeclaredConstructor(int.class, byte[].class, byte[].class);
		blockCtor.setAccessible(true);

		// MaskedLong: every operation over random operands.
		String[] ops = {"mask", "signExtend", "zeroExtend", "unknownExtendN", "signExtendN", "zeroExtendN", "combine", "shiftCircular",
			"shiftLeft", "invShiftLeft", "shiftRight", "invShiftRight", "shiftRightLogical", "shiftRightPositional", "invShiftRightLogical",
			"byteSwap", "and", "invAnd", "or", "invOr", "xor", "negate", "not", "add", "subtract", "multiply", "divideSigned",
			"divideUnsigned", "invMultiplyUnsigned", "agrees", "agreesLong", "isInRange", "compareTo", "hashCode", "toString",
			"shiftLeftM", "fillMask"};
		for (int i = 0; i < 6000; i++) {
			String op = ops[i % ops.length];
			MaskedLong a = MaskedLong.fromMaskAndValue(randMask(), randVal());
			MaskedLong b = rnd.nextInt(4) == 0 ? a : MaskedLong.fromMaskAndValue(randMask(), randVal());
			if (rnd.nextInt(5) == 0) b = MaskedLong.fromMaskAndValue(a.getMask() | b.getMask(), a.longValue() | (b.longValue() & ~a.getMask()));
			int n = randN();
			int[] sizes = {0, 8, 16, 32, 64, 5, 12, 63};
			int k = op.equals("shiftCircular") ? sizes[rnd.nextInt(sizes.length)] : rnd.nextInt(2);
			if (op.equals("byteSwap")) n = rnd.nextInt(10);
			if (op.equals("shiftCircular") && k > 0) n = rnd.nextInt(k + 2);
			final MaskedLong A = a, B = b;
			final int N = n, K = k;
			String r = res(() -> switch (op) {
				case "mask" -> A.mask(B.getMask());
				case "signExtend" -> A.signExtend();
				case "zeroExtend" -> A.zeroExtend();
				case "unknownExtendN" -> A.unknownExtend(N);
				case "signExtendN" -> A.signExtend(N);
				case "zeroExtendN" -> A.zeroExtend(N);
				case "combine" -> A.combine(B);
				case "shiftCircular" -> A.shiftCircular(N, K, (N + K) % 2);
				case "shiftLeft" -> A.shiftLeft(N);
				case "invShiftLeft" -> A.invShiftLeft(N);
				case "shiftRight" -> A.shiftRight(N);
				case "invShiftRight" -> A.invShiftRight(N);
				case "shiftRightLogical" -> A.shiftRightLogical(N);
				case "shiftRightPositional" -> A.shiftRightPositional(N);
				case "invShiftRightLogical" -> A.invShiftRightLogical(N);
				case "byteSwap" -> A.byteSwap(N);
				case "and" -> A.and(B);
				case "invAnd" -> A.invAnd(B);
				case "or" -> A.or(B);
				case "invOr" -> A.invOr(B);
				case "xor" -> A.xor(B);
				case "negate" -> A.negate();
				case "not" -> A.not();
				case "add" -> A.add(B);
				case "subtract" -> A.subtract(B);
				case "multiply" -> A.multiply(B);
				case "divideSigned" -> A.divideSigned(B);
				case "divideUnsigned" -> A.divideUnsigned(B);
				case "invMultiplyUnsigned" -> A.invMultiplyUnsigned(B);
				case "agrees" -> A.agrees(B);
				case "agreesLong" -> A.agrees(B.longValue());
				case "isInRange" -> A.isInRange(B.longValue(), K == 1);
				case "compareTo" -> Integer.valueOf(A.compareTo(B));
				case "hashCode" -> Integer.valueOf(A.hashCode());
				case "toString" -> A.toString();
				case "shiftLeftM" -> A.shiftLeft(B);
				case "fillMask" -> A.fillMask();
				default -> throw new IllegalStateException(op);
			});
			System.out.println("ML " + op + " " + h(a.getMask()) + " " + h(a.longValue()) + " " + h(b.getMask()) + " " + h(b.longValue()) + " " + n + " " + k + " = " + r);
		}

		// AssemblyPatternBlock.
		String[] bops = {"shift", "truncate", "combine", "assign", "fillMask", "isFullMask", "equals", "hashCode", "compareTo", "toString",
			"readBytes", "writeContextOp", "readContextOp", "maskOut", "getSpecificity", "countPossibleVals", "toBigInteger", "invertMask"};
		for (int i = 0; i < 3000; i++) {
			String op = bops[i % bops.length];
			AssemblyPatternBlock a = randBlock();
			AssemblyPatternBlock b = rnd.nextInt(3) == 0 ? a.shift(rnd.nextInt(2)) : randBlock();
			if (rnd.nextInt(3) == 0 && a.getMask().length > 0) {
				// Make them agree often enough to combine.
				b = blockCtor.newInstance(a.getOffset() + rnd.nextInt(2), Arrays.copyOf(a.getMask(), a.getMask().length), Arrays.copyOf(a.getVals(), a.getVals().length));
			}
			ContextOp c = randCop();
			MaskedLong v = MaskedLong.fromMaskAndValue(randMask(), randVal());
			int n = rnd.nextInt(9), len = rnd.nextInt(9);
			final AssemblyPatternBlock A = a, B = b;
			final int N = n, L = len;
			String r = res(() -> switch (op) {
				case "shift" -> A.shift(N);
				case "truncate" -> A.truncate(N);
				case "combine" -> A.combine(B);
				case "assign" -> A.assign(B);
				case "fillMask" -> A.fillMask();
				case "isFullMask" -> A.isFullMask();
				case "equals" -> A.equals(B);
				case "hashCode" -> Integer.valueOf(A.hashCode());
				case "compareTo" -> Integer.valueOf(Integer.signum(A.compareTo(B)));
				case "toString" -> A.toString();
				case "readBytes" -> A.readBytes(N, L);
				case "writeContextOp" -> A.writeContextOp(c, v);
				case "readContextOp" -> A.readContextOp(c);
				case "maskOut" -> A.maskOut(c);
				case "getSpecificity" -> Integer.valueOf(A.getSpecificity());
				case "countPossibleVals" -> Integer.valueOf(A.countPossibleVals());
				case "toBigInteger" -> { byte[] out = new byte[N]; java.math.BigInteger bi = A.toBigInteger(N);
					byte[] raw = bi.toByteArray(); for (int j = 0; j < N && j < raw.length; j++) out[N - 1 - j] = raw[raw.length - 1 - j]; yield out; }
				case "invertMask" -> A.invertMask();
				default -> throw new IllegalStateException(op);
			});
			System.out.println("PB " + op + " " + block(a) + " " + block(b) + " " + cop(c) + " " + h(v.getMask()) + " " + h(v.longValue()) + " " + n + " " + len + " = " + r);
		}

		// HashSet iteration order: strings, integers with colliding buckets, and capacities.
		for (int i = 0; i < 150; i++) {
			int kind = i % 3;
			int count = 1 + rnd.nextInt(kind == 1 ? 40 : 120);
			List<Object> items = new ArrayList<>();
			for (int j = 0; j < count; j++) {
				if (kind == 0) {
					StringBuilder sb = new StringBuilder();
					int l = 1 + rnd.nextInt(8);
					for (int q = 0; q < l; q++) sb.append((char) ('A' + rnd.nextInt(58)));
					items.add(sb.toString());
				}
				else {
					items.add(Integer.valueOf(rnd.nextBoolean() ? rnd.nextInt() : 16 * rnd.nextInt(12) + rnd.nextInt(2) * 65536));
				}
			}
			int cap = kind == 2 ? 3 : 16;
			Set<Object> set = new HashSet<>(cap);
			List<Object> unique = new ArrayList<>();
			for (Object o : items) if (set.add(o)) unique.add(o);
			StringBuilder line = new StringBuilder("HO " + cap + " " + unique.size());
			for (Object o : unique) line.append(" ").append(o.hashCode());
			line.append(" =");
			for (Object o : set) line.append(" ").append(unique.indexOf(o));
			System.out.println(line);
		}
	}
}
