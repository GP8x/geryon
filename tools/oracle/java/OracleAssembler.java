// Ghidra's SleighAssembler, read and run for Geryon's port: tools/oracle/asm-check.py.
//
//   model OUT   the language as the assembler reads it: symbols, tables, constructors, patterns,
//               labels, the default context (the same text as geryon::assembler::Language::dump)
//   grammar OUT the grammar SleighAssemblerBuilder builds: productions with their semantics'
//               patterns (and those with forbids), pure recursions, terminals
//   parse OUT   the parser's states and actions, then the program's instruction texts (and some
//               of their beginnings) parsed: each accepted tree and syntax error
//   resolve OUT the program's instruction texts resolved at their addresses by a language-only
//               assembler (resolveLine under the default context there): every record
//   assemble OUT each instruction text assembled at its address (assembleLine, the language's
//               default context there): the bytes, or what was thrown
//   solve OUT   every operand's and context op's expression solved for a spread of goals, with
//               and without an encoding so far: what RecursiveDescentSolver gives, as text
//   wild-grammar OUT, wild-parse OUT
//               grammar and parse for the wildcard assembler (WildSleighAssemblerBuilder), its
//               lines the program's instructions with wildcards (wildLines)
//   wild OUT    those lines resolved as its scripts resolve them (parseLine, then resolveTree of
//               each accepted parse at the instruction's address, no program): every record
//
// A third argument, seconds, bounds each wild line (default 60): Ghidra's parser has no limit
// and grinds for hours on some (ARM's "pop {`Q1`,pc}", a register list any register may fill).
// Such a line prints "  T" (Java didn't finish) and is added to the fourth argument's file; the
// lines in that file aren't run again, only printed so. Nothing stops the thread still parsing
// it, so with two of them spinning the JVM exits, and asm-check.py runs it again; what each line
// gave is kept in that file's ".done" alongside, which the next run prints instead of redoing.
//@category Oracle

import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

import ghidra.app.plugin.assembler.AssemblySelector;
import ghidra.app.plugin.assembler.sleigh.AbstractSleighAssemblerBuilder;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolutionResults;
import ghidra.asm.wild.WildSleighAssembler;
import ghidra.asm.wild.WildSleighAssemblerBuilder;
import ghidra.app.plugin.assembler.sleigh.parse.*;
import ghidra.app.plugin.assembler.sleigh.util.TableEntryKey;
import ghidra.program.model.listing.Instruction;
import ghidra.app.plugin.assembler.sleigh.SleighAssemblerBuilder;
import ghidra.app.plugin.assembler.sleigh.expr.MaskedLong;
import ghidra.app.plugin.assembler.sleigh.grammars.AssemblyGrammar;
import ghidra.app.plugin.assembler.sleigh.grammars.AssemblyProduction;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyConstructorSemantic;
import ghidra.app.plugin.assembler.sleigh.symbol.*;
import ghidra.app.plugin.assembler.sleigh.expr.RecursiveDescentSolver;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyDefaultContext;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolution;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedPatterns;
import ghidra.app.plugin.assembler.sleigh.sem.DefaultAssemblyResolutionFactory;
import ghidra.app.plugin.processors.sleigh.expression.PatternExpression;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.app.plugin.assembler.sleigh.symbol.AssemblyNumericSymbols;
import ghidra.app.plugin.processors.sleigh.*;
import ghidra.app.plugin.processors.sleigh.pattern.DisjointPattern;
import ghidra.app.plugin.processors.sleigh.symbol.*;
import ghidra.app.plugin.processors.sleigh.template.ConstructTpl;
import ghidra.app.plugin.processors.sleigh.template.HandleTpl;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;

public class OracleAssembler extends GhidraScript {

	static Object field(Object o, Class<?> c, String name) throws Exception {
		Field f = c.getDeclaredField(name);
		f.setAccessible(true);
		return f.get(o);
	}

	static String kind(Symbol s) {
		if (s instanceof SubtableSymbol) return "subtable";
		if (s instanceof VarnodeListSymbol) return "varnodelist";
		if (s instanceof VarnodeSymbol) return "varnode";
		if (s instanceof ValueMapSymbol) return "valuemap";
		if (s instanceof NameSymbol) return "name";
		if (s instanceof ContextSymbol) return "context";
		if (s instanceof ValueSymbol) return "value";
		if (s instanceof OperandSymbol) return "operand";
		if (s instanceof StartSymbol) return "start";
		if (s instanceof EndSymbol) return "end";
		if (s instanceof Next2Symbol) return "next2";
		if (s instanceof UseropSymbol) return "userop";
		return "other";
	}

	static String shown(String s) {
		StringBuilder sb = new StringBuilder("\"");
		for (char c : s.toCharArray()) {
			if (c == '\n') sb.append("\\n");
			else if (c == '\t') sb.append("\\t");
			else if (c == '"' || c == '\\') sb.append('\\').append(c);
			else sb.append(c);
		}
		return sb.append('"').toString();
	}

	void model(SleighLanguage lang, PrintWriter out) throws Exception {
		Register ctxreg = lang.getContextBaseRegister();
		out.println("context_bytes " + (ctxreg == Register.NO_CONTEXT ? 0 : ctxreg.getMinimumByteSize()));
		Symbol[] symbols = lang.getSymbolTable().getSymbolList();
		List<SubtableSymbol> tables = new ArrayList<>();
		for (Symbol s : symbols) {
			if (s == null) continue;
			String k = kind(s);
			out.println("symbol " + s.getId() + " " + k + " " + s.getName());
			if (s instanceof VarnodeListSymbol vl) {
				StringBuilder sb = new StringBuilder("  varnodes");
				for (VarnodeSymbol v : vl.getVarnodeTable()) sb.append(" ").append(v == null ? "_" : v.getName());
				out.println(sb);
			}
			if (s instanceof NameSymbol ns) {
				StringBuilder sb = new StringBuilder("  names");
				for (String n : ns.getNameTable()) sb.append(" ").append(shown(n == null ? "\t" : n));
				out.println(sb);
			}
			if (s instanceof ValueMapSymbol vm) {
				StringBuilder sb = new StringBuilder("  values");
				for (Long v : vm.getMap()) sb.append(" ").append(v);
				out.println(sb);
			}
			if (s instanceof ValueSymbol || s instanceof VarnodeSymbol || s instanceof StartSymbol || s instanceof EndSymbol || s instanceof Next2Symbol) {
				out.println("  pattern " + ((TripleSymbol) s).getPatternExpression());
			}
			if (s instanceof SubtableSymbol st) tables.add(st);
		}
		for (SubtableSymbol t : tables) {
			out.println("table " + t.getId() + " " + t.getName() + " " + t.getNumConstructors());
			for (int i = 0; i < t.getNumConstructors(); i++) {
				Constructor c = t.getConstructor(i);
				int fw = (Integer) field(c, Constructor.class, "firstwhitespace");
				out.println(" constructor " + c.getId() + " min=" + c.getMinimumLength() + " loc=" + c.getSourceFile() + ":" + c.getLineno() + " fw=" + fw +
					" flow=" + c.getFlowthruIndex());
				StringBuilder sb = new StringBuilder("  pieces");
				for (String p : c.getPrintPieces()) sb.append(" ").append(shown(p));
				out.println(sb);
				for (int j = 0; j < c.getNumOperands(); j++) {
					OperandSymbol op = c.getOperand(j);
					TripleSymbol def = op.getDefiningSymbol();
					out.println("  operand " + op.getIndex() + " " + op.getName() + " rel=" + op.getRelativeOffset() + " base=" + op.getOffsetBase() + " min=" +
						op.getMinimumLength() + " sym=" + (def == null ? "-" : kind(def) + ":" + def.getName()) + " exp=" +
						(op.getDefiningExpression() == null ? "-" : op.getDefiningExpression().toString()));
				}
				for (ContextChange ch : c.getContextChanges()) {
					out.println("  change " + (ch instanceof ContextOp ? ch.toString() : "commit"));
				}
				ConstructTpl templ = c.getTempl();
				if (templ != null && templ.getResult() != null) {
					HandleTpl h = templ.getResult();
					out.println("  export idx=" + h.getOffsetOperandIndex() + " bits=" + h.getSize() + " space=" +
						(h.getAddressSpace() == null ? "-" : h.getAddressSpace().getName()));
				}
			}
			traverse(t.getDecisionNode(), out);
		}
		AssemblyNumericSymbols syms = AssemblyNumericSymbols.fromLanguage(lang);
		@SuppressWarnings("unchecked")
		Map<String, Set<Address>> labels = (Map<String, Set<Address>>) field(syms, AssemblyNumericSymbols.class, "languageLabels");
		List<String> lines = new ArrayList<>();
		for (Map.Entry<String, Set<Address>> e : labels.entrySet()) {
			for (Address a : e.getValue()) lines.add("label " + e.getKey() + " " + a.getAddressSpace().getName() + ":" + Long.toHexString(a.getOffset()));
		}
		Collections.sort(lines);
		for (String l : lines) out.println(l);
		AssemblyPatternBlock def = new AssemblyDefaultContext(lang).getDefault();
		out.println("default " + (def == null ? "null" : def.toString()));
	}

	void traverse(DecisionNode node, PrintWriter out) {
		List<DisjointPattern> pats = node.getPatterns();
		List<Constructor> cons = node.getConstructors();
		for (int i = 0; i < pats.size(); i++) {
			Constructor c = cons.get(i);
			AssemblyPatternBlock ins = AssemblyPatternBlock.fromPattern(pats.get(i), c.getMinimumLength(), false);
			AssemblyPatternBlock ctx = AssemblyPatternBlock.fromPattern(pats.get(i), 0, true);
			out.println(" pattern " + c.getId() + " ins=" + (ins == null ? "null" : ins) + " ctx=" + (ctx == null ? "null" : ctx));
		}
		for (DecisionNode child : node.getChildren()) traverse(child, out);
	}

	static String hex(byte[] a) {
		if (a.length == 0) return "-";
		StringBuilder sb = new StringBuilder();
		for (byte b : a) sb.append(String.format("%02x", b & 0xff));
		return sb.toString();
	}

	static String escaped(String s) {
		return s.replace("\\", "\\\\").replace("\n", "\\n");
	}

	void solve(SleighLanguage lang, PrintWriter out) throws Exception {
		DefaultAssemblyResolutionFactory factory = new DefaultAssemblyResolutionFactory();
		RecursiveDescentSolver solver = RecursiveDescentSolver.getSolver();
		Random rnd = new Random(1125);
		Register ctxreg = lang.getContextBaseRegister();
		int ctxlen = ctxreg == Register.NO_CONTEXT ? 0 : ctxreg.getMinimumByteSize();
		Set<String> seen = new HashSet<>();
		int lines = 0;
		for (Symbol s : lang.getSymbolTable().getSymbolList()) {
			if (!(s instanceof SubtableSymbol st)) continue;
			for (int i = 0; i < st.getNumConstructors(); i++) {
				Constructor c = st.getConstructor(i);
				List<Object[]> sites = new ArrayList<>();
				for (int j = 0; j < c.getNumOperands(); j++) {
					OperandSymbol op = c.getOperand(j);
					PatternExpression e = op.getDefiningExpression();
					if (e == null && op.getDefiningSymbol() != null && !(op.getDefiningSymbol() instanceof SubtableSymbol)) {
						e = op.getDefiningSymbol().getPatternExpression();
					}
					if (e != null) sites.add(new Object[] { "o" + j, e });
				}
				List<ContextChange> changes = c.getContextChanges();
				for (int k = 0; k < changes.size(); k++) {
					if (changes.get(k) instanceof ContextOp cop) sites.add(new Object[] { "c" + k, field(cop, ContextOp.class, "patexp") });
				}
				for (Object[] site : sites) {
					PatternExpression e = (PatternExpression) site[1];
					if (!seen.add(e.toString()) || lines > 6000) continue;
					for (int g = 0; g < 10; g++) {
						MaskedLong goal = switch (g) {
							case 0 -> MaskedLong.fromLong(0);
							case 1 -> MaskedLong.fromLong(1);
							case 2 -> MaskedLong.fromLong(rnd.nextInt(256));
							case 3 -> MaskedLong.fromLong(-rnd.nextInt(4096));
							case 4 -> MaskedLong.fromLong(rnd.nextLong());
							case 5 -> MaskedLong.fromMaskAndValue(0xff, rnd.nextInt(256));
							case 6 -> MaskedLong.fromMaskAndValue(rnd.nextLong(), rnd.nextLong());
							case 7 -> MaskedLong.UNKS;
							case 8 -> MaskedLong.fromMaskAndValue(1, 1);
							default -> MaskedLong.fromLong(0x1000 + 4 * rnd.nextInt(64));
						};
						boolean withCur = g % 3 == 1;
						byte[] ins = new byte[withCur ? 16 : 0], ctx = new byte[withCur ? ctxlen : 0];
						rnd.nextBytes(ins);
						rnd.nextBytes(ctx);
						boolean next = g % 2 == 0;
						Map<String, Long> vals = new HashMap<>();
						vals.put("inst_start", 0x1000L);
						if (next) {
							vals.put("inst_next", 0x1004L);
							vals.put("inst_next2", 0x1008L);
						}
						AssemblyResolvedPatterns cur = withCur ? factory.resolved(AssemblyPatternBlock.fromBytes(0, ins), AssemblyPatternBlock.fromBytes(0, ctx), "cur", null, null, null) : null;
						String result;
						try {
							AssemblyResolution r = solver.solve(factory, e, goal, vals, cur, "S");
							result = "R " + escaped(r.toString());
						}
						catch (Throwable t) {
							result = "E " + t.getClass().getSimpleName();
						}
						out.println("S " + st.getName() + " " + c.getId() + " " + site[0] + " " + Long.toHexString(goal.getMask()) + " " + Long.toHexString(goal.longValue()) +
							" " + (withCur ? hex(ins) : "-") + " " + (withCur ? hex(ctx) : "-") + " " + (next ? 1 : 0) + " = " + result);
						lines++;
					}
				}
			}
		}
	}

	static boolean wild;
	static long lineSeconds = 60;
	static int unfinished = 0;

	/** `work` on a daemon thread for at most lineSeconds: null if it hasn't finished then (it
	 * keeps running: the parser never checks for a stop). */
	static <T> T bounded(java.util.concurrent.Callable<T> work) throws Exception {
		java.util.concurrent.FutureTask<T> task = new java.util.concurrent.FutureTask<>(work);
		Thread thread = new Thread(task, "oracle-line");
		thread.setDaemon(true);
		thread.start();
		try {
			return task.get(lineSeconds, java.util.concurrent.TimeUnit.SECONDS);
		}
		catch (java.util.concurrent.TimeoutException e) {
			unfinished++;
			return null;
		}
		catch (java.util.concurrent.ExecutionException e) {
			if (e.getCause() instanceof Exception x) throw x;
			throw e;
		}
	}

	static String unfinishedLine() {
		return "  T Java didn't finish in " + lineSeconds + " s";
	}

	static Path skipFile, doneFile;
	static Set<String> skip = new HashSet<>();
	static Map<String, List<String>> done = new HashMap<>();

	/** What a run before gave for each wild line it finished ("K line" and its lines). */
	static void readDone() throws Exception {
		if (!Files.exists(doneFile)) return;
		List<String> block = null;
		for (String l : Files.readAllLines(doneFile, StandardCharsets.UTF_8)) {
			if (l.startsWith("K ")) done.put(l.substring(2), block = new ArrayList<>());
			else if (block != null) block.add(l);
		}
	}

	static void noteDone(String line, List<String> got) throws Exception {
		if (doneFile == null) return;
		StringBuilder sb = new StringBuilder("K " + escaped(line) + "\n");
		for (String g : got) sb.append(g).append("\n");
		Files.writeString(doneFile, sb.toString(), StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
	}

	/** A line that didn't finish: noted in the skip file, and the JVM ended once two such are
	 * spinning (each holds a CPU for good). */
	static void noteUnfinished(String line, PrintWriter out) throws Exception {
		out.println(unfinishedLine());
		out.flush();
		if (skipFile == null) return;
		Files.writeString(skipFile, line + "\n", StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
		if (unfinished >= 2) System.exit(75);
	}

	static AssemblyGrammar buildGrammar(SleighLanguage lang) throws Exception {
		AbstractSleighAssemblerBuilder<?, ?> builder = wild ? new WildSleighAssemblerBuilder(lang) : new SleighAssemblerBuilder(lang);
		java.lang.reflect.Method m = AbstractSleighAssemblerBuilder.class.getDeclaredMethod("buildGrammar");
		m.setAccessible(true);
		m.invoke(builder);
		return (AssemblyGrammar) field(builder, AbstractSleighAssemblerBuilder.class, "grammar");
	}

	void semantics(AssemblyGrammar g, AssemblyProduction p, PrintWriter out) throws Exception {
		for (AssemblyConstructorSemantic s : g.getSemantics(p)) {
			out.println("  semantic " + s.getConstructor().getId() + " " + s.getOperandIndices());
			@SuppressWarnings("unchecked")
			Set<AssemblyResolvedPatterns> pats = (Set<AssemblyResolvedPatterns>) field(s, AssemblyConstructorSemantic.class, "patterns");
			for (AssemblyResolvedPatterns r : pats) out.println("    pattern " + escaped(r.toString()));
			for (AssemblyResolvedPatterns r : s.getPatterns()) out.println("    upattern " + escaped(r.toString()));
		}
	}

	void grammar(SleighLanguage lang, PrintWriter out) throws Exception {
		AssemblyGrammar g = buildGrammar(lang);
		out.println("start " + g.getStartName());
		for (AssemblyProduction p : g) {
			out.println("production " + p);
			semantics(g, p, out);
		}
		@SuppressWarnings("unchecked")
		Map<String, AssemblyProduction> pure = (Map<String, AssemblyProduction>) field(g, AssemblyGrammar.class, "pureRecursive");
		for (Map.Entry<String, AssemblyProduction> e : pure.entrySet()) {
			out.println("pure " + e.getKey() + " " + e.getValue());
			semantics(g, e.getValue(), out);
		}
		@SuppressWarnings("unchecked")
		Map<String, AssemblyTerminal> terminals = (Map<String, AssemblyTerminal>) field(g, ghidra.app.plugin.assembler.sleigh.grammars.AbstractAssemblyGrammar.class, "terminals");
		for (Map.Entry<String, AssemblyTerminal> e : terminals.entrySet()) {
			AssemblyTerminal t = e.getValue();
			StringBuilder sb = new StringBuilder("terminal " + e.getKey() + " " + t);
			if (t instanceof AssemblyNumericTerminal nt && !(t instanceof AssemblyNumericMapTerminal)) {
				sb.append(" bits=" + nt.getBitSize() + " space=" + (nt.getSpace() == null ? "-" : nt.getSpace().getName()));
			}
			if (t instanceof AssemblyStringMapTerminal smt) {
				for (Map.Entry<String, Integer> ent : smt.getMap().entries()) sb.append(" " + ent.getKey() + "=" + ent.getValue());
			}
			out.println(sb);
		}
	}

	static List<String> lines(ghidra.program.model.listing.Program program, int max) {
		LinkedHashSet<String> texts = new LinkedHashSet<>();
		for (Instruction ins : program.getListing().getInstructions(true)) {
			texts.add(ins.toString());
			if (texts.size() >= max) break;
		}
		List<String> out = new ArrayList<>();
		int i = 0;
		for (String t : texts) {
			out.add(t);
			if (i++ % 7 == 0 && t.length() > 2) {
				out.add(t.substring(0, t.length() / 2));
				out.add(t.substring(0, t.length() - 1));
				out.add(t + " ");
				out.add(" " + t);
			}
		}
		return out;
	}

	/** The program's instructions with wildcards: each of their first three operand tokens as
	 * `Q1` (a number also as `Q1[..]` and `Q1[0x0..0x3]`, a name also as `Q1/<its letter>.*`), and
	 * the first operand as a whole table's `!Q2`. */
	static LinkedHashMap<String, Address> wildLines(ghidra.program.model.listing.Program program, int instructions, int max) {
		LinkedHashMap<String, Address> texts = new LinkedHashMap<>();
		for (Instruction ins : program.getListing().getInstructions(true)) {
			texts.putIfAbsent(ins.toString(), ins.getAddress());
			if (texts.size() >= instructions) break;
		}
		java.util.regex.Pattern token = java.util.regex.Pattern.compile("[A-Za-z0-9_]+");
		LinkedHashMap<String, Address> out = new LinkedHashMap<>();
		for (Map.Entry<String, Address> e : texts.entrySet()) {
			String t = e.getKey();
			Address a = e.getValue();
			int sp = t.indexOf(' ');
			if (sp < 0) continue;
			String mnemonic = t.substring(0, sp + 1), ops = t.substring(sp + 1);
			java.util.regex.Matcher m = token.matcher(ops);
			int n = 0;
			while (m.find() && n++ < 3) {
				String w = m.group();
				String before = mnemonic + ops.substring(0, m.start()), after = ops.substring(m.end());
				out.putIfAbsent(before + "`Q1`" + after, a);
				if (Character.isDigit(w.charAt(0))) {
					out.putIfAbsent(before + "`Q1[..]`" + after, a);
					out.putIfAbsent(before + "`Q1[0x0..0x3]`" + after, a);
				}
				else if (Character.isLetter(w.charAt(0))) {
					out.putIfAbsent(before + "`Q1/" + w.charAt(0) + ".*`" + after, a);
				}
			}
			int comma = ops.indexOf(',');
			out.putIfAbsent(mnemonic + "`!Q2`" + (comma < 0 ? "" : ops.substring(comma)), a);
			if (out.size() >= max) break;
		}
		return out;
	}

	void parse(SleighLanguage lang, PrintWriter out) throws Exception {
		AbstractSleighAssemblerBuilder<?, ?> builder = wild ? new WildSleighAssemblerBuilder(lang) : new SleighAssemblerBuilder(lang);
		builder.getAssembler(new AssemblySelector());
		AssemblyParser parser = (AssemblyParser) field(builder, AbstractSleighAssemblerBuilder.class, "parser");
		@SuppressWarnings("unchecked")
		List<AssemblyParseState> states = (List<AssemblyParseState>) field(parser, AssemblyParser.class, "states");
		out.println("states " + states.size());
		for (int i = 0; i < states.size(); i++) {
			StringBuilder sb = new StringBuilder("state " + i);
			for (AssemblyParseStateItem item : states.get(i).getKernel()) sb.append(" " + item.getProduction().getIndex() + "." + item.getPos());
			out.println(sb);
		}
		AssemblyParseActionGotoTable actions = (AssemblyParseActionGotoTable) field(parser, AssemblyParser.class, "actions");
		@SuppressWarnings("unchecked")
		org.apache.commons.collections4.MultiValuedMap<TableEntryKey, AssemblyParseActionGotoTable.Action> map =
			(org.apache.commons.collections4.MultiValuedMap<TableEntryKey, AssemblyParseActionGotoTable.Action>) field(actions, AssemblyParseActionGotoTable.class, "map");
		for (TableEntryKey k : map.keySet()) {
			StringBuilder sb = new StringBuilder("action " + k.getState() + " " + k.getSym());
			for (AssemblyParseActionGotoTable.Action a : map.get(k)) sb.append(" " + a);
			out.println(sb);
		}
		AssemblyNumericSymbols symbols = AssemblyNumericSymbols.fromLanguage(lang);
		for (String line : wild ? new ArrayList<>(wildLines(currentProgram, 60, 300).keySet()) : lines(currentProgram, 300)) {
			out.println("P " + escaped(line));
			out.flush();
			if (wild && skip.contains(line)) {
				out.println(unfinishedLine());
				continue;
			}
			if (wild && done.containsKey(escaped(line))) {
				done.get(escaped(line)).forEach(out::println);
				continue;
			}
			java.util.concurrent.Callable<List<String>> work = () -> {
				List<String> got = new ArrayList<>();
				for (AssemblyParseResult r : parser.parse(line, symbols)) {
					if (r instanceof AssemblyParseAcceptResult) got.add("  A " + escaped(r.toString()));
					else got.add("  E " + escaped(((AssemblyParseErrorResult) r).describeError()));
				}
				return got;
			};
			List<String> got = wild ? bounded(work) : work.call();
			if (got == null) noteUnfinished(line, out);
			else {
				got.forEach(out::println);
				if (wild) noteDone(line, got);
			}
		}
	}

	void resolve(SleighLanguage lang, PrintWriter out) throws Exception {
		ghidra.app.plugin.assembler.sleigh.SleighAssembler asm =
			(ghidra.app.plugin.assembler.sleigh.SleighAssembler) new SleighAssemblerBuilder(lang).getAssembler(new AssemblySelector());
		int n = 0;
		Set<String> seen = new HashSet<>();
		for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
			String line = ins.toString();
			if (!seen.add(line)) continue;
			if (n++ >= 150) break;
			out.println("R " + Long.toHexString(ins.getAddress().getOffset()) + " " + escaped(line));
			try {
				for (AssemblyResolution r : asm.resolveLine(ins.getAddress(), line)) out.println("  " + escaped(r.toString()));
			}
			catch (Throwable t) {
				out.println("  ! " + t.getClass().getSimpleName());
			}
		}
	}

	void wildResolve(SleighLanguage lang, PrintWriter out) throws Exception {
		WildSleighAssembler asm = new WildSleighAssemblerBuilder(lang).getAssembler(new AssemblySelector());
		for (Map.Entry<String, Address> e : wildLines(currentProgram, 60, 150).entrySet()) {
			// At the instruction it came from.
			String line = e.getKey();
			Address addr = e.getValue();
			out.println("W " + Long.toHexString(addr.getOffset()) + " " + escaped(line));
			out.flush();
			if (skip.contains(line)) {
				out.println(unfinishedLine());
				continue;
			}
			if (done.containsKey(escaped(line))) {
				done.get(escaped(line)).forEach(out::println);
				continue;
			}
			List<String> got = bounded(() -> {
				List<String> lines = new ArrayList<>();
				try {
					AssemblyResolutionResults all = new AssemblyResolutionResults();
					boolean accepted = false;
					for (AssemblyParseResult p : asm.parseLine(line)) {
						if (p.isError()) continue;
						accepted = true;
						all.absorb(asm.resolveTree(p, addr));
					}
					if (!accepted) {
						lines.add("  ! AssemblySyntaxException");
						return lines;
					}
					for (AssemblyResolution r : all) lines.add("  " + escaped(r.toString()));
				}
				catch (Throwable t) {
					lines.clear();
					lines.add("  ! " + t.getClass().getSimpleName());
				}
				return lines;
			});
			if (got == null) noteUnfinished(line, out);
			else {
				got.forEach(out::println);
				noteDone(line, got);
			}
		}
	}

	void assemble(SleighLanguage lang, PrintWriter out) throws Exception {
		ghidra.app.plugin.assembler.sleigh.SleighAssembler asm =
			(ghidra.app.plugin.assembler.sleigh.SleighAssembler) new SleighAssemblerBuilder(lang).getAssembler(new AssemblySelector());
		int n = 0;
		Set<String> seen = new HashSet<>();
		for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
			String line = ins.toString();
			if (!seen.add(line)) continue;
			if (n++ >= 400) break;
			out.println("A " + Long.toHexString(ins.getAddress().getOffset()) + " " + escaped(line));
			try {
				out.println("  " + hex(asm.assembleLine(ins.getAddress(), line)));
			}
			catch (Throwable t) {
				out.println("  ! " + t.getClass().getSimpleName());
			}
		}
	}

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length > 2) lineSeconds = Long.parseLong(args[2]);
		if (args.length > 3) {
			skipFile = Path.of(args[3]);
			doneFile = Path.of(args[3] + ".done");
			if (Files.exists(skipFile)) skip.addAll(Files.readAllLines(skipFile, StandardCharsets.UTF_8));
			readDone();
		}
		SleighLanguage lang = (SleighLanguage) currentProgram.getLanguage();
		try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(Path.of(args[1]), StandardCharsets.UTF_8))) {
			out.println("language " + lang.getLanguageID());
			switch (args[0]) {
				case "model" -> model(lang, out);
				case "solve" -> solve(lang, out);
				case "grammar" -> grammar(lang, out);
				case "parse" -> parse(lang, out);
				case "resolve" -> resolve(lang, out);
				case "assemble" -> assemble(lang, out);
				case "wild-grammar" -> {
					wild = true;
					grammar(lang, out);
				}
				case "wild-parse" -> {
					wild = true;
					parse(lang, out);
				}
				case "wild" -> wildResolve(lang, out);
				default -> throw new IllegalArgumentException("unknown mode " + args[0]);
			}
		}
		if (unfinished > 0) println(unfinished + " wild lines didn't finish in " + lineSeconds + " s each");
	}
}
