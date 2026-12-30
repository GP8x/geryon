# Patch queue for vendored Ghidra C++

Geryon's changes to Ghidra's C++ live here as `NNNN-short-name.patch` files (`patch -p1`
format, relative to `third_party/ghidra-cpp/<version>/cpp/`). `cmake/GhidraCpp.cmake`
applies them in lexical order to a copy in the build tree, so the vendored sources stay
identical to the release.

When a new Ghidra release is vendored, every patch must apply to it; a patch that no
longer applies fails the configure step and is rebased by hand.

- `0001-geryon-structured-operands.patch` lets Geryon present instructions as Java's
  Sleigh does:
  - read accessors for a constructor's print pieces, first whitespace and flow-through
    operand;
  - `Sleigh::parseFresh`, which re-parses an address ignoring the disassembly cache;
  - `Sleigh::operandPcode`, one operand sub-constructor's p-code (Java's
    `getPcode(opIndex)`), which like Java's gives up on a crossbuild or delay slot;
  - empty handles for freshly allocated parse states, as Java's start, instead of
    whatever an earlier parse left;
  - a 256-byte instruction limit instead of 16, since JVM switch instructions are longer;
  - up to 64 operands per constructor instead of 20, since some PowerPC AltiVec
    constructors have more;
  - the instruction buffer zero-filled and padded, so word reads at its end stay inside;
  - the listing's flow override applied while building p-code (`Sleigh::setFlowOverride`,
    Java's `PcodeEmit.dumpFlowOverride` and `dumpNullReturn`), except in delay slots.
- `0002-geryon-const-template-init.patch` sets every field in the `ConstTpl`
  constructors that left some unset (the default, type-only and space ones). Copying such a
  template read an indeterminate enum, which UBSan reports; the flow-override code in 0001
  copies templates. No value changes.
- `0003-geryon-defined-behaviour.patch` removes undefined behaviour in Ghidra's own code
  that the corpus reaches under UBSan, giving it the semantics of Java's Sleigh, which
  Geryon matches:
  - pattern expressions' `+`, `-`, `*` and negation wrap like Java's `long`, shifts mask
    their count to six bits (AArch64 shifts by 64), and division by zero throws (Java's
    `ArithmeticException`) while `MIN / -1` wraps;
  - `buildEmpty` and `appendBuild` check an operand's symbol type before casting it to a
    subtable (Hexagon's crossbuilds reach other kinds).

- `0004-geryon-mask-accessors.patch` adds read accessors to `DecisionNode`,
  `SubtableSymbol`, `TokenField` and `OperandValue`, for the masks of the listing's
  *Instr Mask/Value* field (Java's `SleighDebugLogger`). No behaviour changes.

The mechanism, including the stamp that skips re-patching when nothing changed, was first
exercised with a fix for signed-shift undefined behaviour that turned out to be unnecessary once
the vendored code was compiled as C++20.

- `0005-geryon-context-commits.patch` adds `ParserContext::listCommits`, the context
  changes an instruction asks for, so the disassembler can keep context itself as Java's
  `SleighParserContext.applyCommits` hands them to its `DisassemblerContext`.

- `0006-geryon-conditional-flow-overrides.patch` ports what `PcodeEmit.dumpCallOverride` and
  `dumpReturnOverride` do with a conditional branch, which 0001 left alone: the condition inverted
  into the runtime temporary, a branch over the ops taking the branch's place, and the label after
  them. `PcodeBuilder::takeLabel` gives the override its label.
- `0007-geryon-java-parse-messages.patch` words `VarnodeListSymbol::resolve`'s failure as
  Java's does ("Failed to resolve varnode <name>, index=n"): the disassembler's parse conflict, and
  so its Bad Instruction bookmark, takes that message where it takes "Unable to resolve
  constructor" for the rest.
- `0008-geryon-assembler-accessors.patch` adds read accessors the assembler port
  needs to read a language's grammar as Java's SleighAssembler does: the symbol list by id, a
  constructor's context changes and source file, a context op's expression, word, mask and shift,
  the varnode, name and value tables of list symbols, a decision node's child count, token and
  context fields' byte ranges, shifts and flags, a constant's value, a pattern block's offset,
  size and mask and value words, and a disjoint pattern's instruction or context block. No
  behaviour changes.
- `0009-geryon-commit-accessors.patch` adds read accessors to `ContextCommit`: the context word it
  commits and the bits of that word. No behaviour changes.
