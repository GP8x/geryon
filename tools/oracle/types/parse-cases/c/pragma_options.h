/* Mac headers' structure alignment pragma: Ghidra's pragma lexer has no '=', so the parse ends here. */
struct before_options { char c; int i; };
#pragma options align=mac68k
struct after_options { char c; int i; };
#pragma options align=reset
