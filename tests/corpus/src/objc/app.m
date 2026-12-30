/* The classes and the sends to them in one object, so that the only class outside it is
 * ExtObject, which one function sends to: Ghidra lays an outside class's methods down in the
 * EXTERNAL block in the order its decompiler threads reach the sends, so sends to one from two
 * functions (as an object of the sends alone has to a class another object defines) race. */
#include "classes.m"
#include "messages.m"
