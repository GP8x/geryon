/* A type the parser's tables still hold after the replace handler deleted it (Java keeps using the
   deleted DB object, and resolving it makes it again under a conflict name). */
typedef struct { int a; char b; } X;
typedef unsigned long X;
struct uses { X m; int n; };
typedef X again;
struct uses2 { X m; };
