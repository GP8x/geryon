/* A block comment
   over lines */
// a line comment
typedef int myint;   /* trailing */
typedef unsigned long size_type; // trailing line comment
struct point {
  int x, y;
  char name[16];
};
#define LONG_MACRO(a, b) \
    ((a) + \
     (b))
int sum = LONG_MACRO(1, 2);
const char *s = "a string with // not a comment and /* nor this */";
char c = '\'';
