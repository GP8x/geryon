/* A freestanding program a MAP file labels (the Add To Program family). */
int counter = 3;
static int hidden(int x) { return x * counter; }
int add(int a, int b) { return hidden(a) + b; }
int entry(void) { return add(1, 2); }
