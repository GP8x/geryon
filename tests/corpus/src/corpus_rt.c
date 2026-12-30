/* Entry point shared by all corpus programs: main() when hosted, _start when freestanding. */
#include "corpus.h"

volatile int corpus_input = 7;
volatile long corpus_sink;

#ifdef GERYON_FREESTANDING
void _start(void) {
  SINK(corpus_main(CORPUS_INPUT));
  for (;;) {
  }
}
#else
int main(int argc, char **argv) {
  (void)argv;
  return corpus_main(argc + CORPUS_INPUT) & 0x7f;
}
#endif
