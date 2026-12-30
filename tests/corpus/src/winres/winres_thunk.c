/* Calls through the import library's thunks (a jump through the __imp_ pointer) rather than
 * through the pointer itself: the routines declared here without dllimport, beside winres.c's
 * calls of the same routines (the winres family). */
#include "winres_ids.h"

typedef unsigned short wchar16;

extern void *g_instance;
int __attribute__((stdcall)) LoadStringW(void *instance, unsigned id, wchar16 *buffer, int size);
void *__attribute__((stdcall)) LoadCursorW(void *instance, const wchar16 *name);

static wchar16 g_text[64];

__attribute__((noinline, noipa)) void through_thunks(void) {
  LoadStringW(g_instance, IDS_THUNK, g_text, 64);
  LoadCursorW(g_instance, (const wchar16 *)(__UINTPTR_TYPE__)IDC_POINTER);
}
