/* String ids the script looks for among tables in other languages (the winres family): 433
 * and 434 are items of "table 0x1c", as it reads French's Rsrc_StringTable_1_40c; 17 and 18 reach
 * Canadian French's Rsrc_StringTable_1_c0c, whose table number Java fails to read, ending the
 * script before PlaySoundW, the last routine, is looked at. */
#include <windows.h>
#include <mmsystem.h>

#define KEEP __attribute__((noinline, noipa))

HINSTANCE g_instance;
static WCHAR g_wide[64];
static char g_narrow[64];

KEEP static void wrong_table(void) { LoadStringA(g_instance, 433, g_narrow, 64); }
KEEP static void unreadable_table(void) { LoadStringW(g_instance, 17, g_wide, 64); }
KEEP static void wrong_table_wide(void) { LoadStringW(g_instance, 434, g_wide, 64); }
KEEP static void unreadable_again(void) { LoadStringW(g_instance, 18, g_wide, 64); }

KEEP static void before_and_after(void) {
  DialogBoxParamW(g_instance, MAKEINTRESOURCEW(101), NULL, NULL, 0);
  PlaySoundW(MAKEINTRESOURCEW(140), g_instance, SND_RESOURCE);
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPSTR command, int show) {
  (void)previous;
  (void)command;
  (void)show;
  g_instance = instance;
  wrong_table();
  unreadable_table();
  wrong_table_wide();
  unreadable_again();
  before_and_after();
  return 0;
}
