/* Calls of the Windows API routines that load resources, for WindowsResourceReference (the
 * winres family): resource ids that are constants, that come through a local variable chosen two
 * ways, that are masked or offset, that come through a wrapper's parameter (one and two calls
 * deep, and widened from a WORD), that escape to a callee before the call, and an id that is a
 * name. winres_thunk.c calls some of the same routines through the import library's thunks. */
#include <windows.h>
#include <mmsystem.h>

#include "winres_ids.h"

/* Kept out of line, and not specialised for their callers' constants. */
#define KEEP __attribute__((noinline, noipa))

HINSTANCE g_instance;
volatile UINT g_sink;
static WCHAR g_wide[128];
static char g_narrow[128];

void through_thunks(void);

static INT_PTR CALLBACK dialog_proc(HWND dialog, UINT message, WPARAM w, LPARAM l) {
  (void)w;
  (void)l;
  if (message == WM_COMMAND) EndDialog(dialog, 0);
  return FALSE;
}

/* The ids as constants at the calls. */
KEEP static void constants(void) {
  LoadStringW(g_instance, IDS_FIRST, g_wide, 128);
  LoadStringA(g_instance, IDS_SECOND_TABLE, g_narrow, 128);
  LoadStringW(g_instance, IDS_TABLE_BOUNDARY, g_wide, 128);
  LoadStringW(g_instance, 0, g_wide, 128);
  DialogBoxParamW(g_instance, MAKEINTRESOURCEW(IDD_MAIN), NULL, dialog_proc, 0);
  DialogBoxParamA(g_instance, MAKEINTRESOURCEA(IDD_ABOUT), NULL, dialog_proc, 0);
  CreateDialogParamW(g_instance, MAKEINTRESOURCEW(IDD_ABOUT), NULL, dialog_proc, 0);
  CreateDialogParamA(g_instance, MAKEINTRESOURCEA(IDD_MAIN), NULL, dialog_proc, 0);
  LoadIconW(g_instance, MAKEINTRESOURCEW(IDI_APP));
  LoadIconA(g_instance, MAKEINTRESOURCEA(IDI_APP));
  LoadIconW(NULL, MAKEINTRESOURCEW(32512)); /* IDI_APPLICATION: no resource of the program's */
  LoadCursorA(NULL, IDC_ARROW);
  LoadBitmapW(g_instance, MAKEINTRESOURCEW(IDB_LOGO));
  LoadBitmapA(g_instance, MAKEINTRESOURCEA(IDB_LOGO));
  LoadMenuW(g_instance, MAKEINTRESOURCEW(IDM_MAIN));
  LoadMenuA(g_instance, MAKEINTRESOURCEA(IDM_SMALL));
  LoadMenuA(g_instance, MAKEINTRESOURCEA(0));
  LoadAcceleratorsW(g_instance, MAKEINTRESOURCEW(IDA_KEYS));
  LoadAcceleratorsA(g_instance, MAKEINTRESOURCEA(IDA_KEYS));
  LoadImageW(g_instance, MAKEINTRESOURCEW(IDB_LOGO), IMAGE_BITMAP, 0, 0, 0);
  LoadImageA(g_instance, MAKEINTRESOURCEA(4), IMAGE_ICON, 0, 0, 0);
  FindResourceW(g_instance, MAKEINTRESOURCEW(IDR_DATA), MAKEINTRESOURCEW(10));
  FindResourceA(g_instance, MAKEINTRESOURCEA(IDR_SOUND), "WAVE");
  FindResourceW(g_instance, L"SAMPLE", MAKEINTRESOURCEW(10));
  PlaySoundW(MAKEINTRESOURCEW(IDR_SOUND), g_instance, SND_RESOURCE);
}

/* An id chosen by branches, each doing something of its own so that even -O2 keeps them: the
 * decompiler's MULTIEQUAL of two constants. */
KEEP static void chosen(int which) {
  UINT id;
  if (which > 1) {
    id = IDS_LOCAL_A;
    SetLastError(0);
  } else {
    id = IDS_LOCAL_B;
    Sleep(0);
  }
  LoadStringW(g_instance, id, g_wide, 128);
  WORD dialog;
  if (which & 4) {
    dialog = IDD_MAIN;
    Sleep(1);
  } else {
    dialog = IDD_ABOUT;
    SetLastError(1);
  }
  DialogBoxParamW(g_instance, MAKEINTRESOURCEW(dialog), NULL, dialog_proc, 0);
}

/* The id through the wrappers' parameters. */
KEEP static int load_string(UINT id, WCHAR *buffer) { return LoadStringW(g_instance, id, buffer, 128); }
KEEP static int load_nested(UINT id) { return load_string(id, g_wide) + 1; }
KEEP static int load_masked(UINT id) { return LoadStringW(g_instance, id & 0x1ff, g_wide, 128); }
KEEP static int load_offset(UINT base) { return LoadStringA(g_instance, base + 16, g_narrow, 128); }
KEEP static HICON load_icon(WORD id) { return LoadIconW(g_instance, MAKEINTRESOURCEW(id)); }
KEEP static HACCEL load_keys(WORD id) { return LoadAcceleratorsA(g_instance, MAKEINTRESOURCEA(id)); }

/* One parameter feeding two routines: its callers are checked for the dialog first. */
KEEP static void dialog_and_title(WORD id) {
  DialogBoxParamW(g_instance, MAKEINTRESOURCEW(id), NULL, dialog_proc, 0);
  LoadStringW(g_instance, id, g_wide, 128);
}

KEEP static void wrapped(void) {
  load_string(IDS_WRAPPED, g_wide);
  load_string(IDS_HUNDRED, g_wide);
  load_nested(IDS_NESTED);
  load_masked(0x200 | IDS_MASKED);
  load_offset(1);
  load_icon(IDI_APP);
  load_keys(IDA_KEYS);
  dialog_and_title(IDD_MAIN);
}

/* The id's address escapes to a callee before the call. */
KEEP static void touch(UINT *id) { g_sink = *id; }
KEEP static void escaped(void) {
  UINT id = IDS_ESCAPED;
  touch(&id);
  LoadStringA(g_instance, id, g_narrow, 128);
}

/* MFC's routine of that name: the string id is its first argument. */
KEEP int AfxMessageBox(UINT prompt, UINT type, UINT help) {
  WCHAR text[128];
  LoadStringW(g_instance, prompt, text, 128);
  return MessageBoxW(NULL, text, L"winres", type) + (int)help;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPSTR command, int show) {
  (void)previous;
  (void)command;
  g_instance = instance;
  constants();
  chosen(show);
  wrapped();
  escaped();
  through_thunks();
  return AfxMessageBox(IDS_PROMPT, MB_OK, 0);
}
