/* The resource ids winres.rc defines and winres.c and winres_thunk.c load (the winres family). */
#ifndef WINRES_IDS_H
#define WINRES_IDS_H

#define IDI_APP 1            /* a group icon of two images */
#define IDC_POINTER 2        /* a group cursor */
#define IDM_SMALL 1          /* LoadMenuA looks for menus as a table: item 1 of "table 1" */
#define IDD_MAIN 101         /* Rsrc_Dialog_65 */
#define IDB_LOGO 110         /* Rsrc_Bitmap_6e */
#define IDM_MAIN 120         /* Rsrc_Menu_78 */
#define IDA_KEYS 130         /* Rsrc_Accelerator_82 */
#define IDR_SOUND 140        /* a WAVE: Rsrc_WAVE_8c */
#define IDD_ABOUT 171        /* Rsrc_Dialog_ab */
#define IDR_DATA 300         /* Rsrc_RC_Data_12c */

/* Strings, 16 to a table: table 1 holds 0-15, table 2 16-31, and so on. */
#define IDS_FIRST 1
#define IDS_LOCAL_A 3
#define IDS_MASKED 5         /* 0x205 masked with 0x1ff */
#define IDS_THUNK 6
#define IDS_ESCAPED 7
#define IDS_LOCAL_B 11
#define IDS_SECOND_TABLE 17
#define IDS_WRAPPED 20
#define IDS_NESTED 24
#define IDS_TABLE_BOUNDARY 32  /* item 0 of table 3, and item 16 of table 2 */
#define IDS_PROMPT 40
#define IDS_HUNDRED 100
#define IDS_DIALOG_TITLE 101   /* the same id as IDD_MAIN */

#endif
