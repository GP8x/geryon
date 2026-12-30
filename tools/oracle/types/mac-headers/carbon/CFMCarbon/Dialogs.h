/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __DIALOGS_H__
#define __DIALOGS_H__
#include "MacTypes.h"
#include "MacWindows.h"
#include "Controls.h"
typedef DialogPtr DialogRef;
typedef SInt16 DialogItemIndex;
typedef SInt16 DialogItemType;
typedef SInt16 AlertType;
enum { kAlertStopAlert = 0, kAlertNoteAlert = 1, kAlertCautionAlert = 2, kAlertPlainAlert = 3 };
enum { ctrlItem = 4, btnCtrl = 0, chkCtrl = 1, radCtrl = 2, resCtrl = 3, statText = 8, editText = 16, iconItem = 32, picItem = 64, userItem = 0, itemDisable = 128 };
typedef CALLBACK_API(Boolean, ModalFilterProcPtr)(DialogRef theDialog, EventRecord *theEvent, DialogItemIndex *itemHit);
typedef CALLBACK_API(void, UserItemProcPtr)(DialogRef theDialog, DialogItemIndex itemNo);
typedef ModalFilterProcPtr ModalFilterUPP;
struct AlertStdAlertParamRec {
  Boolean movable; Boolean helpButton; ModalFilterUPP filterProc;
  ConstStringPtr defaultText; ConstStringPtr cancelText; ConstStringPtr otherText;
  SInt16 defaultButton; SInt16 cancelButton; UInt16 position;
};
typedef struct AlertStdAlertParamRec AlertStdAlertParamRec;
typedef AlertStdAlertParamRec *AlertStdAlertParamPtr;
struct AlertTemplate { Rect boundsRect; SInt16 itemsID; UInt16 stages; };
typedef struct AlertTemplate AlertTemplate;
EXTERN_API(DialogRef) GetNewDialog(SInt16 dialogID, void *dStorage, WindowRef behind);
EXTERN_API(void) ModalDialog(ModalFilterUPP modalFilter, DialogItemIndex *itemHit);
EXTERN_API(OSErr) StandardAlert(AlertType inAlertType, ConstStr255Param inError, ConstStr255Param inExplanation, const AlertStdAlertParamRec *inAlertParam, SInt16 *outItemHit);
#endif
