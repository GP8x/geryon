/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __CONDITIONALMACROS_H__
#define __CONDITIONALMACROS_H__
#include <TargetConditionals.h>
#define TARGET_RT_MAC_CFM 0
#define TARGET_RT_MAC_MACHO 1
#define TYPE_BOOL 1
#define TYPE_LONGLONG 1
#define PRAGMA_STRUCT_ALIGN 1
#define PRAGMA_ONCE 0
#define FUNCTION_PASCAL 0
#define pascal
#define EXTERN_API(_type) extern _type
#define EXTERN_API_C(_type) extern _type
#define EXTERN_API_STDCALL(_type) extern _type
#define CALLBACK_API(_type, _name) _type (*_name)
#define CALLBACK_API_C(_type, _name) _type (*_name)
#define ONEWORDINLINE(w1)
#define TWOWORDINLINE(w1, w2)
#define AVAILABLE_MAC_OS_X_VERSION_10_0_AND_LATER
#define DEPRECATED_IN_MAC_OS_X_VERSION_10_4_AND_LATER
#endif
