/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __GESTALT_H__
#define __GESTALT_H__
#include "MacTypes.h"
typedef CALLBACK_API(OSErr, SelectorFunctionProcPtr)(OSType selector, long *response);
typedef SelectorFunctionProcPtr SelectorFunctionUPP;
enum { gestaltSystemVersion = 0x73797376, gestaltSystemVersionMajor = 0x73797331, gestaltPhysicalRAMSize = 0x72616D20,
       gestaltProcessorType = 0x70726F63, gestaltNativeCPUtype = 0x63707574 };
enum { gestaltCPU601 = 0x0101, gestaltCPU603 = 0x0103, gestaltCPU604 = 0x0104, gestaltCPU750 = 0x0108, gestaltCPUG4 = 0x010C, gestaltCPU970 = 0x0139 };
EXTERN_API(OSErr) Gestalt(OSType selector, long *response);
EXTERN_API(OSErr) NewGestalt(OSType selector, SelectorFunctionUPP gestaltFunction);
#endif
