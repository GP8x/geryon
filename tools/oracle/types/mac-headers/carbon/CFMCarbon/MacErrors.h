/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __MACERRORS_H__
#define __MACERRORS_H__
#include "MacTypes.h"
enum {
  paramErr = -50, noHardwareErr = -200, notEnoughHardwareErr = -201, userCanceledErr = -128,
  qErr = -1, vTypErr = -2, corErr = -3, unimpErr = -4, SlpTypeErr = -5, seNoDB = -8,
  controlErr = -17, statusErr = -18, readErr = -19, writErr = -20, badUnitErr = -21,
  dirFulErr = -33, dskFulErr = -34, nsvErr = -35, ioErr = -36, bdNamErr = -37, fnOpnErr = -38,
  eofErr = -39, posErr = -40, mFulErr = -41, tmfoErr = -42, fnfErr = -43, wPrErr = -44,
  memFullErr = -108, nilHandleErr = -109, memWZErr = -111, resNotFound = -192, resFNotFound = -193
};
enum { kATSUInvalidTextLayoutErr = -8790, kATSUInvalidStyleErr = -8791, kATSULastErr = -8809 };
#endif
