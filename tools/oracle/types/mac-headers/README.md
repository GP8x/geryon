# Hand-written Mac framework headers

Two of Ghidra's parser profiles, `MacOSX_Cocoa` and `objc_mac_carbon`, are written against Apple
frameworks whose headers aren't open source. Geryon's parser check parses them with a small
hand-written set instead: these files were written for it and are not Apple's headers.
They declare a representative part of each framework (its basic types, structures with packing
and bit-fields, enums of flags, callbacks, prototypes, inline functions and, for Cocoa,
Objective-C interfaces and protocols) so the two parsers can be compared on them.

- `cocoa/Frameworks`: what `MacOSX_Cocoa`'s `System\Library\Frameworks` include path finds
  (Cocoa, Foundation, AppKit, CoreData and CoreFoundation, each a folder of its headers).
- `carbon/CFMCarbon`: what `objc_mac_carbon`'s `Developer\Headers\CFMCarbon` include path finds,
  47 of the 356 headers the profile lists; the rest are missing for Ghidra and Geryon alike.

Both profiles' `usr/include` paths are mapped to Apple's Mac OS X 10.5 open-source headers
(the profile's own SDK for Cocoa, a stand-in for 10.4u's for Carbon), and their gcc
include paths to that release's gcc headers. With `parse-check.py` (paths for your machine):

    --map '<PathToSDK>\MacOSX10.5.sdk\usr\include=<10.5>/usr/include'
    --map '<PathToSDK>\MacOSX10.5.sdk\usr\lib\gcc\i686-apple-darwin9\4.0.1\include=<10.5>/usr/lib/gcc/i686-apple-darwin9/4.0.1/include'
    --map '<PathToSDK>\MacOSX10.5.sdk\System\Library\Frameworks=<repo>/tools/oracle/types/mac-headers/cocoa/Frameworks'
    --map 'Cocoa\=Cocoa/'
    --map 'T:\SDKs\MacOSX10.4u.sdk\usr\include=<10.5>/usr/include'
    --map 'T:\SDKs\MacOSX10.4u.sdk\Developer\Headers\CFMCarbon=<repo>/tools/oracle/types/mac-headers/carbon/CFMCarbon'
    --map 'T:\SDKs\MacOSX10.4u.sdk\usr\lib\gcc\powerpc-apple-darwin8\4.0.1\include=<10.5>/usr/lib/gcc/i686-apple-darwin9/4.0.1/include'
    --map 'objc\=objc/'

`objc_mac_carbon` stops in the C parser in 10.5's `libkern/ppc/OSByteOrder.h`, as Ghidra does;
its extended job (`parse-extended.jsonl`) leaves that header out by its guard.
