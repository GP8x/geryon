# Qt Advanced Docking System, built from the vendored release with its own
# CMake as a shared library, so its LGPL-2.1 terms (relinking) hold.

# Its Linux floating title bar uses Qt's bare `signals`/`emit` keywords, so the project-wide
# QT_NO_KEYWORDS is lifted for this directory only; the vendored tree stays
# byte-identical. Its public headers use Q_SIGNALS/Q_SLOTS, so Geryon code including them
# keeps QT_NO_KEYWORDS.
get_directory_property(_qtads_defs COMPILE_DEFINITIONS)
list(REMOVE_ITEM _qtads_defs QT_NO_KEYWORDS)
set_directory_properties(PROPERTIES COMPILE_DEFINITIONS "${_qtads_defs}")

set(QT_VERSION_MAJOR 6)
set(BUILD_STATIC OFF)
set(BUILD_EXAMPLES OFF)
set(QT_NO_PRIVATE_MODULE_WARNING ON)  # it uses Qt's private GUI headers on Linux, by design
add_subdirectory(5.1.1)
target_compile_options(qtadvanceddocking-qt6 PRIVATE -w)  # vendored code's warnings are its own
# CDockManager's destructor reaches itself through a QPointer from its base class's
# destructor, after the derived part is gone; UBSan's vptr check reports that downcast.
# Upstream's, harmless, and not Geryon's to change: only that one check is off for Qt-ADS.
if("undefined" IN_LIST GERYON_SANITIZE)
  target_compile_options(qtadvanceddocking-qt6 PRIVATE -fno-sanitize=vptr)
endif()
