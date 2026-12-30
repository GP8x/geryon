# Installing Geryon, and the Debian packages CPack makes of it for the release and architecture
# it's built on (the `package` preset; tools/package/build-debs.sh):
#   geryon          the app and geryon-cli, Qt-ADS's library, the example scripts and the Python
#                   stubs an editor reads, a desktop entry and icon
#   python3-geryon  the geryon module for the system's Python
include_guard(GLOBAL)

# --- what's installed, under /usr -------------------------------------------------------------

set(_geryon_private_libdir "lib/geryon")  # Qt-ADS, which Geryon builds and nothing else uses
file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/packaging")

if(GERYON_BUILD_GUI)
  set_target_properties(geryon PROPERTIES INSTALL_RPATH "\$ORIGIN/../${_geryon_private_libdir}")
  install(TARGETS geryon RUNTIME DESTINATION bin COMPONENT app)
  install(TARGETS qtadvanceddocking-qt6 LIBRARY DESTINATION "${_geryon_private_libdir}" NAMELINK_SKIP COMPONENT app)
  install(FILES "${PROJECT_SOURCE_DIR}/packaging/geryon.desktop" DESTINATION share/applications COMPONENT app)
  install(FILES "${PROJECT_SOURCE_DIR}/resources/icons/geryon.svg" DESTINATION share/icons/hicolor/scalable/apps COMPONENT app)
  # 16 and 22 simplified to stay sharp; the rest drawn from geryon.svg, for renderers without its blur
  foreach(size 16 22 24 32 48 64 128 256 512)
    install(FILES "${PROJECT_SOURCE_DIR}/resources/icons/geryon/${size}.png"
            DESTINATION share/icons/hicolor/${size}x${size}/apps RENAME geryon.png COMPONENT app)
  endforeach()
endif()
install(TARGETS geryon-cli RUNTIME DESTINATION bin COMPONENT app)
install(DIRECTORY "${PROJECT_SOURCE_DIR}/examples/scripts/" DESTINATION share/geryon/examples/scripts COMPONENT app
        PATTERN "__pycache__" EXCLUDE)
if(GERYON_BUILD_SCRIPTING)
  install(DIRECTORY "${GERYON_STUBS}/" DESTINATION share/geryon/stubs COMPONENT app)
  install(TARGETS geryon_python_module LIBRARY DESTINATION lib/python3/dist-packages COMPONENT python)
  install(DIRECTORY "${PROJECT_SOURCE_DIR}/python/geryon/" DESTINATION lib/python3/dist-packages/geryon COMPONENT python
          PATTERN "__pycache__" EXCLUDE)
  # What an editor reads of it, as the wheel has it: the module's stub, and that it's typed.
  install(FILES "${GERYON_STUBS}/geryon/__init__.pyi" DESTINATION lib/python3/dist-packages/geryon COMPONENT python)
  file(WRITE "${CMAKE_BINARY_DIR}/packaging/py.typed" "")
  install(FILES "${CMAKE_BINARY_DIR}/packaging/py.typed" DESTINATION lib/python3/dist-packages/geryon COMPONENT python)
endif()

set(_geryon_copyright "${CMAKE_BINARY_DIR}/packaging/copyright")
execute_process(COMMAND "${Python3_EXECUTABLE}" -I "${PROJECT_SOURCE_DIR}/tools/package/make_copyright.py"
                        --source "${PROJECT_SOURCE_DIR}" --out "${_geryon_copyright}" COMMAND_ERROR_IS_FATAL ANY)
install(FILES "${_geryon_copyright}" DESTINATION share/doc/geryon COMPONENT app)
install(FILES "${_geryon_copyright}" DESTINATION share/doc/python3-geryon COMPONENT python)

# --- the packages -----------------------------------------------------------------------------

# The release they're for, from the machine's os-release: a deb installs only on its release.
file(STRINGS /etc/os-release _geryon_os REGEX "^(ID|VERSION_ID)=")
set(_geryon_distro "")
set(_geryon_distro_version "")
foreach(_line IN LISTS _geryon_os)
  if(_line MATCHES "^ID=\"?([a-z]+)")
    set(_geryon_distro "${CMAKE_MATCH_1}")
  elseif(_line MATCHES "^VERSION_ID=\"?([0-9.]+)")
    set(_geryon_distro_version "${CMAKE_MATCH_1}")
  endif()
endforeach()
if(NOT _geryon_distro OR NOT _geryon_distro_version)
  message(FATAL_ERROR "GERYON_PACKAGE: /etc/os-release doesn't say which release this is")
endif()

# Qt's plugins, which nothing links and so dpkg-shlibdeps doesn't see: the package that holds
# each on this release (names differ between releases).
execute_process(COMMAND dpkg-architecture -qDEB_HOST_MULTIARCH OUTPUT_VARIABLE _geryon_multiarch OUTPUT_STRIP_TRAILING_WHITESPACE
                COMMAND_ERROR_IS_FATAL ANY)
function(_geryon_plugin_package out plugin)
  file(GLOB _found "/usr/lib/${_geryon_multiarch}/qt6/plugins/${plugin}")
  if(NOT _found)
    set(${out} "" PARENT_SCOPE)
    return()
  endif()
  list(GET _found 0 _file)
  execute_process(COMMAND dpkg-query -S "${_file}" OUTPUT_VARIABLE _owner OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE _rc)
  string(REGEX MATCH "^[^:,]+" _name "${_owner}")
  if(NOT _rc EQUAL 0 OR NOT _name)
    message(FATAL_ERROR "GERYON_PACKAGE: no package holds ${_file}")
  endif()
  set(${out} "${_name}" PARENT_SCOPE)
endfunction()
set(_geryon_depends "")
foreach(plugin IN ITEMS sqldrivers/libqsqlite.so iconengines/libqsvgicon.so platforms/libqxcb.so)
  _geryon_plugin_package(_pkg "${plugin}")
  if(NOT _pkg)
    message(FATAL_ERROR "GERYON_PACKAGE: Qt's ${plugin} isn't installed here, so the package can't name what holds it")
  endif()
  # One of the libraries Geryon links (dpkg-shlibdeps names those, with their versions).
  if(NOT _pkg MATCHES "^libqt6(core|gui|widgets)6(t64)?$")
    list(APPEND _geryon_depends "${_pkg}")
  endif()
endforeach()
_geryon_plugin_package(_geryon_wayland platforms/libqwayland*.so)
list(REMOVE_DUPLICATES _geryon_depends)
list(JOIN _geryon_depends ", " _geryon_depends)

set(CPACK_GENERATOR DEB)
set(CPACK_PACKAGE_NAME geryon)
# Each package's description starts with its own summary (CPack would put the project's first).
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "")
set(CPACK_PACKAGE_VENDOR "Geryon")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGING_INSTALL_PREFIX /usr)
set(CPACK_STRIP_FILES ON)
set(CPACK_DEB_COMPONENT_INSTALL ON)
set(CPACK_COMPONENTS_ALL app)
if(GERYON_BUILD_SCRIPTING)
  list(APPEND CPACK_COMPONENTS_ALL python)
endif()
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "GP8x <GP8x@users.noreply.github.com>")
set(CPACK_DEBIAN_PACKAGE_RELEASE "1~${_geryon_distro}${_geryon_distro_version}")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_PRIORITY optional)

set(CPACK_DEBIAN_APP_PACKAGE_NAME geryon)
set(CPACK_DEBIAN_APP_PACKAGE_SECTION devel)
set(CPACK_DEBIAN_APP_PACKAGE_DEPENDS "${_geryon_depends}")
if(_geryon_wayland)
  set(CPACK_DEBIAN_APP_PACKAGE_RECOMMENDS "${_geryon_wayland}")
endif()
set(CPACK_DEBIAN_APP_PACKAGE_SUGGESTS "python3-geryon")
set(CPACK_COMPONENT_APP_DESCRIPTION "native reverse-engineering workbench, compatible with Ghidra projects
Geryon disassembles, decompiles and annotates programs, and reads and writes Ghidra's project
and program databases, so Ghidra opens what it saves. It's a native Qt application with a
command-line tool (geryon-cli) and Python scripting.
.
Geryon uses an installed Ghidra 12.2 for its languages and decompiler; Ghidra isn't packaged
here. Its first run asks where Ghidra is.")

set(CPACK_DEBIAN_PYTHON_PACKAGE_NAME python3-geryon)
set(CPACK_DEBIAN_PYTHON_PACKAGE_SECTION python)
set(CPACK_DEBIAN_PYTHON_PACKAGE_DEPENDS "python3 (>= 3.12)")
set(CPACK_COMPONENT_PYTHON_DESCRIPTION "Python 3 module for Geryon
The geryon module reads and edits Ghidra projects and programs from Python, as Geryon's own
scripts do, without the app. Like Geryon it uses an installed Ghidra 12.2.")

include(CPack)
