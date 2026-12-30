cmake_minimum_required(VERSION 3.28)

project(Geryon
  VERSION 0.1.0
  DESCRIPTION "Native reverse-engineering workbench, compatible with Ghidra projects"
  LANGUAGES C CXX)

# C++23, limited to what GCC 13 and Qt 6.4 support.
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# No C++ modules here: skip the per-source module scan, a second preprocessing pass per file.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(GERYON_BUILD_GUI "Build the Qt GUI (apps/geryon)" ON)
option(GERYON_BUILD_TESTS "Build the test suites" ON)
option(GERYON_BUILD_SCRIPTING "Build Python scripting (libs/script and the geryon module)" ON)
option(GERYON_WERROR "Treat warnings in Geryon's own code as errors" OFF)
option(GERYON_PACKAGE "Install rules and the Debian packages (cpack): the package preset" OFF)
set(GERYON_SANITIZE "" CACHE STRING
  "Sanitizers to enable, as a ;-list: address, undefined, thread (empty = none)")
set(GERYON_GHIDRA_CPP_VERSION "" CACHE STRING
  "Vendored Ghidra C++ release to build against (empty = newest in third_party/ghidra-cpp)")

include(GeryonCompilerFlags)
include(GeryonDeps)
include(GhidraCpp)

if(GERYON_BUILD_TESTS)
  enable_testing()
endif()

add_subdirectory(third_party)
add_subdirectory(compat)
add_subdirectory(libs)
add_subdirectory(apps)

if(GERYON_BUILD_TESTS)
  add_subdirectory(tests)
endif()

if(GERYON_PACKAGE)
  include(Packaging)
endif()
