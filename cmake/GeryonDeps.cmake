# Third-party dependencies.
#
# Policy: use the distribution's packages. A FetchContent fallback is added for a
# dependency only when a supported distro lacks it, pinned by URL and SHA-256, and only
# after the download has been approved. None is needed.

include_guard(GLOBAL)

find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)
find_package(LibLZMA REQUIRED)                       # liblzma-dev (.gnu_debugdata)
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)  # libssl-dev (SHA-256)
find_package(EXPAT 2.5 REQUIRED)                     # libexpat1-dev (project property files)
find_package(LibArchive 3.6 REQUIRED)                # libarchive-dev (containers)
find_package(Python3 3.12 REQUIRED COMPONENTS Interpreter)
if(GERYON_BUILD_SCRIPTING)
  # python3-dev: the system interpreter the apps embed and the headers the `geryon`
  # module builds against. nanobind's CMake asks for it under this name.
  # Development.SABIModule is what the wheel's module builds against: the stable ABI, so one
  # wheel serves every CPython from 3.12 on.
  find_package(Python 3.12 REQUIRED COMPONENTS Interpreter Development.Module Development.Embed Development.SABIModule)
  # nanobind, vendored: its functions and suffix variables, for every directory.
  set(GERYON_NANOBIND_VERSION "3.1.0")
  include("${PROJECT_SOURCE_DIR}/third_party/nanobind/${GERYON_NANOBIND_VERSION}/cmake/nanobind-config.cmake")
endif()

find_package(tomlplusplus 3.3 CONFIG REQUIRED)    # libtomlplusplus-dev
# toml++ is used header-only (its upstream default). The distro target also links a
# prebuilt libtomlplusplus.so, which ties us to the compiler that built it (GCC 13 can't
# link Ubuntu 26.04's GCC 15 build), so only its include directories are taken.
get_target_property(_toml_include tomlplusplus::tomlplusplus INTERFACE_INCLUDE_DIRECTORIES)
add_library(geryon_tomlplusplus INTERFACE)
add_library(geryon::tomlplusplus ALIAS geryon_tomlplusplus)
target_include_directories(geryon_tomlplusplus SYSTEM INTERFACE ${_toml_include})
target_compile_definitions(geryon_tomlplusplus INTERFACE TOML_HEADER_ONLY=1)
find_package(CLI11 2.4 CONFIG REQUIRED)           # libcli11-dev
find_package(nlohmann_json 3.11 CONFIG REQUIRED)  # nlohmann-json3-dev
# The AI's: its transport, HTTP/2 by nghttp2 (libcurl4-openssl-dev), and the Secret Service
# that keeps API keys (libsecret-1-dev).
find_package(CURL 8.0 REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBSECRET REQUIRED IMPORTED_TARGET libsecret-1)

if(GERYON_BUILD_TESTS)
  find_package(doctest 2.4 CONFIG REQUIRED)       # doctest-dev
endif()

if(GERYON_BUILD_GUI)
  find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets Svg DBus)  # qt6-base-dev, qt6-svg-dev
endif()
# BinDiff's result files: SQLite through Qt's SQL module and its SQLite driver, which
# come with qt6-base-dev; without them `.BinDiff` files aren't read or written.
find_package(Qt6 6.4 QUIET COMPONENTS Core Sql)
