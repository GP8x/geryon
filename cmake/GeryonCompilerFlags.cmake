# Compiler and linker configuration shared by every target.
#
# Hardening and sanitizers apply to all code, vendored code included.
# Warnings apply only to Geryon's own targets, through geryon_target_defaults().

include_guard(GLOBAL)
include(CheckCXXCompilerFlag)
include(CheckLinkerFlag)
include(CheckPIESupported)

check_pie_supported()

# Qt's signals/slots/emit macros break GLib and CPython headers.
add_compile_definitions(QT_NO_KEYWORDS)

# --- ccache and mold --------------------------------------------------------------------
find_program(GERYON_CCACHE ccache)
if(GERYON_CCACHE AND NOT CMAKE_CXX_COMPILER_LAUNCHER)
  set(CMAKE_C_COMPILER_LAUNCHER "${GERYON_CCACHE}")
  set(CMAKE_CXX_COMPILER_LAUNCHER "${GERYON_CCACHE}")
endif()

check_linker_flag(CXX "-fuse-ld=mold" GERYON_HAVE_MOLD)
if(GERYON_HAVE_MOLD)
  add_link_options(-fuse-ld=mold)
endif()

# --- Hardening ------------------------------------------------------------------
add_compile_options(-fstack-protector-strong -fstack-clash-protection)
add_compile_definitions(_GLIBCXX_ASSERTIONS)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
  add_compile_options(-fcf-protection=full)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
  add_compile_options(-mbranch-protection=standard)
endif()

add_link_options(LINKER:-z,relro LINKER:-z,now LINKER:-z,noexecstack)

# _FORTIFY_SOURCE needs optimization and conflicts with ASan's interceptors.
set(_geryon_asan OFF)
if("address" IN_LIST GERYON_SANITIZE)
  set(_geryon_asan ON)
endif()
if(NOT _geryon_asan)
  add_compile_options(
    "$<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>"
    "$<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>")
endif()

# --- Sanitizers -------------------------------------------------------------------------
if(GERYON_SANITIZE)
  if("thread" IN_LIST GERYON_SANITIZE AND _geryon_asan)
    message(FATAL_ERROR "GERYON_SANITIZE: 'thread' cannot be combined with 'address'")
  endif()
  list(JOIN GERYON_SANITIZE "," _geryon_sanitizers)
  add_compile_options(-fsanitize=${_geryon_sanitizers} -fno-omit-frame-pointer
                      -fno-sanitize-recover=all)
  add_link_options(-fsanitize=${_geryon_sanitizers})
endif()

# --- Warnings for Geryon's own code -----------------------------------------------------
# -Wnull-dereference is deliberately absent: it is flow-sensitive and, with GCC 13 at -O2,
# reports false positives inside libstdc++ (std::vector<std::string> relocation), which
# -Werror turns into build failures. ASan/UBSan and clang-tidy cover null dereferences.
set(GERYON_WARNINGS
  -Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor -Woverloaded-virtual
  -Wimplicit-fallthrough -Wformat=2 -Wcast-qual -Wundef)

function(geryon_target_defaults target)
  target_compile_options(${target} PRIVATE ${GERYON_WARNINGS})
  if(GERYON_WERROR)
    target_compile_options(${target} PRIVATE -Werror)
  endif()
endfunction()
