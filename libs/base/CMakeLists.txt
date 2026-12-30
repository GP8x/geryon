add_library(geryon_base
  src/confine.cc
  src/error.cc
  src/file.cc
  src/hash.cc
  src/java_char.cc
  src/java_uri.cc
  src/log.cc
  src/mapped_file.cc
  src/paths.cc
  src/process.cc
  src/strings.cc
  src/version.cc)
add_library(geryon::base ALIAS geryon_base)
target_include_directories(geryon_base PUBLIC include PRIVATE src)
target_link_libraries(geryon_base PUBLIC Threads::Threads PRIVATE OpenSSL::Crypto)
geryon_target_defaults(geryon_base)
target_compile_definitions(geryon_base PRIVATE GERYON_VERSION_STRING="${PROJECT_VERSION}")

# The applications' operator new. Not a part of the library: it replaces new for a whole process,
# and sanitizers have their own.
add_library(geryon_allocator OBJECT src/allocator.cc)
geryon_target_defaults(geryon_allocator)
function(geryon_use_allocator target)
  if(NOT GERYON_SANITIZE)
    target_sources(${target} PRIVATE $<TARGET_OBJECTS:geryon_allocator>)
  endif()
endfunction()
