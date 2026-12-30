# The Java fallback: headless Ghidra commands and their output.
add_library(geryon_fallback src/fallback.cc src/ghidra_scripts.cc)
add_library(geryon::fallback ALIAS geryon_fallback)
target_include_directories(geryon_fallback PUBLIC include PRIVATE src)
target_link_libraries(geryon_fallback PUBLIC geryon::base geryon::settings geryon::ghidra_env geryon::project)
geryon_target_defaults(geryon_fallback)
