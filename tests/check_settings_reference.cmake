# Fails when docs/reference/settings.md differs from `geryon-cli config reference`.
execute_process(COMMAND "${CLI}" config reference
  OUTPUT_VARIABLE actual RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "geryon-cli config reference failed (${rc})")
endif()
file(READ "${EXPECTED}" expected)
if(NOT actual STREQUAL expected)
  message(FATAL_ERROR
    "${EXPECTED} is out of date. Regenerate it with:\n"
    "  geryon-cli config reference > docs/reference/settings.md")
endif()
