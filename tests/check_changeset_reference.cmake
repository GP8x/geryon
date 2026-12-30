# Fails when docs/reference/changeset.md differs from `geryon-cli changeset reference`.
execute_process(COMMAND "${CLI}" changeset reference
  OUTPUT_VARIABLE actual RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "geryon-cli changeset reference failed (${rc})")
endif()
file(READ "${EXPECTED}" expected)
if(NOT actual STREQUAL expected)
  message(FATAL_ERROR
    "${EXPECTED} is out of date. Regenerate it with:\n"
    "  geryon-cli changeset reference > docs/reference/changeset.md")
endif()
