# Fails when docs/reference/commands.md differs from `geryon --list-commands`: the
# commands the action map and the keymaps may name.
execute_process(COMMAND "${GUI}" --list-commands
  OUTPUT_VARIABLE actual RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "geryon --list-commands failed (${rc})")
endif()
file(READ "${EXPECTED}" expected)
if(NOT actual STREQUAL expected)
  message(FATAL_ERROR
    "${EXPECTED} is out of date. Regenerate it with:\n"
    "  QT_QPA_PLATFORM=offscreen geryon --list-commands > docs/reference/commands.md")
endif()
