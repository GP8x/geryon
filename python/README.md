# Python package (`geryon`)

The `geryon` Python package (imported as `gy`). See `docs/reference/scripting/index.md`.

- `geryon/`: the package's Python half. The build embeds these sources in `libs/script`
  (`tools/build/embed_python.py`), so the apps carry the package inside them; a file added
  here is added to `libs/script/CMakeLists.txt` too.
- The native half is the module `_geryon` (`libs/script/src/module.cc`, nanobind).
- The stable-ABI wheel for `import geryon` from a venv is made by `tools/build/make_wheel.py`.
