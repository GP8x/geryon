"""Scripts' own settings: ``gy.setting`` declares one, ``gy.settings`` reads them."""

import json
import os
import re
import sys
from typing import Any

import _geryon

# What each declared, by key: its default, where there is no application to keep it.
_declared = {}


def _owner(globals_):
    """The script's or extension's name, as a settings key segment: its file's, an extension's
    module's (a package's, for what is in it), or its module's."""
    module = globals_.get("__name__") or "script"
    if module.startswith("geryon_extension_"):
        name = module.split(".")[1]
    else:
        file = globals_.get("__file__") or ""
        name = os.path.splitext(os.path.basename(file))[0]
        if name == "__init__":
            name = os.path.basename(os.path.dirname(file))
        name = name or module.rpartition(".")[2]
    name = re.sub(r"[^a-z0-9_]", "_", name.lower())
    return name if name and not name[0].isdigit() else "s" + name


def setting(name: str, default: "bool | int | float | str | list[str]", *, doc: str, choices: "list[str] | None" = None,
            minimum: "float | None" = None, maximum: "float | None" = None, title: "str | None" = None) -> str:
    """Declares a setting of the script's (or the extension's) own, and gives its key,
    ``scripts.<the file's name>.<name>``. In the application it is in Settings, Scripting ▸
    Python, on a card named for the script, set for the user, a project or a program as any
    setting is, and kept in the settings files. ``title`` is what its row there says, in a few
    words; without one it says the script's name and the setting's ("Sizes ▸ Least").
    Its type is its default's: a bool, an int, a float, text (one of ``choices``, if given) or a
    list of text. Declaring it again is nothing.

    >>> depth = gy.setting("depth", 3, doc="How many calls deep to follow.", minimum=1)
    >>> gy.settings[depth]
    3
    """
    owner = _owner(sys._getframe(1).f_globals)
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
        raise ValueError(f"a setting's name is lower case letters, digits and _, starting with a letter: not {name!r}")
    if isinstance(default, bool):
        kind = "bool"
    elif isinstance(default, int):
        kind = "int"
    elif isinstance(default, float):
        kind = "float"
    elif isinstance(default, str):
        kind = "str"
        if choices is not None and default not in choices:
            raise ValueError(f"{name}: its default {default!r} is one of its choices")
    elif isinstance(default, (list, tuple)) and all(isinstance(item, str) for item in default):
        kind, default = "list", list(default)
    else:
        raise TypeError(f"{name}: a setting's default is a bool, an int, a float, text, or a list of text")
    key = f"scripts.{owner}.{name}"
    _declared[key] = default
    _geryon._declare_setting(key, kind, default, doc, f"Scripts/{owner}", list(choices or []), minimum, maximum, title or "")
    return key


class Settings:
    """The settings scripts declared, and any other, by key: as they stand for the program in
    front (its project's and its own settings over the user's), or for the user where there is
    none. ``gy.settings``. ``gy.settings.show(key)`` opens the Settings window at one.

    >>> gy.settings["scripts.sizes.least"]
    >>> gy.settings.get("scripts.sizes.least", program=p)
    >>> gy.settings.show("listing.hover.delay")
    """

    def get(self, key: str, default: Any = None, *, program: "Program | None" = None) -> Any:
        """A setting's value as it stands for a program (the one in front, if none is given),
        or ``default`` for one that isn't declared."""
        import geryon

        value = _geryon._setting(key, program if program is not None else geryon.program)
        if value is None:
            return _declared.get(key, default)
        return value

    def show(self, key: str) -> None:
        """Opens the Settings window at a setting's row, lit, as a ``geryon://settings/`` link
        to it does: a script's own (the key ``gy.setting`` gave) or any other. Outside the
        application there is no Settings window: it raises ``RuntimeError``.

        >>> gy.settings.show("listing.hover.delay")
        """
        if not isinstance(key, str):
            raise TypeError("gy.settings.show() takes a setting's key")
        if not _geryon._has_ui():
            raise RuntimeError("gy.settings.show() needs Geryon's window: the Settings window is there")
        if _geryon._setting(key, None) is None:
            import geryon

            raise geryon.NotFound(f"no setting is called {key}")
        _geryon._ui("settings.show", json.dumps({"key": key}))

    def __getitem__(self, key: str) -> Any:
        """A setting's value as it stands for the program in front; ``NotFound`` for one that
        isn't declared."""
        value = self.get(key, _MISSING)
        if value is _MISSING:
            import geryon

            raise geryon.NotFound(f"no setting is called {key}")
        return value

    def __repr__(self) -> str:
        return "<Settings>"


_MISSING = object()
settings = Settings()
