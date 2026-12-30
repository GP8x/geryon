"""Function ID databases: ``gy.fid``.

A Function ID database (``.fidb``) names library functions in programs that were linked against
them statically: each function's hash, with its callers' and callees', looked up in the databases
the Function ID analyzer uses (Settings > Analysis > Function ID). Here a script makes one,
populates a library in it from object files and static libraries (imported and analyzed in
memory, nothing saved to a project) or from a project folder's programs, searches it, sets the
flags that keep a record from misnaming functions, and saves it as Ghidra writes it.

    >>> db = gy.fid.create("/tmp/mingw.fidb")
    >>> result = db.populate("libgcc", "13", "x86_64-posix", "x86:LE:64:default",
    ...                      files=["/usr/lib/gcc/x86_64-w64-mingw32/13-posix/libgcc.a"])
    >>> result["counts"]["INCLUDED"], result["most_called"][:3]
    >>> db.find(name="memcpy")
    >>> db.set_flags(db.find(name="__chkstk")[0]["id"], auto_fail=True)
    >>> db.save()
    >>> db.save_read_only("/tmp/mingw.fidbf")      # a raw copy, as Ghidra ships its own
    >>> gy.fid.hash(fn)                            # a function's hash, or None if it's too short
    >>> gy.fid.explain(fn)["outcome"]              # what the analyzer makes of it, and why

Hashes are Java's signed 64-bit values; ``hex(h & (2**64 - 1))`` shows one as Ghidra does.
"""

from collections.abc import Iterable
from typing import Any

import _geryon

__all__ = ["Database", "create", "open", "hash", "explain"]

_FLAGS = ("auto_pass", "auto_fail", "force_specific", "force_relation")


class Database:
    """A Function ID database open to read and change. Changes are kept in memory until
    :meth:`save`."""

    def __init__(self, handle):
        self._db = handle

    def __repr__(self) -> str:
        return f"<gy.fid.Database {self.path}>"

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @property
    def path(self) -> str:
        """The file it was opened from (or last saved to)."""
        return self._db.path

    @property
    def libraries(self) -> list[dict[str, Any]]:
        """Its libraries: family, version, variant, language, compiler specs and source
        languages, and ``name`` ("family version variant")."""
        return self._db.libraries()

    def find(self, name: str | None = None, *, regex: str | None = None, path: str | None = None,
             full_hash: int | None = None, specific_hash: int | None = None, id: int | None = None) -> list[dict[str, Any]]:
        """Function records every given test passes: ``name`` contained in the name, ``regex``
        matching it whole, ``path`` contained in the domain path, the hashes, the record's id.
        With none, every record."""
        return self._db.find(name, regex, path, full_hash, specific_hash, id)

    def set_flags(self, record: int | dict, **flags: bool) -> dict[str, Any]:
        """Sets or clears a record's flags (``auto_pass``, ``auto_fail``, ``force_specific``,
        ``force_relation``) and gives the record as it now is."""
        unknown = set(flags) - set(_FLAGS)
        if unknown:
            raise ValueError(f"no flag {', '.join(sorted(unknown))} ({', '.join(_FLAGS)})")
        rid = record["id"] if isinstance(record, dict) else record
        return self._db.set_flags(rid, {k: bool(v) for k, v in flags.items()})

    def populate(self, family: str, version: str, variant: str, language: str, *,
                 files: Iterable[str] | None = None, project=None, folder: str = "/",
                 compiler_specs: str | Iterable[str] = "", source_languages: str | Iterable[str] = "",
                 common_symbols: Iterable[str] = (), base_library: str | None = None) -> dict[str, Any]:
        """Adds a library from ``files`` (object files, static libraries and folders of them,
        each imported and analyzed in memory with the preparation analyzers of Settings >
        Analysis > Function ID) or from a ``project``'s ``folder`` (its programs as they're
        stored, as Ghidra's Populate does). Only programs of ``language`` (and of the compiler
        specs and source languages, where given) are taken. ``common_symbols`` are callees too
        common to tell callers apart; ``base_library`` ("family version variant") is a library
        already here that unresolved callees may be found in.

        Gives what Ghidra's populate reports: the library, the count of each disposition, the
        functions without a name or whose bytes couldn't be read, the callees no record was found
        for, the most called names (candidates for ``common_symbols``), and the files skipped."""
        if (files is None) == (project is None):
            raise ValueError("populate from files or from a project folder, one of them")

        def ids(value) -> str:
            return value if isinstance(value, str) else ",".join(value)

        return self._db.populate(family, version, variant, language, ids(compiler_specs), ids(source_languages),
                                 list(common_symbols), base_library, [str(f) for f in files or ()], project, folder)

    def save(self, path: str | None = None) -> None:
        """Writes it back to its file (packed, or raw for a ``.fidbf``), or as a packed ``.fidb``
        at ``path``, which it's then kept at."""
        self._db.save(path)

    def save_read_only(self, path: str) -> None:
        """Writes a raw copy (``.fidbf``), as Ghidra's RepackFid and Create Read-only Database
        do: what the analyzer reads in place, as Ghidra's own databases are shipped."""
        self._db.save_read_only(str(path))

    def close(self) -> None:
        """Lets it go; what wasn't saved is lost."""
        self._db.close()


def create(path: str) -> Database:
    """A new, empty database written at ``path``: packed, or raw where the name ends in
    ``.fidbf``."""
    return Database(_geryon._fid_create(str(path)))


def open(path: str) -> Database:  # noqa: A001 - gy.fid.open, as gy.open_project
    """A database (packed ``.fidb`` or raw ``.fidbf``) opened to read and change."""
    return Database(_geryon._fid_open(str(path)))


def hash(function) -> dict[str, int] | None:  # noqa: A001
    """A function's Function ID hash (code units, full hash, specific additional size, specific
    hash), or None where it's too short to hash or can't be read."""
    return _geryon._fid_hash(function)


def explain(function, databases: Iterable[str] | None = None) -> dict[str, Any]:
    """What the Function ID analyzer makes of a function with the databases in use (or exactly
    the ``databases`` given, such as one being built) and the program's analyzer options: its hash
    (or the ``problem`` there is), every record of its full hash with its scores and verdict, the
    names the best ones come to, and the ``outcome``."""
    return _geryon._fid_explain(function, None if databases is None else [str(d) for d in databases])
