"""The exceptions Geryon's API raises."""


class Error(Exception):
    """The base of Geryon's own errors.

    >>> try:
    ...     p.memory.read(0, 4)
    ... except gy.Error as e:
    ...     print(e)
    """


class NotFound(Error, KeyError):
    """What was asked for isn't there: no such function, symbol, file or initialized memory.

    It is a ``KeyError`` too, so ``p.functions["nope"]`` fails as a mapping does.

    >>> try:
    ...     fn = p.functions["nope"]
    ... except gy.NotFound:
    ...     fn = None
    """

    def __str__(self) -> str:  # KeyError would show the message quoted
        return str(self.args[0]) if self.args else ""


class Conflict(Error):
    """What was asked for is ambiguous, or clashes with what is there: several functions of a name.

    >>> try:
    ...     fn = p.functions["init"]
    ... except gy.Conflict:
    ...     fn = p.functions.named("init")[0]
    """


class ReadOnly(Error):
    """The project or program can only be read.

    >>> proj = gy.open_project("Firmware.gpr")
    >>> if proj.read_only:
    ...     print(proj.read_only_reason)
    """


class DecompileError(Error):
    """The decompiler failed on a function."""


class AIDisabled(Error):
    """The AI is off: the master switch, its system lock or ``GERYON_DISABLE_AI``, or scripts'
    own toggle (``ai.scripts.enabled``). Every ``gy.ai`` call raises it then, never doing nothing.

    >>> if gy.ai.enabled:
    ...     summary = gy.ai.ask("Summarize it.", context=fn)
    """


class Canceled(KeyboardInterrupt):
    """The run was canceled: Cancel in the application's Tasks, or a question left unanswered.

    It is a ``KeyboardInterrupt``, as Ctrl+C is, so ``except Exception`` lets it by and the run
    ends; what the script wrote until then is kept, unless a ``with p.transaction():`` block was
    open, which takes all of its writes back.

    >>> try:
    ...     name = gy.ui.ask("New name?")
    ... except gy.Canceled:
    ...     name = None
    """


# Its first spelling, so that scripts that catch gy.Cancelled go on working.
Cancelled = Canceled
