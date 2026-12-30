"""AI from scripts: ``gy.ai``.

Asks a profile's model (``ai.toml``): in the application through its AI, with its
consent dialogs, policy and audit log; outside it, only hosts that are trusted or that the
project has already allowed, never asking in the middle of a script. With the AI off,
every call raises :class:`gy.AIDisabled`; ``gy.ai.enabled`` says first.

What it answers carries its provenance: text is an :class:`AIText`, a ``str`` that knows
which model and run it came from, and assigning it (``fn.name = n.name``) records the change as
the AI's, *AI · unreviewed*, as ``with gy.provenance.ai(answer):`` does for a whole block.

>>> summary = gy.ai.ask("Summarize what this function does.", context=fn)
>>> @dataclass
... class Naming:
...     name: str
...     confidence: float
...     reason: str
>>> n = gy.ai.ask("Propose a descriptive C identifier.", context=fn, schema=Naming)
>>> if n.confidence >= 0.7:
...     fn.name = n.name          # AI · unreviewed, with the model and the run
"""

import asyncio
import contextlib
import dataclasses
import json
import os
import sys
import threading
import time
import typing
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterable

import _geryon

from ._errors import AIDisabled, Error

# And gy.ai.enabled, which is asked each time (the switch can change), and gy.provenance.
__all__ = ["AIText", "AgentResult", "Chat", "aask", "agent", "ask", "batch", "chat", "usage"]

_lock = threading.Lock()
_spent = {"prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0, "requests": 0, "cost": 0.0}


class AIText(str):
    """Text an AI gave: a ``str`` that knows where it came from (``.provenance``: the model,
    profile, run and time). Assigned to a name, a comment or a type, the change is recorded as
    the AI's."""

    provenance: dict

    def __new__(cls, text: str, provenance: dict) -> "AIText":
        made = super().__new__(cls, text)
        made.provenance = provenance
        return made


def __getattr__(name):
    if name == "enabled":
        return _geryon._ai_enabled()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def usage() -> dict:
    """What this process's ``gy.ai`` calls have spent: tokens, requests, and the cost where the
    profiles' prices are known."""
    with _lock:
        return dict(_spent)


def _client() -> str:
    main = sys.modules.get("__main__")
    path = getattr(main, "__file__", None) or (sys.argv[0] if sys.argv and sys.argv[0] else "")
    return f"script {path}" if path else "script"


def _record(answer: dict, reason: str | None = None) -> dict:
    out = {"run": "run-" + uuid.uuid4().hex[:16], "model": answer.get("model", ""), "profile": answer.get("profile", ""), "client": _client(),
           "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if reason:
        out["reason"] = reason
    return out


def _count(answer: dict) -> None:
    with _lock:
        for key in ("prompt_tokens", "completion_tokens", "cached_tokens"):
            _spent[key] += int(answer.get("usage", {}).get(key, 0))
        _spent["requests"] += 1
        _spent["cost"] += float(answer.get("cost", 0.0))


def _program_of(context) -> Any:
    if context is None:
        return None
    if type(context).__name__ == "Program":
        return context
    return getattr(context, "program", None)


def _project_of(context) -> str:
    program = _program_of(context)
    if program is None:
        return ""
    try:
        return _geryon._ai_project(program)
    except Exception:
        return ""


def _context_text(context) -> str:
    """What the model is told of a context: a function's signature, C, callers, callees and strings;
    text as it is; several, one after another."""
    if context is None:
        return ""
    if isinstance(context, str):
        return context
    if isinstance(context, (list, tuple)):
        return "\n\n".join(_context_text(c) for c in context)
    kind = type(context).__name__
    if kind == "Function":
        f = context
        parts = [f"Function {f.name} at {f.address}: {f.signature}"]
        try:
            parts.append("Its C, as the decompiler gives it:\n```c\n" + f.decompile().c + "\n```")
        except Exception as e:  # what it can't decompile goes without its C
            parts.append(f"(It doesn't decompile: {e})")
        callers = [c.name for c in f.callers][:20]
        callees = [c.name for c in f.callees][:30]
        if callers:
            parts.append("Called by: " + ", ".join(callers))
        if callees:
            parts.append("Calls: " + ", ".join(callees))
        strings = [s.string for s in f.strings][:30]
        if strings:
            parts.append("Strings it refers to: " + "; ".join(json.dumps(s) for s in strings))
        return "\n\n".join(parts)
    if kind == "Program":
        return f"Program {context.path} ({context.language}), {len(context.functions)} functions"
    return str(context)


def _schema_of(schema) -> dict:
    """A dataclass's or a pydantic model's fields as a JSON schema."""
    if hasattr(schema, "model_json_schema"):
        return schema.model_json_schema()
    if dataclasses.is_dataclass(schema):
        from . import _tools
        hints = typing.get_type_hints(schema)
        props = {f.name: _tools._json_type(hints.get(f.name, str)) for f in dataclasses.fields(schema)}
        return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}
    raise TypeError("a schema is a dataclass or a pydantic model")


def _parse(text: str) -> Any:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
        text = text.rsplit("```", 1)[0]
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("there's no JSON object in the answer")
    return json.loads(text[start:end + 1])


def _build(schema, values: dict, provenance: dict):
    """The schema's instance, its text the AI's (AIText)."""
    tagged = {k: AIText(v, provenance) if isinstance(v, str) else v for k, v in values.items()}
    if hasattr(schema, "model_validate"):
        made = schema.model_validate(tagged)
    else:
        names = {f.name for f in dataclasses.fields(schema)}
        missing = [n for n in names if n not in tagged]
        if missing:
            raise ValueError("the answer has no " + ", ".join(missing))
        made = schema(**{k: v for k, v in tagged.items() if k in names})
    try:
        object.__setattr__(made, "__geryon_ai__", provenance)
    except (AttributeError, TypeError):
        pass
    return made


def _chat(messages, profile, project, max_tokens=None, response_format=None):
    request = {"messages": messages, "profile": profile, "project": project, "client": _client()}
    if max_tokens:
        request["max_tokens"] = max_tokens
    if response_format:
        request["response_format"] = response_format
    answer = json.loads(_geryon._ai_chat(json.dumps(request)))
    _count(answer)
    return answer


_SYSTEM = "You help a reverse engineer understand a program in Geryon. Answer precisely and briefly; give addresses as the listing writes them."


def ask(prompt: str, *, context: Any = None, schema: Any = None, profile: str = "chat", system: str | None = None, max_tokens: int | None = None) -> Any:
    """Asks a profile's model (a profile's name, or a role: ``chat``, ``batch``). ``context`` goes with
    the prompt: a function (its signature, C, callers, callees and strings), text, or several. With
    ``schema`` (a dataclass or a pydantic model) the answer is an instance of it, kept to its JSON
    schema where the endpoint can, else asked for, checked and asked once more; without, an
    :class:`AIText`.

    Raises :class:`gy.AIDisabled` with the AI off, and :class:`gy.Error` for a host it may not reach.
    """
    told = _context_text(context)
    content = (told + "\n\n---\n\n" + prompt) if told else prompt
    messages = [{"role": "system", "content": system or _SYSTEM}, {"role": "user", "content": content}]
    project = _project_of(context)
    if schema is None:
        answer = _chat(messages, profile, project, max_tokens)
        return AIText(answer.get("content", ""), _record(answer))
    shape = _schema_of(schema)
    caps = json.loads(_geryon._ai_profile(profile, project)).get("capabilities", {})
    response_format = {"type": "json_schema", "json_schema": {"name": "answer", "schema": shape}} if caps.get("json_schema") else None
    if response_format is None:
        messages[-1]["content"] += "\n\nAnswer with a JSON object alone, nothing before or after it, of this JSON schema:\n" + json.dumps(shape)
    why = None
    for attempt in range(2):
        answer = _chat(messages, profile, project, max_tokens, response_format)
        text = answer.get("content", "")
        try:
            values = _parse(text)
            record = _record(answer, values.get("reason") if isinstance(values.get("reason"), str) else None)
            return _build(schema, values, record)
        except Exception as e:
            why = e
            messages = messages + [{"role": "assistant", "content": text},
                                   {"role": "user", "content": f"That isn't of the schema ({e}). Answer again with the JSON object alone."}]
    raise Error(f"the model's answer isn't of the schema: {why}")


async def aask(prompt: str, **kwargs) -> Any:
    """:func:`ask`, awaited: the endpoint is waited for on a thread of its own."""
    return await asyncio.to_thread(ask, prompt, **kwargs)


def batch(items: Iterable[Any], prompt: "str | Callable[[Any], str]", *, context: "Callable[[Any], Any] | None" = None, schema: Any = None,
          profile: str = "batch", concurrency: int | None = None, errors: str = "raise") -> list:
    """Asks about many items at once, ``concurrency`` at a time (the profile's own if none):
    ``prompt`` is the same for each or made from it, ``context`` makes each one's (the item itself
    by default). The answers come back in the items' order; with ``errors="keep"`` a failed one is
    its exception, else the first failure is raised once the rest are done.

    >>> fns = list(p.functions.where(default_name=True))
    >>> names = gy.ai.batch(fns, "Propose a descriptive C identifier.", schema=Naming)
    """
    items = list(items)
    workers = concurrency or 8

    def one(item):
        try:
            text = prompt(item) if callable(prompt) else prompt
            return ask(text, context=context(item) if context else item, schema=schema, profile=profile)
        except Exception as e:  # kept, or raised once the rest are done
            return e

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        out = list(pool.map(one, items))
    if errors != "keep":
        for result in out:
            if isinstance(result, BaseException):
                raise result
    return out


class Chat:
    """A conversation: each :meth:`ask` sees what was said before.

    >>> c = gy.ai.chat(context=fn)
    >>> c.ask("What does it do?")
    >>> c.ask("And its second parameter?")
    """

    def __init__(self, *, system: str | None = None, context: Any = None, profile: str = "chat"):
        self.profile = profile
        self.project = _project_of(context)
        self.messages = [{"role": "system", "content": system or _SYSTEM}]
        told = _context_text(context)
        if told:
            self.messages.append({"role": "user", "content": told})
            self.messages.append({"role": "assistant", "content": "I have it."})

    def ask(self, text: str) -> AIText:
        """Says something in the conversation: the answer, which the next ask sees too."""
        self.messages.append({"role": "user", "content": text})
        answer = _chat(self.messages, self.profile, self.project)
        said = answer.get("content", "")
        self.messages.append({"role": "assistant", "content": said})
        return AIText(said, _record(answer))


def chat(*, system: str | None = None, context: Any = None, profile: str = "chat") -> Chat:
    """A multi-turn conversation with a profile's model."""
    return Chat(system=system, context=context, profile=profile)


@dataclasses.dataclass
class AgentResult:
    """What :func:`agent` came to: its answer, what its write tools would change (a ChangeSet, or
    None; ``changes.apply()`` within ``gy.provenance.ai(result)`` applies them as the AI's), the
    tool calls it made, and what it spent."""
    answer: AIText
    changes: Any
    steps: int
    stopped: str
    usage: dict
    provenance: dict


def agent(goal: str, *, program: Any = None, writes: bool = False, profile: str = "chat", max_steps: int | None = None) -> AgentResult:
    """Runs the agent's loop on ``program`` (``gy.program`` if none) with the registry's
    tools (``@gy.tool``): the read tools, and with ``writes`` the write tools too, whose
    changes go into a dry run it sees as applied and come back as a ChangeSet."""
    import geryon
    from . import _tools
    program = program if program is not None else geryon.program
    if program is None:
        raise Error("the agent works on a program: none is given, or in front")
    session = "agent-" + uuid.uuid4().hex[:12]
    request = {"messages": [{"role": "system", "content": _SYSTEM + " Use the tools to look at the program; with write tools, make the changes the goal asks for."},
                            {"role": "user", "content": goal}],
               "profile": profile, "project": _project_of(program), "client": _client(), "writes": writes, "session": session,
               "label": "AI agent: " + goal[:40]}
    if max_steps:
        request["max_steps"] = max_steps
    result = json.loads(_geryon._ai_agent(json.dumps(request), program))
    _count(result)
    record = _record(result)
    changes = _tools.take_ended(session)
    return AgentResult(AIText(result.get("answer", ""), record), changes, int(result.get("steps", 0)), result.get("stopped", ""), result.get("usage", {}), record)


class _Provenance:
    """``with gy.provenance.ai(answer):``: the writes in the block are the AI's."""

    @staticmethod
    @contextlib.contextmanager
    def ai(source: Any = None, *, reason: str | None = None):
        """The block's writes are recorded as an AI's: ``source`` is an answer (an AIText, a schema's
        instance, an AgentResult) whose provenance they take, or a record of one's own."""
        record = None
        if isinstance(source, dict):
            record = dict(source)
        elif source is not None:
            record = getattr(source, "provenance", None) or getattr(source, "__geryon_ai__", None)
        if record is None:
            record = {"run": "run-" + uuid.uuid4().hex[:16], "model": "", "profile": "", "client": _client(),
                      "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        record = dict(record)
        record["ai"] = True
        if reason:
            record["reason"] = reason
        _geryon._ai_provenance(json.dumps(record))
        try:
            yield record
        finally:
            _geryon._ai_provenance(None)


provenance = _Provenance()


def _carrying(value) -> dict | None:
    if isinstance(value, AIText):
        return value.provenance
    return getattr(value, "__geryon_ai__", None) if value is not None and not isinstance(value, (str, int, float, bool)) else None


def _wrap_setters() -> None:
    """A Geryon object's setters take an AI's value as the AI's: ``fn.name = n.name``."""
    for name in dir(_geryon):
        cls = getattr(_geryon, name)
        if not isinstance(cls, type):
            continue
        for attr, member in list(vars(cls).items()):
            if not isinstance(member, property) or member.fset is None or attr.startswith("_"):
                continue

            try:
                setattr(cls, attr, property(member.fget, _carrying_setter(member.fset), member.fdel, member.__doc__))
            except (AttributeError, TypeError):
                pass


def _carrying_setter(native):
    """A native setter that takes an AI's value as the AI's; to an editor's stubs it is the native one."""

    def setter(self, value):
        carried = _carrying(value)
        if carried is None:
            return native(self, value)
        with provenance.ai(carried):
            return native(self, str(value) if isinstance(value, AIText) else value)

    for name in ("__name__", "__doc__", "__nb_signature__"):
        value = getattr(native, name, None)
        if value is not None:
            try:
                setattr(setter, name, value)
            except (AttributeError, TypeError):
                pass
    setter.__wrapped__ = native
    return setter
