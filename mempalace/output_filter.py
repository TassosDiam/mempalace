"""What a server answers leaves here, with the secrets in it hidden.

The gates of the stores (:mod:`mempalace.redact_gates`) keep secrets out of new text. A palace can
hold text from before them, or from while they were off, and every tool that reads would show it to
a model. So each way out of a server ends in :func:`answer`: ``handle_request`` of the full server
(stdio, HTTP, and a write that the daemon ran), the light server after it has added to a result,
and both proxies to a hub, whose filter can be off or older than this one. It reads the whole
JSON-RPC response, so a tool that is added later is behind it too.

* A response with nothing to hide leaves as the same text, byte for byte. The ``id`` is the
  client's and is never read.
* When something was hidden, a second block in ``content`` says how many values, and which command
  counts all of them: ``{"redacted_on_read": 3, "hint": "…"}``. It is not in the result itself,
  which can be a list. A proxy adds its own to the hub's.
* The names of the user's list and their home folder are hidden in the same pass where
  ``redact_personal`` is on. They are not in that count: each leaves a stand-in that says what it is.
* What an agent gave with a stand-in in it was opened on its way in, and a stand-in that could not be
  was taken as it is written. Then one more block says which: ``{"kept_as_text": ["[PERSON_9]"]}``.
* Text that passed is marked (:class:`Clean`), so a second way out in the same process does not
  read it again. A mark does not outlive a hop to another process, or any change to the text.
* When the detector does not work nothing is shown unread. The client gets an error that names the
  setting to fix; ``mempalace_status`` answers with that and its numbers. A missing or damaged
  ``redaction.key`` is no such case (:func:`mempalace.redact.reading`).

This module is imported by the thin proxies, so it loads the detector only when it has something to
read.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Optional

COUNT_KEY = "redacted_on_read"
_HINT = "hidden here but still stored; `mempalace privacy scan` counts what the palace holds"
KEPT_KEY = "kept_as_text"
_KEPT_HINT = "nothing was put in the place of these, so each was taken as it is written"
_KEPT_SHOWN = 20
_LONGEST_COUNT = 300  # of a hub, whose version can say something else

# What these answer is constant text of this package. A client that connects gets it also when the
# detector does not work, or it would show no reason at all.
_HANDSHAKE = ("initialize", "ping", "tools/list")


class Clean(str):
    """Text that :func:`answer` need not read: it did already, or this package wrote all of it."""


def answer(
    request, run: Callable[[Any], Optional[dict]], tool: Optional[Callable[[], Any]] = None
) -> Optional[dict]:
    """What ``run(request)`` answers, with its secrets hidden. ``tool`` gives the name of the tool
    behind the call where the request has another one."""
    if isinstance(request, dict) and request.get("method") in _HANDSHAKE:
        response = run(request)
        if not isinstance(response, dict) or "error" not in response:
            return response
        return _filtered(request, lambda _: response, tool)
    return _filtered(request, run, tool)


def _filtered(request, run, tool) -> Optional[dict]:
    from . import redact_gates
    from .redact import SecretPatternsUnavailable, why_unavailable

    with redact_gates.counting_hidden() as hidden, redact_gates.one_call() as call:
        response = run(request)
        if not isinstance(response, dict):
            return response
        try:
            read = redact_gates.output_value
            out = dict(response)
            if "error" in out:
                out["error"] = _error(out["error"], read)
            if "result" in out:
                out["result"] = _with_kept(_result(out["result"], read, hidden), call)
            return out
        except SecretPatternsUnavailable as exc:
            why = why_unavailable(exc)
    return _held_back(response, why, tool() if tool else _tool_name(request))


def _error(error, read):
    if isinstance(error, dict) and set(error) <= {"code", "message"}:
        if isinstance(error.get("message"), Clean):
            return error
    return read(error)


def _result(result, read, hidden):
    content = result.get("content") if isinstance(result, dict) else None
    if not isinstance(content, list):
        return read(result)
    counts = [_count_in(block) for block in content]
    blocks = [_block(block, read) for block, n in zip(content, counts) if n is None]
    rest = {key: value for key, value in result.items() if key != "content"}
    if not all(value is None or isinstance(value, (bool, int, float)) for value in rest.values()):
        rest = read(rest)
    total = hidden.count + sum(n for n in counts if n is not None)
    if total:
        blocks.append(
            {"type": "text", "text": Clean(json.dumps({COUNT_KEY: total, "hint": _HINT}))}
        )
    return {"content": blocks, **rest}


def kept_as_text(said, call) -> dict:
    """What :class:`~mempalace.redact_gates.Call` says was taken as it is written, for the answer
    ``said`` of a tool that took it, once; empty where there is nothing to say."""
    if not call.kept or said.get("error") or said.get("success") is False:
        return {}
    kept, call.kept = list(call.kept), {}
    told = {KEPT_KEY: kept[:_KEPT_SHOWN], "hint": _KEPT_HINT}
    if len(kept) > _KEPT_SHOWN:
        told["more"] = len(kept) - _KEPT_SHOWN
    return told


def _with_kept(result, call):
    """``result`` and the block of :func:`kept_as_text`."""
    if not isinstance(result, dict) or "content" not in result:
        return result
    told = kept_as_text(_first_object(result), call)
    if not told:
        return result
    block = {"type": "text", "text": Clean(json.dumps(told))}
    return {**result, "content": [*result["content"], block]}


def _count_in(block) -> Optional[int]:
    """The number in a block that this module added, in a hub or on an earlier way out."""
    text = block.get("text") if isinstance(block, dict) else None
    if not isinstance(text, str) or len(text) > _LONGEST_COUNT or COUNT_KEY not in text:
        return None
    value = _parsed(text)
    if not isinstance(value, dict) or set(value) - {"hint"} != {COUNT_KEY}:
        return None
    count = value[COUNT_KEY]
    return count if type(count) is int and count >= 0 else None


def _block(block, read):
    if not isinstance(block, dict) or not isinstance(block.get("text"), str):
        return read(block)
    rest = {key: value for key, value in block.items() if key != "text"}
    if rest != {"type": "text"}:
        rest = read(rest)
    return {**rest, "text": _text(block["text"], read)}


def _text(text: str, read) -> str:
    """A tool's result as text. JSON is read as the values it stands for, each under its key."""
    if isinstance(text, Clean):
        return text
    value = _parsed(text)
    if value is None:
        return Clean(read(text))
    clean = read(value)
    return Clean(text if clean is value else json.dumps(clean, indent=2, ensure_ascii=False))


def _parsed(text: str):
    """The value that ``text`` is the JSON of, or None."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _tool_name(request) -> Any:
    params = request.get("params") if isinstance(request, dict) else None
    return params.get("name") if isinstance(params, dict) else None


def _held_back(response: dict, why: str, tool) -> dict:
    """The answer when nothing in ``response`` could be read."""
    out = {key: response[key] for key in ("jsonrpc", "id") if key in response}
    if "error" in response:
        error = response["error"]
        code = error.get("code") if isinstance(error, dict) else None
        message = f"{why}; the call failed, and its error is not shown"
        return {**out, "error": {"code": code if type(code) is int else -32000, "message": message}}
    if tool == "mempalace_status":
        text = json.dumps(_numbers_of(response.get("result"), why), indent=2, ensure_ascii=False)
        return {**out, "result": {"content": [{"type": "text", "text": Clean(text)}]}}
    message = not_shown(_first_object(response.get("result")), why)
    return {**out, "error": {"code": -32000, "message": Clean(message)}}


def not_shown(answer, why: str) -> str:
    """What is said in the place of ``answer``, which a tool gave. An agent that reads that a write
    may have run makes it again, so this says whether it did."""
    if isinstance(answer, dict) and (answer.get("error") or answer.get("success") is False):
        return f"{why}; the call failed, and its answer is not shown"
    return f"{why}; the call ran, but its answer is not shown"


def _numbers_of(result, why: str) -> dict:
    """The status in ``result`` without its names."""
    return numbers_only(_first_object(result), why)


def _first_object(result) -> dict:
    """What a tool answered, when that is a record; else an empty one."""
    content = result.get("content") if isinstance(result, dict) else None
    for block in content if isinstance(content, list) else ():
        text = block.get("text") if isinstance(block, dict) else None
        value = _parsed(text) if isinstance(text, str) else None
        if isinstance(value, dict):
            return value
    return {}


def numbers_only(status: dict, why: str) -> dict:
    """What a status still says when nothing can be read for secrets: why the rest is missing,
    its numbers, and how many wings and rooms there are."""
    from .redact_gates import output_unavailable

    said = {"redaction": output_unavailable(why)}
    for key, value in status.items():
        if isinstance(value, (bool, int, float)):
            said[key] = value
        elif key in ("wings", "rooms") and isinstance(value, (dict, list)):
            said[key] = len(value)
    return said
