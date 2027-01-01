"""
llm_client.py — Minimal provider abstraction for LLM-assisted entity refinement.

Three providers cover the useful space:

- ``ollama`` (default): local models via http://localhost:11434. Works fully
  offline. Honors MemPalace's "zero-API required" principle.
- ``openai-compat``: any OpenAI-compatible ``/v1/chat/completions`` endpoint.
  Covers OpenRouter, LM Studio, llama.cpp server, vLLM, Groq, Fireworks,
  Together, and most self-hosted setups.
- ``anthropic``: the official Messages API. Opt-in for users who want Haiku
  quality without setting up a local model.

All providers expose the same ``classify(system, user, json_mode)`` method and
the same ``check_available()`` probe. No external SDK dependencies — stdlib
``urllib`` only.

JSON mode matters here: we always ask for structured output. Providers
differ on how to request it (Ollama: ``format: json``; OpenAI-compat:
``response_format``; Anthropic: prompt-level instruction) and this module
normalizes that away from the caller.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
from dataclasses import dataclass
from typing import Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request

from . import egress
from ._env import env_bool

# Follows no redirect: an API key would travel to wherever a reply pointed.
from ._net import url_origin, urlopen
from ._once import first_time
from .secret_env import read_secret_env

logger = logging.getLogger(__name__)


def endpoint_is_local(url: Optional[str]) -> bool:
    """Whether ``url`` names this machine or the user's private network (:mod:`mempalace.egress`).

    ``None`` and an empty one are local: with no endpoint nothing can be sent yet. An address
    that cannot be read, or without ``http://`` or ``https://``, is not, and no request is made
    for it.
    """
    return not url or egress.judge(url).where != egress.EXTERNAL


def admit_model(
    url: str,
    model: Optional[str],
    what: str,
    *,
    key: Optional[str] = None,
    has_to_be_listed: bool = False,
) -> None:
    """Raise ``EgressRefused`` when the network settings do not let ``what`` go to ``model`` at
    ``url``, or ``key`` with it.

    Outside ``ask`` that is also a model with a name in ``:cloud`` or ``-cloud``: an Ollama on
    this machine sends what it gets for one to ollama.com. ``has_to_be_listed`` is whether an
    external host needs an entry in ``egress_hosts``. A command with an LLM asks for that consent
    itself, at each run, so here only what is not encrypted needs one.
    """
    egress.admit_content(url, what, accepted=not has_to_be_listed)
    if key:
        egress.admit_credential(url, f"a key with {what}")
    if (model or "").strip().lower().endswith((":cloud", "-cloud")):
        egress.refuse_outside_ask(
            f"{what} to the model {model}", "Ollama sends it on to ollama.com, by that name."
        )


def resolve_openai_url(endpoint: str, leaf: str) -> str:
    """Join an OpenAI-compatible base URL with ``leaf`` (``chat/completions`` or ``embeddings``)."""
    url = endpoint.rstrip("/")
    suffix = "/" + leaf.strip("/")
    if url.endswith(suffix):
        return url
    if not url.endswith("/v1"):
        url = f"{url}/v1"
    return f"{url}/{leaf.strip('/')}"


_TEXT = "text for the LLM"  # what goes out, as a refusal names it


class LLMError(RuntimeError):
    """Raised for any provider failure — transport, parse, auth, missing model.

    ``status`` is the HTTP status when the endpoint answered with an error.
    The message is masked: an endpoint URL or reply may carry a key.
    """

    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(redact_secrets(message))
        self.status = status


@dataclass
class LLMResponse:
    text: str
    model: str
    provider: str
    raw: dict


def _provider_key(variable: str, endpoint: Optional[str], host: str) -> Optional[str]:
    """The key in ``variable`` when ``endpoint`` is ``https`` at ``host``, else ``None``.

    The user made it for one provider and exports it for every program, so another endpoint does
    not get it, not even a local one: that takes a key given for MemPalace."""
    key = read_secret_env(variable)
    if not key or not endpoint:
        return None
    if egress.is_https_to(endpoint, host):
        return key
    if first_time("provider-key", variable, url_origin(endpoint)):
        logger.warning(
            "%s is not sent to %s, only to https://%s. If that endpoint needs a key, "
            "give it with --llm-api-key.",
            variable,
            url_origin(endpoint),
            host,
        )
    return None


# ==================== BASE ====================


class LLMProvider:
    name: str = "base"

    def __init__(
        self,
        model: str,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: int = 120,
        api_key_source: Optional[str] = None,
    ):
        if endpoint:
            try:
                egress.check_address(endpoint)
            except ValueError as exc:
                raise LLMError(f"Cannot use the LLM endpoint: {exc}") from None
        self.model = model
        self.endpoint = endpoint
        self.api_key = api_key
        self.timeout = timeout
        # Provenance of api_key (issue #26): "flag" when the constructor
        # received an explicit api_key arg, "env" when it fell back to an
        # environment variable, None when no key is in play. cmd_init
        # uses this to gate the consent prompt — stray env-resolved keys
        # require explicit user confirmation.
        self.api_key_source = api_key_source
        # Set by require_external_consent. Until then classify() refuses an
        # external endpoint and an env-resolved key is withheld from its
        # model listing; see served_models().
        self.external_use_accepted = False

    def classify(
        self,
        system: str,
        user: str,
        json_mode: bool = True,
        think: Optional[bool] = None,
    ) -> LLMResponse:
        """Classify a (system, user) pair into a structured response.

        ``think`` controls reasoning emission for thinking-capable models
        (currently honored by ``OllamaProvider`` for Qwen 3 / DeepSeek-R1
        style toggles). Other providers ignore it. Pass ``False`` to
        disable reasoning when the caller wants a fast classification
        without ``<think>`` overhead.
        """
        raise NotImplementedError

    def check_available(self) -> tuple[bool, str]:
        """Return ``(ok, message)``. Fast probe that the provider is reachable."""
        raise NotImplementedError

    @property
    def is_external_service(self) -> bool:
        """Return True if this provider's endpoint will send user content
        off the local machine/network.

        Used by ``mempalace init`` to decide whether to print a privacy
        warning before first use (issue #24). URL-based heuristic only —
        the endpoint determines, regardless of which provider class.
        Subclasses that resolve their endpoint dynamically should override
        if needed; the default works for the three in-tree providers
        (Ollama / OpenAI-compat / Anthropic).
        """
        return not endpoint_is_local(self.endpoint)

    def admit(self) -> None:
        """Raise ``EgressRefused`` when the network settings do not allow this endpoint or model.
        A command asks first, so that it does not ask the user about what is refused anyway."""
        if self.endpoint:
            admit_model(self.endpoint, self.model, _TEXT, key=self.api_key)

    def _refuse_unaccepted_external(self) -> None:
        """Raise before any content leaves for an endpoint nobody accepted."""
        try:
            self.admit()
        except egress.EgressRefused as exc:
            raise LLMError(str(exc)) from exc
        if self.is_external_service and not self.external_use_accepted:
            raise LLMError(
                f"Refusing to send content to the non-local endpoint {self.endpoint}. "
                "Pass --accept-external-llm."
            )


def say_the_variable_is_no_consent() -> None:
    """Tell whoever still sets it. A variable can be left over in a shell from another day, so it
    does not say yes for the command that runs now."""
    if env_bool("MEMPALACE_ACCEPT_EXTERNAL_LLM", False) and first_time("llm", "variable"):
        logger.warning(
            "MEMPALACE_ACCEPT_EXTERNAL_LLM no longer counts as consent; "
            "pass --accept-external-llm with the command"
        )


def require_external_consent(
    provider: LLMProvider,
    *,
    accept: bool = False,
    interactive: bool = False,
    prompt: Optional[str] = None,
) -> bool:
    """Allow an external endpoint only with an explicit yes.

    Local endpoints are allowed. ``accept`` (``--accept-external-llm``) records
    consent without a prompt. ``interactive`` asks on stdin. A yes sets
    ``external_use_accepted``.
    """
    if not provider.is_external_service:
        return True
    if accept:
        provider.external_use_accepted = True
        return True
    say_the_variable_is_no_consent()
    if interactive:
        text = prompt or "  This endpoint is external. Continue? [y/N] "
        try:
            answer = input(text).strip().lower()
        except EOFError:
            answer = ""
        if answer == "y":
            provider.external_use_accepted = True
            return True
    return False


def json_request_body(body: dict) -> bytes:
    """UTF-8 JSON for an LLM API request.

    A stray source byte is held in drawer text as a lone surrogate, which
    strict APIs reject; it is sent as U+FFFD, the stored text keeps it.
    """
    from .config import strip_lone_surrogates

    return strip_lone_surrogates(json.dumps(body, ensure_ascii=False)).encode("utf-8")


def post_json(url: str, body: dict, headers: dict, timeout: float) -> dict:
    """POST JSON to an LLM or embedding endpoint and return the parsed reply.

    Every model request leaves through here. Raises LLMError on any failure, also when
    the network settings do not allow the request; ``status`` carries the HTTP status when the
    server answered with one. Whether the user accepts an external host is for the caller.
    """
    try:
        admit_model(url, body.get("model"), _TEXT)
        req = Request(
            url,
            data=json_request_body(body),
            headers={"Content-Type": "application/json", **headers},
        )
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except HTTPError as e:
        detail = ""
        if e.code not in (401, 403):  # auth errors often echo the key back
            try:
                detail = echoed(e.read().decode("utf-8", errors="replace"))
            except Exception:
                pass
        raise LLMError(f"HTTP {e.code} from {url}: {detail or e.reason}", status=e.code) from e
    except egress.EgressRefused as e:
        raise LLMError(str(e)) from e
    except (URLError, OSError, http.client.HTTPException) as e:
        raise LLMError(f"Cannot reach {url}: {e}") from e
    except json.JSONDecodeError as e:
        raise LLMError(f"Malformed response from {url}: {e}") from e
    except ValueError as e:  # an invalid or missing URL scheme
        raise LLMError(f"Cannot reach {url}: {e}") from e


# What the shared detector does not know: how a message writes an address, and short keys. A
# placeholder of its own counts as a part of the value it stands in.
_GONE = r"\[redacted [^\]]{1,100}\]"
_SECRETS = (
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{6,}"), "sk-***"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]+"), "Bearer ***"),
    # user:password@ in a URL's authority
    (re.compile(rf"(//)(?:{_GONE}|[^/@\s])*@"), r"\1***@"),
    (
        re.compile(
            r"(?i)([?&](?:(?:api[_-]?)?key|(?:access[_-]?)?token|secret|password|auth)=)"
            rf"(?:{_GONE}|[^&\s])+"
        ),
        r"\1***",
    ),
    (re.compile(r"(?i)(api[_-]?key[\"'\s]*[:=]\s*[\"']?)[A-Za-z0-9._\-]{8,}"), r"\1***"),
)

# How much of an endpoint's own reply an error message repeats.
ECHO_LIMIT = 500


def redact_secrets(text: str) -> str:
    """Mask API keys an endpoint, URL or echoed reply may carry into a message.

    The detector that reads all other text before it is shown goes first, since a rule above can
    take the start of a value and leave the rest, as of a password with an "@" in it. When it does
    not work the message is withheld, with the cause in its place."""
    from .redact import SecretPatternsUnavailable, why_unavailable
    from .redact_gates import counting_hidden, output_value

    try:
        with counting_hidden():  # a key in a message is not one that the palace holds
            text = output_value(text)
    except SecretPatternsUnavailable as exc:
        return f"[not shown: {why_unavailable(exc)}]"
    for pattern, replacement in _SECRETS:
        text = pattern.sub(replacement, text)
    return text


def echoed(reply: str) -> str:
    """What an error message repeats of an endpoint's own ``reply``: its first ``ECHO_LIMIT``
    characters, read for keys before they are cut off, since half a key matches no rule. Raises
    ``SecretPatternsUnavailable`` when the detector does not work."""
    from .redact_gates import counting_hidden, output_preview

    with counting_hidden():
        return output_preview(reply, ECHO_LIMIT)


_FENCED = re.compile(r"```[a-zA-Z]*\s*([\s\S]*?)\s*```")


def _json_candidates(text: str):
    """The whole reply, then fenced blocks, then each top-level ``{...}``/``[...]``.

    A span inside an earlier span is never offered: when an outer object
    fails to parse, an object quoted inside it must not stand in for it. A
    span left open (a reply cut at the token limit) ends the scan.
    """
    text = text.strip()
    if not text:
        return
    yield text
    for match in _FENCED.finditer(text):
        yield match.group(1).strip()
    covered = 0
    for start, opener in ((i, ch) for i, ch in enumerate(text) if ch in "{["):
        if start < covered:
            continue
        closer = "}" if opener == "{" else "]"
        depth = 0
        in_string = escaped = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
            elif ch == '"':
                in_string = True
            elif ch == opener:
                depth += 1
            elif ch == closer:
                depth -= 1
                if depth == 0:
                    covered = i + 1
                    yield text[start:covered]
                    break
        else:
            return


def parse_json_reply(text: str, expect=(dict, list)):
    """The JSON value an LLM reply carries, preferring types in ``expect`` order.

    Models wrap JSON in code fences or prose; candidates are the reply as-is,
    then fenced blocks, then each top-level object or array. The first
    candidate of the first type in ``expect`` wins, so a stray ``[1]`` in prose
    never beats the object after it. Raises ValueError when there is none.
    """
    kinds = expect if isinstance(expect, tuple) else (expect,)
    values = []
    for candidate in _json_candidates(text or ""):
        try:
            values.append(json.loads(candidate))
        except json.JSONDecodeError:
            continue
    for kind in kinds:
        for value in values:
            if isinstance(value, kind):
                return value
    raise ValueError("LLM response held no JSON object")


# ==================== OLLAMA ====================


class OllamaProvider(LLMProvider):
    name = "ollama"
    DEFAULT_ENDPOINT = "http://localhost:11434"

    def __init__(
        self,
        model: str,
        endpoint: Optional[str] = None,
        timeout: int = 180,
        num_ctx: Optional[int] = None,
        **_: object,
    ):
        super().__init__(
            model=model,
            endpoint=endpoint or self.DEFAULT_ENDPOINT,
            timeout=timeout,
        )
        self.num_ctx = num_ctx

    def check_available(self) -> tuple[bool, str]:
        try:
            with urlopen(f"{self.endpoint}/api/tags", timeout=5) as resp:
                data = json.loads(resp.read())
        except (URLError, HTTPError, OSError, json.JSONDecodeError) as e:
            return False, redact_secrets(f"Cannot reach Ollama at {self.endpoint}: {e}")
        names = {m.get("name", "") for m in data.get("models", []) or []}
        # Ollama tags may or may not include ':latest' — accept either form
        wanted = {self.model, f"{self.model}:latest"}
        if not names & wanted:
            return (
                False,
                f"Model '{self.model}' not loaded in Ollama. Run: ollama pull {self.model}",
            )
        return True, "ok"

    def classify(
        self,
        system: str,
        user: str,
        json_mode: bool = True,
        think: Optional[bool] = None,
    ) -> LLMResponse:
        self._refuse_unaccepted_external()
        options: dict = {"temperature": 0.1}
        if self.num_ctx is not None:
            options["num_ctx"] = self.num_ctx
        body: dict = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "options": options,
        }
        if json_mode:
            body["format"] = "json"
        if think is not None:
            # Ollama 0.7+ supports `think` for thinking-capable models (Qwen 3
            # family, DeepSeek-R1). Pure-instruct models ignore it. We forward
            # only when the caller explicitly opts in/out so the wire format
            # stays minimal for the common case.
            body["think"] = think
        data = post_json(f"{self.endpoint}/api/chat", body, headers={}, timeout=self.timeout)
        text = (data.get("message") or {}).get("content", "")
        if not text:
            raise LLMError(f"Empty response from Ollama (model={self.model})")
        return LLMResponse(text=text, model=self.model, provider=self.name, raw=data)


# ==================== OPENAI-COMPAT ====================


class OpenAICompatProvider(LLMProvider):
    """Any OpenAI-compatible ``/v1/chat/completions`` endpoint.

    Supply ``--llm-endpoint http://host:port`` (with or without ``/v1``).
    API key via ``--llm-api-key``, or the ``OPENAI_API_KEY`` env var for OpenAI itself.
    """

    name = "openai-compat"

    def __init__(
        self,
        model: str,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: int = 120,
        **_: object,
    ):
        if api_key:
            resolved_key = api_key
            source: Optional[str] = "flag"
        else:
            env_key = _provider_key("OPENAI_API_KEY", endpoint, "api.openai.com")
            resolved_key = env_key or None
            source = "env" if env_key else None
        super().__init__(
            model=model,
            endpoint=endpoint,
            api_key=resolved_key,
            timeout=timeout,
            api_key_source=source,
        )
        self._send_temperature = True
        self._send_json_mode = True

    def _resolve_url(self) -> str:
        if not self.endpoint:
            raise LLMError("openai-compat provider requires --llm-endpoint")
        return resolve_openai_url(self.endpoint, "chat/completions")

    def _models_url(self) -> str:
        return resolve_openai_url(
            self.endpoint.rstrip("/").removesuffix("/chat/completions"), "models"
        )

    def served_models(self) -> list[str]:
        """Model ids the endpoint lists; ``[]`` when it cannot be read."""
        req = Request(self._models_url())
        # An environment key reaches an external endpoint only after consent.
        if self.api_key and (
            self.api_key_source != "env"
            or not self.is_external_service
            or self.external_use_accepted
        ):
            req.add_header("Authorization", f"Bearer {self.api_key}")
        with urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
        items = data.get("data") if isinstance(data, dict) else data
        return [str(m.get("id")) for m in (items or []) if isinstance(m, dict) and m.get("id")]

    def check_available(self) -> tuple[bool, str]:
        """Reachability probe; ``model="auto"`` is resolved here to the served model.

        A local server (vLLM, NInfer, LM Studio) serves one model at a time
        and its id changes whenever the operator swaps it; ``auto`` follows
        the swap instead of failing with ``model_not_found``.
        """
        if not self.endpoint:
            return False, "no --llm-endpoint configured"
        try:
            models = self.served_models()
        except (URLError, HTTPError, OSError, ValueError) as e:
            return False, redact_secrets(f"Cannot reach {self.endpoint}: {e}")
        if self.model == "auto":
            if not models:
                return False, redact_secrets(f"{self.endpoint} lists no models to pick from")
            self.model = models[0]
        elif models and self.model not in models:
            # A gateway may list only part of what it routes, or spell a model
            # differently (``llama3.1`` vs ``llama3.1:8b``); the request itself
            # is the authority, so this is advice, not a refusal.
            logger.warning(
                "model %r is not in the list served at %s (%s); continuing. "
                "Use --llm-model auto to follow the server.",
                self.model,
                redact_secrets(self.endpoint),
                ", ".join(models[:8]),
            )
        return True, "ok"

    def classify(
        self,
        system: str,
        user: str,
        json_mode: bool = True,
        think: Optional[bool] = None,
    ) -> LLMResponse:
        """``think=False`` sends ``reasoning_effort: "none"``.

        Reasoning models served through an OpenAI-compatible endpoint (Qwen 3.x
        on vLLM, NInfer, llama.cpp) think before answering, and their default
        effort can spend the whole completion budget on the reasoning channel
        and return an empty ``content`` — a 60-excerpt room proposal did
        exactly that at 8192 reasoning tokens. ``reasoning_effort`` is the
        OpenAI field for this and the servers above honor it; a server that
        rejects unknown fields with HTTP 400 gets one retry without it.

        OpenAI's reasoning models accept only the default ``temperature``. An
        HTTP 400 that names the field drops it and later calls on this provider
        skip it, so they do not repeat a request that would fail.

        ``json_mode`` asks for ``response_format: {"type": "json_object"}``.
        vLLM rejects that form and wants a JSON schema instead, so a 400 that
        names ``response_format`` drops the field for the retry and for later
        calls. Callers parse JSON out of the reply text either way, which makes
        the structured hint an optimization rather than a requirement.
        """
        body: dict = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if self._send_temperature:
            body["temperature"] = 0.1
        if json_mode and self._send_json_mode:
            body["response_format"] = {"type": "json_object"}
        if think is False:
            body["reasoning_effort"] = "none"
        self._refuse_unaccepted_external()
        headers = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        url = self._resolve_url()
        while True:
            try:
                data = post_json(url, body, headers=headers, timeout=self.timeout)
                break
            except LLMError as e:
                if "HTTP 400" not in str(e):
                    raise
                if "temperature" in body and "temperature" in str(e):
                    body.pop("temperature")
                    self._send_temperature = False
                elif "response_format" in body and "response_format" in str(e):
                    body.pop("response_format")
                    self._send_json_mode = False
                elif "reasoning_effort" in body:
                    body.pop("reasoning_effort")
                else:
                    raise
        try:
            choice = data["choices"][0]
            text = choice["message"]["content"]
        except (KeyError, IndexError, TypeError) as e:
            raise LLMError(f"Unexpected response shape: {e}") from e
        if not text:
            reason = ""
            if isinstance(choice, dict) and choice.get("finish_reason") == "length":
                reason = (
                    " — the completion budget ran out (finish_reason=length); a reasoning "
                    "model likely spent it thinking. Pass think=False or lower the "
                    "model's reasoning effort."
                )
            raise LLMError(f"Empty response from {self.name} (model={self.model}){reason}")
        return LLMResponse(text=text, model=self.model, provider=self.name, raw=data)


# ==================== ANTHROPIC ====================


class AnthropicProvider(LLMProvider):
    """Anthropic Messages API.

    ``temperature`` is sent only when the caller sets it, because current
    Claude models reject the field with HTTP 400; older models that still
    accept it use the API default unless one is passed. ``max_tokens`` is the
    output budget; a room
    proposal over a large sample can need several thousand tokens of JSON,
    and an answer cut off at the budget raises instead of failing later as
    a JSON parse error.
    """

    name = "anthropic"
    DEFAULT_ENDPOINT = "https://api.anthropic.com"
    API_VERSION = "2023-06-01"
    DEFAULT_MAX_TOKENS = 8192

    def __init__(
        self,
        model: str,
        api_key: Optional[str] = None,
        endpoint: Optional[str] = None,
        timeout: int = 120,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        **_: object,
    ):
        if api_key:
            resolved_key = api_key
            source: Optional[str] = "flag"
        else:
            env_key = _provider_key(
                "ANTHROPIC_API_KEY", endpoint or self.DEFAULT_ENDPOINT, "api.anthropic.com"
            )
            resolved_key = env_key or None
            source = "env" if env_key else None
        super().__init__(
            model=model,
            endpoint=endpoint or self.DEFAULT_ENDPOINT,
            api_key=resolved_key,
            timeout=timeout,
            api_key_source=source,
        )
        self.max_tokens = int(max_tokens) if max_tokens else self.DEFAULT_MAX_TOKENS
        self.temperature = temperature

    def check_available(self) -> tuple[bool, str]:
        if not self.api_key:
            return False, (
                "no API key: use --llm-api-key, or ANTHROPIC_API_KEY for https://api.anthropic.com"
            )
        # Don't probe — a live request would cost money. First real call will
        # surface auth errors if the key is invalid.
        return True, "ok"

    def classify(
        self,
        system: str,
        user: str,
        json_mode: bool = True,
        think: Optional[bool] = None,  # noqa: ARG002 — accepted for interface compat; Anthropic extended thinking is configured separately
    ) -> LLMResponse:
        if not self.api_key:
            raise LLMError(
                "Anthropic provider requires ANTHROPIC_API_KEY for https://api.anthropic.com, "
                "or --llm-api-key"
            )
        self._refuse_unaccepted_external()
        sys_prompt = system
        if json_mode:
            sys_prompt += "\n\nRespond with valid JSON only, no prose."
        body: dict = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": sys_prompt,
            "messages": [{"role": "user", "content": user}],
        }
        if self.temperature is not None:
            body["temperature"] = self.temperature
        headers = {
            "X-API-Key": self.api_key,
            "anthropic-version": self.API_VERSION,
        }
        data = post_json(
            f"{self.endpoint}/v1/messages", body, headers=headers, timeout=self.timeout
        )
        try:
            text = "".join(
                b.get("text", "") for b in data.get("content", []) or [] if b.get("type") == "text"
            )
        except (AttributeError, TypeError) as e:
            raise LLMError(f"Unexpected response shape: {e}") from e
        if isinstance(data, dict) and data.get("stop_reason") == "max_tokens":
            raise LLMError(
                f"Anthropic response was cut off at max_tokens={self.max_tokens} "
                f"(model={self.model}); raise max_tokens or send a smaller request"
            )
        if not text:
            raise LLMError(f"Empty response from Anthropic (model={self.model})")
        return LLMResponse(text=text, model=self.model, provider=self.name, raw=data)


# ==================== FACTORY ====================


PROVIDERS: dict[str, type[LLMProvider]] = {
    "ollama": OllamaProvider,
    "openai-compat": OpenAICompatProvider,
    "anthropic": AnthropicProvider,
}


def get_provider(
    name: str,
    model: str,
    endpoint: Optional[str] = None,
    api_key: Optional[str] = None,
    timeout: int = 120,
    **provider_kwargs: object,
) -> LLMProvider:
    """Build a provider by name. Raises LLMError on unknown provider.

    Extra kwargs (e.g. num_ctx for Ollama) are forwarded to the provider's
    constructor; providers that don't recognize them ignore via **_.
    """
    cls = PROVIDERS.get(name)
    if cls is None:
        raise LLMError(f"Unknown provider '{name}'. Choices: {sorted(PROVIDERS.keys())}")
    return cls(model=model, endpoint=endpoint, api_key=api_key, timeout=timeout, **provider_kwargs)
