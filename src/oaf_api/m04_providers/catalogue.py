# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What a key test asks each kind of provider, how its answer is read, and the shipped model table.

Ruled 2026-11-03 (run-ahead, oaf-api#17; glue M04 review answers): **every key test and model
listing is a plain HTTP request that M4 sends through ``M10.proxy_fetch``** with
``route_kind=key_test`` and the key only in ``injected_headers``. The adapters in
``oaf_kernel.providers`` are the broker's transport for a *run*; nothing platform-side uses them,
so this module builds the one request itself and reads the one answer.

| Kind | Request |
|---|---|
| ``openai`` | ``<base>/models`` |
| ``anthropic`` | ``<base>/v1/models`` with ``anthropic-version: 2023-06-01`` |
| ``openrouter`` | ``<base>/models`` |
| ``gemini`` | ``<base>/v1beta/models`` |
| ``openai_compatible`` | ``<base>/models`` |
| ``ollama`` | ``<base>/api/tags``, with no auth, then ``POST <base>/api/show`` (below) |
| ``bedrock`` | **no request at all** — see below |

**Bedrock is the one kind M4 never sends a platform-side request for.** Its credential is an access
key pair that has to be signed per request (SigV4), and the signer lives in the broker
(``oaf-runner#6``, phase 3); nothing platform-side can sign one. An unsigned ``GET`` would come back
401 or 403 from a perfectly good key, which :func:`key_test_request` would read as
``provider.key_rejected`` — a stored key marked ``failing`` on the strength of a request that could
never have succeeded. So :func:`key_test_supported` answers ``False`` for it and the service makes
no request and claims no outcome; the three per-kind tables below still carry a ``bedrock`` entry so
that a lookup cannot ``KeyError``, and none of those entries is ever read.

**A listing gives names, and OpenRouter's also gives prices.** No other provider's ``/models``
answers what a model can do or what it costs, so the catalogue is enriched from
:data:`MODEL_TABLE` — ``model_table.json``, shipped in this package. A model nothing prices keeps
the kind's fallback capabilities and **no prices at all**, which is what makes ``estimated_cost``
``None`` rather than zero (ADR 0001 rule 7). Matching is by longest prefix, so
``gpt-4o-2024-08-06`` is read by the ``gpt-4o`` entry and a dated snapshot needs no new line.

**OpenRouter's listing is read for more than names** (OpenAgenticFramework#653): it sets its own
prices, so what it lists is the price, and the table fills only what the listing left null (M04
section 1). Read per entry: ``pricing``'s ``prompt``, ``completion`` and ``input_cache_read``,
``context_length``, and whether ``supported_parameters`` has ``tools``. An entry, or one field of
one, that cannot be read is null or left out; it never fails the listing. A price that is stated
and not kept stays null: the table fills only one the listing does not state. Not kept:

* a value that is negative (``-1`` is "varies", as on ``openrouter/auto``), not a decimal
  string, or above one dollar a token;
* a model whose ``endpoints`` lack chat completions. The ``:batch`` entries are these: half the
  price and not callable by an agent, so a price would make them the "cheaper" answer;
* a model that answers with more than text (images, audio, video), whose answer is billed in
  units the two token rates do not state (some list 0 and charge per item).

**Tiers are not read.** ``pricing.overrides`` holds higher prices above ``min_prompt_tokens``
(mostly 200,000 or more) or by hour of the day; the schema holds one rate, and it is the base one.
It is what an ordinary call costs and what models are ranked by; the top tier would rank a model
by a price almost no call pays. So a call above its threshold is under-estimated, mostly by up to
2x on input (6.67x at worst in the 1 December 2026 listing). The broker's hard limit reserves such
a call at twice the base rate. Listed base rates are already the dearest of the hourly ones.

**Ollama says per model whether it takes tools**, and that answer wins over the table, whose
prefixes cannot know a renamed or custom-tagged model (``granite3.3-ctx32k``). A recent Ollama
puts ``capabilities`` in ``/api/tags`` itself, so nothing more is asked. For an entry without it,
``POST /api/show {"model": name}`` is asked, through the same proxy and with no credential, for at
most :data:`OLLAMA_SHOW_MAX` models (see ``egress.py`` for the time bounds). An answer that fails,
or that has no ``capabilities`` (an older Ollama), leaves ``tools`` unknown and the table answers,
as it did before; it never fails the listing.

The table is read as data and never trusted as code: an unknown capability name, a price that is
not a decimal, or an entry without a prefix fails :func:`load_model_table` loudly at import rather
than silently pricing a call wrongly.
"""

import base64
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from importlib import resources
from pathlib import Path
from typing import Any, Final

from oaf_kernel.contracts.m04_providers import (
    Capability,
    HeaderInjection,
    NoInjection,
    SigV4Injection,
)
from oaf_kernel.contracts.m10_runner import FetchMethod
from oaf_kernel.providers.types import (
    PROTOCOL_BY_KIND,
    ModelCapabilities,
    ModelInfo,
    ProviderKind,
)

__all__ = [
    "ASSISTANT_CAPABILITY",
    "MODEL_TABLE",
    "Listed",
    "ModelTable",
    "chat_base_url",
    "ModelTableError",
    "default_base_url",
    "enrich",
    "injection",
    "is_same_model",
    "key_test_supported",
    "listing_request",
    "load_model_table",
    "needs_base_url",
    "ollama_show_request",
    "parse_listing",
    "parse_ollama_show",
    "parse_ollama_show_reasoning",
    "route_base_url",
    "runs_assistant",
]

TABLE_FILE: Final = "model_table.json"

#: What a model needs to run the assistant, or to be the default a new agent is given: it calls
#: tools (contract M04 section 3, model defaults). This is the one rule. The picker lists
#: ``listModels?capability=<this>``, ``setModelDefaults`` refuses a model without it, and M15's
#: status is ``model_cannot_use_tools`` for one, so what is offered, what is accepted and what is
#: reported ready cannot disagree. Which models have it is the catalogue's data
#: (``model_table.json`` and what a listing states), never a list of names in code.
ASSISTANT_CAPABILITY: Final[Capability] = "tools"


def runs_assistant(capabilities: ModelCapabilities) -> bool:
    """Whether a catalogue entry can run the assistant; see :data:`ASSISTANT_CAPABILITY`."""
    return capabilities.has(ASSISTANT_CAPABILITY)


ANTHROPIC_VERSION: Final = "2023-06-01"

# The kinds that cannot be addressed without the operator saying where they are (M04 section 1).
_NEEDS_BASE_URL: Final[frozenset[str]] = frozenset({"ollama", "openai_compatible"})
# The kinds M4 can test a key for itself. Bedrock cannot be: its key is signed per request and the
# signer is the broker's (``oaf-runner#6``), so there is no platform-side request to make.
_NO_KEY_TEST: Final[frozenset[str]] = frozenset({"bedrock"})
# The kinds whose address the platform knows. ``bedrock`` has none: its host is built from the
# region, by :func:`route_base_url`.
_DEFAULT_BASE_URL: Final[dict[ProviderKind, str]] = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "gemini": "https://generativelanguage.googleapis.com",
}
# Where the model listing lives, per kind, under the base URL.
_LISTING_PATH: Final[dict[ProviderKind, str]] = {
    "anthropic": "/v1/models",
    "openai": "/models",
    "openrouter": "/models",
    "gemini": "/v1beta/models",
    "ollama": "/api/tags",
    "openai_compatible": "/models",
    # Never read: bedrock sends no platform-side request (see the module docstring).
    "bedrock": "/",
}
# The header each kind's key goes in. ``None`` means the kind sends no credential at all.
_AUTH_HEADER: Final[dict[ProviderKind, tuple[str, str | None] | None]] = {
    "anthropic": ("x-api-key", None),
    "openai": ("Authorization", "Bearer"),
    "openrouter": ("Authorization", "Bearer"),
    "gemini": ("x-goog-api-key", None),
    "ollama": None,
    "openai_compatible": ("Authorization", "Bearer"),
    "bedrock": ("Authorization", "Bearer"),  # never read: the broker signs a bedrock request
}
# Where each kind's listing keeps the array of models, and which field names one.
_LISTING_SHAPE: Final[dict[ProviderKind, tuple[str, str]]] = {
    "anthropic": ("data", "id"),
    "openai": ("data", "id"),
    "openrouter": ("data", "id"),
    "openai_compatible": ("data", "id"),
    "gemini": ("models", "name"),
    "ollama": ("models", "name"),
    "bedrock": ("models", "id"),  # never read: there is no bedrock listing to parse
}
# Gemini names a model ``models/<id>``; the catalogue keeps the id the broker will send.
_GEMINI_PREFIX: Final = "models/"
_PRICE_FIELDS: Final = (
    "price_per_input_token",
    "price_per_output_token",
    "price_per_cached_token",
)
_CAPABILITY_FIELDS: Final = frozenset(ModelCapabilities.model_fields)
_CHAT_ENDPOINT: Final = "/api/v1/chat/completions"
#: A price as OpenRouter writes one: plain digits, or the exponent a JSON writer gives a small one.
_LISTED_PRICE: Final = re.compile(r"[0-9]{1,6}(\.[0-9]{1,30})?([eE]-?[0-9]{1,2})?")
#: USD for one token. A value outside these is not a token price, and one too small or too large to
#: be one would fail a reader or a column further on.
_MIN_LISTED_PRICE: Final = Decimal("1e-18")
_MAX_LISTED_PRICE: Final = Decimal(1)
_INT4_MAX: Final = 2**31 - 1
_DATED: Final = re.compile(r"-[0-9]{8}")
_MAX_MODELS: Final = 2_000  # a listing longer than this is not a catalogue; it is a fault
_OLLAMA_SHOW_PATH: Final = "/api/show"
#: How many models of one Ollama listing are asked about one by one. Past these, the table answers.
OLLAMA_SHOW_MAX: Final = 64


#: Input, output and cached input, in USD for one token.
type Prices = tuple[Decimal | None, Decimal | None, Decimal | None]


class ModelTableError(Exception):
    """``model_table.json`` is not the shape this module reads; the message says where."""


@dataclass(frozen=True)
class _Entry:
    prefix: str
    capabilities: ModelCapabilities
    context_window: int | None
    embedding_dimensions: int | None
    prices: Prices


@dataclass(frozen=True)
class Listed:
    """One model as its provider listed it: its name, and what else that listing states.

    ``None`` is "the listing does not say", which the model table may fill. ``rejected`` is that the
    listing did say what the model costs and it is no price M4 can keep: then the table fills no
    price of it, or a model nobody can price a call of would be priced after all."""

    name: str
    prices: Prices = (None, None, None)
    rejected: bool = False
    context_window: int | None = None
    tools: bool | None = None
    reasoning_modes: tuple[str, ...] | None = None


@dataclass(frozen=True)
class ModelTable:
    """Capabilities and prices by provider kind, matched on the longest known model prefix."""

    entries: dict[str, tuple[_Entry, ...]] = field(default_factory=dict)
    fallback: dict[str, ModelCapabilities] = field(default_factory=dict)

    def describe(self, kind: ProviderKind, model_name: str) -> _Entry | None:
        """The table's entry for ``model_name``: the longest prefix that matches it, or ``None``."""
        best: _Entry | None = None
        for entry in self.entries.get(kind, ()):
            if model_name.startswith(entry.prefix) and (
                best is None or len(entry.prefix) > len(best.prefix)
            ):
                best = entry
        return best


def _decimal(value: Any, where: str) -> Decimal | None:
    """A price as the table writes it: a string, so no float ever rounds a per-token rate."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ModelTableError(
            f"{where}: a price is written as a string, not {type(value).__name__}"
        )
    try:
        price = Decimal(value)
    except InvalidOperation:
        raise ModelTableError(f"{where}: {value!r} is not a decimal") from None
    if price < 0:
        raise ModelTableError(f"{where}: a price is not negative")
    return price


def _capabilities(raw: Any, where: str) -> ModelCapabilities:
    if not isinstance(raw, dict):
        raise ModelTableError(f"{where}: capabilities is an object")
    unknown = sorted(set(raw) - _CAPABILITY_FIELDS)
    if unknown:
        # A capability nobody declared would be dropped silently by the model, and a model that
        # "supports" something the platform cannot ask for is worse than one that does not.
        raise ModelTableError(f"{where}: unknown capabilities {unknown}")
    return ModelCapabilities(**raw)


def _int(raw: Any, where: str, name: str) -> int | None:
    if raw is None:
        return None
    if not isinstance(raw, int) or isinstance(raw, bool) or raw <= 0:
        raise ModelTableError(f"{where}: {name} is a positive integer")
    return raw


def load_model_table(path: Path | None = None) -> ModelTable:
    """Read a model table. ``path`` ``None`` reads the one shipped in this package.

    The shape is ``{"version": 1, "kinds": {"<kind>": {"fallback": {...}, "models": [...]}}}``;
    every model entry has a ``prefix`` and may carry ``capabilities``, ``context_window``,
    ``embedding_dimensions`` and the three prices.
    """
    where = str(path) if path is not None else f"{TABLE_FILE} (packaged)"
    text = (
        path.read_text(encoding="utf-8")
        if path is not None
        else resources.files(__package__).joinpath(TABLE_FILE).read_text("utf-8")
    )
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ModelTableError(f"{where}: not JSON ({exc.msg})") from None
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise ModelTableError(f'{where}: expected an object with "version": 1')
    kinds = raw.get("kinds")
    if not isinstance(kinds, dict):
        raise ModelTableError(f"{where}: kinds is an object keyed by provider kind")
    entries: dict[str, tuple[_Entry, ...]] = {}
    fallback: dict[str, ModelCapabilities] = {}
    for kind, body in kinds.items():
        if kind not in PROTOCOL_BY_KIND:
            raise ModelTableError(f"{where}: {kind!r} is not a provider kind")
        if not isinstance(body, dict):
            raise ModelTableError(f"{where}: kinds.{kind} is an object")
        fallback[kind] = _capabilities(body.get("fallback", {}), f"{where}: kinds.{kind}.fallback")
        models = body.get("models", [])
        if not isinstance(models, list):
            raise ModelTableError(f"{where}: kinds.{kind}.models is a list")
        built: list[_Entry] = []
        seen: set[str] = set()
        for index, model in enumerate(models):
            spot = f"{where}: kinds.{kind}.models[{index}]"
            if not isinstance(model, dict):
                raise ModelTableError(f"{spot}: an entry is an object")
            prefix = model.get("prefix")
            if not isinstance(prefix, str) or not prefix:
                raise ModelTableError(f"{spot}: prefix is a non-empty string")
            if prefix in seen:
                raise ModelTableError(f"{spot}: prefix {prefix!r} appears twice")
            seen.add(prefix)
            built.append(
                _Entry(
                    prefix=prefix,
                    capabilities=_capabilities(
                        model.get("capabilities", {}), f"{spot}.capabilities"
                    ),
                    context_window=_int(model.get("context_window"), spot, "context_window"),
                    embedding_dimensions=_int(
                        model.get("embedding_dimensions"), spot, "embedding_dimensions"
                    ),
                    prices=(
                        _decimal(model.get(_PRICE_FIELDS[0]), spot),
                        _decimal(model.get(_PRICE_FIELDS[1]), spot),
                        _decimal(model.get(_PRICE_FIELDS[2]), spot),
                    ),
                )
            )
        entries[kind] = tuple(built)
    return ModelTable(entries=entries, fallback=fallback)


#: The table this build ships. Read once, at import, so a malformed file fails the process start
#: rather than the first key test.
MODEL_TABLE: Final[ModelTable] = load_model_table()


def needs_base_url(kind: str) -> bool:
    return kind in _NEEDS_BASE_URL


def key_test_supported(kind: str) -> bool:
    """Whether M4 can test this kind's key itself, which is the same question as whether it can
    list its models: both are the one request :func:`listing_request` builds.

    ``False`` for ``bedrock`` alone. A kind that answers ``False`` here is accepted, stored and
    routed like any other; what it does not get is an outcome, because no request was made.
    """
    return kind not in _NO_KEY_TEST


def default_base_url(kind: ProviderKind) -> str | None:
    return _DEFAULT_BASE_URL.get(kind)


def route_base_url(kind: ProviderKind, base_url: str | None, region: str | None) -> str:
    """The upstream address the broker's route table names (ruling R22)."""
    if kind == "bedrock":
        return f"https://bedrock-runtime.{region}.amazonaws.com"
    found = base_url or default_base_url(kind)
    if found is None:  # pragma: no cover - every other kind has a default or requires one
        raise ValueError(f"no base URL for {kind}")
    return found


def chat_base_url(kind: ProviderKind, base_url: str | None, region: str | None) -> str:
    """The address model calls go to, which the broker's route table names (ruling R22).

    Ollama is given as the server's own address (``http://host:11434``) because its model listing
    lives at ``/api/tags``, but it speaks the OpenAI chat protocol only under ``/v1``. Without the
    suffix every run's model call reached ``/chat/completions`` and Ollama answered 404. Every
    other kind's chat address is the address it was given.
    """
    found = route_base_url(kind, base_url, region)
    if kind == "ollama":
        found = found.rstrip("/")
        return found if found.endswith("/v1") else found + "/v1"
    return found


def injection(
    kind: ProviderKind, region: str | None
) -> HeaderInjection | SigV4Injection | NoInjection:
    """How the broker adds this kind's credential on the way out (ruling R22)."""
    if kind == "bedrock":
        assert region is not None, "a bedrock provider carries a region"
        return SigV4Injection(region=region)
    auth = _AUTH_HEADER[kind]
    if auth is None:
        # A keyless kind (Ollama) says so in its route: the broker injects nothing and reads no
        # secret. A header injection here made the broker ask the vault for a key that never
        # existed, and every agent run on the provider was refused.
        return NoInjection()
    header, scheme = auth
    return HeaderInjection(header=header, scheme=scheme)


def listing_request(
    kind: ProviderKind, base_url: str | None, region: str | None = None
) -> tuple[FetchMethod, str, dict[str, str]]:
    """The model-listing request for ``kind``: method, URL and the headers that carry no secret."""
    url = route_base_url(kind, base_url, region).rstrip("/") + _LISTING_PATH[kind]
    headers = {"anthropic-version": ANTHROPIC_VERSION} if kind == "anthropic" else {}
    return "GET", url, headers


def auth_header(kind: ProviderKind) -> tuple[str, str | None] | None:
    """The header name and scheme this kind's key is sent in, or ``None`` for a keyless kind."""
    return _AUTH_HEADER[kind]


def is_same_model(answered: str, requested: str) -> bool:
    """Whether OpenRouter's ``answered`` is another name of the ``requested`` model.

    Its listing names a model ``x/y``, with variants such as ``x/y:free``, and gives them all one
    dated ``canonical_slug``, ``x/y-20260922``. So an answer that drops the variant, adds the date,
    or both, is the model that was asked for, at that variant's own price. One that names another
    variant is not.
    """
    base, _, variant = requested.partition(":")
    name, _, answered_variant = answered.partition(":")
    if not base or not name.startswith(base):
        return False
    dated = name[len(base) :]
    return answered_variant in ("", variant) and (not dated or bool(_DATED.fullmatch(dated)))


def ollama_show_request(
    base_url: str | None, model_name: str
) -> tuple[FetchMethod, str, dict[str, str], bytes]:
    """``POST <base>/api/show`` for one model: method, URL, headers and the body, base64-encoded as
    ``OutboundRequest.body`` takes it. Ollama is keyless, so there is nothing to inject."""
    url = route_base_url("ollama", base_url, None).rstrip("/") + _OLLAMA_SHOW_PATH
    body = json.dumps({"model": model_name}).encode()
    return "POST", url, {"content-type": "application/json"}, base64.b64encode(body)


def _ollama_tools(item: Any) -> bool | None:
    """Whether an Ollama answer's ``capabilities`` has ``tools``; ``None`` when it has none."""
    capabilities = item.get("capabilities") if isinstance(item, dict) else None
    if not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities):
        return None
    return "tools" in capabilities


#: The thinking levels offered from ``/api/show``'s ``thinking.values``, in the order offered. The
#: names are the model's own, so anything else is left out rather than stored, and at most
#: :data:`_OLLAMA_VALUES_READ` values are looked at: the answer is from a server the tenant names.
_OLLAMA_LEVELS: Final = ("minimal", "low", "medium", "high", "xhigh", "max")
_OLLAMA_VALUES_READ: Final = 16


def _ollama_thinks(item: Any) -> bool | None:
    """Whether an Ollama answer's ``capabilities`` has ``thinking``; ``None`` when the answer has
    no readable ``capabilities`` at all."""
    capabilities = item.get("capabilities") if isinstance(item, dict) else None
    if not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities):
        return None
    return "thinking" in capabilities


def _ollama_reasoning(item: Any) -> tuple[str, ...] | None:
    """The reasoning modes an Ollama answer gives a model, as ``reasoning_effort`` takes them.

    Measured on Ollama 0.40.21: a model without ``thinking`` in ``capabilities`` answers 400 to any
    ``reasoning_effort``, so it offers none. A model with it may list ``thinking.values`` in
    ``/api/show`` (one without them offers none, as ``None``): ``false`` is offered as ``none``,
    which turns thinking off, and a named level (``low``) as itself. ``true`` is what leaving the
    setting at the model's default already gives, so it is not a mode. ``None`` is "this answer
    does not say": ``/api/tags`` never says which levels, and an Ollama without thinking metadata
    does not either.
    """
    thinks = _ollama_thinks(item)
    if thinks is not True:
        return None if thinks is None else ()
    thinking = item.get("thinking")
    values = thinking.get("values") if isinstance(thinking, dict) else None
    if not isinstance(values, list):
        return None
    read = values[:_OLLAMA_VALUES_READ]
    named = {value for value in read if isinstance(value, str)}
    off = ("none",) if any(value is False for value in read) else ()
    return off + tuple(level for level in _OLLAMA_LEVELS if level in named)


def parse_ollama_show_reasoning(body: bytes) -> tuple[str, ...] | None:
    """The reasoning modes an ``/api/show`` answer gives; ``None`` if it does not say."""
    try:
        raw = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return _ollama_reasoning(raw)


def parse_ollama_show(body: bytes) -> bool | None:
    """Whether an ``/api/show`` answer says the model takes tools; ``None`` if it does not say."""
    try:
        raw = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return _ollama_tools(raw)


def _listed_price(value: Any) -> Decimal | None:
    if not isinstance(value, str) or not _LISTED_PRICE.fullmatch(value):
        return None
    price = Decimal(value)
    if price == 0:
        return Decimal(0)
    return price if _MIN_LISTED_PRICE <= price <= _MAX_LISTED_PRICE else None


def _openrouter_prices(item: dict[str, Any]) -> tuple[Prices, bool]:
    """What OpenRouter lists a text chat call at, per token, and whether it states a price that is
    not kept (``Listed.rejected``); see the module docstring."""
    unpriced: Prices = (None, None, None)
    endpoints = item.get("endpoints")
    if isinstance(endpoints, list) and _CHAT_ENDPOINT not in endpoints:
        return unpriced, True
    architecture = item.get("architecture")
    outputs = architecture.get("output_modalities") if isinstance(architecture, dict) else None
    if isinstance(outputs, list) and outputs != ["text"]:
        return unpriced, True
    pricing = item.get("pricing")
    if not isinstance(pricing, dict):
        return unpriced, pricing is not None
    stated = [pricing.get(name) for name in ("prompt", "completion", "input_cache_read")]
    prices = (_listed_price(stated[0]), _listed_price(stated[1]), _listed_price(stated[2]))
    return prices, any(
        value is not None and price is None for value, price in zip(stated, prices, strict=True)
    )


#: The ``reasoning_effort`` values OpenRouter's parameters page documents, in the order offered.
#: A model's ``reasoning.supported_efforts`` may also list ``max``, which that page does not, so
#: ``max`` is not offered: a level that might be refused is worse than one fewer level.
OPENROUTER_EFFORTS: Final = ("none", "minimal", "low", "medium", "high", "xhigh")


def _openrouter_reasoning(item: dict[str, Any], parameters: Any) -> tuple[str, ...] | None:
    """The reasoning levels OpenRouter lists for this model, as the adapter sends them.

    The adapter sends the strategy as ``reasoning_effort``, so a model must list that parameter
    and its levels in ``reasoning.supported_efforts``. A model whose listing has no level list has
    no effort choice (OpenRouter's docs), which is ``()``; ``None`` when the entry's
    ``supported_parameters`` cannot be read, which leaves it to the model table.
    """
    if not isinstance(parameters, list):
        return None  # as with tools: an entry whose parameters cannot be read does not say
    reasoning = item.get("reasoning")
    efforts = reasoning.get("supported_efforts") if isinstance(reasoning, dict) else None
    if "reasoning_effort" not in parameters or not isinstance(efforts, list):
        return ()
    return tuple(level for level in OPENROUTER_EFFORTS if level in efforts)


def _openrouter(name: str, item: dict[str, Any]) -> Listed:
    window = item.get("context_length")
    parameters = item.get("supported_parameters")
    prices, rejected = _openrouter_prices(item)
    return Listed(
        name,
        prices=prices,
        rejected=rejected,
        # ``type``, not ``isinstance``: ``true`` is an ``int`` and not a context window.
        context_window=window if type(window) is int and 0 < window <= _INT4_MAX else None,
        tools="tools" in parameters if isinstance(parameters, list) else None,
        reasoning_modes=_openrouter_reasoning(item, parameters),
    )


def parse_listing(kind: ProviderKind, body: bytes) -> list[Listed] | None:
    """The models in a listing answer, or ``None`` when it cannot be read as one.

    ``None`` is not an empty catalogue: a provider that answered 200 with something this code
    cannot read has not told us what it offers, and the caller turns that into
    ``provider.unreachable`` rather than storing an empty catalogue over a working one. One entry
    without a name makes the answer unreadable, except OpenRouter's: its listing is hundreds of
    other vendors' models, so an entry without a printable name is left out and only
    an answer of nothing but those is unreadable.
    """
    try:
        raw = json.loads(body)
    except (ValueError, RecursionError):
        return None
    container, field_name = _LISTING_SHAPE[kind]
    if not isinstance(raw, dict):
        return None
    items = raw.get(container)
    if not isinstance(items, list) or len(items) > _MAX_MODELS:
        return None
    found: dict[str, Listed] = {}
    for item in items:
        name = item.get(field_name) if isinstance(item, dict) else None
        if kind == "openrouter" and not (isinstance(name, str) and name.strip().isprintable()):
            continue
        if not isinstance(name, str):
            return None
        if kind == "gemini":
            name = name.removeprefix(_GEMINI_PREFIX)
        name = name.strip()
        if name and name not in found:
            if kind == "openrouter":
                found[name] = _openrouter(name, item)
            elif kind == "ollama":
                # ``/api/tags`` is read for whether a model thinks and never for its levels, so a
                # thinking model's modes stay unknown here, for ``/api/show`` to say.
                found[name] = Listed(
                    name,
                    tools=_ollama_tools(item),
                    reasoning_modes=() if _ollama_thinks(item) is False else None,
                )
            else:
                found[name] = Listed(name)
    if kind == "openrouter" and items and not found:
        return None
    return list(found.values())


def enrich(
    kind: ProviderKind,
    provider_id: str,
    models: Sequence[Listed],
    table: ModelTable = MODEL_TABLE,
) -> list[ModelInfo]:
    """One ``ModelInfo`` per listed model: what its listing states, and the table's for the rest."""
    out: list[ModelInfo] = []
    for model in models:
        entry = table.describe(kind, model.name)
        capabilities = (
            entry.capabilities
            if entry is not None
            else table.fallback.get(kind, ModelCapabilities())
        )
        if model.tools is not None:
            capabilities = capabilities.model_copy(update={"tools": model.tools})
        if model.reasoning_modes is not None:
            capabilities = capabilities.model_copy(
                update={"reasoning_modes": list(model.reasoning_modes)}
            )
        known = entry.prices if entry is not None and not model.rejected else (None, None, None)
        prices = [p if p is not None else k for p, k in zip(model.prices, known, strict=True)]
        window = model.context_window
        if window is None and entry is not None:
            window = entry.context_window
        out.append(
            ModelInfo(
                provider_id=provider_id,
                model_name=model.name,
                capabilities=capabilities,
                context_window=window,
                embedding_dimensions=entry.embedding_dimensions if entry is not None else None,
                price_per_input_token=prices[0],
                price_per_output_token=prices[1],
                price_per_cached_token=prices[2],
            )
        )
    return out
