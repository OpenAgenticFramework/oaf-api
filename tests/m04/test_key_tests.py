# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What M4 actually sends when it tests a key, read off the requests the proxy was handed.

The contract suite asserts the *answers* M4 gives. These assert the *requests* it makes, which is
the half the suite cannot see and the half R18 and M10's rule 2 are about:

* every key test and model listing goes through ``proxy_fetch`` -- a path that opened its own
  socket would reach the real internet from a test and record nothing here;
* the request is the one glue M04 ruling 4 names, per kind: that URL, and
  ``anthropic-version: 2023-06-01`` where the table says so;
* the key is in ``injected_headers`` and **never** in ``headers``, so the proxy drops it on a
  cross-origin hop;
* the address is vetted by a request carrying **no credential at all**, before the key is read --
  which is why a refused address reads nothing from M3 and stores nothing (see
  ``src/oaf_api/m04_providers/egress.py`` for why that is two requests and not one);
* a keyless provider sends one request, because it has nothing to protect.
"""

import json

import pytest
from oaf_kernel.contracts.m04_providers import ProviderCreate
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from tests.m04.harness import RealProvidersHarness

KEY = "sk-planted-requests-0123456789abcd"
LAN = "http://ollama.lan:11434"
SHOW = "/api/show"
COMPATIBLE = "https://llm.example.com/v1"

# Kind -> the listing URL and the headers that carry no secret (glue M04 ruling 4's table), with
# the body each kind needs to be created at all. Written out, not derived from the module under
# test: a change to one of these requests should fail here and be looked at.
EXPECTED: dict[str, tuple[str, dict[str, str], tuple[str, str] | None]] = {
    "openai": ("https://api.openai.com/v1/models", {}, ("Authorization", "Bearer " + KEY)),
    "anthropic": (
        "https://api.anthropic.com/v1/models",
        {"anthropic-version": "2023-06-01"},
        ("x-api-key", KEY),
    ),
    "openrouter": ("https://openrouter.ai/api/v1/models", {}, ("Authorization", "Bearer " + KEY)),
    "gemini": (
        "https://generativelanguage.googleapis.com/v1beta/models",
        {},
        ("x-goog-api-key", KEY),
    ),
    "openai_compatible": (
        f"{COMPATIBLE}/models",
        {},
        ("Authorization", "Bearer " + KEY),
    ),
    "ollama": (f"{LAN}/api/tags", {}, None),
}


async def _create(harness: RealProvidersHarness, kind: str) -> None:
    await harness.resolve_name("llm.example.com", "93.184.216.34")
    await harness.allow_egress(LAN)
    ctx = await harness.context("a", "session", "admin")
    base = {"ollama": LAN, "openai_compatible": COMPATIBLE}.get(kind)
    key = None if kind == "ollama" else SecretStr(KEY)
    await harness.service.create_provider(
        ctx, ProviderCreate(kind=kind, name=f"{kind}-main", base_url=base, key=key)
    )


@pytest.mark.parametrize("kind", sorted(EXPECTED))
async def test_the_listing_request_is_the_one_the_ruling_names(
    harness: RealProvidersHarness, kind: str
) -> None:
    await _create(harness, kind)
    url, headers, auth = EXPECTED[kind]
    sent = [s for s in harness.proxy.sent if not s.request.url.endswith(SHOW)]
    assert sent, "nothing reached the egress proxy: the key test did not go through M10"
    # A keyless kind sends one request; a keyed one vets the address first, carrying nothing.
    assert len(sent) == (1 if auth is None else 2), [s.request.url for s in sent]
    for one in sent:
        assert one.request.method == "GET"
        assert one.request.url == url
        assert one.request.headers == headers
        assert one.request.route_kind == "key_test"
    assert not sent[0].carries_a_credential, "the address was vetted with a credential in hand"
    if auth is None:
        return
    header, value = auth
    injected = sent[-1].request.injected_headers
    assert set(injected) == {header}
    assert injected[header].get_secret_value() == value


@pytest.mark.parametrize("kind", sorted(EXPECTED))
async def test_no_request_ever_carries_the_key_outside_injected_headers(
    harness: RealProvidersHarness, kind: str
) -> None:
    """The key may reach the wire only through the field the proxy drops cross-origin.

    ``OutboundRequest`` refuses a credential-named header in ``headers`` at validation, so a build
    that put it there would raise rather than leak -- but that is the kernel's guard, and this is
    the assertion that M4 does not rely on being caught by it.
    """
    await _create(harness, kind)
    for one in harness.proxy.sent:
        assert KEY not in repr(one.request.headers)
        assert KEY not in one.request.url
        if one.request.url.endswith(SHOW):
            assert KEY.encode() not in (one.request.body or b"")
        else:
            assert one.request.body is None


async def test_an_ollama_listing_asks_each_model_what_it_can_do(
    harness: RealProvidersHarness,
) -> None:
    """The fixture listing carries no ``capabilities``, as an older Ollama's does, so each model is
    asked through the proxy, keyless, and the answer decides ``tools``."""
    await _create(harness, "ollama")
    shows = [s for s in harness.proxy.sent if s.request.url.endswith(SHOW)]
    names = sorted(json.loads(s.request.body or b"")["model"] for s in shows)
    assert names == ["fixture-local-chat", "fixture-local-embed"]
    for one in shows:
        assert one.request.method == "POST"
        assert one.request.url == f"{LAN}{SHOW}"
        assert one.request.route_kind == "key_test"
        assert not one.carries_a_credential


async def test_a_refused_address_is_vetted_without_the_key_and_reads_nothing(
    harness: RealProvidersHarness,
) -> None:
    """The ordering this module exists to get right, measured on both sides of it."""
    ctx = await harness.context("a", "session", "admin")
    with pytest.raises(ApiError) as refused:
        await harness.service.create_provider(
            ctx,
            ProviderCreate(
                kind="openai_compatible",
                name="metadata",
                base_url="http://169.254.169.254/latest",
                key=SecretStr(KEY),
            ),
        )
    assert (refused.value.code, refused.value.status) == ("provider.unreachable", 502)
    # One request, carrying nothing, and M3 was never touched.
    assert len(harness.proxy.sent) == 1
    assert not harness.proxy.sent[0].carries_a_credential
    assert await harness.secret_reads(ctx) == []
    assert await harness.provider_key_secret_count(ctx) == 0


async def test_m3_still_audits_its_own_writes(harness: RealProvidersHarness) -> None:
    """The tripwire for this harness's split audit sinks.

    M3's entries go to their own list so the suite can count M4's, one per M4 change. That split
    would also hide a vault that audits nothing, and a harness seam must not be able to make a
    neighbour's defect invisible -- so the sink is asserted to hold what M3 is supposed to write:
    the key's creation, and the read the key test made of it.
    """
    ctx = await harness.context("a", "session", "admin")
    await harness.service.create_provider(
        ctx, ProviderCreate(kind="openai", name="audited", key=SecretStr(KEY))
    )
    actions = [entry.action for entry in harness.vault_audit]
    assert "vault.secret.created" in actions, actions
    assert "vault.secret.used" in actions, actions
    for entry in harness.vault_audit:
        assert KEY not in entry.model_dump_json()
