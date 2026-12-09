# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Where model calls go for each kind (``chat_base_url``): Ollama's chat lives under ``/v1``."""

import pytest

from oaf_api.m04_providers.catalogue import chat_base_url, listing_request


@pytest.mark.parametrize(
    "given",
    ["http://192.168.68.98:11434", "http://192.168.68.98:11434/", "http://192.168.68.98:11434/v1"],
)
def test_ollama_chat_goes_under_v1_once(given: str) -> None:
    assert chat_base_url("ollama", given, None) == "http://192.168.68.98:11434/v1"


def test_ollama_listing_still_uses_the_server_address() -> None:
    method, url, _ = listing_request("ollama", "http://192.168.68.98:11434", None)
    assert (method, url) == ("GET", "http://192.168.68.98:11434/api/tags")


@pytest.mark.parametrize(
    ("kind", "given", "expected"),
    [
        ("openai_compatible", "http://llm.internal:8000/v1", "http://llm.internal:8000/v1"),
        ("anthropic", None, "https://api.anthropic.com"),
        ("bedrock", None, "https://bedrock-runtime.us-east-1.amazonaws.com"),
    ],
)
def test_other_kinds_are_unchanged(kind: str, given: str | None, expected: str) -> None:
    region = "us-east-1" if kind == "bedrock" else None
    assert chat_base_url(kind, given, region) == expected  # type: ignore[arg-type]


def test_ollama_route_says_keyless_and_keyed_kinds_inject_a_header() -> None:
    from oaf_kernel.contracts.m04_providers import HeaderInjection, NoInjection

    from oaf_api.m04_providers.catalogue import injection

    assert injection("ollama", None) == NoInjection()
    assert injection("openai_compatible", None) == HeaderInjection(
        header="Authorization", scheme="Bearer"
    )
    assert injection("anthropic", None) == HeaderInjection(header="x-api-key", scheme=None)
