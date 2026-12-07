# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The bearer value format, without a database (M01 section 2, contracts C73)."""

import pytest
from oaf_kernel.ids import new_id

from oaf_api.m01_identity.bearer import PREFIXES, VALUE_LENGTH, new_value, parse_value


def test_every_kind_round_trips_with_its_prefix_and_tenant() -> None:
    tenant = new_id("ten")
    assert set(PREFIXES.values()) == {"oafs", "oafk", "oafr", "oafd", "oafj", "oafa", "oafl"}
    for kind, prefix in PREFIXES.items():
        value = new_value(kind, tenant).get_secret_value()
        assert len(value) == VALUE_LENGTH == 106
        assert value.startswith(f"{prefix}_{tenant}_")
        assert parse_value(value) == (kind, tenant)
    assert new_value("session", tenant) != new_value("session", tenant)


@pytest.mark.parametrize(
    "edit",
    [
        lambda v: v + "\n",
        lambda v: " " + v,
        lambda v: v.upper(),
        lambda v: v[:-1],
        lambda v: v + "0",
        lambda v: "oafx" + v[4:],
        lambda v: v.replace("_ten_", "_tem_"),
        lambda v: v[:10] + "G" + v[11:],  # a non-hex tenant character
        lambda v: v[:-1] + "٠",  # a non-ASCII digit
        lambda v: v.rsplit("_", 1)[1],  # the secret alone
        lambda v: "",
    ],
)
def test_anything_but_the_exact_format_is_refused(edit: object) -> None:
    value = new_value("api_key", new_id("ten")).get_secret_value()
    assert parse_value(value) is not None  # the control
    assert parse_value(edit(value)) is None  # type: ignore[operator]


def test_new_value_refuses_a_tenant_part_not_in_boundary_form() -> None:
    for tenant in ("ten_" + "A" * 32, "usr_" + "a" * 32, "ten_" + "a" * 31, "a" * 32):
        with pytest.raises(ValueError):
            new_value("session", tenant)


def test_create_app_refuses_a_malformed_bearer_before_any_query() -> None:
    """The production gateway's identity is M01's resolver. The database here is unreachable, so
    a 401 (not a 5xx) shows the value was refused before anything was sent to it."""
    from fastapi.testclient import TestClient
    from pydantic import SecretStr

    from oaf_api.app import M01GatewayIdentity, create_app
    from oaf_api.settings import Settings

    app = create_app(
        Settings(env="dev", database_url=SecretStr("postgresql://oaf_app@127.0.0.1:1/none"))
    )
    assert isinstance(app.state.gateway.identity, M01GatewayIdentity)
    for header in ("Bearer not-a-credential", "Bearer " + "a" * 64, "Basic x"):
        reply = TestClient(app).get(
            "/v1/operator/egress-allowlist", headers={"Authorization": header}
        )
        assert (reply.status_code, reply.json()["error"]["code"]) == (
            401,
            "auth.unauthenticated",
        ), header
