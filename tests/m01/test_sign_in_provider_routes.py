# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``configureSignInProvider`` against the real A134 and A142 (oaf-api#226).

Driven through the ``Operator`` service rather than over HTTP. Everything this operation decides is
there -- the operator gate, the issuer rule, where the secret goes and which definer refuses -- and
the route function is a one-line delegation whose shape ``openapi/v1.json`` holds, drift-checked by
``scripts/export_openapi.py --check``.

**M3's door is a recording stand-in, and that is the point rather than a shortcut.** The claim being
tested is *where the client secret goes*: into the one M3 call and nowhere else. A stand-in is what
lets the test assert the value arrived at that door with the right purpose, which a real
``PostgresVault`` would swallow into a ciphertext. What the real vault does with it afterwards is
``tests/m03``'s, and this stand-in writes the ``installation_secrets`` row A142 then reads, so the
definer under test is the real one on a real database.

The three string copies that must agree -- M3's ``SIGN_IN_PURPOSE``, this module's, and the literal
inside A142's migration text -- are held together by ``test_the_stored_purpose_is_one_string`` and
``test_a134_and_the_route_agree_on_the_kinds``. Each is a copy on purpose (a module does not import
another module's code), so each pair needs a test between it.
"""

import inspect
import logging
import uuid
from dataclasses import dataclass, field
from importlib import import_module
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError

from oaf_api.m01_identity import oidc, routes_operator
from oaf_api.m01_identity.routes_operator import (
    Operator,
    SignInProviderChange,
)
from oaf_api.m03_vault.internal import SIGN_IN_PURPOSE as M03_SIGN_IN_PURPOSE
from oaf_api.m13_observability.audit import PostgresAuditLog
from tests.m01.harness import RealM01Harness

SECRET = "the-google-client-secret-4e9c1f"
PURPOSE = routes_operator.SIGN_IN_PURPOSE
MASTER_KEY = "mk-000000000226"


@dataclass
class RecordingSecrets:
    """``StoresInstallationSecret`` that writes the row A142 reads and remembers what it was given.

    The row is planted as the cluster administrator so this stand-in needs no master key: A142 reads
    ``id``, ``purpose`` and ``name`` and nothing sealed, so a ciphertext of one byte is as much as
    it needs. The name and purpose are the ones the route passed, as M3's real store keeps them.
    """

    harness: RealM01Harness
    calls: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)
    purpose_written: str | None = None

    async def store_installation_secret(
        self, ctx: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str:
        self.calls.append(
            (name, purpose, {k: v.get_secret_value() for k, v in value.fields.items()})
        )
        return self._plant(name, purpose)

    def _plant(self, name: str, purpose: str) -> str:
        su = self.harness.su
        su.execute(
            "INSERT INTO m03_vault.master_keys (key_id, state) VALUES (%s, 'active') "
            "ON CONFLICT DO NOTHING",
            (MASTER_KEY,),
        )
        su.execute(
            "INSERT INTO m03_vault.installation_keys (key_version, master_key_id, wrapped_dek) "
            "VALUES (1, %s, '\\x00') ON CONFLICT DO NOTHING",
            (MASTER_KEY,),
        )
        secret_id = uuid.uuid4()
        su.execute(
            "INSERT INTO m03_vault.installation_secrets (id, name, purpose, key_version, nonce, "
            "ciphertext) VALUES (%s, %s, %s, 1, %s, '\\x00')",
            (secret_id, name, purpose, uuid.uuid4().bytes[:12]),
        )
        self.purpose_written = purpose
        return str(secret_id)


async def _operator_context(harness: RealM01Harness, email: str) -> TenantContext:
    """A live operator session with a recent second factor, which is what ``require_operator``
    asks for. The two seeding writes are the harness's own (``seed_operator_step_up``)."""
    await harness.member(email, "A", "owner")
    harness.su.execute(
        "INSERT INTO m01_identity.operators (user_id) "
        "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s) "
        "ON CONFLICT DO NOTHING",
        (email,),
    )
    session = await harness.login(email)
    harness.seed_operator_step_up(email)
    return await harness.resolve(session)


def _service(harness: RealM01Harness, secrets: RecordingSecrets | None) -> Operator:
    """The real M13 audit log, so the entry lands in ``installation_audit`` on A134's connection
    and a test can read it back -- and read back its absence when A134 refuses."""
    return Operator(
        harness.engine,
        harness.operator_check,
        secrets,
        audit=PostgresAuditLog(harness.engine, harness.authorizer),
    )


def _audit_rows(harness: RealM01Harness) -> list[Any]:
    return harness.su.execute(
        "SELECT action, target_kind, target_id, before, after, actor_kind, row_to_json(a)::text "
        "FROM m13_observability.installation_audit a WHERE action = %s ORDER BY at",
        (routes_operator.SIGN_IN_PROVIDER_AUDIT_ACTION,),
    ).fetchall()


def _providers(harness: RealM01Harness) -> dict[str, Any]:
    row = harness.su.execute(
        "SELECT sign_in_providers FROM m01_identity.installation_auth_settings"
    ).fetchone()
    assert row is not None
    providers: dict[str, Any] = row[0]
    return providers


def _change(**over: Any) -> SignInProviderChange:
    body: dict[str, Any] = {"client_id": "cid.apps.example.test", "client_secret": SECRET}
    body.update(over)
    return SignInProviderChange.model_validate(body)


# ----------------------------------------------------------------- the secret's whereabouts


async def test_the_client_secret_reaches_m3_and_appears_in_no_column_and_no_log(
    harness: RealM01Harness,
) -> None:
    """The issue's fifth done-when, in its three parts.

    * the value is handed to M3's door under purpose ``sign_in_provider``, and that call is the
      only place it goes;
    * no ``m01_identity`` column holds it -- asserted by searching **every text and jsonb column
      of every table in the schema**, not only ``installation_auth_settings``, because the claim
      is about the module and a writer that put it somewhere else would satisfy a narrower check;
    * it appears in no log record the request produced.
    """
    ctx = await _operator_context(harness, "op@example.com")
    secrets = RecordingSecrets(harness)
    before = len(harness.logs())

    answer = await _service(harness, secrets).configure_sign_in_provider(ctx, "google", _change())

    assert answer.kind == "google"
    assert answer.configured is True
    # One call, to the one door, under the one purpose, carrying the value.
    assert secrets.calls == [(f"{PURPOSE}_google", PURPOSE, {"api_key": SECRET})]
    # Nowhere in the module's own schema.
    assert _columns_holding(harness, SECRET) == []
    # And in nothing logged while the request ran.
    assert SECRET not in harness.logs()[before:]


async def test_the_two_absence_checks_above_would_actually_catch_the_secret(
    harness: RealM01Harness,
) -> None:
    """A sentinel for the test above, because both of its halves are absence assertions.

    ``_columns_holding`` returning ``[]`` and ``needle not in logs()`` are both satisfied by an
    instrument that looks at nothing -- a schema query matching no column, a log handler that was
    never attached. So the same value is planted where each check should see it, and each is
    asserted to see it. Without this, the done-when above is a check whose failure mode is silence.
    """
    sentinel = "sentinel-client-secret-226"
    await harness.member("planted@example.com", "A", "viewer")
    harness.su.execute(
        "UPDATE m01_identity.users SET name = %s WHERE lower(email) = %s",
        (sentinel, "planted@example.com"),
    )
    assert _columns_holding(harness, sentinel) == ["users.name"]

    logging.getLogger("tests.m01.sentinel").error("a record holding %s", sentinel)
    assert sentinel in harness.logs()


def _columns_holding(harness: RealM01Harness, needle: str) -> list[str]:
    """Every ``m01_identity`` column whose text form contains ``needle``, by name.

    Discovered from the catalog rather than listed: a list would go stale the moment a table is
    added, and the point of this check is that the value is in **no** column of the schema.
    """
    rows = harness.su.execute(
        "SELECT c.table_name, c.column_name FROM information_schema.columns c "
        " JOIN information_schema.tables t "
        "   ON t.table_schema = c.table_schema AND t.table_name = c.table_name "
        " WHERE c.table_schema = 'm01_identity' AND t.table_type = 'BASE TABLE' "
        "   AND c.data_type IN ('text', 'character varying', 'jsonb', 'json', 'ARRAY')"
    ).fetchall()
    found: list[str] = []
    for table, column in rows:
        hit = harness.su.execute(
            f'SELECT count(*) FROM m01_identity."{table}" '  # noqa: S608
            f'WHERE "{column}"::text LIKE %s',
            (f"%{needle}%",),
        ).fetchone()
        assert hit is not None
        if hit[0]:
            found.append(f"{table}.{column}")
    return found


async def test_the_recorded_configuration_names_the_handle_and_not_the_secret(
    harness: RealM01Harness,
) -> None:
    """What the row holds after the write: the client id, and a handle. A ``configured`` answer
    built from an entry with no handle would be a provider nothing can sign anyone in with."""
    ctx = await _operator_context(harness, "op@example.com")
    secrets = RecordingSecrets(harness)
    await _service(harness, secrets).configure_sign_in_provider(ctx, "google", _change())

    entry = _providers(harness)["google"]
    assert set(entry) == {"client_id", "secret_handle"}
    assert entry["client_id"] == "cid.apps.example.test"
    uuid.UUID(entry["secret_handle"])  # a handle, not a value


async def test_the_handle_is_not_returned_to_the_operator(harness: RealM01Harness) -> None:
    """``getSignInSettings`` says a provider is configured and does not say by which handle, and
    this response must not be the place that leaks it: a handle plus an operator session is most
    of the way to the value."""
    ctx = await _operator_context(harness, "op@example.com")
    secrets = RecordingSecrets(harness)
    answer = await _service(harness, secrets).configure_sign_in_provider(ctx, "google", _change())
    handle = _providers(harness)["google"]["secret_handle"]
    assert handle not in answer.model_dump_json()


# ----------------------------------------------------------------- the gates


async def test_a_non_operator_session_is_refused_before_any_secret_is_stored(
    harness: RealM01Harness,
) -> None:
    """``auth.operator_required``, and **nothing stored**. The order is the assertion: a route that
    put the secret in M3 first and checked afterwards would leave a stored client secret behind
    for every refused attempt."""
    await harness.member("owner@example.com", "A", "owner")
    ctx = await harness.member_context("owner@example.com", "A")
    secrets = RecordingSecrets(harness)

    with pytest.raises(ApiError) as refused:
        await _service(harness, secrets).configure_sign_in_provider(ctx, "google", _change())
    assert refused.value.code == "auth.operator_required"
    assert secrets.calls == []
    assert _providers(harness) == {}


async def test_an_api_key_is_refused_for_its_kind(harness: RealM01Harness) -> None:
    """An operator operation is a person's decision (ADR 0020 point 4), so the refusal names the
    kind rather than the operator check -- the same answer M1's other operator routes give."""
    ctx = await harness.context("A", "api_key", "owner")
    secrets = RecordingSecrets(harness)

    with pytest.raises(ApiError) as refused:
        await _service(harness, secrets).configure_sign_in_provider(ctx, "google", _change())
    assert refused.value.code == "auth.credential_kind_not_accepted"
    assert secrets.calls == []


@pytest.mark.parametrize(
    ("label", "kind", "issuer"),
    [
        ("oidc with no issuer", "oidc", None),
        ("google with an issuer", "google", "https://accounts.google.com"),
        ("microsoft with no issuer", "microsoft", None),
        ("microsoft naming no tenant", "microsoft", "https://login.microsoftonline.com/x/v2.0"),
        ("microsoft at another host", "microsoft", "https://id.example.test/common/v2.0"),
    ],
)
async def test_the_issuer_rule_refuses_both_mistakes_with_one_code(
    harness: RealM01Harness, label: str, kind: Any, issuer: str | None
) -> None:
    """One ``request.validation`` naming ``issuer`` for both directions, and nothing stored."""
    ctx = await _operator_context(harness, "op@example.com")
    secrets = RecordingSecrets(harness)

    with pytest.raises(ApiError) as refused:
        await _service(harness, secrets).configure_sign_in_provider(
            ctx, kind, _change(issuer=issuer)
        )
    assert refused.value.code == "request.validation", label
    assert refused.value.details == {"field": "issuer"}, label
    assert secrets.calls == [], label
    assert _providers(harness) == {}, label


async def test_a_blank_client_id_or_issuer_is_refused_before_any_secret_is_stored(
    harness: RealM01Harness,
) -> None:
    """A134 refuses both, and the route refuses them first: an A134 refusal after the secret is
    stored would leave a stored client secret nothing points at, which the contract's ordering
    exists to rule out."""
    ctx = await _operator_context(harness, "op@example.com")
    for label, kind, change, named in (
        ("a blank client id", "google", _change(client_id="   "), "client_id"),
        ("a blank issuer", "oidc", _change(issuer="  "), "issuer"),
    ):
        secrets = RecordingSecrets(harness)
        with pytest.raises(ApiError) as refused:
            await _service(harness, secrets).configure_sign_in_provider(ctx, kind, change)
        assert refused.value.code == "request.validation", label
        assert refused.value.details == {"field": named}, label
        assert secrets.calls == [], label
    assert _providers(harness) == {}


# Each a URL ``oaf-auth`` must never fetch discovery from (oaf-api#130). The same list is in
# ``tests/db/test_m01_sign_in_provider.py``, which drives it through A134 by direct SQL.
BAD_ISSUERS = (
    ("plain http", "http://id.example.test"),
    ("a file URL", "file:///etc/passwd"),
    ("userinfo", "https://user:pass@id.example.test"),
    ("userinfo after a port", "https://id.example.test:443@evil.example.test"),
    ("a fragment", "https://id.example.test/#frag"),
    ("a bare host", "id.example.test"),
    ("a scheme with no host", "https://"),
    ("a port with no host", "https://:443"),
    ("whitespace inside", "https://id.example.test/a b"),
    ("a trailing newline", "https://id.example.test\n"),
)


@pytest.mark.parametrize(("label", "issuer"), BAD_ISSUERS)
async def test_an_issuer_not_an_https_url_with_a_host_is_refused_before_any_secret_is_stored(
    harness: RealM01Harness, label: str, issuer: str
) -> None:
    """The route's copy of A134's issuer rule, refused before the secret reaches M3 -- an A134
    refusal after the store would leave a client secret nothing points at."""
    ctx = await _operator_context(harness, "op@example.com")
    secrets = RecordingSecrets(harness)

    with pytest.raises(ApiError) as refused:
        await _service(harness, secrets).configure_sign_in_provider(
            ctx, "oidc", _change(issuer=issuer)
        )
    assert refused.value.code == "request.validation", label
    assert refused.value.details == {"field": "issuer"}, label
    assert secrets.calls == [], label
    assert _providers(harness) == {}, label


@pytest.mark.parametrize(
    "issuer",
    [
        "https://id.example.test",
        "https://login.example.test:8443/tenant-1/v2.0",
        "https://id.example.test/realms/oaf?x=1",
    ],
)
async def test_an_https_issuer_with_a_port_a_path_or_a_query_is_recorded(
    harness: RealM01Harness, issuer: str
) -> None:
    """The other direction, through the route and the real A134: the route's pattern and A134's
    accept the same URLs, or this write would be a ``request.validation`` from the definer."""
    ctx = await _operator_context(harness, "op@example.com")
    await _service(harness, RecordingSecrets(harness)).configure_sign_in_provider(
        ctx, "oidc", _change(issuer=issuer)
    )
    assert _providers(harness)["oidc"]["issuer"] == issuer


async def test_oidc_with_an_issuer_records_it(harness: RealM01Harness) -> None:
    ctx = await _operator_context(harness, "op@example.com")
    secrets = RecordingSecrets(harness)
    await _service(harness, secrets).configure_sign_in_provider(
        ctx, "oidc", _change(issuer="https://id.example.test")
    )
    entry = _providers(harness)["oidc"]
    assert entry["issuer"] == "https://id.example.test"
    assert entry["client_id"] == "cid.apps.example.test"


async def test_a_process_with_no_vault_answers_the_locked_vault_and_not_a_404(
    harness: RealM01Harness,
) -> None:
    """``build_vault`` hands ``None`` when there is no master-key volume or no vault service login.
    The operation is in the one public document whichever way that installation is configured, so
    the honest answer is 503 ``vault.unavailable`` and not 404 or a 500."""
    ctx = await _operator_context(harness, "op@example.com")

    with pytest.raises(ApiError) as refused:
        await _service(harness, None).configure_sign_in_provider(ctx, "google", _change())
    assert (refused.value.code, refused.value.status) == ("vault.unavailable", 503)
    assert _providers(harness) == {}


async def test_a_handle_a142_does_not_vouch_for_is_refused_and_writes_no_audit_entry(
    harness: RealM01Harness,
) -> None:
    """A134's 22023 refusal read back as the contract's ``request.validation``, over a real
    database, and **no audit entry**: the entry is written on A134's connection, so a refused write
    leaves neither the configuration nor a record claiming one.

    ``tests/db/test_m01_sign_in_provider.py`` measures the refusal itself, including under a
    mutation of A142; this is the half that test cannot see -- that the route turns the SQLSTATE
    into the contract code instead of a 500, and that the audit is in the same transaction.
    """
    ctx = await _operator_context(harness, "op@example.com")
    # A door that stores the secret under another purpose: the handle names a real row and A142
    # still refuses it, which is the wrong-purpose case arriving through the route.
    secrets = RecordingSecrets(harness)
    original = secrets.store_installation_secret

    async def wrong_purpose(
        ctx_: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str:
        return await original(ctx_, name, "email_delivery", value)

    secrets.store_installation_secret = wrong_purpose  # type: ignore[method-assign]

    with pytest.raises(ApiError) as refused:
        await _service(harness, secrets).configure_sign_in_provider(ctx, "google", _change())
    assert (refused.value.code, refused.value.status) == ("request.validation", 422)
    assert _providers(harness) == {}
    assert _audit_rows(harness) == []


async def test_a_handle_stored_for_another_provider_is_refused_through_the_route(
    harness: RealM01Harness,
) -> None:
    """A door that stores the OIDC provider's secret under Google's name: a real
    ``sign_in_provider`` row, of the right purpose, for the wrong provider. A142 refuses it, the
    route answers ``request.validation``, and neither a configuration nor an audit entry lands."""
    ctx = await _operator_context(harness, "op@example.com")
    secrets = RecordingSecrets(harness)
    original = secrets.store_installation_secret

    async def wrong_provider(
        ctx_: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str:
        return await original(ctx_, f"{PURPOSE}_google", purpose, value)

    secrets.store_installation_secret = wrong_provider  # type: ignore[method-assign]

    with pytest.raises(ApiError) as refused:
        await _service(harness, secrets).configure_sign_in_provider(
            ctx, "oidc", _change(issuer="https://id.example.test")
        )
    assert (refused.value.code, refused.value.status) == ("request.validation", 422)
    assert _providers(harness) == {}
    assert _audit_rows(harness) == []


# ----------------------------------------------------------------- the audit


async def test_installation_settings_audit_carries_no_secret(harness: RealM01Harness) -> None:
    """One installation audit entry per configuration write, attributed to the operator, naming
    the provider and its non-secret configuration -- and carrying neither the client secret nor
    its handle anywhere in the row, searched as the row's whole text rather than field by field.
    """
    ctx = await _operator_context(harness, "op@example.com")
    secrets = RecordingSecrets(harness)
    await _service(harness, secrets).configure_sign_in_provider(
        ctx, "oidc", _change(issuer="https://id.example.test")
    )
    handle = _providers(harness)["oidc"]["secret_handle"]

    rows = _audit_rows(harness)
    assert len(rows) == 1
    action, target_kind, target_id, before, after, actor_kind, whole = rows[0]
    assert (action, target_kind, target_id, before) == (
        "identity.sign_in_provider.configured",
        "sign_in_provider",
        "oidc",
        None,
    )
    assert after == {
        "provider": "oidc",
        "client_id": "cid.apps.example.test",
        "issuer": "https://id.example.test",
    }
    assert actor_kind == ctx.actor.kind
    # The sentinel for the two absence checks: the client id *is* in the row text, so a search
    # that read nothing would fail here rather than pass below.
    assert "cid.apps.example.test" in whole
    assert SECRET not in whole
    assert handle not in whole


# ----------------------------------------------------------------- the step-up gate


async def test_sign_in_settings_writes_refused_for_non_operator_and_stale_second_factor(
    harness: RealM01Harness,
) -> None:
    """Both of A133's and A134's routes, both refusals. A second factor twenty minutes old is past
    the default fifteen-minute window, so ``require_operator(recent_second_factor=True)`` answers
    ``auth.step_up_required`` for the operator; a tenant owner who is not the operator is
    ``auth.operator_required``. Neither stores a secret, writes a provider or files an entry.
    """
    from oaf_api.m01_identity.routes_operator import SignUpPolicyChange

    ctx = await _operator_context(harness, "op@example.com")
    harness.su.execute(
        "UPDATE m01_identity.refresh_tokens SET second_factor_at = now() - interval '20 minutes' "
        "WHERE second_factor_at IS NOT NULL"
    )
    await harness.member("owner@example.com", "A", "owner")
    plain = await harness.member_context("owner@example.com", "A")
    policy = SignUpPolicyChange(signup_mode="open", signup_email_domains=[])

    for label, who, code in (
        ("a stale second factor", ctx, "auth.step_up_required"),
        ("not the operator", plain, "auth.operator_required"),
    ):
        secrets = RecordingSecrets(harness)
        service = _service(harness, secrets)
        with pytest.raises(ApiError) as refused:
            await service.configure_sign_in_provider(who, "google", _change())
        assert refused.value.code == code, label
        assert secrets.calls == [], label
        with pytest.raises(ApiError) as refused:
            await service.update_sign_up_policy(who, policy)
        assert refused.value.code == code, label
    assert _providers(harness) == {}
    assert _audit_rows(harness) == []


# ----------------------------------------------------------------- the copied strings


def test_the_stored_purpose_is_one_string() -> None:
    """This module's copy, M3's constant, and the literal inside A142's migration text.

    Three copies because a module does not import another module's code, and A142's has to be a
    literal inside one plain string for the coverage guard to read its body. So the agreement is
    not enforced by the language and is enforced here.
    """
    a142 = import_module("oaf_api.m03_vault.migrations.versions.0011_sign_in_provider_check")

    assert routes_operator.SIGN_IN_PURPOSE == M03_SIGN_IN_PURPOSE
    assert f"s.purpose = '{M03_SIGN_IN_PURPOSE}'" in a142.DEFINER


def test_a134_and_the_route_agree_on_the_kinds() -> None:
    """The route's ``Literal`` and A134's ``NOT IN`` list. A provider the route accepted and A134
    refused would be a ``request.validation`` the operator cannot act on; one A134 accepted and the
    route refused would be unreachable configuration.
    """
    a134 = import_module("oaf_api.m01_identity.migrations.versions.0021_login_method_issuer")

    kinds = routes_operator.SignInProviderKind.__args__  # type: ignore[attr-defined]
    assert set(kinds) == {"google", "microsoft", "oidc"}
    listed = ", ".join(f"'{k}'" for k in kinds)
    assert f"p_provider NOT IN ({listed})" in a134.A134


def test_a142_matches_the_name_the_route_stores_the_secret_under() -> None:
    """The route stores each client secret as ``sign_in_provider_<kind>`` and A142 binds a handle to
    its provider by that name. A difference between the two spellings would refuse every
    configuration write, or -- if A142 stopped comparing names -- accept one provider's secret for
    another."""
    a142 = import_module("oaf_api.m03_vault.migrations.versions.0011_sign_in_provider_check")
    source = inspect.getsource(routes_operator.Operator.configure_sign_in_provider)

    assert 'f"{SIGN_IN_PURPOSE}_{kind}"' in source
    assert f"s.name = '{M03_SIGN_IN_PURPOSE}_' || p_provider" in a142.DEFINER


def test_a134_and_the_route_hold_one_issuer_pattern() -> None:
    """One string, so the route and A134 accept the same issuers: a URL the route passed and A134
    refused would be refused after the secret is stored, orphaning it."""
    a134 = import_module("oaf_api.m01_identity.migrations.versions.0021_login_method_issuer")

    assert f"p_issuer\n          !~ '{routes_operator.ISSUER_PATTERN}'" in a134.A134
    # Microsoft's tenant rule: the route's, A134's and the callback's are one string as well.
    assert (
        f"p_issuer !~ ('{oidc.MICROSOFT_ISSUER_HOST}'\n       || '{oidc.MICROSOFT_ISSUER_TENANT}'))"
    ) in a134.A134
    assert routes_operator.MICROSOFT_ISSUER_PATTERN is oidc.MICROSOFT_ISSUER_PATTERN


async def test_a_microsoft_tenant_and_each_explicit_audience_is_recorded(
    harness: RealM01Harness,
) -> None:
    """The route's Microsoft rule admits one tenant id and the three opt-in words, and A134 then
    records each as the issuer -- so the refusals above are not a rule that refuses everything."""
    ctx = await _operator_context(harness, "op@example.com")
    for tenant in ("00000000-0000-4000-8000-0000000000aa", "organizations", "consumers", "common"):
        issuer = f"https://login.microsoftonline.com/{tenant}/v2.0"
        await _service(harness, RecordingSecrets(harness)).configure_sign_in_provider(
            ctx, "microsoft", _change(issuer=issuer)
        )
        assert _providers(harness)["microsoft"]["issuer"] == issuer, tenant
