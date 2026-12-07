# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 OQ 7: A123 ``report_sealed_values`` and A124 ``destroy_retired_installation_key``
(contract M03 section 2, *OQ 7 writes*; oaf-api#137), against a migrated database.

The invariants, each driven in both directions:

* the destroy gate refuses while anything can still need the version -- an installation secret on
  it, an owner that has not reported since the rotation, an owner reporting a count above 0 -- and
  deletes it once none of those holds;
* a report made before the rotation that retired a version never counts towards destroying it,
  including the case where the rotation's transaction *started* before the report and committed
  after it, which a plain timestamp comparison gets wrong;
* neither definer returns or names key material, and only the callers list A names may run them.
"""

import json

import psycopg
import pytest

from oaf_api.db.guard.manifest import APPLICATION_ROLES
from tests.dbsupport import admin

from .conftest import Install
from .test_m03_installation_definers import (
    BEGIN_ROTATION,
    KEY_1,
    OPERATOR_API_KEY,
    OPERATOR_SESSION,
    PLAIN_SESSION,
    WRAP_V2,
    WRAP_V3,
    WRAPPED,
    _call,
    _code,
    _connect,
    _create,
    _other_logins,
    _plant_secret,
    _refused,
    _refused_to_all_but,
    seeded,
)

__all__ = ["seeded"]

REPORT = "SELECT m03_vault.report_sealed_values(%s, %s, %s)"
DESTROY = "SELECT m03_vault.destroy_retired_installation_key(%s)"


def _scan_version(db: str) -> int:
    """The active installation-key version: what an owner reads before it starts counting."""
    with admin(db) as c:
        row = c.execute(
            "SELECT active_installation_key_version FROM m03_vault.vault_state"
        ).fetchone()
    assert row is not None
    return int(row[0])


def _report(
    install: Install, db: str, owner: object, counts: object, scanned: object = None
) -> list[tuple[object, ...]]:
    """One report. ``scanned`` defaults to the version active now: a scan that is the call."""
    payload = counts if isinstance(counts, str) or counts is None else json.dumps(counts)
    if scanned is None:
        scanned = _scan_version(db)
    return _call(install, db, "oaf_app", None, REPORT, (owner, payload, scanned))


def _destroy_refusal(install: Install, db: str, version: int) -> dict[str, object]:
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (version,))
    assert _code(exc) == ("P0001", "vault.destroy_condition_not_met")
    _no_key_in(exc)
    detail = json.loads(exc.diag.message_detail or "")
    assert isinstance(detail, dict)
    return detail


def _no_key_in(exc: psycopg.Error) -> None:
    text = " ".join(
        part or ""
        for part in (exc.diag.message_primary, exc.diag.message_detail, exc.diag.message_hint)
    )
    for wrap in (WRAPPED, WRAP_V2, WRAP_V3):
        assert wrap.hex() not in text
    assert "\\x" not in text


def _holders(su: psycopg.Connection) -> list[tuple[object, ...]]:
    return su.execute(
        "SELECT owner, key_version, count FROM m03_vault.installation_key_holders "
        "ORDER BY owner, key_version"
    ).fetchall()


def _versions(su: psycopg.Connection) -> list[tuple[object, ...]]:
    return su.execute(
        "SELECT key_version, state FROM m03_vault.installation_keys ORDER BY key_version"
    ).fetchall()


def _rotate(install: Install, db: str, version: int, wrapped: bytes) -> None:
    _call(install, db, "oaf_app", OPERATOR_SESSION, BEGIN_ROTATION, (version, wrapped, KEY_1))


# --------------------------------------------------------------------------------------- A123


def test_report_sealed_values_is_run_only_by_oaf_app(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    _create(install, db)
    # oaf_app with any credential or none: the definer trusts nothing but the login; whether M1
    # may report is the internal listener's check before the call.
    for cred in (None, PLAIN_SESSION, OPERATOR_SESSION):
        _call(install, db, "oaf_app", cred, REPORT, ("m13", "{}", 1))
    # Every other login, and the administrator, who bypasses EXECUTE: the body refuses.
    for role in [*_other_logins(install), "admin"]:
        exc = _refused(install, db, role, OPERATOR_SESSION, REPORT, ("m13", "{}", 1))
        assert exc.sqlstate == "42501", role


def test_report_sealed_values_refuses_malformed_reports_and_writes_nothing(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    _create(install, db)
    _rotate(install, db, 2, WRAP_V2)
    for owner, counts in (
        ("m02", {}),
        (None, {}),
        ("M01", {}),
        ("m01", None),
        ("m01", "[]"),
        ("m01", '"1"'),
        ("m01", {"1": -1}),
        ("m01", {"1": 1.5}),
        ("m01", {"1": "1"}),
        ("m01", {"1": None}),
        ("m01", {"1": True}),
        ("m01", {"0": 0}),
        ("m01", {"01": 0}),
        ("m01", {"x": 0}),
        ("m01", {"1": 10**15}),
        # A version that does not exist.
        ("m01", {"3": 0}),
    ):
        with pytest.raises(psycopg.Error) as caught:
            _report(install, db, owner, counts)
        assert _code(caught.value) == ("P0001", "request.validation"), (owner, counts)
    # The scan version: required, positive, and never above the active version.
    for scanned in ("null", 0, -1, 3):
        exc = _refused(
            install,
            db,
            "oaf_app",
            None,
            REPORT,
            ("m01", "{}", None if scanned == "null" else scanned),
        )
        assert _code(exc) == ("P0001", "request.validation"), scanned
    assert _holders(seeded) == []


def test_report_replaces_the_last_one_and_is_stored_for_retired_versions_only(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    _create(install, db)
    # Version 1 is active: a report on it is valid and stores nothing -- it was made before the
    # rotation that will retire it, so it can never count towards destroying it.
    _report(install, db, "m01", {"1": 4})
    assert _holders(seeded) == []
    _rotate(install, db, 2, WRAP_V2)
    _report(install, db, "m01", {"1": 3, "2": 7})
    _report(install, db, "m13", {})
    assert _holders(seeded) == [("m01", 1, 3), ("m13", 1, 0)]
    # A new report replaces the last: version 1 left out now means 0.
    _report(install, db, "m01", {"2": 1})
    assert _holders(seeded) == [("m01", 1, 0), ("m13", 1, 0)]
    stamps = seeded.execute(
        "SELECT bool_and(h.reported_at > k.retired_at) FROM m03_vault.installation_key_holders h "
        "JOIN m03_vault.installation_keys k USING (key_version)"
    ).fetchone()
    assert stamps == (True,)


def test_report_sealed_values_returns_nothing(superuser: psycopg.Connection) -> None:
    """A123 is ``void``: a report hands nothing back, so it cannot hand back a key."""
    assert superuser.execute(
        "SELECT prorettype::regtype::text, proretset FROM pg_proc "
        "WHERE oid = 'm03_vault.report_sealed_values(text,jsonb,integer)'::regprocedure"
    ).fetchone() == ("void", False)
    assert superuser.execute(
        "SELECT prorettype::regtype::text, proretset FROM pg_proc "
        "WHERE oid = 'm03_vault.destroy_retired_installation_key(integer)'::regprocedure"
    ).fetchone() == ("void", False)


# --------------------------------------------------------------------------------------- A124


def test_destroy_retired_installation_key_admits_only_the_operator_and_the_vault_service(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (1,))
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    _create(install, db)
    _rotate(install, db, 2, WRAP_V2)
    _rotate(install, db, 3, WRAP_V3)
    for owner in ("m01", "m13"):
        _report(install, db, owner, {})
    _refused_to_all_but(install, db, DESTROY, (1,), operator=True, vault_service=True)
    assert _versions(seeded) == [(1, "retired"), (2, "retired"), (3, "active")]
    # The operator destroys one, the maintenance job (M3's service login) the other.
    _call(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (1,))
    _call(install, db, "oaf_vault_service", None, DESTROY, (2,))
    assert _versions(seeded) == [(3, "active")]
    # The reports on a destroyed version go with it.
    assert _holders(seeded) == []
    # No event: section 4 defines none for this destroy.
    assert [
        r[0] for r in seeded.execute("SELECT type FROM m03_vault.outbox ORDER BY seq").fetchall()
    ] == ["vault.master_key.activated", *["vault.installation_key.rotated"] * 2]
    # Gone is not found, as is a version that never existed.
    for version in (1, 2, 9):
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (version,))
        assert _code(exc) == ("P0001", "vault.key_not_found"), version
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (None,))
    assert _code(exc) == ("P0001", "request.validation")
    # An operator's api_key is not an operator credential (A46).
    exc = _refused(install, db, "oaf_app", OPERATOR_API_KEY, DESTROY, (3,))
    assert exc.sqlstate == "42501"


def test_destroy_refused_while_anything_still_references_the_retired_version(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    _create(install, db)
    # Before the rotation: reports of 0 that must not count.
    _report(install, db, "m01", {})
    _report(install, db, "m13", {"1": 0})
    _rotate(install, db, 2, WRAP_V2)
    secret = _plant_secret(seeded, 1, b"a" * 12)  # still on version 1

    assert _destroy_refusal(install, db, 1) == {
        "installation_secrets": 1,
        "pending": {"m01": None, "m13": None},
    }
    # The active version is refused the same way, with the owners it would be waiting for.
    assert _destroy_refusal(install, db, 2) == {
        "active": True,
        "pending": {"m01": None, "m13": None},
    }
    # One owner reports holding some, the other reports none.
    _report(install, db, "m01", {"1": 2})
    _report(install, db, "m13", {})
    assert _destroy_refusal(install, db, 1) == {"installation_secrets": 1, "pending": {"m01": 2}}
    # The secret moves to version 2; M1 still holds two on version 1.
    seeded.execute(
        "UPDATE m03_vault.installation_secrets SET key_version = 2, nonce = %s WHERE id = %s",
        (b"b" * 12, secret),
    )
    assert _destroy_refusal(install, db, 1) == {"pending": {"m01": 2}}
    assert _versions(seeded) == [(1, "retired"), (2, "active")]
    # M1 re-seals and reports again: nothing references version 1 any more.
    _report(install, db, "m01", {"2": 2})
    _call(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (1,))
    assert _versions(seeded) == [(2, "active")]


def test_a_report_made_before_a_rotation_commits_does_not_count_even_if_it_started_later(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A117 stamps ``retired_at`` with its transaction's start. A rotation whose transaction began
    before a report and committed after it therefore dates the retirement *before* the report, and
    a gate that compared the two times would count that report of 0 -- made while the version was
    still active, so its owner may seal more under it -- and destroy the version."""
    db = fresh_db
    _create(install, db)
    rotation = _connect(install, db, "oaf_app", OPERATOR_SESSION)
    try:
        rotation.execute("SELECT now()")  # the rotation's transaction starts here
        for owner in ("m01", "m13"):
            _report(install, db, owner, {})
        rotation.execute(BEGIN_ROTATION, (2, WRAP_V2, KEY_1))
        rotation.commit()
    finally:
        rotation.close()
    assert _destroy_refusal(install, db, 1) == {"pending": {"m01": None, "m13": None}}
    assert _versions(seeded) == [(1, "retired"), (2, "active")]


def test_a_late_report_of_a_scan_made_before_the_rotation_is_not_accepted(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The stale report: an owner reads the scan version and counts 0 while version 1 is active,
    the rotation retires version 1 (values sealed between the count and the rotation are still
    under it), and the report arrives afterwards. Its scan started before the retirement, so it
    covers no retired version, however late it lands."""
    db = fresh_db
    _create(install, db)
    scanned = _scan_version(db)  # both owners read it, then count: 0 on version 1
    assert scanned == 1
    _rotate(install, db, 2, WRAP_V2)
    for owner in ("m01", "m13"):
        _report(install, db, owner, {"1": 0}, scanned)  # delivered after the rotation
    assert _holders(seeded) == []
    assert _destroy_refusal(install, db, 1) == {"pending": {"m01": None, "m13": None}}
    # A scan that started after the rotation is a report on version 1.
    for owner in ("m01", "m13"):
        _report(install, db, owner, {}, 2)
    assert _holders(seeded) == [("m01", 1, 0), ("m13", 1, 0)]
    # A late report from an older scan never covers a version retired after that scan began: with
    # versions 1 and 2 both retired, a scan made at version 2 covers 1 alone.
    _rotate(install, db, 3, WRAP_V3)
    _report(install, db, "m01", {}, 2)
    _report(install, db, "m13", {}, 3)
    assert _destroy_refusal(install, db, 2) == {"pending": {"m01": None}}
    _call(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (1,))
    assert _versions(seeded) == [(2, "retired"), (3, "active")]


def test_installation_key_holders_has_no_tenant_and_no_application_role_privilege(
    superuser: psycopg.Connection,
) -> None:
    su = superuser
    columns = su.execute(
        "SELECT attname FROM pg_attribute WHERE attrelid = 'm03_vault.installation_key_holders'"
        "::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum"
    ).fetchall()
    assert [c[0] for c in columns] == ["owner", "key_version", "count", "reported_at"]
    assert su.execute(
        "SELECT relrowsecurity FROM pg_class WHERE oid = 'm03_vault.installation_key_holders'"
        "::regclass"
    ).fetchone() == (False,)
    # The predefined pg_* roles (pg_read_all_data and the like) are the cluster's, not the
    # installation's: no login of the install is a member of one.
    roles = [
        r[0] for r in su.execute("SELECT rolname FROM pg_roles WHERE rolname !~ '^pg_'").fetchall()
    ]

    def reaching(table: str) -> set[str]:
        return {
            role
            for role in roles
            if su.execute(
                "SELECT has_table_privilege(%s, %s, "
                "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') "
                "OR has_any_column_privilege(%s, %s, 'SELECT,INSERT,UPDATE,REFERENCES')",
                (role, table, role, table),
            ).fetchone()
            == (True,)
        }

    holders = reaching("m03_vault.installation_key_holders")
    assert holders, "nothing reaches the table, so this cannot tell a grant from none"
    assert holders & APPLICATION_ROLES == set()
    # The definer owner, plus whoever already reaches installation_keys itself (its owner, the
    # cluster administrator and the maintenance login's membership): nobody new.
    assert "oaf_vault_installation" in holders
    assert holders - {"oaf_vault_installation"} <= reaching("m03_vault.installation_keys")
    assert "oaf_installation_secret_reader" not in holders
