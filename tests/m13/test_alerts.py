# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Alert rules and alerts against the real database (oaf-api#37).

The contract suite's alert names run in ``tests/contract/test_m13_real.py``. This file holds what
the suite does not say: the routes' credential kinds and refusals over HTTP, the job credential's
reach into M13's tables (the half of the suite's deferred table test that does not contradict
R38), that a subject is an id and nothing else, and that a retried event counts once.
"""

import string
import uuid
from collections.abc import AsyncIterator
from typing import get_args

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m13_observability import DbRefused

from oaf_api.m13_observability.alerts import (
    ALERT_PARAMS,
    KIND_OF,
    PREFIX_OF,
    SUBJECT_KIND_TEXT,
    SubjectKind,
)
from oaf_api.m13_observability.email import LANGUAGES, template_text
from tests.dbsupport import Install
from tests.m13.harness import RealObservabilityHarness
from tests.m13.test_alert_workflow_channel import publish_over_http, workflow_over_http
from tests.m13.test_routes import _code, _Served


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealObservabilityHarness]:
    h = RealObservabilityHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


# --- the routes ----------------------------------------------------------------------------------


async def test_rule_made_listed_changed_and_deleted_over_http(
    harness: RealObservabilityHarness,
) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        made = await served.call(
            "POST",
            "/v1/alert-rules",
            ctx=admin,
            body={"condition": "watcher_stopped", "channel": "email", "target": ["admin"]},
        )
        assert made.status_code == 201, made.text
        rule = made.json()
        assert rule["id"].startswith("alr_") and rule["enabled"] is True
        listed = await served.get("/v1/alert-rules", ctx=admin)
        assert [r["id"] for r in listed.json()["items"]] == [rule["id"]]
        changed = await served.call(
            "PATCH", f"/v1/alert-rules/{rule['id']}", ctx=admin, body={"enabled": False}
        )
        assert (changed.status_code, changed.json()["enabled"]) == (200, False)
        gone = await served.call("DELETE", f"/v1/alert-rules/{rule['id']}", ctx=admin)
        assert gone.status_code == 204
        again = await served.call("DELETE", f"/v1/alert-rules/{rule['id']}", ctx=admin)
        assert (again.status_code, _code(again)) == (404, "alert.rule_not_found")
        # Each change is an ``observability.alert_rule.changed`` event naming the rule alone.
        events = harness.su.execute(
            "SELECT payload FROM m13_observability.outbox "
            "WHERE type = 'observability.alert_rule.changed' ORDER BY seq"
        ).fetchall()
        assert [e[0] for e in events] == [
            {"alert_rule_id": rule["id"], "change": c} for c in ("created", "updated", "deleted")
        ]


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"channel": "webhook", "target": ["sub_" + "a" * 32]}, "alert.channel_unavailable"),
        # Phase 4 delivers on workflow (oaf-api#64): refused now because that id names no
        # published workflow, not because the channel is unavailable.
        ({"channel": "workflow", "target": ["wf_" + "a" * 32]}, "alert.channel_unavailable"),
        (
            {"channel": "workflow", "target": ["wf_" + "a" * 32, "wf_" + "b" * 32]},
            "request.validation",
        ),
        ({"channel": "email", "target": ["everyone"]}, "request.validation"),
        ({"channel": "email", "target": ["admin"], "filter": "../etc"}, "request.validation"),
    ],
)
async def test_rule_refused_for_a_channel_or_target_it_cannot_deliver_to(
    harness: RealObservabilityHarness, body: dict[str, object], code: str
) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        reply = await served.call(
            "POST", "/v1/alert-rules", ctx=admin, body={"condition": "workflow_failed", **body}
        )
        assert (reply.status_code, _code(reply)) == (400, code), reply.text
    rows = harness.su.execute("SELECT count(*) FROM m13_observability.alert_rules").fetchone()
    assert rows == (0,)


async def test_workflow_rule_made_for_a_published_workflow_only(
    harness: RealObservabilityHarness,
) -> None:
    """The same body is refused while the workflow is a draft and accepted once it is published
    (both through M8's own routes): the refusal above is about the target, not the channel."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        workflow = await workflow_over_http(served, admin, publish=False)
        body = {"condition": "workflow_failed", "channel": "workflow", "target": [workflow]}
        refused = await served.call("POST", "/v1/alert-rules", ctx=admin, body=body)
        assert (refused.status_code, _code(refused)) == (400, "alert.channel_unavailable")
        await publish_over_http(served, admin, workflow)
        made = await served.call("POST", "/v1/alert-rules", ctx=admin, body=body)
        assert made.status_code == 201, made.text
        assert made.json()["target"] == [workflow]


async def test_alert_routes_are_admins_and_people_or_keys_only(
    harness: RealObservabilityHarness,
) -> None:
    async with await _Served(harness).__aenter__() as served:
        builder = await served.bearer_for("a", "builder")
        for path in ("/v1/alert-rules", "/v1/alerts"):
            reply = await served.get(path, ctx=builder)
            assert (reply.status_code, _code(reply)) == (403, "auth.forbidden"), path
        await served.bearer_for("a", "admin")
        run = await served.other_kind("a", "run")
        reply = await served.raw("GET", "/v1/alerts", run)
        assert (reply.status_code, _code(reply)) == (403, "auth.credential_kind_not_accepted")


# --- the job credential and the tables -----------------------------------------------------------


async def test_job_credential_reaches_alert_tables_and_no_installation_table(
    harness: RealObservabilityHarness,
) -> None:
    """README C30's list, as far as R38 allows: ``audit_entries``, ``alerts`` and ``alert_rules``
    admit the worker's login under a job; the installation tables refuse it. The outbox admits a
    job for writing (M13's own events) and is unreadable by the worker (oaf-kernel#154)."""
    job = await harness.context("a", "job")
    for table in ("audit_entries", "alerts", "alert_rules"):
        await harness.db("oaf_worker", f"SELECT count(*) FROM m13_observability.{table}", ctx=job)
    # ``email_delivery`` is readable by the worker on purpose (it asks whether mail is set up).
    for table in ("installation_audit", "telemetry_settings", "outbox"):
        with pytest.raises(DbRefused):
            await harness.db(
                "oaf_worker", f"SELECT count(*) FROM m13_observability.{table}", ctx=job
            )
    # The worker never changes a rule.
    with pytest.raises(DbRefused):
        await harness.db(
            "oaf_worker", "UPDATE m13_observability.alert_rules SET enabled = false", ctx=job
        )


async def test_another_tenants_job_sees_none_of_the_alerts(
    harness: RealObservabilityHarness,
) -> None:
    admin = await harness.context("a", "session", "admin")
    await harness.create_alert_rule(admin, "watcher_stopped", "email", ["admin"])
    await harness.raise_alert("a", "watcher_stopped", "watcher", "trg_" + "1" * 32)
    other = await harness.context("b", "job")
    for table in ("alerts", "alert_rules"):
        [(count,)] = await harness.db(
            "oaf_worker", f"SELECT count(*) FROM m13_observability.{table}", ctx=other
        )
        assert count == 0, table


# --- ids only ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "subject",
    [
        "trg_../etc/passwd",
        "Acme's watcher",
        "trg_MyPrivateToken",  # id-shaped, not a generated id
        "trg_" + "a" * 31,  # one digit short
        "trg_" + "a" * 33,  # one digit long
        "trg_" + "A" * 32,  # upper case is not the kernel's hex
        "wf_" + "a" * 32,  # a generated id, of another kind
        "wat_" + "a" * 32,  # a prefix no contract mints
    ],
)
async def test_a_subject_is_an_id_and_nothing_else(
    harness: RealObservabilityHarness, subject: str
) -> None:
    admin = await harness.context("a", "session", "admin")
    await harness.create_alert_rule(admin, "watcher_stopped", "email", ["admin"])
    job = await harness.context("a", "job")
    with pytest.raises(ApiError) as refused:
        await harness.alerts.raise_alert(job, "watcher_stopped", "watcher", subject, {})
    assert refused.value.code == "request.validation"
    # And the table refuses it whoever writes it, so no other path can store one either.
    rule = harness.su.execute("SELECT id FROM m13_observability.alert_rules").fetchone()
    assert rule is not None
    with pytest.raises(DbRefused):
        await harness.db(
            "oaf_worker",
            "INSERT INTO m13_observability.alerts "
            "(tenant_id, rule_id, condition, subject_kind, subject_id) "
            "VALUES (:t, :r, 'watcher_stopped', 'watcher', :s)",
            {"t": to_uuid(job.tenant_id, "ten"), "r": rule[0], "s": subject},
            ctx=job,
        )


@pytest.mark.parametrize(
    ("condition", "kind"),
    [("watcher_stopped", "workflow"), ("watcher_stopped", "watchers"), ("workflow_failed", "trg")],
)
async def test_the_subject_kind_is_the_conditions_own(
    harness: RealObservabilityHarness, condition: str, kind: str
) -> None:
    job = await harness.context("a", "job")
    subject = ("wf_" if kind == "workflow" else "trg_") + "5" * 32
    with pytest.raises(ApiError) as refused:
        await harness.alerts.raise_alert(job, condition, kind, subject, {})  # type: ignore[arg-type]
    assert refused.value.code == "request.validation"


async def test_raised_event_carries_ids_only(harness: RealObservabilityHarness) -> None:
    admin = await harness.context("a", "session", "admin")
    rule = await harness.create_alert_rule(admin, "workflow_failed", "email", ["admin"])
    await harness.raise_alert("a", "workflow_failed", "workflow", "wf_" + "2" * 32)
    [(payload,)] = harness.su.execute(
        "SELECT payload FROM m13_observability.outbox WHERE type = 'observability.alert.raised'"
    ).fetchall()
    assert set(payload) == {
        "alert_id",
        "rule_id",
        "condition",
        "subject_kind",
        "subject_id",
        "channel",
    }
    assert payload["rule_id"] == rule and payload["subject_id"] == "wf_" + "2" * 32
    assert payload["alert_id"].startswith("alt_") and payload["channel"] == "email"


# --- idempotency ---------------------------------------------------------------------------------


def _times(harness: RealObservabilityHarness) -> list[tuple[int]]:
    return harness.su.execute("SELECT times_raised FROM m13_observability.alerts").fetchall()


async def test_a_retried_event_counts_once_and_sends_once(
    harness: RealObservabilityHarness,
) -> None:
    """Event A, then B on the same subject, then A again (its job retried): A counts once, B once,
    and the retry nothing -- the key is the event, not the last event."""
    await harness.configure_email(True)
    admin = await harness.member("a", "admin", "admin@example.test")
    await harness.create_alert_rule(admin, "watcher_stopped", "email", ["admin"])
    job = await harness.context("a", "job")
    a, b = uuid.uuid4(), uuid.uuid4()
    subject = "trg_" + "3" * 32
    for event in (a, a, b, a, b):
        await harness.alerts.raise_alert(
            job, "watcher_stopped", "watcher", subject, {}, event_id=event
        )
    assert _times(harness) == [(2,)]
    assert [m.template for m in harness.outbox()] == ["alert"]


async def test_a_retry_after_the_window_neither_counts_nor_sends(
    harness: RealObservabilityHarness,
) -> None:
    """Past the 24 hours the subject would raise a new alert and mail again; the retried event
    must not, because it was already acted on. A new event past the window does."""
    await harness.configure_email(True)
    admin = await harness.member("a", "admin", "admin@example.test")
    await harness.create_alert_rule(admin, "watcher_stopped", "email", ["admin"])
    job = await harness.context("a", "job")
    event = uuid.uuid4()
    subject = "trg_" + "6" * 32
    await harness.alerts.raise_alert(job, "watcher_stopped", "watcher", subject, {}, event_id=event)
    harness.su.execute(
        "UPDATE m13_observability.alerts SET raised_at = raised_at - interval '25 hours', "
        "last_raised_at = last_raised_at - interval '25 hours'"
    )
    await harness.alerts.raise_alert(job, "watcher_stopped", "watcher", subject, {}, event_id=event)
    assert _times(harness) == [(1,)]
    assert len(harness.outbox()) == 1
    await harness.alerts.raise_alert(
        job, "watcher_stopped", "watcher", subject, {}, event_id=uuid.uuid4()
    )
    assert sorted(_times(harness)) == [(1,), (1,)]
    assert len(harness.outbox()) == 2


async def test_patch_changes_only_the_fields_sent(harness: RealObservabilityHarness) -> None:
    """Two admins editing different fields: neither overwrites the other's change."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        made = await served.call(
            "POST",
            "/v1/alert-rules",
            ctx=admin,
            body={"condition": "watcher_stopped", "channel": "email", "target": ["admin"]},
        )
        rule = made.json()["id"]
        path = f"/v1/alert-rules/{rule}"
        first = await served.call("PATCH", path, ctx=admin, body={"enabled": False})
        second = await served.call("PATCH", path, ctx=admin, body={"target": ["owner", "admin"]})
        assert (first.status_code, second.status_code) == (200, 200)
        assert second.json()["enabled"] is False
        assert second.json()["target"] == ["owner", "admin"]
        filtered = await served.call("PATCH", path, ctx=admin, body={"filter": "trg_" + "7" * 32})
        assert filtered.json()["filter"] == "trg_" + "7" * 32
        # A filter of another kind is refused by the rule's own condition.
        wrong = await served.call("PATCH", path, ctx=admin, body={"filter": "wf_" + "7" * 32})
        assert (wrong.status_code, _code(wrong)) == (400, "request.validation")
        cleared = await served.call("PATCH", path, ctx=admin, body={"filter": None})
        assert cleared.json()["filter"] is None and cleared.json()["enabled"] is False


async def test_alert_mail_names_the_condition_in_the_recipients_language(
    harness: RealObservabilityHarness,
) -> None:
    await harness.configure_email(True)
    admin = await harness.member("a", "admin", "es@example.test", "es")
    await harness.member("a", "admin", "en@example.test", "en")
    await harness.create_alert_rule(admin, "watcher_stopped", "email", ["admin"])
    await harness.raise_alert("a", "watcher_stopped", "watcher", "trg_" + "4" * 32)
    sent = {m.to: (m.language, m.body) for m in harness.outbox()}
    assert sent["es@example.test"][0] == "es"
    assert "Un observador se detuvo" in sent["es@example.test"][1]
    assert "A watcher stopped" in sent["en@example.test"][1]
    assert all("trg_" + "4" * 32 in body for _, body in sent.values())


@pytest.mark.parametrize("language", ["en", "es"])
def test_alert_template_uses_exactly_the_parameters_passed(language: str) -> None:
    body = template_text("alert", language)
    assert body is not None
    assert {f for _, f, _, _ in string.Formatter().parse(body) if f} == ALERT_PARAMS


# The "What" line's words, written out here rather than read from ``SUBJECT_KIND_TEXT``: a test
# that read the table would agree with any table, including one that held the raw identifiers.
_WHAT = {
    "workflow_failed": ("wf", "Workflow", "Flujo de trabajo"),
    "watcher_stopped": ("trg", "Watcher", "Observador"),
    "connection_needs_attention": ("conn", "Connection", "Conexión"),
    "soft_spend_limit_passed": ("prv", "Provider", "Proveedor"),
}


def test_every_condition_and_kind_has_a_what_line_case() -> None:
    """The parametrisation below is over ``_WHAT``; a condition it missed would go unasserted."""
    assert set(_WHAT) == set(KIND_OF)
    assert {PREFIX_OF[KIND_OF[c]] for c in _WHAT} == {p for p, _, _ in _WHAT.values()}
    for language in LANGUAGES:
        assert set(SUBJECT_KIND_TEXT[language]) == set(get_args(SubjectKind)), language


@pytest.mark.parametrize("condition", sorted(_WHAT))
async def test_alert_mail_names_the_subject_kind_in_the_recipients_language(
    harness: RealObservabilityHarness, condition: str
) -> None:
    prefix, english, spanish = _WHAT[condition]
    subject = f"{prefix}_" + "5" * 32
    await harness.configure_email(True)
    admin = await harness.member("a", "admin", "es@example.test", "es")
    await harness.member("a", "admin", "en@example.test", "en")
    await harness.create_alert_rule(admin, condition, "email", ["admin"])
    await harness.raise_alert("a", condition, KIND_OF[condition], subject)
    sent = {m.to: m.body.splitlines() for m in harness.outbox()}
    assert f"Qué: {spanish} {subject}" in sent["es@example.test"]
    assert f"What: {english} {subject}" in sent["en@example.test"]
