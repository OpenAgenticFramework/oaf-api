# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Alert rules and the alerts they raise (oaf-api#37, phase 2 Task 10b).

Contract M13 section 1. Three tenant tables, each behind a wall that refuses a ``delegation`` and a
``file_link`` and admits every other kind, so a ``job`` credential reaches them (README C30): the
event worker raises an alert under the job its emitter queued.

* ``alert_rules`` -- the tenant's rules: a condition, an optional filter (one subject id), a channel
  and its target (a role list for ``email``), and a switch. ``oaf_app`` holds ``SELECT, INSERT,
  UPDATE, DELETE`` (the admin routes, behind M1's ``alert_rule.manage``); ``oaf_worker`` holds
  ``SELECT`` alone, because a consumer matches rules and never changes one.
* ``alerts`` -- one row per rule and subject, de-duplicated for 24 hours: a second raise inside the
  window moves ``last_raised_at`` and counts, and delivers nothing. ``oaf_app`` reads them
  (``listAlerts``); ``oaf_worker`` holds ``SELECT, INSERT`` and ``UPDATE`` of the three columns a
  repeat or a delivery changes.
* ``alert_events`` -- each (rule, event) acted on, with the alert it raised or counted: the
  per-event idempotency key, kept beyond the 24-hour window. ``oaf_worker`` holds ``SELECT,
  INSERT``.

**Ids and counts only.** A subject is a generated id of its kind (``wf_``, ``trg_``, ``conn_`` or
``prv_`` and 32 hex digits), checked at the database with its kind, so no table can hold a name,
an error text or a path. ``event_jobs`` gains the same nullable column, filled from the emitter's
reader at enqueue time: the worker reads no payload (R33, R38), and the subject id is the one
fact an alert consumer needs from its event.

The grace-end purge is replaced in place by its owner to empty all three, events and alerts first.
"""

from alembic import op

revision = "0008_alerts"
down_revision = "0007_telemetry_settings"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"

#: A generated id of one of the four subject kinds and nothing else: the contracts' prefixes --
#: ``wf_`` (M8 workflow), ``trg_`` (M11 trigger, which a watcher is), ``conn_`` (M5 connection),
#: ``prv_`` (M4 provider) -- and the kernel's 32 lowercase hex digits (``oaf_kernel.ids``).
SUBJECT_ID = r"^(wf|trg|conn|prv)_[0-9a-f]{32}$"
#: Each subject kind's prefix, so a subject id cannot be filed under another kind.
KIND_PREFIX = (
    "(subject_kind = 'workflow' AND starts_with(subject_id, 'wf_')) OR "
    "(subject_kind = 'watcher' AND starts_with(subject_id, 'trg_')) OR "
    "(subject_kind = 'connection' AND starts_with(subject_id, 'conn_')) OR "
    "(subject_kind = 'provider' AND starts_with(subject_id, 'prv_'))"
)
#: A rule's filter names a subject of the rule's own condition.
FILTER_KIND = (
    "filter IS NULL OR "
    "(condition = 'workflow_failed' AND starts_with(filter, 'wf_')) OR "
    "(condition = 'watcher_stopped' AND starts_with(filter, 'trg_')) OR "
    "(condition = 'connection_needs_attention' AND starts_with(filter, 'conn_')) OR "
    "(condition = 'soft_spend_limit_passed' AND starts_with(filter, 'prv_'))"
)
#: The wall: the tenant, never a delegation, never a file_link (the deparse is pinned by the guard).
WALL = (
    "tenant_id = (SELECT oaf.current_tenant()) AND "
    "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' AND "
    "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.alert_rules (
        seq bigint GENERATED ALWAYS AS IDENTITY,
        id uuid NOT NULL DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        condition text NOT NULL CHECK (condition IN ('workflow_failed', 'watcher_stopped',
            'connection_needs_attention', 'soft_spend_limit_passed')),
        filter text CHECK (filter ~ '{SUBJECT_ID}'),
        channel text NOT NULL CHECK (channel IN ('email', 'webhook', 'workflow')),
        target text[] NOT NULL CHECK (cardinality(target) BETWEEN 1 AND 6),
        enabled boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, id),
        CHECK ({FILTER_KIND})
    )
    """,
    f"CREATE INDEX alert_rules_newest ON {SCHEMA}.alert_rules (tenant_id, seq DESC)",
    f"CREATE INDEX alert_rules_condition ON {SCHEMA}.alert_rules (tenant_id, condition)",
    f"""
    CREATE TABLE {SCHEMA}.alerts (
        seq bigint GENERATED ALWAYS AS IDENTITY,
        id uuid NOT NULL DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        rule_id uuid NOT NULL,
        condition text NOT NULL CHECK (condition IN ('workflow_failed', 'watcher_stopped',
            'connection_needs_attention', 'soft_spend_limit_passed')),
        subject_kind text NOT NULL
            CHECK (subject_kind IN ('workflow', 'watcher', 'connection', 'provider')),
        subject_id text NOT NULL CHECK (subject_id ~ '{SUBJECT_ID}'),
        raised_at timestamptz NOT NULL DEFAULT now(),
        last_raised_at timestamptz NOT NULL DEFAULT now(),
        times_raised integer NOT NULL DEFAULT 1 CHECK (times_raised >= 1),
        delivery_state text NOT NULL DEFAULT 'pending'
            CHECK (delivery_state IN ('pending', 'delivered', 'not_configured', 'no_recipient')),
        PRIMARY KEY (tenant_id, id),
        CHECK ({KIND_PREFIX}),
        FOREIGN KEY (tenant_id, rule_id) REFERENCES {SCHEMA}.alert_rules (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    f"CREATE INDEX alerts_newest ON {SCHEMA}.alerts (tenant_id, seq DESC)",
    # Each (rule, event) this module has acted on, whatever the window: a retried or re-read
    # event finds its row here and neither counts nor sends again (oaf-api#423 review).
    f"""
    CREATE TABLE {SCHEMA}.alert_events (
        tenant_id uuid NOT NULL,
        rule_id uuid NOT NULL,
        event_id uuid NOT NULL,
        alert_id uuid NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, rule_id, event_id),
        FOREIGN KEY (tenant_id, alert_id) REFERENCES {SCHEMA}.alerts (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    f"CREATE INDEX alerts_subject ON {SCHEMA}.alerts "
    "(tenant_id, rule_id, condition, subject_kind, subject_id, last_raised_at DESC)",
    f"ALTER TABLE {SCHEMA}.event_jobs "
    f"ADD COLUMN subject_id text CHECK (subject_id ~ '{SUBJECT_ID}')",
)

WALLS: tuple[str, ...] = tuple(
    statement
    for table in ("alert_rules", "alerts", "alert_events")
    for statement in (
        f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} USING ({WALL}) WITH CHECK ({WALL})",
    )
)

GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT, UPDATE, DELETE ON {SCHEMA}.alert_rules TO oaf_app",
    f"GRANT SELECT ON {SCHEMA}.alerts TO oaf_app",
    f"GRANT SELECT ON {SCHEMA}.alert_rules TO oaf_worker",
    f"GRANT SELECT, INSERT ON {SCHEMA}.alerts TO oaf_worker",
    f"GRANT UPDATE (last_raised_at, times_raised, delivery_state) ON {SCHEMA}.alerts TO oaf_worker",
    f"GRANT SELECT, INSERT ON {SCHEMA}.alert_events TO oaf_worker",
    f"GRANT SELECT, DELETE ON {SCHEMA}.alert_rules, {SCHEMA}.alerts, {SCHEMA}.alert_events "
    "TO oaf_purge",
)

# The grace-end purge, replaced in place by its owner (0001's body plus the two new tables).
PURGE = """CREATE OR REPLACE FUNCTION m13_observability.purge_tenant_rows(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m13_observability.audit_entries e WHERE e.tenant_id = p_tenant;
  DELETE FROM m13_observability.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m13_observability.alert_events v WHERE v.tenant_id = p_tenant;
  DELETE FROM m13_observability.alerts a WHERE a.tenant_id = p_tenant;
  DELETE FROM m13_observability.alert_rules r WHERE r.tenant_id = p_tenant;
END
$$"""

REPLACEMENT: tuple[str, ...] = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    "SET ROLE oaf_purge",
    PURGE,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *WALLS, *GRANTS, *REPLACEMENT):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
