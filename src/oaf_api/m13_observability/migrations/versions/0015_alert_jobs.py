# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An alert's workflow delivery job is queued from this module's rows (oaf-api#64; glue#372).

**``oaf.enqueue_alert_job(uuid)``** queues the ``alert_workflow`` job (``oaf/0031_alert_jobs``) for
one alert whose rule's channel is ``workflow``, in the alert's own transaction. Everything the job
row carries -- the tenant, the rule and the workflow -- is read here from the alert and its rule,
never taken from the caller, which names only the alert. So the credential the dequeue later mints
from that row is bound to a rule this tenant wrote and the workflow that rule names, and nothing a
worker passes can point it anywhere else. The alert must still be ``pending`` and its rule enabled,
with one ``wf_`` target; anything else is refused (``42501``). The same alert queued again answers
the job it already has.

Owned by the minting role, which owns every definer that writes ``oaf.jobs``, and executable by the
event worker's login alone (it raises the alerts). The minting role does not bypass the tenant wall,
so the body reads this module's rows under the caller's credential: only the alerts of the job's
own tenant are visible to it. It gains ``USAGE`` on this schema and ``SELECT`` on exactly the
columns the body reads.
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING, WORKER

revision = "0015_alert_jobs"
down_revision = "0014_audit_run_id"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"
ENQUEUE = "oaf.enqueue_alert_job(uuid)"

ENQUEUE_ALERT_JOB = """CREATE FUNCTION oaf.enqueue_alert_job(p_alert uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  hit record;
  new_job uuid;
BEGIN
  IF p_alert IS NULL THEN
    RAISE EXCEPTION 'enqueue_alert_job: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'enqueue_alert_job: only the event worker queues an alert job'
      USING ERRCODE = '42501';
  END IF;
  SELECT a.tenant_id, a.id, r.id AS rule_id, r.target
    INTO hit
    FROM m13_observability.alerts a
    JOIN m13_observability.alert_rules r ON r.tenant_id = a.tenant_id AND r.id = a.rule_id
   WHERE a.id = p_alert AND a.delivery_state = 'pending'
     AND r.channel = 'workflow' AND r.enabled AND cardinality(r.target) = 1
     AND r.target[1] ~ '^wf_[0-9a-f]{32}$';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'enqueue_alert_job: not a pending alert of a workflow rule'
      USING ERRCODE = '42501';
  END IF;
  INSERT INTO oaf.jobs AS q (tenant_id, kind, alert_id, alert_rule_id, workflow_id)
  VALUES (hit.tenant_id, 'alert_workflow', hit.id, hit.rule_id,
          substr(hit.target[1], 4)::uuid)
  ON CONFLICT (tenant_id, alert_id) WHERE kind = 'alert_workflow' DO NOTHING
  RETURNING q.id INTO new_job;
  IF new_job IS NULL THEN
    SELECT q.id INTO new_job
      FROM oaf.jobs q
     WHERE q.tenant_id = hit.tenant_id AND q.kind = 'alert_workflow'
       AND q.alert_id = hit.id;
  END IF;
  RETURN new_job;
END
$$"""

STATEMENTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {MINTING}",
    f"GRANT SELECT (tenant_id, id, rule_id, delivery_state) ON {SCHEMA}.alerts TO {MINTING}",
    f"GRANT SELECT (tenant_id, id, channel, target, enabled) ON {SCHEMA}.alert_rules TO {MINTING}",
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    ENQUEUE_ALERT_JOB,
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {ENQUEUE} TO {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
