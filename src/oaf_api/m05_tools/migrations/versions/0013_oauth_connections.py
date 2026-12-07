# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's OAuth connections and their refresh (contract M05 sections 1 to 3; oaf-api#43, phase 3
Task 2a).

**What the application login gains**, each for the operation that needs it:

* ``oauth_apps``: ``SELECT``, ``INSERT`` and ``DELETE`` -- ``listOAuthApps``, ``createOAuthApp`` and
  ``deleteOAuthApp``, and the refresh job's read of its app (the table's wall admits ``job``).
  No ``UPDATE``: an app is replaced by deleting it and creating another.
* ``oauth_flows``: ``INSERT`` of a new flow's columns, for ``startConnectionOAuth``, including its
  ``pkce_secret`` (below). No ``SELECT``,
  ``UPDATE`` or ``DELETE``: the callback reads and consumes a flow only through A39, and the wall
  refuses a ``job`` there besides.
* ``connections``: ``UPDATE`` of ``oauth_app``, ``oauth_app_id``, ``oauth_token_expires_at`` and
  ``pending_oauth_flow_id``, which the start, the callback and the refresh write.
* ``EXECUTE`` on ``oaf.enqueue_due_oauth_refreshes()`` (A82): the refresh loop runs in the API
  process, beside M3 (``oaf/0029``).

**Which app a connection uses.** ``connections.oauth_app_id`` named a per-buyer app only (phase 5).
A connection consented through the tenant's own app now records that app too, so its refresh uses
the client the consent was given to: the ``CHECK`` admits an id with ``tenant`` and ``buyer``, and
none with ``platform`` (which phase 3 refuses anyway, P3S-2).

**The latest flow wins** (review round 1). ``connections.pending_oauth_flow_id`` names the one flow
a connection is waiting on: each start sets it under the connection's row lock, and the callback
stores tokens only for that flow, under the same lock, in the transaction that also records which
app the tokens came from. An older flow, its app perhaps since replaced, is refused.

**The PKCE verifier's entropy** (review round 1). ``oauth_flows.pkce_secret`` holds 32 random
bytes per flow, from which the verifier is derived with the state; it is never the client secret.
A39 is replaced (its answer gains the column, so it is dropped and created again by its owner, with
its one grant to the API login), and its owner may read that one column more. The flow row is the
only place the value is kept, for at most the flow's 10 minutes; it is a PKCE secret, not a
credential to any service.

**``oaf.oauth_refresh_binding(uuid, uuid)``** is what the refresh dequeue (``oaf/0029``) puts in the
job credential's ``bound_scope``: the connection's token-set handle and its app's client-secret
handle, for one connection of one tenant. Owned by M5's refresh owner, which already reads the
connections with no credential (A19, A82), and which gains here exactly the columns the body
reads; executable by the minting role alone, as A96 is.
"""

from alembic import op

from oaf_api.db.guard.manifest import M05_OAUTH, M05_REFRESH, MINTING

revision = "0013_oauth_connections"
down_revision = "0012_mcp_servers"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"
BINDING_SIG = "oaf.oauth_refresh_binding(uuid, uuid)"
DUE_SIG = "oaf.enqueue_due_oauth_refreshes()"

REFRESH_BINDING = """CREATE FUNCTION oaf.oauth_refresh_binding(p_tenant uuid, p_connection uuid)
RETURNS TABLE (connection_secret_id uuid, client_secret_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT c.secret_id, a.client_secret_id
      FROM m05_tools.connections c
      LEFT JOIN m05_tools.oauth_apps a ON a.tenant_id = c.tenant_id AND a.id = c.oauth_app_id
     WHERE c.tenant_id = p_tenant AND c.id = p_connection AND c.oauth_app IS NOT NULL;
END
$$"""

CONSUME_SIG = f"{SCHEMA}.consume_oauth_flow(text)"

# A39 (R28) as 0006 wrote it, answering the flow's PKCE secret as well.
CONSUME_OAUTH_FLOW = """CREATE FUNCTION m05_tools.consume_oauth_flow(p_state text)
RETURNS TABLE (flow_id uuid, connection_id uuid, oauth_app_id uuid, pkce_verifier_id uuid,
               token_endpoint text, redirect_after text, credential text, pkce_secret bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  flow record;
BEGIN
  IF p_state IS NULL OR length(p_state) < 16 OR length(p_state) > 512 THEN
    RAISE EXCEPTION 'consume_oauth_flow: the state is not valid' USING ERRCODE = '42501';
  END IF;
  -- Locked, so a concurrent callback waits and then re-reads the row as consumed.
  SELECT f.id, f.connection_id, f.oauth_app_id, f.pkce_verifier_id, f.token_endpoint,
         f.redirect_after, f.expires_at, f.pkce_secret
    INTO flow
    FROM m05_tools.oauth_flows f
   WHERE f.state_hash = encode(sha256(convert_to(p_state, 'UTF8')), 'hex')
     AND f.consumed_at IS NULL
     -- The wall clock, not the transaction's start: a callback held in a long transaction is
     -- refused once the flow's 10 minutes are up, and a flow dated in the future never binds.
     AND f.expires_at > clock_timestamp() AND f.created_at <= clock_timestamp()
     FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'consume_oauth_flow: the state is not valid' USING ERRCODE = '42501';
  END IF;
  -- Again once the lock is held: the row was read before any wait for it, and a row that did not
  -- change while it was locked is not read again, so its 10 minutes may have run out since.
  IF flow.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'consume_oauth_flow: the state is not valid' USING ERRCODE = '42501';
  END IF;
  UPDATE m05_tools.oauth_flows f
     SET consumed_at = clock_timestamp(), consumed_xact = pg_current_xact_id()
   WHERE f.id = flow.id;
  RETURN QUERY
    SELECT flow.id, flow.connection_id, flow.oauth_app_id, flow.pkce_verifier_id,
           flow.token_endpoint, flow.redirect_after,
           oaf.mint_bound_job_credential('oauth_flow', flow.id), flow.pkce_secret;
END
$$"""

SCHEMA_CHANGES: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.oauth_flows ADD COLUMN pkce_secret bytea "
    "CHECK (pkce_secret IS NULL OR length(pkce_secret) = 32)",
    f"ALTER TABLE {SCHEMA}.connections ADD COLUMN pending_oauth_flow_id uuid",
    f"ALTER TABLE {SCHEMA}.connections DROP CONSTRAINT connections_check",
    f"ALTER TABLE {SCHEMA}.connections ADD CONSTRAINT connections_oauth_app_id_check "
    "CHECK ((oauth_app IN ('tenant', 'buyer')) = (oauth_app_id IS NOT NULL))",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.oauth_apps TO oaf_app",
    f"GRANT INSERT (id, tenant_id, state_hash, connection_id, oauth_app_id, pkce_verifier_id, "
    f"pkce_secret, token_endpoint, redirect_after, started_by, expires_at) "
    f"ON {SCHEMA}.oauth_flows TO oaf_app",
    f"GRANT UPDATE (oauth_app, oauth_app_id, oauth_token_expires_at, pending_oauth_flow_id) "
    f"ON {SCHEMA}.connections TO oaf_app",
    # A39's owner: the one column more its answer carries.
    f"GRANT SELECT (pkce_secret) ON {SCHEMA}.oauth_flows TO {M05_OAUTH}",
    # The binding's owner: the two handles and the join, nothing else.
    f"GRANT SELECT (secret_id, oauth_app_id) ON {SCHEMA}.connections TO {M05_REFRESH}",
    f"GRANT SELECT (id, tenant_id, client_secret_id) ON {SCHEMA}.oauth_apps TO {M05_REFRESH}",
    f"REVOKE EXECUTE ON FUNCTION {BINDING_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {BINDING_SIG} TO {MINTING}",
)

# A39 dropped and created again (its answer changes), handed to its owner, granted to the API
# login alone, as 0006 did.
CONSUME_REPLACEMENT: tuple[str, ...] = (
    f"DROP FUNCTION {CONSUME_SIG}",
    CONSUME_OAUTH_FLOW,
    f"REVOKE EXECUTE ON FUNCTION {CONSUME_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {CONSUME_SIG} TO oaf_app",
    f"GRANT {M05_OAUTH} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {M05_OAUTH}",
    f"ALTER FUNCTION {CONSUME_SIG} OWNER TO {M05_OAUTH}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {M05_OAUTH}",
    f"REVOKE {M05_OAUTH} FROM oaf_owner",
)

OWNERS: tuple[str, ...] = (
    f"GRANT {M05_REFRESH} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {M05_REFRESH}",
    f"ALTER FUNCTION {BINDING_SIG} OWNER TO {M05_REFRESH}",
    # A82's EXECUTE for the API login, granted by its owner.
    f"SET ROLE {M05_REFRESH}",
    f"GRANT EXECUTE ON FUNCTION {DUE_SIG} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {M05_REFRESH}",
    f"REVOKE {M05_REFRESH} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*SCHEMA_CHANGES, REFRESH_BINDING, *GRANTS, *OWNERS, *CONSUME_REPLACEMENT):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
