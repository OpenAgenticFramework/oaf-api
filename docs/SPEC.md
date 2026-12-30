# oaf-api — specification slice

> Section numbers below ("6.10", "8.2") refer to the platform design. The design is
> summarised in the [architecture documents](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md):
> one contract per module, plus the ADRs that decided each shape.

<!-- {% raw %} -->

This is the part of the OpenAgenticFramework design that `oaf-api` builds. It summarises; it does not
replace. Where this file and a glue document differ, the glue document wins: the contract for an
operation's exact shape, the ADR for a mechanism, the design for intent, the plan for the task.

Glue links below are absolute. Short names: **G** = `https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main`.
"Design 6.3" means section 6.3 of the [design](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md);
"R23", "T13", "L62" are IDs in [`rulings.md`](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/rulings.md);
"P2-1c" is task 1c of the phase 2 plan.

---

## 1. Purpose and scope

`oaf-api` is the control plane: the public REST API `/v1/…` for everything that is not a run, the
database authority (`oaf` schema, roles, the guard), the vault, and the services that hold users,
tenants, providers, tools, agents, workflows, templates, files, audit and setup. It is the **only**
process that runs M3 vault code and holds the master key (R23).

**It owns** (architecture section 1, section 4):

| Module | What `oaf-api` builds | Owning phase |
|---|---|---|
| M1 Identity & access | users, sessions (in `oaf-auth`), memberships, roles, teams, sharing, `authorize`, the `ContextResolver`, API keys, the operator, every platform credential kind, the `oaf` authority schema and its definers | 1 (run credentials 2; assistant scopes 3; approval links 4; key scopes 5; runner-bound 6) |
| M2 Tenancy | tenants, lifecycle with 30-day grace, publisher/buyer, support grants, delegations, exports, the `oaf_tenancy` cross-tenant definers | 1 (export contents 2–4; installs 5) |
| M3 Vault | master key, tenant and installation keys, secrets, rotation, sealed backup, file keys, broker credentials, minted credentials, publisher keys, runner CA | 1 (file keys and broker 2; minted 3; publisher 5; runner CA and GitHub App 6) |
| M4 Providers | the providers service: providers, catalogue, defaults, key tests, usage store, spend limits (the interface and adapters are in `oaf-kernel`) | 1 |
| M5 Tools & connections | registry, catalogue, trust policy, extension install, connections, OAuth, MCP import, OpenAPI import, route and mint specs | 3 (OpenAPI 4; per-buyer apps 5; `github_app` 6) |
| M6 Agents | drafts, edit lock, versions, publish, stop, knowledge, memory, agent tests, template-owned agents | 3 (templates 5) |
| M8 Workflows | drafts, edit lock, versions, publish, stop, node-kind catalogue, pinned samples, expression preview, workflow tests | 4 (templates 5) |
| M12 Outside doors | the gateway (errors, context, CORS, auth-origin check, rate limits, stream guard), `openapi/v1.json`, version policy; outbound webhooks and the MCP server | 1 (webhooks, MCP 5) |
| M13 Audit, observability & notifications | audit log, installation audit, email, usage, platform health, OpenTelemetry settings, alert rules, chat and email approvals | 1 (2–5 for the rest) |
| M14 Templates & installations | templates, bundles, signing, catalogue, installations, updates, rollouts, rollback, Git/OCI, fleet view, app-runtime | 5 |
| M15 Meta assistant (platform side) | status and model check, conversations, onboarding profile, change records, undo and explain | 3 (workflow modes 4) |
| M17 Install & setup | first-run steps, origins, version notice, `oaf-admin` commands (first-boot, backup, restore, drill, upgrade-check, upgrade, rollback) | 1 (step 6 in 2) |
| M18 Files & artifacts | file storage, per-file encryption, links, pinning, retention, sweeps, tenant purge, installation objects | 2 (tombstones in 1) |

**It must not** (owned elsewhere):

- Contract types, fakes, contract suites, provider adapters, the expression library, `scoped_transaction`
  and `oaf-migrate` → `oaf-kernel`. Change them there, by issue.
- Run claims, the run state machine, the operation ledger, pending actions, the run event stream and the
  workflow interpreter → `oaf-orchestrator` (M9). `oaf-api` only routes `/v1/runs…`,
  `/v1/pending-actions…`, `/v1/settings/runs` and the stream there (R11). The definers `oaf.claim_run()` (M9)
  and `oaf.firing_outcome` (M11) live in `oaf` but are written by `oaf-orchestrator` and `oaf-triggers`;
  this repository's guard **pins** them. (M18's `oaf.redeem_file_link` and `oaf.complete_link_upload` are
  different: M18 lives in this repository, so P2-1 writes and migrates them here.)
- Boxes, the broker, the egress proxy, the address check and the egress allowlist → `oaf-runner` (M10).
- Webhook endpoints, schedules, watchers and inbound email → `oaf-triggers` (M11).
- Engines and the in-box tool library → `oaf-engines`, `oaf-box`.
- Screens → `oaf-ui` (M16). SDKs → `oaf-sdk-python`, `oaf-sdk-typescript`.
- `compose.yaml`, `release.yaml`, the Helm chart, the integration and chaos suites, the exit runs → the
  glue repository.

## 2. Processes built from this repository

One image, several entry points (architecture section 1; plan tasks named).

| Process | Entry point | Database login | Serves / does | Task |
|---|---|---|---|---|
| API | `uvicorn oaf_api.app:create_app` (port 8000) | `oaf_app` | public `/v1/…` through M12's gateway; internal listener `:9000` (ADR 0020) for `/internal/mNN/v1/…`; M3, M13, M18 | P0, P1-13 |
| Authentication service | `oaf-auth` (`create_auth_app`, internal network only; the gateway forwards `/v1/auth/*` to `OAF_AUTH_URL`, default `http://auth:8001`) | `oaf_auth` (the only role that can call `oaf.mint_session`) | M1 sign-in, sessions, refresh, the nine cookie-guarded endpoints; no M3 code, no master key | P1-20 |
| Event worker | `oaf-worker` | `oaf_worker` | reads module outboxes through reader definers, runs event jobs under `job` credentials; phase 5 webhook deliveries | P1-19b, P5-1b |
| Scheduled jobs | `oaf-sweeper` | `oaf_sweeper` (**pending decision D1**, glue#42; option B uses `oaf_worker`) | grace-end purge, key worker, master-rotation check, rate-limit sweep | P1-39 |
| Migrate step | `oaf-migrate` (from `oaf-kernel`; hooks `bootstrap`, `guard` in this package) | `oaf_owner` | bootstrap roles, run each module's migrations under an advisory lock, then the guard; refuses to start on a finding | P1-5 |
| Operator commands | `oaf-admin` | `oaf_maint` (held by the operator; no service can read it) | `first-boot`, `setup-link`, `set-origins`, `backup`, `restore`, `restore-drill`, `upgrade-check`, `upgrade`, `rollback` | P1-26 |
| M3 key worker | `KeyWorker.run_once`, from this image (started every 60 s by the scheduler of P1-39) | `oaf_vault_service` (no `BYPASSRLS`, owns nothing, `EXECUTE` only on the sign-up key definers) | creates a signed-up tenant's key from the durable `create_tenant_key` job | P1-18 |
| File maintenance | `oaf-files-maintenance` | `oaf_files` | M18 tenant purge, installation sweep | P2-1c |
| App runtime | `oaf-app-runtime start --bundle … --root-fingerprint …` | as the API | one tenant from one signed bundle; `OAF_MODE=app_runtime` mounts no builder routes | P5-7c |

## 3. Where it sits

```mermaid
flowchart LR
  UI[oaf-ui static build] -->|public /v1| GW
  SDK[SDKs, outside agents, MCP clients] -->|public /v1, /mcp| GW
  subgraph API[oaf-api image]
    GW[M12 gateway<br/>CORS, auth-origin, rate limits, stream guard]
    MODS[M1 M2 M3 M4 M5 M6 M8 M13 M14 M15 M17 M18]
    INT[internal listener :9000]
    WK[oaf-worker]
    SW[oaf-sweeper]
    AUTH[oaf-auth]
    GW --> MODS
    GW -->|/v1/auth/*| AUTH
  end
  GW -->|/v1/runs, pending actions, stream| ORCH[oaf-orchestrator M9]
  GW -->|/v1/triggers, /v1/hooks| TRIG[oaf-triggers M11]
  GW -->|/v1/operator/egress-allowlist, runners in phase 6| RUN[oaf-runner M10]
  AUTH -->|M3 signup key, sign-in secrets, TOTP seal| INT
  ORCH -->|internal calls| INT
  TRIG -->|verify_webhook_signature, use_secret| INT
  RUN -->|broker credentials, usage, route specs| INT
  MODS -->|proxy_fetch for tenant-supplied addresses| RUN
  MODS --> PG[(Postgres 16)]
  AUTH --> PG
  WK --> PG
  SW --> PG
  MODS -->|M18 only| OBJ[(object store)]
  MODS -->|M3 only| MK[(master-key file or KMS)]
  MODS -->|SMTP, sign-in providers| EXT[installation services]
```

### A request through the gateway

```mermaid
sequenceDiagram
  participant C as Client
  participant G as M12 gateway
  participant R as M1 ContextResolver
  participant M as Module service
  participant DB as Postgres (RLS)
  C->>G: GET /v1/... (bearer)
  G->>G: CORS, Origin / X-OAF-Auth on cookie-guarded ops, rate limit (key, tenant)
  G->>R: resolve(request)
  R->>DB: scoped_transaction: set app.credential_hash, app.tenant_id
  DB-->>R: oaf.current_tenant() only if a live credential row agrees
  R-->>G: TenantContext(kind, subject, source, actor) or 401
  G->>M: handler(ctx)
  M->>M: M01.authorize(ctx, action, resource)
  M->>DB: queries in scoped_transaction(engine, ctx), one pinned policy per table
  M->>DB: audit row and outbox event in the same transaction
  M-->>C: response, or kernel error envelope (en/es)
```

### Sign-up and the tenant key (T11–T13)

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as oaf-auth
  participant DB as Postgres
  participant V as oaf-api M3 (internal :9000)
  participant KW as M3 key worker
  B->>A: confirmEmailVerification(token)
  A->>DB: M02.create_personal_tenant: lifecycle_ops row (signup, pending_key), owner membership
  A->>DB: oaf.enqueue_signup_key_job (same transaction)
  A-->>B: 200, workspace state setting_up
  A->>V: create_tenant_key_for_signup(lifecycle_id) (fast path, service identity oaf-auth)
  V->>DB: m03_vault.create_signup_tenant_key: pending_key to key_created (single use)
  KW->>DB: m03_vault.dequeue_tenant_key_job() (retries if the fast path failed)
  KW->>DB: create_signup_tenant_key to already_created when done
  Note over DB: until the key exists, secret writes answer vault.tenant_key_pending,<br/>platform health warns after 5 minutes
```

### Events between modules (R10, R38)

```mermaid
sequenceDiagram
  participant M as Emitting module
  participant DB as Postgres
  participant W as oaf-worker
  participant H as Consumer handler
  M->>DB: change + outbox row in one transaction, coalesced NOTIFY
  W->>DB: module.read_outbox(cursor, n) (reader role: SELECT on that outbox only)
  W->>DB: module.enqueue_event_job(event_id, consumer), advance cursor (same transaction)
  W->>DB: oaf.dequeue_job() to job credential
  W->>H: scoped_transaction(job ctx), dispatch by (consumer, event type)
  H-->>W: done, or error to job kept for retry with back-off
```

### Tenant lifecycle (M02; design 6.2)

```mermaid
stateDiagram-v2
  [*] --> setting_up: sign-up (no tenant key yet)
  setting_up --> active: M3 creates the key
  [*] --> active: setup, createBuyerTenant
  active --> suspended: suspend (operator, or publisher for its buyer)
  suspended --> active: reactivate (a publisher cannot undo an operator suspension)
  active --> deleted: delete (owner, publisher, operator), keys destroyed, credentials revoked
  suspended --> deleted
  deleted --> active: restore within 30 days (owner via restore session, buyer owner may undo its publisher), no trigger or delivery switched back on
  deleted --> purged: grace ends, purge as maintenance
  purged --> [*]
```

`setting_up` is the state `listMyMemberships` and `confirmEmailVerification` report while the key is
pending; the stored `m02_tenancy.tenants.state` values are `active`, `suspended`, `deleted`.

### Master key (M03, ADR 0016)

```mermaid
stateDiagram-v2
  [*] --> pending: createMasterKey / start rotation
  pending --> active: activated
  active --> retired: rotation completes (rows rewrapped online, resumable)
  retired --> destroyed: destroyRetiredMasterKey only with zero rows on it, R elapsed, new key's backup confirmed, G passed
  destroyed --> [*]
```

Other state machines in this repository, defined in their contracts: credential rows (live, revoked,
expired; M01 section 1), agent and workflow drafts and immutable versions with the edit lock (M06, M08),
file rows `pending` → stored → tombstoned → purged (M18), installation updates offered / pending /
blocked / applied / rolled back (M14), outbound webhook delivery attempts (M12 phase 5).

## 4. Interfaces

Exact names are in each contract's section 2 (internal), 3 (public) and 4 (events). Links go to those
sections. Public operations are listed by `operationId`; a † marks a cookie-guarded `/v1/auth/*`
operation (ADR 0009).

### Produces — by module

**M1 Identity & access** — [internal](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M01-identity.md#2-internal-interface), [public](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M01-identity.md#3-public-api), [events](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M01-identity.md#4-events)
- Internal: `authorize`, `filter_authorized`, `ContextResolver.resolve`, `is_credential_live`,
  `require_operator`, `list_members_with_role`, `describe_users`, `register_resource`, `forget_resource`,
  `rate_limit_for`, `auth_health`, `create_first_admin`, `reset_operator_access`,
  `register_service_identity`, `mint_delegation_credential`, `mint_install_delegation`,
  `revoke_delegations`, `revoke_tenant_credentials`, `mint_buyer_api_key`; phase 2 `record_run_scope`,
  `run_scope`, `revoke_run_credential`, `issue_broker_token`, `bind_broker_token`,
  `resolve_broker_token`, `revoke_broker_tokens`; phase 3 `on_behalf_of_undo_context`; phase 4
  `issue_approval_link`; phase 5 `issue_oauth_client_session`; phase 6 `bind_run_credential`.
  `register_service_identity` is granted to `oaf_maint` alone (besides its owner `oaf_owner`, the
  migrate login), through `oaf.register_service_identity(text, text)` (oaf-api#154): M17's operator
  command calls it, never the API process, because a grant to
  `oaf_app` would let code running in the API mint itself any service identity. It adds the hash and
  keeps the two newest live ones per service (the rotation overlap); a held hash is a no-op. The
  overlap is **one hour** (oaf-api#172, `m01_identity/0027`): the previous hash expires one hour after
  the registration at the latest, a second rotation never lengthens it, and `oaf-sweeper` deletes
  expired rows hourly through `oaf.sweep_expired_service_identities()` (granted to `oaf_sweeper`
  alone). `oaf.revoke_service_identity(text, text)` drops one hash of one service at once, for a
  rotation after a suspected leak; it is granted to `oaf_maint` alone, for the writer's reason. The
  contract has no revoke operation yet; this is not in contracts list A.
  `oaf-admin upgrade` registers the service tokens a new release adds through
  `oaf.upgrade_register_service(text, text)` (oaf-api#439, `m17_setup/0006`, `oaf_maint` alone): it
  registers only for a service with no live identity, under the writer's table lock, and never
  rotates one that exists, so a second upgrade changes nothing. On a finished install first boot
  writes such a token, registers nothing (`oaf_firstboot` gains no power after setup), reports
  `pending_upgrade` and exits 0.
- Public, `/v1/auth/*` (served by `oaf-auth`, forwarded by the gateway): `getSignInOptions`, `signUp`,
  `confirmEmailVerification`, `confirmInvitationCode` (an invitation made with a code), `loginWithPassword`†, `completeSecondFactor`†, `startRedirectLogin`,
  `handleProviderCallback`, `completeLogin`†, `refreshSession`†, `switchTenant`†, `stepUp`†, `logout`†,
  `logoutEverywhere`†, `createRestoreSession`†, `requestPasswordReset`, `confirmPasswordReset`.
- Public (served by the API): `/v1/me*` (`getCurrentUser`, `updateCurrentUser`, `listMyMemberships`,
  `createMyWorkspace`, `startTwoFactorEnrollment`, `confirmTwoFactorEnrollment`, `removeTwoFactor`), `listMembers`,
  `updateMemberRole`, `removeMember`, `listInvitations`, `createInvitation`, `revokeInvitation`,
  `acceptInvitation`, `createPasswordResetLink`, `listRoles`, `listTeams`, `createTeam`, `getTeam`, `updateTeam`,
  `deleteTeam`, `addTeamMember`, `removeTeamMember`, `getResourceAccess`, `setResourceAccess`,
  `getTenantAuthPolicy`, `updateTenantAuthPolicy`, `listApiKeys`, `createApiKey`, `updateApiKey`,
  `revokeApiKey`, `rotateCurrentApiKey`; operator `getSignInSettings`, `configureSignInProvider`,
  `testSignInProvider`, `getSignUpPolicy`, `updateSignUpPolicy`, `getWorkspaceCreation`,
  `updateWorkspaceCreation`, `getAuthSettings`,
  `updateAuthSettings` (added by P1-22 Step 0), `listUserDirectory` (read only).
- Events: `identity.user.signed_up`, `identity.member.added|removed|role_changed`,
  `identity.invitation.created|accepted|revoked`, `identity.team.created|updated|deleted`,
  `identity.share.changed`, `identity.api_key.created|revoked|role_changed`, `identity.session.revoked`,
  `identity.broker_token.revoked`.
- Definers in `oaf` (M01 *Definer functions*; list A in the contracts README): the context functions
  (`oaf.current_tenant()`, `current_installations()`, `current_credential_kind()`, `current_subject()`,
  `current_credential_id()`, `current_credential_is_operator()`), the minting definers
  (`oaf.mint_session`, `mint_api_key`, `mint_delegation`, `mint_delegation_for_grant`,
  `mint_buyer_api_key`, `mint_restore_session`, `mint_bound_job_credential`, `mint_file_link_credential`,
  …), `oaf.enqueue_job()`, `oaf.dequeue_job()`, `oaf.member_profiles()`, `oaf.create_owner_membership`,
  `oaf.verify_service_token`, `oaf.revoke_*`, `oaf.purge_tenant_authority_rows`.
- Definers in `m01_identity`, each owned by a role of its own and pinned in `db/guard/manifest.py`:
  `write_membership_events` (A110, the inviting tenant's events of an acceptance) and
  `issue_member_reset_token` (`createPasswordResetLink`; oaf-api#232). Both read `oaf.memberships`
  and are listed in `db/module_edges.py`'s `PINNED_OAF_TABLES` for it.

**M2 Tenancy** — [internal](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M02-tenancy.md#2-internal-interface), [public](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M02-tenancy.md#3-public-api), [events](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M02-tenancy.md#4-events)
- Internal: `get_tenant_state`, `create_personal_tenant`, `delegation_actions`, `may_publisher`,
  `issue_install_delegation`, `record_installation_access`, `end_installation_access`, the
  `Tenants` / `PublisherAccess` / `SupportGrants` / `TenantExports` services; cross-tenant definers owned
  by `oaf_tenancy` (`m02_tenancy.*`, R21), `oaf.current_support_grants()` (A109).
- Public: `getCurrentTenant`, `updateCurrentTenant`, `deleteCurrentTenant`, `restoreCurrentTenant`,
  `createTenantExport`, `getTenantExport`, `createBuyerTenant`, `listBuyerTenants`, `getBuyerTenant`,
  `suspendBuyerTenant`, `reactivateBuyerTenant`, `deleteBuyerTenant`, `requestSupportGrant`,
  `listSupportGrants`, `listRequestedSupportGrants`, `approveSupportGrant`, `rejectSupportGrant`,
  `revokeSupportGrant`, `createDelegationToken`; operator `listWorkspacesForOperator`,
  `suspendWorkspaceAsOperator`, `reactivateWorkspaceAsOperator`, `setWorkspacePublisherStatus`,
  `listWorkspaceDirectory` (read only); phase 5 `createInstallDelegation` (allowlist entry 14). `createBuyerApiKey` was removed (R34).
- Events: `tenancy.tenant.created|suspended|reactivated|deleted|restored|purged|publisher_status_changed`,
  `tenancy.buyer.restored`, `tenancy.support_grant.requested|approved|rejected|revoked|expired`,
  `tenancy.installation_access.granted|ended`.

**M3 Vault** — [internal](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M03-vault.md#2-internal-interface), [public](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M03-vault.md#3-public-api), [events](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M03-vault.md#4-events)
- Internal (phase 1): `create_secret`, `get_secret_meta`, `list_secrets`, `update_secret_meta`,
  `replace_secret_value`, `delete_secret`, `use_secret` (module identities M4, M5, M11, M12, M13),
  `create_tenant_key`, `create_tenant_key_for`, `create_tenant_key_for_signup`, `destroy_tenant_keys`,
  `destroy_tenant_keys_for`, `rotate_tenant_key`, `store_installation_secret`,
  `read_installation_secret`, `seal_installation_value`, `open_installation_value`,
  `rotate_installation_key`, `create_initial_master_key`, `export_sealed_backup`, `confirm_backup`,
  `restore_from_backup`, `start_master_rotation`, `run_scheduled_master_rotation`, `rotation_progress`,
  `destroy_retired_master_key`, `sealed_backups_for_backup_command`, `vault_health`,
  `installation_scan_version`, `report_sealed_values`, `destroy_retired_installation_key` (OQ 7;
  `oaf-auth` reaches the first two over the internal listener, owner `m01` only).
  Phase 2: `create_file_key`, `unwrap_file_key`, `delete_file_key`, `list_file_keys`,
  `credential_for_broker`, `credential_for_broker_provider`, `injection_for_run`,
  `verify_webhook_signature`. Phase 3: `mint_for_run`, `revoke_minted_for_run`,
  `installation_root_public_key`, `sign` (root scope). Phase 5: `ensure_publisher_key`, `sign`
  (publisher scope). Phase 6: `sign_runner_certificate`, `runner_ca_certificate`, GitHub App tokens.
- Public: `listSecrets`, `createSecret`, `getSecret`, `updateSecret`, `replaceSecretValue`,
  `deleteSecret`; operator `getVaultStatus`, `downloadSealedMasterKeyBackup`, `confirmMasterKeyBackup`,
  `startMasterKeyRotation`, `getMasterKeyRotation`, `destroyRetiredMasterKey`, `rotateTenantKey`,
  `rotateInstallationKey`; phase 3 `mintRunCredential` (from a box).
- Events: `vault.secret.created|changed|deleted|mint_failed`, `vault.tenant_key.rotated`,
  `vault.installation_key.rotated`, `vault.master_key.activated|retired|destroyed`,
  `vault.master_key_backup.confirmed`.

**M4 Providers** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M04-providers.md)
- Internal: `get_provider`, `get_model`, `list_models`, `get_defaults`, `get_provider_route`,
  `get_provider_secret_handle` (M3 only), `get_prices`, `record_usage`, `get_run_spend`, `query_usage`,
  `provider_error_rates`.
- Public: `listProviders`, `createProvider`, `getProvider`, `updateProvider`, `replaceProviderKey`,
  `testProvider`, `deleteProvider`, `listProviderModels`, `refreshProviderModels`, `listModels`,
  `getModelDefaults`, `setModelDefaults`, `getSpendLimits`, `setSpendLimits`
  (`/v1/providers…`, `/v1/models`, `/v1/model-defaults`, `/v1/spend-limits`).
- Events: `provider.provider.created|updated|deleted`, `provider.key.replaced`, `provider.key.tested`,
  `provider.defaults.changed`, `provider.spend_limit.passed`.

**M5 Tools & connections** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M05-tools.md)
- Internal: `find_tools`, `describe_tool`, `pin_tools`, `newer_versions`, `check_usable`,
  `check_bindable_on_runner`, `get_connection`, `route_specs`, `mint_spec`, `package_mounts`,
  `get_trust_policy`, `report_needs_attention`, `refresh_access_token`.
- Public: tools (`listTools`, `getTool`, `getToolVersion`), packages (`listExtensionPackages`,
  `getExtensionPackage`, `installExtensionPackage`), trust (`listTrustRoots`, `pinTrustRoot`,
  `unpinTrustRoot`, `listApprovedPublishers`, `approvePublisher`, `revokePublisherApproval`,
  `revokePublisherKey`, `getRevocationList`), connections (`listConnectionKinds`, `listConnections`,
  `createConnection`, `getConnection`, `updateConnection`, `replaceConnectionSecret`, `testConnection`,
  `deleteConnection`, `startConnectionOAuth`, `completeConnectionOAuth`), OAuth apps (`listOAuthApps`,
  `createOAuthApp`, `deleteOAuthApp`), MCP (`registerMcpServer`, `listMcpServers`, `getMcpServer`,
  `refreshMcpServer`, `deleteMcpServer`), OpenAPI import (`createOpenApiImport`, `listOpenApiImports`,
  `getOpenApiImport`, `setOpenApiImportOperations`, `deleteOpenApiImport`; phase 4).
- Events: `tools.connection.created|updated|deleted|tested|needs_attention`,
  `tools.mcp_server.imported`, `tools.openapi_import.imported`, `tools.package.installed`,
  `tools.tool_version.registered`.

**M6 Agents** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M06-agents.md)
- Internal: `get_frozen`, `current_published`, `get_test_snapshot`, `approval_view`, `open_thread`,
  `load_conversation`, `append_messages`, `list_notes`, `save_note`, `search`, `write_chunks`,
  `complete_set`, `add_references`, `release_references`, `newer_versions`,
  `count_versions_using_provider`, `check_upgrade_compatibility`, `export_for_tenant`,
  `freeze_draft_for_test`; phase 5 `AgentTemplates` (`import_definition`, `replace_template_owned`,
  `template_owned_digest`, `export_definition`).
- Public: agents and drafts (`listAgents`, `createAgent`, `getAgent`, `updateAgentDraft`, `copyAgent`,
  `deleteAgent`, `publishAgent`, `stopAgent`, `listAgentVersions`, `getAgentVersion`,
  `getAgentNewerVersions`, `listAgentSpecialisations`, `addAgentExampleFromRun`,
  `suggestAgentRobots`, `lookupAgentRobots`), the lock
  (`acquireAgentLock`, `renewAgentLock`, `releaseAgentLock`, `takeOverAgentLock`), knowledge
  (`getAgentKnowledge`, `addKnowledgeSource`, `removeKnowledgeSource`, `searchKnowledge`,
  `writeKnowledgeChunks`, `completeKnowledgeSet`), memory (`createThread`, `listThreads`,
  `listThreadMessages`, `appendThreadMessages`, `listAgentNotes`, `saveAgentNote`, `deleteAgentNote`),
  tests (`listAgentTests`, `createAgentTest`, `createAgentTestFromRun`, `updateAgentTest`,
  `deleteAgentTest`, `runAgentTests`, `startAgentTestRun`, `listAgentTestResults`).
- ETag: `"<revision>-<robot>"`, the draft revision and the first 16 hex digits of the SHA-256 of
  `avatar_seed`. `If-None-Match` on `getAgent` compares the whole tag; `If-Match` on a write
  compares only the revision (a bare `"<revision>"` is accepted). The robot is metadata: a change
  of `avatar_seed` alone moves no revision, so approvals and test results bound to it stay valid.
  Two concurrent robot-only writes are last-write-wins: neither is refused as stale, and the next
  poll shows the other robot. The assistant's undo of an agent change compares the robot beside
  the revision, so a person's later robot choice makes it superseded.
- Events: `agents.agent.created|stopped|deleted`, `agents.version.published`,
  `agents.knowledge_set.ready|failed`, `agents.test_run.completed`.

**M8 Workflows** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M08-workflows.md) (draft until P4-0)
- Internal: `get_frozen`, `current_published`, `get_test_snapshot`, `approval_view`, `trigger_nodes`,
  `add_references`, `release_references`, `newer_versions`, `check_upgrade_compatibility`,
  `export_for_tenant`, `freeze_draft_for_test`; phase 5 `WorkflowTemplates`.
- Public: `listWorkflows`, `createWorkflow`, `getWorkflow`, `updateWorkflowDraft`, `copyWorkflow`,
  `deleteWorkflow`, `publishWorkflow`, `stopWorkflow`, `startWorkflowTriggers`, `stopWorkflowTriggers`,
  `listWorkflowVersions`, `getWorkflowVersion`,
  `getWorkflowNewerVersions`, the lock operations, `listNodeKinds`, `listRecipes` (the kernel's recipe search, OpenAgenticFramework#743), `listSampleData`, `pinSampleData`,
  `unpinSampleData`, `previewExpression`, `checkExpression`, and the workflow test operations.
- Ready-made templates (`starters`, oaf-api#92): `listStarters`, `getStarter`, `useStarter`. They ship in the
  code and have no table: using one creates ordinary drafts of a workflow and its agents, through M6 and M8
  as the caller, and nothing is published.
- Moving definitions between workspaces (`transfer`, oaf-api#98): `exportDefinitions`,
  `previewDefinitionImport`, `importDefinitions`. No table: the export reads drafts through M6 and M8 as the
  caller and writes one JSON file that names no connection, provider, file, person or workspace of the
  source -- a connection becomes a named blank with its kind, a model its name and its provider's kind, and
  the definitions refer to each other by local name. The import creates drafts through the same calls, never
  publishes, never touches what is already there, and removes everything it made when any part fails
  (`oaf_api.new_drafts`, shared with the starters). Versions, updates to something already imported, Git
  publishing and a catalogue stay with the template work (#44-#48).
- Events: `workflows.workflow.created|stopped|deleted`, `workflows.version.published`,
  `workflows.test_run.completed`.

**M12 Outside doors** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M12-outside-doors.md) (full for phase 1; draft for phase 5 until P5-0)
- Internal: `ApiGateway` (`mount`, `install`, `forward`), `PostgresRateLimiter`, `TokenStreamGuard`,
  `FileApiVersions`, `export_openapi` (implementing the kernel's `Gateway`, `RateLimiter`, `StreamGuard`,
  `ApiVersions`); phase 5 webhook `deliver` / `resend`, the MCP tool map.
- Public: `getHealth` (`/v1/health`), `getOpenApiDocument` (`/v1/openapi.json`), `getApiDocs`
  (`/v1/docs`); phase 5 `listWebhookSubscriptions`, `createWebhookSubscription`,
  `getWebhookSubscription`, `updateWebhookSubscription`, `deleteWebhookSubscription`,
  `rotateWebhookSecret`, `listWebhookDeliveries`, `resendWebhookDelivery`, and the MCP OAuth endpoints
  (`getProtectedResourceMetadata`, `getOAuthServerMetadata`, `registerOAuthClient`, `authorizeOAuth`,
  `exchangeOAuthToken`, `revokeOAuthToken`).
- Produces the single `openapi/v1.json` that merges the API, `oaf-auth` and forwarded routes.

**M13 Audit, observability & notifications** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M13-observability.md)
- Internal: `record_audit`, `record_installation_audit`, `query_audit`, `send_email`,
  `email_delivery_configured`, `platform_health`, `raise_alert`, `notify_pending_action`,
  `telemetry_settings`; `m13_observability.record_link_audit` (phase 2).
- Public: `listAuditEntries`, `exportAuditEntries`, `listInstallationAudit`, `getUsage`,
  `getEmailDelivery`, `configureEmailDelivery`, `testEmailDelivery`, `getPlatformHealth`,
  `getTelemetrySettings`, `updateTelemetrySettings`, `listAlertRules`, `createAlertRule`,
  `updateAlertRule`, `deleteAlertRule`, `listAlerts`, `listMyNotificationChannels`,
  `addMyNotificationChannel`, `removeMyNotificationChannel`, `approvePendingAction`,
  `rejectPendingAction` (approval links, phase 4).
- Events: `observability.alert.raised`, `observability.alert_rule.changed`,
  `observability.email_delivery.changed`.

**M14 Templates & installations** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M14-templates.md) (draft until P5-0)
- Internal: `verify_for_run`, `is_installation_item`, `list_for_publisher`, `check_upgrade_compatibility`.
- Public: templates (`listTemplates`, `createTemplate`, `getTemplate`, `updateTemplate`,
  `deleteTemplate`, `publishTemplateVersion`, `downloadTemplateBundle`, `pushTemplateBundle`,
  `rollOutTemplateVersion`), catalogue (`listCatalogue`, `getCatalogueEntry`), installations
  (`previewInstallation`, `createInstallation`, `listInstallations`, `getInstallation`,
  `updateInstallationSettings`, `setInstallationBindings`, `uninstallInstallation`,
  `listInstallationUpdates`, `applyInstallationUpdate`, `rollbackInstallation`,
  `listBuyerInstallations`), publish targets (`listPublishTargets`, `createPublishTarget`,
  `deletePublishTarget`), `exportDefinitionsToGit`.
- Events: `templates.version.published`, `templates.installation.created|updated|rolled_back|removed`,
  `templates.update.offered|blocked`.

**M15 Meta assistant** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M15-meta-assistant.md)
- Public: `getAssistantStatus`, `createAssistantConversation`, `listAssistantConversations`,
  `getAssistantConversation`, `sendAssistantMessage`, `appendAssistantTurns`, `listAssistantTurns`,
  `getOnboardingProfile`, `saveOnboardingProfile`, `recordAssistantChange`, `listAssistantChanges`,
  `undoAssistantChange`, `listAssistantBuilds`, `discardAssistantConversation`.
- Events: `assistant.conversation.started`, `assistant.onboarding.completed`,
  `assistant.change.recorded`, `assistant.change.undone`.

**M17 Install & setup** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M17-install-setup.md)
- Internal: `get_public_origins`, `get_install_checks`.
- Public: `getSetupStatus` (`GET /v1/setup`), `createFirstAdmin`, `recoverOperatorAccess`,
  `completeSetupStep`, `createMasterKey`, `runRunnerCheck` (phase 2), `finishSetup`,
  `getPublicOrigins`, `setPublicOrigins`, `getInstallationVersion`, `listMaintenanceRecords`,
  `getMaintenanceRecord`, `getLastUpgradeCheck` (decision D2 answered A on 2026-11-04: the last
  check's result is readable, the upgrade and the rollback stay commands).
- Commands: `oaf-admin first-boot | setup-link | set-origins | backup | restore | restore-drill | upgrade-check | upgrade | rollback`.

**M18 Files & artifacts** — [contract](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M18-files.md)
- Internal: `store_file`, `create_file`, `get_file`, `open_file`, `list_files`, `delete_file`,
  `delete_owner_files`, `pin_file`, `unpin_file`, `set_owner_expiry`, `issue_upload_link`,
  `issue_download_link`, `put_installation_object`, `get_installation_object_for_run`,
  `is_tenant_id_tombstoned`, `sweep_tenant`, `sweep_installation`, `purge_deleted_tenants`,
  `purge_health`, `purge_grace`, `backup_objects`, `restore_objects`; the `ObjectStore` adapters.
- Public: `listFiles`, `createFile`, `getFile`, `uploadFileContent`, `downloadFileContent`, `deleteFile`,
  `pinFile`, `unpinFile`, `createUploadLink`, `createDownloadLink`.
- Events: `file.file.stored|deleted|pinned|unpinned|purged`, `file.tenant.purged`,
  `file.tenant_purge.stalled`.

### Consumes — from other repositories

| From | Operation | Used by | Through |
|---|---|---|---|
| `oaf-kernel` | contract types, fakes, suites, `scoped_transaction`, `maintenance_transaction`, `oaf-migrate`, `oaf-lint`, `install_error_handler`, `check_openapi`, `MaskingFilter`, ids, messages, LLM provider interface and adapters, the expression library (phase 4), `editlock` | everything | Python import, pinned tag |
| `oaf-runner` (M10) | `proxy_fetch` (modes incl. `oauth_exchange`), `capacity`, `runner_check`, `check_runner_labels` | M4, M5, M12 (webhooks), M13, M17, M14 | internal call (ADR 0020) to `OAF_RUNNER_INTERNAL_URL`, default `http://runner:9000` — a different port from `OAF_RUNNER_URL`, which is where the gateway *forwards* the operator's egress-allowlist routes |
| `oaf-orchestrator` (M9) | `start_run` (incl. `kind="assistant"`, R12), `get_run`, `cancel_runs_of`, `consume_approved_action`, `get_step_items`, `export_runs_for_tenant`, `queue_health`, `get_run_pins`, `listRuns`, `listRunEvents`, `sendRunInput`, `createPendingAction`; definers `m09_orchestrator.read_run_events`, `m09_orchestrator.enqueue_event_job` | M2, M6, M8, M13, M15, M18 | internal call / public op / definer |
| `oaf-triggers` (M11) | `list_triggers`, `set_triggers_enabled_for` | M6, M8, M14 | internal call |
| `oaf-engines` (M7) | `list_engines`, `validate_settings` | M6, M8, M14 | kernel descriptors |

M12's gateway forwards M9, M10 and M11 public routes to their processes; those operations are documented
in this repository's `openapi/v1.json` (P2-3e, P6-1k).

## 5. Data it owns

One schema per module plus `oaf`; migrations in order `oaf` → `m01_identity` → `m18_files` →
`m02_tenancy` → `m03_vault` → `m13_observability` → `m04_providers` → `m12_outside_doors` → `m17_setup`
(phase 1 `MIGRATION_ORDER`; later modules append; `oaf-runner`, `oaf-orchestrator` and `oaf-triggers`
migrate their own schemas after this image's).

**Supported upgrades: from any release of this repository that ships migrations, to head** (today
`v0.1.0`; `v0.0.1` shipped none). Any release, not only the previous one, because an operator
chooses when to upgrade and skipping a release is ordinary. A released revision is never edited
afterwards: installed databases have already run it. `tests/db/test_upgrade.py` builds each start
point with the real migrate step, runs the same `oaf-migrate` sequence a fresh install runs, and
requires the guard clean, no momentary membership left, and a catalogue equal to a fresh install's.
**Cutting a release adds its heads to `UPGRADE_FROM` there.** A grant that a later revision adds to
an existing definer is pinned with `granted_later`, so the guard owes it only once that revision has
run (oaf-api#194).

`m04_providers.spend_limit_notices` is this repository's, not the contract's: a soft limit is
announced **once per UTC period** (M04 6.4, open question 4's default), and "once" has to be a
primary key rather than a read-then-write, or two calls landing together both see no notice and
both announce (oaf-api#17).

| Schema | Tables (contract section 1) |
|---|---|
| `oaf` (authority, M1 owns storage) | `credentials`, `credential_grants`, `tenant_links`, `support_grant_links`, `lifecycle_ops`, `broker_tokens`, `memberships`, `installations`, `jobs`, `service_identities` |
| `m01_identity` | `users`, `login_methods` (global); `refresh_tokens`, `login_attempts`, `email_tokens`, `two_factor`, `operators` (`oaf_auth` only); `invitations`, `teams`, `team_members`, `resources`, `shares`, `api_keys`, `run_scopes`, `tenant_auth_policy`; `installation_auth_settings`, `auth_counters`; `outbox` |
| `m02_tenancy` | `tenants`, `support_grants`, `delegations`, `exports`, `purge_schedule`, `outbox` |
| `m03_vault` | `master_keys`, `vault_state`, `tenant_keys`, `tenant_key_state`, `secrets`, `file_keys`, `minted_tokens`, `secret_access_log`, `installation_keys`, `installation_secrets`, `publisher_keys`, `outbox`; sealed backup files on the master-key volume, never in the database |
| `m04_providers` | `providers`, `models`, `model_defaults`, `usage_records`, `spend_limits`, `spend_limit_notices`, `outbox` |
| `m05_tools` | `connection_kinds`, `installation_packages`, `tenant_packages`, `installation_tool_versions`, `tenant_tool_versions`, `mcp_servers`, `mcp_snapshots`, `openapi_imports`, `openapi_snapshots`, `connections`, `oauth_apps`, `oauth_flows`, `approved_publishers`, `trust_roots`, `revocation_lists`, `outbox` |
| `m06_agents` | `agents`, `agent_versions`, `agent_test_snapshots`, `version_references`, `edit_locks`, `knowledge_sources`, `knowledge_sets`, `knowledge_chunks` (pgvector), `threads`, `thread_messages`, `notes`, `agent_tests`, `agent_test_results`, `outbox` |
| `m08_workflows` | `workflows`, `workflow_versions`, `workflow_test_snapshots`, `version_references`, `edit_locks`, `pinned_samples`, `workflow_tests`, `node_kinds`, `outbox` |
| `m12_outside_doors` | `rate_limit_counters` (phase 1); webhook subscriptions and deliveries, MCP OAuth clients (phase 5) |
| `m13_observability` | `audit_entries`, `installation_audit`, `email_settings`, `outgoing_email`, `alert_rules`, `alerts`, `notification_channels`, `notification_deliveries`, `telemetry_settings`, `event_cursors` (P1-19b), `outbox` |
| `m14_templates` | `templates`, `template_versions`, `catalogue_entries`, `installations`, `installation_settings`, `installation_items`, `installation_bindings`, `installation_updates`, `installation_history`, `publish_targets`, `outbox`; `template_rollouts`, `rollout_items` (phase 5 Gaps 17) |
| `m15_assistant` | `onboarding_profiles`, `conversations`, `turns`, `changes`, `outbox` |
| `m17_setup` | `setup_state`, `install_settings`, `maintenance_records` |
| `m18_files` | `tenant_tombstones` (phase 1); `files`, `file_links`, `installation_objects`, `outbox` (phase 2) |

**Objects** (ADR 0006): keys `tenants/<tenant_id>/<file_id>` or `installation/<kind>/<id>`, random ids
from M18, never from caller input; every file encrypted with its own key wrapped by M3; no presigned
bucket URLs. **Master key**: a local file on its own volume (`0600`, directory `0700`), outside the
database volume and backup set, or a KMS key.

## 6. Security rules

- **Tenant wall** (ADR 0014, rules 1 and 15): RLS `ENABLE` + `FORCE`, one pinned fail-closed
  `FOR ALL` policy per tenant table on `oaf.current_tenant()`, which returns a tenant only when the
  credential hash and tenant set by `scoped_transaction` agree with a live `oaf.credentials` row.
  A table whose rows a credential kind may **read and not write** carries one further pinned policy,
  `FOR SELECT` only — because one policy is one expression for reads and writes, so the two could
  not otherwise both be said (oaf-api#235: a publisher's delegation on M4's `providers`, `models`,
  `model_defaults` and `usage_records`, which contract M04 section 2b admits it to read while
  `oaf_app` holds `UPDATE` on them). Both policies are pinned by name, command and expression, and
  a `FOR SELECT` policy has no `WITH CHECK` to widen a write with. Those two are the whole of what a
  table may carry; a third is a guard finding. Views are `security_invoker`. Global tables are on
  the manifest's allowlist.
- **A policy that calls a function owes `EXECUTE` to every non-bypassing definer owner that reaches
  the table** (oaf-api#246). A policy is evaluated as the role *reading* the table, which for a
  `SECURITY DEFINER` function is its owner, and every definer owner here is `NOBYPASSRLS`. So
  adding a function call to a policy — or adding a definer beside an existing policy — moves an
  obligation that is written in neither migration: the owner needs `EXECUTE` on every function the
  table's policies call, or the call fails with *permission denied for function …* raised **from
  inside the policy**, which reads as a fault in the definer's own body. The guard derives this and
  reports any pair no `DefinerPin` promises. It finds the table by name in the definer's body, so
  **check it yourself when a definer reaches a walled table through a view, through dynamic SQL, or
  through another definer it calls** — those three are past what the guard can see. Grant the
  `EXECUTE` in the chain that creates the *function*, as `oaf/0013_key_revoker_grants` does.
- **Roles** (architecture section 2): logins `oaf_owner` (migrate only), `oaf_app`, `oaf_worker`,
  `oaf_auth`, `oaf_maint` (operator-held), `oaf_vault_service`, `oaf_notify`, `oaf_files`,
  `oaf_sweeper` (pending D1); `NOLOGIN` owners `oaf_fleet`, `oaf_minting`, `oaf_tenancy`,
  `oaf_crossmint`, `oaf_vault_lifecycle`, `oaf_vault_webhook`, `oaf_vault_link`, `oaf_operator_check`,
  the installation-secret reader, the purge owner, `oaf_vault_job_owner`, `m18_link_lookup`, M13's
  `record_link_audit` owner, per emitting module `<schema>_outbox_reader` and `<schema>_event_jobs`, and
  a disabled data-migration role. Each holds only the grants its contract lists; the guard pins role
  attributes and memberships and carries a phase per role.
- **The guard** (`db/guard`): every table → the literal of each of its one or two policies, by name and command; every list A definer (A1–A109, A110–A116
  as later phases add them, plus each module's `purge_tenant_rows`) pinned by signature, owner,
  executors, `proconfig`, volatility, phase and migration; a pin at a later phase must be absent; from
  phase 2 a module's pins are required once its own Alembic head reaches `PHASE_HEADS`. It runs in CI and
  after every live migration.
- **External modules** (`EXTERNAL_MODULES`, today `m10_runner`): a schema another repository migrates
  with its own `oaf-migrate` run. This release ships none of their migration text, so their chain is
  **published** as a generated artefact under `db/guard/external/` — the revision graph, and per
  definer a digest of the body exactly as written, never the body itself. `ancestors` then applies
  to their chain as to ours, so a later revision of theirs that touches nothing pinned leaves the
  pins delivered, and a definer body they change without regenerating fails here against the digest.
  The digest is **exact**, so a purely cosmetic reformat over there is reported here too, until the
  artefact is regenerated. A reduction that collapsed every run of whitespace was tried first and
  let a trailing `--` comment swallow the authorisation check on the next line — the one change the
  digest exists to catch — because collapsing a newline joins the two lines. Stripping only leading
  indentation would not do that, and is unsafe for its own reason: it rewrites indentation inside
  multi-line literals, changing values. A safe tolerant reduction needs lexical awareness of
  comments and literals. A head the published chain cannot place is reported as a **stale
  artefact**, naming `scripts/gen_external_chain.py`, rather than as a grant defect — so their chain
  moving past the artefact still **stops a migrate run**, and what a published graph removes is the
  older cliff where every later revision of theirs turned our pins into wrong-grant findings, not
  the dependency itself. What nothing here can enforce is **freshness**: that the digests still
  match their source needs both checkouts, so that is an obligation on the other repository, and
  this release can detect only that their head has moved beyond what it describes.
- **Credentials** (M01 section 1): kinds `session`, `api_key`, `run`, `delegation`, `job`,
  `approval_link`, `file_link`; a `broker` token lives in `oaf.broker_tokens` and is accepted only by
  the broker, never by a platform API. Roles `owner`, `admin`, `builder`, `operator`, `viewer`;
  `ROLE_ORDER = ("viewer", "operator", "builder", "admin", "owner")`. Admission is cached per
  `(credential hash, tenant)` and invalidated by `tenancy.tenant.*` and `identity.*.revoked`.
- **Secrets** (design 6.3, rules 6, ADR 0016): only M3 holds secret values; AES-256-GCM per-tenant
  versioned data keys wrapped by the master key, with associated data binding each row
  (`oaf/secret/v1 \0 tenant \0 secret \0 version`, and the installation forms). Secrets are write-only
  through the API and trimmed before encryption. Out-of-run secret users are exactly design 6.3's list
  as amended: M1 (sign-in client secrets, TOTP sealing), M4 (key tests), M5, M11 (by handle), M12
  (outbound webhook signing), M13 (email), M18 (object-store credential), and M14 only if D6 = A.
- **Fail-closed vault**: an active key file that is missing, unreadable or not a key makes every vault
  call `vault.unavailable`; the vault never generates a key on its own. A lost master key is
  unrecoverable, and the platform says so. A refusal that a **`crypto.Unopenable`** caused
  **names the file** in `details.key_file` (a file name, never a key byte). That exception carries
  the name, and every catch site suppresses its cause with `raise ... from None`, so the detail is
  copied onto the error that is emitted instead (`errors.key_file_detail`, oaf-api#237). A failure
  that is **not** an `Unopenable` -- an `OSError` on a read after the file opened, say -- is not
  covered and names no file.
- **No tenant id in a request** except the [allowlist](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/README.md#tenant-naming-operationid-allowlist).
- **SSRF** (R18): every fetch of a tenant-supplied or builder-allowed address goes through
  `M10.proxy_fetch`, which refuses private, loopback, link-local, metadata, CGNAT and internal ranges and
  answers a refused and an unreachable address with the same `egress.unreachable` (M4 maps it to
  `provider.unreachable`). A connection's secret is sent only to its `secret_hosts` (R29).
- **Operator actions** need `require_operator(ctx, recent_second_factor=True)` and are written to the
  installation audit stream (no tenant). The operator and owners of publisher tenants must use TOTP.
  Recency is `now() - second_factor_at <= operator_step_up_window` on the **database** clock —
  inclusive, so a factor presented exactly one window ago still passes — read from the family's
  newest unrevoked refresh row (A129). An absent or stale factor is one refusal,
  `auth.step_up_required` (401), never `auth.two_factor_enrolment_required`, which belongs to the
  enrolment gate: nothing the API process may read tells "never enrolled" from "never presented".
- **A workspace requiring two-factor** (`tenant_auth_policy.require_two_factor`) holds a member who
  has **not** enrolled to enrolment — the same gate, route list and
  `auth.two_factor_enrolment_required` as the first-admin exception — rather than to a code prompt
  they cannot answer; an enrolled member is asked for a code as before. The policy records when the
  setting was last turned on (`require_two_factor_since`) and the gate holds only a session whose
  login is at or after it, so turning it on does not cut off the people already signed in.
  Confirming an enrolment ends the user's other sign-ins in workspaces that require two-factor of
  them, and all of the operator's: they never presented a factor, and enrolling must not be what lets them through. While a
  workspace requires it, its members may not remove their own factor; everywhere else they still
  can.
- **`oaf-auth` isolation** (R23, T11, T12, T15): no M3 code, no master key, no grant on any M3 function;
  internal calls only, answered for purposes `sign_in_provider` and `totp_seed`.
- **Publisher wall** (design 6.2, R16, R34, R39): a publisher reaches a buyer only through delegations
  (installation-scoped or from an approved support grant, read-only, never a secret); the buyer's first
  key is returned once, admin role, default 90 days, at most one year, self-rotating.
- **Audit**: every change, every successful login, every refusal of a tenant action; no edit or delete;
  `source` set by the entry point (`ui`, `api_key`, `mcp`, `assistant`, `publisher`, `system`,
  `file_link`).

## 7. Non-functional requirements and exact values

| Value | Number | Source |
|---|---|---|
| Access token | 256-bit opaque, 15 min | ADR 0009, P1-20 |
| Refresh token | idle 7 days, absolute 30 days, reuse grace 10 s; cookie `__Secure-oaf_refresh` (`HttpOnly; Secure; Path=/v1/auth`) | ADR 0009 |
| Login handoff code | 60 s, single use, in the URL fragment | ADR 0009 |
| TOTP | RFC 6238, 30 s, 6 digits, ±1 step, replay guard `last_used_step` | P1 Ruling 7 |
| Operator step-up window | 15 min | M01 |
| Invitation | 7 days | design 6.1 |
| Setup link | 24 h; after setup, operator recovery only | C40 |
| Deletion grace | 30 days | design 6.2 |
| Delegation / support grant | 15 min / ≤ 24 h | M02 OQ 7 |
| Buyer first key | admin, default 90 days, ≤ 1 year (also for rotated successors) | R34, R39 |
| Rate limits | 300/min per API key, 1,200/min per tenant, one-minute windows in Postgres, buckets older than 10 min swept; unauthenticated 60/min per client address, no lockout; `/v1/hooks/*` 1,200/min per address | C37, P1 Ruling 9, P2 G6 |
| Per-key rate limit range (phase 5) | 1–1,200 per minute | P5-4 |
| SSE revocation re-check | 5 s | ADR 0009, M12 |
| API version life | ≥ 12 months after its successor, `Deprecation` and `Sunset` headers | M12, design 6.11 |
| API read p95 on the reference host | ≤ 200 ms (proposed) | decisions (c), P1-40 |
| `proxy_fetch` redirects | ≤ 5 | P1 constraints |
| Sign-up key pending warning | 5 min | T13 |
| Vault P / R / G / data-key cache TTL | 365 days / 35 days / 1 h / 60 s | P1 Ruling 6 |
| Broker credential cache | ≤ 60 s | architecture section 1 |
| Master key id; file modes | `mk-` + 12 lowercase hex; file `0600`, directory `0700`; sealed backup `<key_id>.sealed` | ADR 0016 |
| Sweeper intervals | purge 15 min, key worker 60 s, master-rotation check 24 h, rate-limit sweep 10 min | P1-39 (proposed) |
| M18 segment / key cache / grace | 64 KiB / 60 s / 24 h | P2 G27 |
| Retention default / range | 30 days / 1–365 | decisions (c) |
| Alert de-duplication window | 24 h | P2-10b |
| Edit lock lease / renewal | 120 s / 30 s | P3 Gaps 1 |
| Knowledge `top_k` / `token_budget` | 8 / 4,000 tokens; small-knowledge thresholds 20,000 / 25 % (measured in P3-4) | P3 Gaps 2 |
| Minted credential life | ≤ 1 h | P3-2d, P6-1c |
| Expression preview | 60/min per user, 600/min per tenant; result ≤ 64 KiB | P4 G3 |
| Approval-link lifetime | default 24 h, re-checks the recipient's role at answer time | C38, P4-5c |
| Outbound webhooks | 9 attempts at 0, 30 s, 2 min, 10 min, 30 min, 1 h, 3 h, 6 h, 12 h; 10 s timeout; `OAF-Signature: t=…,v1=…` HMAC-SHA256 over `"<t>.<raw body>"`, 300 s tolerance; rotation overlap 24 h | P5 Gaps 1 |
| MCP OAuth code | 60 s, single use; PKCE S256 required | P5-2c |
| GitHub App JWT | 10 min, back-dated 60 s; installation token ≤ 1 h | P6-1c |
| Runner certificate | 7 days, P-256 CSR only | P6-1m |

## 8. Decisions that bind this repository

ADRs ([index](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md#3-decision-index)):

- **0001** LLM provider layer: thin kernel interface and four adapters; the broker is the sole usage record.
- **0002** Extension package format: signed package, identity = content digest; install runs no package code.
- **0003** Expression language: CEL with `{{ … }}` holes (conditional on the phase 4 gate).
- **0005** Knowledge retrieval: small knowledge in the prompt; large knowledge chunked in Postgres, full-text plus pgvector.
- **0006** Object storage: one interface, local disk or S3-compatible; only M18 holds it; per-file keys; links only through M18.
- **0009** Sessions: opaque 15-minute bearer in memory, rotating refresh cookie read only by the auth endpoints; nine cookie-guarded endpoints; phase 1 cross-site gate.
- **0010** Database access and migrations: SQLAlchemy 2 Core over psycopg 3, Alembic, schema per module, one-shot migrate step, `oaf_maint` for backup and restore.
- **0011** Generated API client: one OpenAPI document generated from `oaf-api`; `oasdiff` gate failing closed (phase 1 gate on OpenAPI 3.1).
- **0012** First DigitalOcean install timing (spend is a deployment decision, still open).
- **0014** Tenant isolation: RLS on a derived tenant, definer-only minting, signature-pinned guard; phase 1 gate on the full amended set.
- **0015** Queue and event transport: outbox rows in the state transaction, coalesced `NOTIFY`, backstop poll.
- **0016** Vault scheme: envelope encryption, singleton `vault_state` lock, online resumable rotation, destroy gate.
- **0017** Remote-runner protocol (runner CA signing in M3, phase 6). **0018** Bundle manifest and signing (M14, phase 5). **0019** Credential broker (M3 serves its credential lookups). **0020** Internal service calls on `:9000` with per-service tokens and forwarded credential hash. **0021** Release manifest and cross-repo CI (kernel contract run, P1-35).

Rulings most often cited here: **R4** (sign-in and webhook secrets in M3), **R5** (installation audit
stream, audit source), **R6** (background work as jobs), **R9** (tenant-naming allowlist), **R10**
(per-module outboxes), **R11** (runs served by `oaf-orchestrator`), **R16** (deletion lifecycle,
publisher status by operator), **R18** (egress proxy for every tenant-supplied address), **R21**
(`oaf_tenancy` cross-tenant definers; measured PASS in P1-6), **R22** (brokered provider keys within the
run scope), **R23** (`oaf-auth` never holds the master key), **R24** (no definer reads another module's
tables), **R27** (file links), **R29** (secret hosts), **R34**, **R39** (buyer keys, buyer may undo its
publisher's deletion), **R38** (outbox reader roles), **T1**, **T9** (link redemption role), **T11–T15**
(sign-up key: single use, durable, own dequeue, minimal login), **L56** (consumer loops as service
identities), **L62** (contract checks in CI).

## 9. Open questions touching this repository

Open decisions ([decisions.md](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/overview/decisions.md)), open on 2026-10-31:

| Id | Question | Blocks here |
|---|---|---|
| D1 (glue#42) | Which login runs scheduled jobs: new `oaf_sweeper` (recommended) or `oaf_worker` | P1-39, the purge half of P1-19 |
| D2 (glue#44) | Read-only "last upgrade check" screen, or commands only | P2-9d |
| D3 (glue#45) | Platform OAuth app for connections: defer to hosted (recommended) or phase 5 | P3-2a scope (phase 3 answers `oauth_app.not_found` for `platform`) |
| D6 (glue#48) | M14 uses a connection secret outside a run (`use_secret` reasons `bundle_publish`, `git_export`, through `proxy_fetch`) or a system run in a box | P5-7b |
| D10 (glue#52) | Hosted master key without a KMS | the first hosted install (phase 6) |
| D14 (glue#55) | Who merges phase 1+ pull requests | the merge rule in issue footers |

Plan "Gaps and open questions" with the ruling each plan proceeds on (the plans have the cost if wrong):

- **P1 open questions 2–9** — ruled: phase 1 migrates only phase 1 definers and pins later ones absent; M10's single `egress.unreachable`; masking in `oaf_kernel.logmask`; vault P/R/G/TTL as above; TOTP ±1 and email case-folding; contract OQ defaults accepted; unauthenticated 60/min.
- **P2 G7** — guard landing rule by `PHASE_HEADS`, written once in P2-0i; no other repository edits `manifest.py`.
- **P2 G9** — M3 paths whose other half is M5 are tested through the kernel M05 fake in phase 2.
- **P2 G10** — audit from other processes over the internal listener after commit, idempotency key, 3 attempts; `oaf.audit.write_failed` and a health warning on failure.
- **P2 G13** — link-signing key is an installation secret `m18_link_signing_key` created by `oaf-admin first-boot`.
- **P2 G14, G15** — a pinned artifact of a deleted run is admin-only; artifacts of summary-only runs expire at run end and cannot be pinned.
- **P2 G27, G28** — M18 segment, cache and grace as above; bandwidth measured, no limit.
- **P3 1–5** — edit lock 120 s / 30 s; knowledge 8 / 4,000 and a tenant embedding default; tenant OAuth apps only (D3); root key and `sign` pulled into phase 3 (P3-2d).
- **P3 8, 12, 13, 14** — `ActionSpec` minimum roles; deleting a bound connection is allowed with a warning; imported MCP tools default `write_act`; the `vector` extension created by `first-boot` as superuser.
- **P3 15–16, 23–25, 28** — stopping agents with long-lived runs; API threads never shared across keys; test snapshots kept in phase 3; onboarding profile per (tenant, user); no removal of extension versions in phase 3; minted credentials built without a phase 3 user.
- **P4 G3, G5, G17, G18, G20–G23** — expression bounds and preview limits; 10 MB threshold in M9's run settings; workflow M1 actions; set/map node kinds; `pinned_child` run scope; agent-node `thread_key`; deadlines reject or fail only; `output.webhook` and `output.message` as tool-backed kinds before phase 5.
- **P4 G15** — chat bots: Mattermost per tenant, Telegram per installation (M13 OQ 8).
- **P5 1–10, 14–20** — webhook mechanics; MCP OAuth details; `createInstallDelegation` as allowlist entry 14; M14 out-of-run secret (D6); scope and limit fixed at creation; declarative bundle migrations only; Git export of settings and bindings; no certificate expiry; revocation limits on standalone installs; one transaction across M14, M6, M8; `OAF-Entry: mcp` honoured only with an `oaf-api` service token; no publisher access for non-parent installs; rollout tables; subscribable event set; shared `installation.` code area; app-runtime's filtered OpenAPI view.
- **P6 G3, G4, G10, G15, G19, G20** — App token exchange route kind `mint`; `MintScope(repository)`; hosted master key (D10); runner CA rotation is manual; `M03.runner_ca_certificate()`; Git export format from phase 5.

Each contract's own *Open questions* section names an owner and a phase; read it before starting a task
in that module.
<!-- {% endraw %} -->
