# Backup and restore

`oaf-admin backup` and `oaf-admin restore` run **on the host, as the operator** (ADR 0010 point 7a,
ruled on oaf-api#134). They take the `oaf_maint` credential, which bootstrap printed once and which
no service can reach: give it as `OAF_MAINT_URL` for that one command, or type it at the prompt.
`restore` also takes the passphrase the master-key backup was sealed with (`OAF_BACKUP_PASSPHRASE`,
or the prompt). Neither ever goes on the secrets volume.

`restore` also needs `psql` (from the same client package as `pg_dump` and `pg_restore`). Both read the master-key directory (`OAF_MASTER_KEY_DIR`) and M3's own service login
(`OAF_VAULT_SERVICE_PASSWORD_FILE`): `oaf_maint` cannot read key states, by design. On a Compose
install the database is on an internal network and the master keys are in a named volume, so the
route is: reach Postgres from the host while you work, and read or write the master-key volume
through a one-shot helper container that mounts it (read-only for `backup`), into a private `0700`
directory on the host. `tests/commands/conftest.py` (`Install.pull_volume`, `Install.push_volume`)
is that route as the install tests drive it.

## Backup

```bash
oaf-admin backup --out <a directory that does not exist yet>
```

Postgres first, then the sealed backup of every master key still within retention. The directory
holds `manifest.json`, `postgres.dump` and `master-keys/NNN.sealed`.

## Restore: onto a database-only install

A restore goes onto an install whose database exists and holds **nothing but what bootstrap
made**. It refuses a database that already has module schemas, before writing anything.

1. **Bring up the database only**: the secrets step, Postgres and bootstrap, and **no migrate
   step**. On Compose, `docker compose create` (so every volume exists, the master-key volume
   included), then `docker compose up -d bootstrap`, which starts exactly those three: bootstrap
   depends on the other two, and nothing it depends on migrates. A new bootstrap prints a new
   `oaf_maint` password; use that one.
2. **Restore**, with an empty master-key directory for the new install:

   ```bash
   OAF_MASTER_KEY_DIR=<empty, 0700> oaf-admin restore --from <the backup directory> \
     --project <the compose project> --compose <compose file> [--compose <another> ...]
   ```

   It first opens every sealed backup with the passphrase, in memory: a wrong passphrase is refused
   there, before Postgres is touched. Then, holding a lock that a second restore or a migrate step
   would also need, it restores Postgres, reapplies the database-level grants a dump does not
   carry, writes each master key back (each checked against the restored database first), and runs
   the guard. Any guard finding fails the restore. Last it registers **this** install's service
   tokens (oaf-api#593): the restored identities belong to token files on the old host, so right
   after the dump the restore deletes them; it then runs the install's first-boot service once
   through `--project`/`--compose` (it writes the new tokens and, setup being finished, registers
   none) and registers each with `oaf_maint`, the step `oaf-admin upgrade` uses. It never replaces
   an identity a service holds; a token that was not written, or one that is held, fails and undoes
   the restore.
3. **Put the restored keys on the install's master-key volume**, then **start the install as
   usual** (`docker compose up -d`). The migrate steps find every module at its head and the guard
   runs again; the api opens the vault with the restored key.

The database part is one transaction: a restore that is interrupted, or killed, commits nothing. A restore that fails after that (a key, or the guard) undoes itself: it drops every schema it created
and removes every key file it wrote, so the install is database-only again and the command can
simply be run once more. `restore` never merges into an existing database.

### Why `oaf_maint` is a member of every owner role

A dump recreates each object and then hands it to its owner, so the role running `pg_restore` has
to be able to act as every role that owns something (ADR 0010 point 7a). Bootstrap makes
`oaf_maint` a member of all of them (the migrate login and every owner role of the roster), with
`INHERIT` as well as `SET`: without `INHERIT`, Postgres silently skips the restored grants on every
definer and leaves them executable by everyone. An install bootstrapped before this was added gets
the memberships from the plain `oaf-migrate bootstrap` its next start runs. The guard refuses any
object whose owner `oaf_maint` cannot act as.
