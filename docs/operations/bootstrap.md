# Bootstrap: first boot, and a first boot that failed half-way

`oaf-migrate bootstrap` creates the database roles, the database and one password file per service
login. It runs once, before the first `oaf-migrate upgrade`, with the Postgres administrator's URL
(the bundled superuser on compose, `doadmin` on a DigitalOcean managed database). The URL is read
from `OAF_BOOTSTRAP_ADMIN_URL`, used for that run only, and never stored.

```bash
OAF_BOOTSTRAP_ADMIN_URL=postgresql://<admin>:<password>@<host>:<port>/<admin database> \
  oaf-migrate bootstrap --secrets-dir /run/oaf/secrets [--database oaf]
```

It writes, in this order, so that a crash at any point can be finished later:

1. one password file per service login in `--secrets-dir` (mode `0400`, directory `0700`), each
   written whole or not at all;
2. the `oaf_maint` password, **printed once** and stored nowhere: keep it in your own secret store;
3. the roles, their memberships, the database (owned by `oaf_maint`), the database grants, and last
   the administrator's temporary memberships taken back.

| What the command says | Exit | Meaning |
|---|---|---|
| (the `oaf_maint` password, nothing else) | 0 | a first install that finished |
| `… is already bootstrapped and complete; nothing changed` | 0 | every role, grant and password file is in place |
| `partial install; finish it with oaf-migrate bootstrap --resume …` and a list | 1 | an earlier run stopped half-way, or the secrets directory is not the one the install was made with |
| `… resumed; the install is complete` | 0 | `--resume` finished a partial install |

Every run also compares the version of the `vector` extension the database records with the one the
database image carries, and runs `ALTER EXTENSION vector UPDATE` when the image's is newer. It prints
one line on stderr when it did, and when it could not. An image older than the recorded version is
such a line: pgvector has no downgrade, so the install starts and keeps the version it has. Run a
database image that carries that version or a later one.

"Already bootstrapped" is only printed after the install has been checked: every role's attributes
and memberships, the database owner and grants, no administrator still able to act as a roster role,
every password file present with the right mode, and every service logging in with its file.

## Bootstrap failed half-way

A first boot can stop part-way: the database connection drops, the disk fills, the container is
killed. The next plain run then refuses and lists what is missing, for example:

```text
$ oaf-migrate bootstrap --secrets-dir /run/oaf/secrets
oaf-migrate bootstrap: partial install; finish it with `oaf-migrate bootstrap --resume` (it creates only what is missing and drops nothing). Missing or wrong:
  database oaf: PUBLIC holds CONNECT
  database oaf: PUBLIC holds TEMP
  database oaf: oaf_owner lacks CONNECT
  …
$ echo $?
1
```

**Do not delete anything.** Run the same command again with `--resume`, with the **same**
`--secrets-dir` and the same administrator:

```bash
OAF_BOOTSTRAP_ADMIN_URL=… oaf-migrate bootstrap --secrets-dir /run/oaf/secrets --resume
```

`--resume`:

- keeps every password file already written and sets that role's password to match it, so services
  log in with the files they have;
- writes the files that are missing, for roles created or not;
- creates the roles, memberships, database and grants that are missing, and takes back the
  administrator's temporary memberships;
- **prints a new `oaf_maint` password only if the `oaf_maint` role did not exist yet**; that one
  replaces any `oaf_maint` password the failed run printed. If `oaf_maint` already existed, its
  password is the one the failed run printed;
- **never drops a role or a database**, and refuses a database of the same name that `oaf_maint`
  does not own (one bootstrap did not create);
- checks the result the same way a plain run does, and exits 1 with the list if anything is still
  wrong.

On an install that is already complete, `--resume` changes nothing and says so.

If the password files themselves are lost (the secrets volume was replaced), point `--resume` at an
empty directory: it writes new files and resets those roles' passwords. Every process that logs in
with one of those files must then be restarted.

Transcript of the command run from a half-finished state (a first boot stopped right after
`CREATE DATABASE`, under a managed-database administrator), against Postgres 16:

```text
$ oaf-migrate bootstrap --secrets-dir /run/oaf/secrets
oaf-migrate bootstrap: partial install; finish it with `oaf-migrate bootstrap --resume` (it creates only what is missing and drops nothing). Missing or wrong:
  role m01_identity_event_jobs: unexpected administrator doadmin (can use the role)
  … (one such line for each of the 30 roles: the administrator still holds its temporary memberships)
  database oaf: PUBLIC holds CONNECT
  database oaf: PUBLIC holds TEMP
  database oaf: oaf_owner lacks CONNECT
  … (one "lacks CONNECT" line for each of the 8 logins)
  database oaf: oaf_owner lacks CREATE
$ echo $?
1
$ oaf-migrate bootstrap --secrets-dir /run/oaf/secrets --resume
oaf-migrate bootstrap: oaf resumed; the install is complete
$ echo $?
0
$ oaf-migrate bootstrap --secrets-dir /run/oaf/secrets
oaf-migrate bootstrap: oaf is already bootstrapped and complete; nothing changed
$ echo $?
0
```

(The administrator's name is shortened to `doadmin`; the run used a role with `doadmin`'s attributes.
No `oaf_maint` password was printed by `--resume`: the role existed, so the password the failed
run printed stays valid.)
