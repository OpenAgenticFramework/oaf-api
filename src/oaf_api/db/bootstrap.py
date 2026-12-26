# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-migrate bootstrap``: create the roster of roles and the database, once, on first boot.

ADR 0010 points 7 and 7a; architecture section 2. Run with the Postgres administrator's URL: the
bundled superuser on compose, or a managed provider's admin (on DigitalOcean ``doadmin``, which is
``NOSUPERUSER CREATEROLE CREATEDB REPLICATION BYPASSRLS``). That URL is used for this run only and
never stored.

* Every role of the manifest's roster up to the current phase, with its pinned attributes and
  memberships. Passwords are generated here and sent to the server already hashed (a SCRAM-SHA-256
  verifier), so no plaintext password reaches the server or its statement log.
* One password file per login on the secrets volume, mode ``0400`` in a ``0700`` directory, except
  **``oaf_maint``**, whose password is printed once for the operator and never written anywhere.
* The database, owned by ``oaf_maint``; ``CONNECT`` for each login; ``CREATE`` on the database for
  ``oaf_owner`` (the migrate step creates the module schemas); every database privilege and
  ``TEMP`` taken from ``PUBLIC``, and ``PUBLIC``'s rights on schema ``public``.
* The ``vector`` extension (pgvector, for M6's knowledge chunks; phase 3 plan Gaps 14), created in
  schema ``public`` as the administrator, because the migrate login may not create an extension;
  and ``USAGE`` on that schema for the migrate login and the API login, which declare and use its
  types. An install from before it gets both from a plain run (``_extensions_upgrade``). The
  extension is put in ``template1`` as well where the administrator may, for the maintenance
  login's scratch databases (``ensure_template_extension``). ``CREATE EXTENSION`` records the
  version the database image carries that day, so every run also brings the recorded version up to
  the image's (``reconcile_vector_version``).

A managed admin is not a superuser, so the session sets ``createrole_self_grant = 'set,
inherit'``: Postgres 16 then lets it act as each role it creates, which ``CREATE DATABASE ...
OWNER`` and the database grants need. When provisioning is done those self-granted memberships
are revoked (``revoke_admin_self_grants``). What the admin keeps is the ``ADMIN OPTION`` grant
Postgres 16 gives the creator of a role (granted by the bootstrap superuser, so the admin cannot
drop it itself): it can still grant, alter or drop the roster's roles, but can neither ``SET
ROLE`` to them nor use their privileges. A superuser admin holds no membership at all.

**A first boot that fails half-way** (oaf-api#101). Every statement runs in autocommit, so a
failure leaves the steps before it in place. The order makes that recoverable: the password files
are written (each whole or absent: temporary file, ``fsync``, link into place) and the
``oaf_maint`` password is shown **before any role exists**, so no role ever has a password nobody
holds. Then roles, memberships, the database, its grants, and last the revocation of the admin's
self-grants. A plain run reports success only when ``verify`` finds the install complete;
otherwise it exits non-zero, names each missing piece and points at ``--resume``, which finishes
whatever is missing (re-using the password files present, writing the absent ones and setting
those roles' passwords to match) and never drops anything.
"""

import argparse
import base64
import hashlib
import hmac
import os
import re
import secrets
import stat
import sys
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

import psycopg
import sqlalchemy as sa
from psycopg import sql
from sqlalchemy.pool import NullPool

from oaf_api.db.guard.check import check_database, check_roles
from oaf_api.db.guard.manifest import (
    ADDED_LOGINS,
    APP,
    CURRENT_PHASE,
    MAINT,
    MANIFEST,
    OWNER,
    OWNER_ADMIN_ADDED_AT_PHASE_2,
    PHASE_1_ROLES_ADDED_AT_PHASE_2,
    ROLES,
    SWEEPER,
    RolePin,
)

ADMIN_URL_ENV = "OAF_BOOTSTRAP_ADMIN_URL"
_DATABASE_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_SCRAM_ITERATIONS = 4096
_LOCK_KEY = 0x6F61662D626F6F74  # "oaf-boot"


class BootstrapError(Exception):
    """Bootstrap refused or failed; the message is for the operator and holds no secret."""


@dataclass(frozen=True)
class BootstrapResult:
    database: str
    created: bool
    roles: tuple[str, ...] = ()
    password_files: dict[str, Path] = field(default_factory=dict)
    resumed: bool = False
    #: What this run did, or could not do, to the ``vector`` extension's version; None when the
    #: install and the database image already agree.
    vector_note: str | None = None


def roster(phase: int = CURRENT_PHASE) -> tuple[RolePin, ...]:
    """The roles bootstrap creates: every role of the manifest up to ``phase``."""
    return tuple(r for r in ROLES if r.phase <= phase)


def scram_verifier(password: str, *, salt: bytes | None = None) -> str:
    """The SCRAM-SHA-256 verifier Postgres stores for ``password`` (RFC 5802, RFC 7677)."""
    salt = os.urandom(16) if salt is None else salt
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _SCRAM_ITERATIONS)
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", "sha256").digest()

    def b64(raw: bytes) -> str:
        return base64.b64encode(raw).decode()

    return f"SCRAM-SHA-256${_SCRAM_ITERATIONS}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


_FLAGS = ("login", "superuser", "createdb", "createrole", "bypassrls", "replication")


def _flags(pin: RolePin) -> dict[str, bool]:
    return {name: bool(getattr(pin, name)) for name in _FLAGS}


def _attributes(pin: RolePin) -> str:
    return (
        " ".join(n.upper() if on else f"NO{n.upper()}" for n, on in _flags(pin).items())
        + " INHERIT"
    )


#: Who uses pgvector's types and operators in schema ``public``: the migrate login declares a
#: ``halfvec`` column, the API login reads, writes and searches it (oaf-api#45).
EXTENSION_USERS = (OWNER, APP)


def apply_database_grants(
    conn: psycopg.Connection, database: str, roles: Sequence[RolePin]
) -> None:
    """The database-level state a dump does not carry (ADR 0010 point 7a), for ``database``.

    ``conn`` is attached to ``database`` as the administrator. A restore or a dry run applies the
    same state to its copy, so the guard sees what production would.
    """
    db = sql.Identifier(database)
    logins = [sql.Identifier(r.name) for r in roles if r.login]
    # Grants first: a run that stops after the revoke still leaves every login able to connect.
    conn.execute(
        sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(db, sql.SQL(", ").join(logins))
    )
    conn.execute(sql.SQL("GRANT CREATE ON DATABASE {} TO {}").format(db, sql.Identifier(OWNER)))
    conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(db))
    _checkpoint("public revoked")
    conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
    # pgvector's types live in ``public`` (``ensure_extensions``): the two logins that use them
    # enter it, so a restore or a dry run's scratch copy has the grant whatever the dump carried.
    conn.execute(
        sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(
            sql.SQL(", ").join(sql.Identifier(r) for r in EXTENSION_USERS)
        )
    )


def ensure_extensions(conn: psycopg.Connection) -> None:
    """Create ``vector`` in schema ``public`` and let ``EXTENSION_USERS`` use it, idempotently.

    ``conn`` is attached to the install's database as the administrator, the only role that may
    create an extension here (pgvector is not a trusted extension).
    """
    conn.execute("CREATE EXTENSION IF NOT EXISTS vector SCHEMA public")
    conn.execute(
        sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(
            sql.SQL(", ").join(sql.Identifier(r) for r in EXTENSION_USERS)
        )
    )  # also in ``apply_database_grants``; here too for an install upgraded in place


def ensure_template_extension(superuser_url: str) -> bool:
    """``vector`` in ``template1`` too, so a database the maintenance login creates has it.

    ``oaf-admin upgrade-check`` restores the install into a scratch database ``oaf_maint`` creates,
    and ``oaf_maint`` may not create the extension, so without this the dry run's guard reports it
    missing on every install. Best effort: a managed administrator that may not change
    ``template1`` leaves it to the operator, and the dry run says so. True when it is there.
    """
    template = psycopg.conninfo.make_conninfo(superuser_url, dbname="template1")
    try:
        with psycopg.connect(template, autocommit=True) as conn:
            conn.execute("CREATE EXTENSION IF NOT EXISTS vector SCHEMA public")
    except psycopg.Error:
        return False
    return True


def reconcile_vector_version(superuser_url: str, secrets_dir: Path, database: str) -> str | None:
    """Bring the installed ``vector`` extension to the version the database image carries.

    A newer image replaces the shared library and ships the upgrade scripts, and the catalogue
    keeps the old version's definitions until somebody asks (oaf-api#163). Every start asks here.
    ``ALTER EXTENSION`` needs the extension's owner or a superuser, so it runs as the
    administrator. The versions are read as ``oaf_owner``, as ``_verify`` reads the rest: a managed
    administrator may not connect to this database, and it is only needed when they differ.

    Returns None when they agree, and otherwise one line for the operator. A failure is a line
    too, not an error: an install whose extension is behind its image worked before this ran and
    works after it failed, so it is not a reason to refuse a start. The same holds for an image
    *older* than the recorded version. pgvector ships no downgrade, so the install keeps the
    version it has, and the line says which image it needs.
    """
    owner = psycopg.conninfo.make_conninfo(
        superuser_url,
        dbname=database,
        user=OWNER,
        password=(secrets_dir / f"{OWNER}.password").read_text(),
    )
    with psycopg.connect(owner, autocommit=True) as conn:
        row = conn.execute(
            "SELECT e.extversion, a.default_version, EXISTS ("
            "SELECT 1 FROM pg_extension_update_paths('vector') p "
            "WHERE p.source = e.extversion AND p.target = a.default_version "
            "AND p.path IS NOT NULL) "
            "FROM pg_extension e LEFT JOIN pg_available_extensions a ON a.name = e.extname "
            "WHERE e.extname = 'vector'"
        ).fetchone()
    if row is None or row[0] == row[1]:
        return None
    installed, carried, reachable = row
    if not reachable:
        return (
            f"{database} uses pgvector {installed} and the database image carries "
            f"{carried or 'none'}, with no upgrade from one to the other; the image is probably "
            f"older than the data. {installed} is kept. Run a database image that carries "
            f"pgvector {installed} or later"
        )
    target = psycopg.conninfo.make_conninfo(superuser_url, dbname=database)
    try:
        with psycopg.connect(target, autocommit=True) as conn:
            # Bounded: a session holding one of the extension's objects delays a start by this
            # much and no more, and the next start tries again.
            conn.execute("SET lock_timeout = '30s'")
            conn.execute("ALTER EXTENSION vector UPDATE")
    except psycopg.Error as failed:
        return (
            f"could not update pgvector in {database} from {installed} to {carried} "
            f"({type(failed).__name__}); {installed} is kept. Run `ALTER EXTENSION vector UPDATE` "
            f"in {database} as the extension's owner or a superuser"
        )
    return f"pgvector in {database} updated from {installed} to {carried}"


def revoke_admin_self_grants(conn: psycopg.Connection, names: Sequence[str]) -> list[str]:
    """Revoke the memberships the connected admin granted itself in the roster's roles.

    These are the ``createrole_self_grant`` grants (SET, INHERIT; grantor the admin). The creator's
    ``ADMIN OPTION`` grant, made by the bootstrap superuser, stays. Returns the roles revoked.
    """
    rows = conn.execute(
        "SELECT g.rolname FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid "
        "WHERE a.member = (SELECT oid FROM pg_roles WHERE rolname = current_user) "
        "AND a.grantor = a.member AND g.rolname = ANY(%s) ORDER BY 1",
        (list(names),),
    ).fetchall()
    for (role,) in rows:
        conn.execute(sql.SQL("REVOKE {} FROM CURRENT_USER").format(sql.Identifier(role)))
    return [r[0] for r in rows]


def _checkpoint(step: str) -> None:
    """A named point between two steps of a first boot; tests plant a fault here."""


# ------------------------------------------------------------------------------- password files


def _write_secret(path: Path, value: str) -> None:
    """Write ``value`` to ``path`` (mode ``0400``) whole or not at all; never replace a file."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    try:
        os.fchmod(fd, 0o400)  # whatever the umask
        data = value.encode()
        while data:
            data = data[os.write(fd, data) :]
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.link(tmp, path)  # fails if the file appeared meanwhile: nothing is replaced
    finally:
        os.unlink(tmp)
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _file_findings(secrets_dir: Path, names: Sequence[str]) -> list[str]:
    if secrets_dir.is_symlink() or (secrets_dir.exists() and not secrets_dir.is_dir()):
        return [f"{secrets_dir}: not a directory"]
    if not secrets_dir.exists():
        return [f"{secrets_dir}: missing"]
    out: list[str] = []
    mode = stat.S_IMODE(secrets_dir.stat().st_mode)
    if mode != 0o700:
        out.append(f"{secrets_dir}: mode {mode:04o} (want 0700)")
    for name in names:
        path = secrets_dir / f"{name}.password"
        if not path.exists() and not path.is_symlink():
            out.append(f"{path}: missing")
            continue
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            out.append(f"{path}: not a regular file")
        elif stat.S_IMODE(st.st_mode) != 0o400:
            out.append(f"{path}: mode {stat.S_IMODE(st.st_mode):04o} (want 0400)")
        elif st.st_size == 0:
            out.append(f"{path}: empty")
    return out


def _prepare_secrets_dir(secrets_dir: Path) -> None:
    secrets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if secrets_dir.is_symlink() or not secrets_dir.is_dir():
        raise BootstrapError(f"{secrets_dir} is not a directory")
    os.chmod(secrets_dir, 0o700)


def _read_secret(path: Path) -> str:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise BootstrapError(f"{path} is not a regular file")
    if stat.S_IMODE(st.st_mode) != 0o400:
        os.chmod(path, 0o400)
    value = path.read_text()
    if not value:
        raise BootstrapError(f"{path} is empty; remove it and run --resume again")
    return value


# --------------------------------------------------------------------------------------- verify


def _sa_engine(conninfo: str) -> sa.Engine:
    return sa.create_engine(
        "postgresql+psycopg://", creator=lambda: psycopg.connect(conninfo), poolclass=NullPool
    )


def _verify(admin_conninfo: str, secrets_dir: Path, database: str, phase: int) -> list[str]:
    pins = roster(phase)
    out = _file_findings(secrets_dir, [p.name for p in pins if p.password_file])
    # From the admin's own database: a managed admin cannot connect to the install's database
    # once bootstrap has taken CONNECT from PUBLIC and its self-grants back. pg_roles,
    # pg_auth_members and pg_database are cluster-wide, so nothing here needs it.
    engine = _sa_engine(admin_conninfo)
    try:
        with engine.connect() as conn:
            out += check_roles(conn, MANIFEST, phase=phase)
            owner = conn.execute(
                sa.text("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = :d"),
                {"d": database},
            ).scalar_one_or_none()
            if owner is None:
                return [*out, f"database {database}: missing"]
            if owner != MAINT:
                out.append(f"database {database}: owned by {owner} (want {MAINT})")
            for priv in ("CONNECT", "TEMP", "CREATE"):
                if _db_privilege(conn, database, "public", priv):
                    out.append(f"database {database}: PUBLIC holds {priv}")
            for pin in pins:
                if pin.login and not _granted_on_db(conn, database, pin.name, "CONNECT"):
                    out.append(f"database {database}: {pin.name} lacks CONNECT")
            if not _granted_on_db(conn, database, OWNER, "CREATE"):
                out.append(f"database {database}: {OWNER} lacks CREATE")
            conn.rollback()
    finally:
        engine.dispose()
    if out:
        return out
    # Everything above holds: each service must now log in with its own file, and the rest is
    # checked from inside the database as oaf_owner (the identity the migrate step's guard has).
    for pin in pins:
        if not pin.password_file:
            continue
        password = (secrets_dir / f"{pin.name}.password").read_text()
        conninfo = psycopg.conninfo.make_conninfo(
            admin_conninfo, dbname=database, user=pin.name, password=password
        )
        try:
            with psycopg.connect(conninfo) as login:
                login.execute("SELECT 1")
        except psycopg.Error:
            out.append(f"role {pin.name}: cannot log in to {database} with its password file")
            continue
        if pin.name != OWNER:
            continue
        engine = _sa_engine(conninfo)
        try:
            with engine.connect() as conn:
                out += [
                    f.replace("database:", f"database {database}:", 1)
                    for f in check_database(conn, MANIFEST)
                    if not f.startswith("database: PUBLIC holds")  # checked above
                ]
                for priv in ("USAGE", "CREATE"):
                    if conn.execute(
                        sa.text("SELECT has_schema_privilege('public', 'public', :p)"),
                        {"p": priv},
                    ).scalar_one():
                        out.append(f"database {database}: PUBLIC holds {priv} on schema public")
                for role in EXTENSION_USERS:
                    if not conn.execute(
                        sa.text("SELECT has_schema_privilege(:r, 'public', 'USAGE')"),
                        {"r": role},
                    ).scalar_one():
                        out.append(f"database {database}: {role} lacks USAGE on schema public")
                conn.rollback()
        finally:
            engine.dispose()
    return out


def _db_privilege(conn: sa.Connection, database: str, role: str, priv: str) -> bool:
    return bool(
        conn.execute(
            sa.text("SELECT has_database_privilege(:r, :d, :p)"),
            {"r": role, "d": database, "p": priv},
        ).scalar_one()
    )


def _granted_on_db(conn: sa.Connection, database: str, role: str, priv: str) -> bool:
    """Whether the database's ACL grants ``priv`` to ``role`` itself (not through PUBLIC)."""
    return bool(
        conn.execute(
            sa.text(
                "SELECT EXISTS (SELECT 1 FROM pg_database d, aclexplode(d.datacl) x "
                "JOIN pg_roles r ON r.oid = x.grantee WHERE d.datname = :d "
                "AND r.rolname = :r AND x.privilege_type = :p)"
            ),
            {"d": database, "r": role, "p": priv},
        ).scalar_one()
    )


def verify(
    superuser_url: str, secrets_dir: Path, *, database: str = "oaf", phase: int = CURRENT_PHASE
) -> list[str]:
    """Every way the install differs from a complete bootstrap; empty when it is complete.

    Checks the password files (present, regular, ``0400`` in a ``0700`` directory), every role's
    attributes and memberships against its pin (the guard's role check, which also reports an
    administrator still able to use a roster role), the database and its owner, and the grants of
    ``apply_database_grants``. Changes nothing, creates nothing; names no secret.
    """
    if not _DATABASE_NAME.fullmatch(database):
        raise BootstrapError(f"{database!r} is not an acceptable database name")
    return _verify(superuser_url, secrets_dir, database, phase)


# ------------------------------------------------------------------------------------ bootstrap


def _role_state(admin: psycopg.Connection, names: Sequence[str]) -> dict[str, dict[str, bool]]:
    rows = admin.execute(
        "SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, "
        "rolreplication, rolinherit FROM pg_roles WHERE rolname = ANY(%s)",
        (list(names),),
    ).fetchall()
    return {r[0]: {**dict(zip(_FLAGS, r[1:7], strict=True)), "inherit": r[7]} for r in rows}


def _database_owner(admin: psycopg.Connection, database: str) -> str | None:
    row = admin.execute(
        "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = %s", (database,)
    ).fetchone()
    return None if row is None else str(row[0])


def _ensure_self_grants(admin: psycopg.Connection, names: Sequence[str]) -> None:
    """Give a non-superuser admin SET and INHERIT on roles it created in an earlier run.

    ``createrole_self_grant`` does this for roles created now; the earlier run's grants may be
    gone. Each is granted by the admin to itself, so ``revoke_admin_self_grants`` takes it back.
    """
    row = admin.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()
    if row is not None and row[0]:
        return
    for name in names:
        held = admin.execute(
            "SELECT pg_has_role(current_user, %s, 'USAGE') AND pg_has_role(current_user, %s, "
            "'SET')",
            (name, name),
        ).fetchone()
        if not (held and held[0]):
            admin.execute(
                sql.SQL("GRANT {} TO CURRENT_USER WITH INHERIT TRUE, SET TRUE").format(
                    sql.Identifier(name)
                )
            )


def _converge(
    admin: psycopg.Connection,
    superuser_url: str,
    secrets_dir: Path,
    database: str,
    pins: Sequence[RolePin],
    out: TextIO,
    *,
    resuming: bool,
) -> dict[str, Path]:
    """Create whatever of the install is missing, in an order a crash cannot make unrecoverable."""
    names = [p.name for p in pins]
    existing = _role_state(admin, names)
    owner = _database_owner(admin, database)
    if owner is not None and owner != MAINT:
        raise BootstrapError(
            f"database {database} exists, owned by {owner} rather than {MAINT}: it was not "
            "created by bootstrap; nothing was changed"
        )

    # 1. Password files, before any role: a role never has a password nobody holds.
    _prepare_secrets_dir(secrets_dir)
    files: dict[str, Path] = {}
    passwords: dict[str, str] = {}
    for pin in pins:
        if not pin.password_file:
            continue
        path = files[pin.name] = secrets_dir / f"{pin.name}.password"
        if path.exists() or path.is_symlink():
            passwords[pin.name] = _read_secret(path)
        else:
            passwords[pin.name] = secrets.token_urlsafe(32)
            _write_secret(path, passwords[pin.name])
        _checkpoint(f"file:{pin.name}")
    # The oaf_maint password, shown once, also before its role exists. A role that already
    # exists keeps the password shown when it was created.
    if MAINT not in existing:
        passwords[MAINT] = secrets.token_urlsafe(32)
        replaces = f"; it replaces any {MAINT} password an earlier run showed" if resuming else ""
        out.write(
            f"\n{MAINT} password (shown once, stored nowhere; keep it in the operator's own "
            f"secret store{replaces}):\n{passwords[MAINT]}\n\n"
        )
        out.flush()
    _checkpoint("files")

    # 2. Roles: the maintenance role first, so the password just shown is in use at once.
    for pin in sorted(pins, key=lambda p: p.name != MAINT):
        role = sql.Identifier(pin.name)
        have = existing.get(pin.name)
        if have is None:
            statement = sql.SQL("CREATE ROLE {} " + _attributes(pin)).format(role)
            if pin.login:
                statement = sql.SQL("{} PASSWORD {}").format(
                    statement, sql.Literal(scram_verifier(passwords[pin.name]))
                )
            admin.execute(statement)
        else:
            wrong = [
                n.upper() if on else f"NO{n.upper()}"
                for n, on in _flags(pin).items()
                if have[n] != on
            ] + ([] if have["inherit"] else ["INHERIT"])
            if wrong:
                admin.execute(sql.SQL("ALTER ROLE {} " + " ".join(wrong)).format(role))
            if pin.password_file:
                # The file is what the service logs in with; make the role agree with it.
                admin.execute(
                    sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                        role, sql.Literal(scram_verifier(passwords[pin.name]))
                    )
                )
        _checkpoint(f"role:{pin.name}")
    _checkpoint("roles")
    _ensure_self_grants(admin, names)

    # 3. Memberships (granting again with the same options changes nothing). Only to roles of
    #    this roster: ``oaf_maint`` is pinned a member of every owner role, later phases' included.
    for pin in pins:
        for granted in sorted(pin.member_of & set(names)):
            admin.execute(
                sql.SQL("GRANT {} TO {} WITH INHERIT {}, SET TRUE").format(
                    sql.Identifier(granted),
                    sql.Identifier(pin.name),
                    sql.SQL("TRUE" if pin.inherit else "FALSE"),
                )
            )
        for granted in sorted(pin.admin_of & set(names)):
            admin.execute(
                sql.SQL("GRANT {} TO {} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE").format(
                    sql.Identifier(granted), sql.Identifier(pin.name)
                )
            )
    _checkpoint("memberships")

    # 4. The database, 5. its grants, 6. last, the admin's self-grants taken back.
    if owner is None:
        admin.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(database), sql.Identifier(MAINT)
            )
        )
    _checkpoint("database")
    target = psycopg.conninfo.make_conninfo(superuser_url, dbname=database)
    with psycopg.connect(target, autocommit=True) as conn:
        apply_database_grants(conn, database, pins)
        ensure_extensions(conn)
        _checkpoint("grants")
        revoke_admin_self_grants(conn, names)
    ensure_template_extension(superuser_url)
    return files


def _extension_findings(database: str) -> frozenset[str]:
    """What ``verify`` says of an install whose bootstrap predates ``ensure_extensions``."""
    return frozenset(
        {
            f"database {database}: extension vector missing (bootstrap creates it as the "
            "administrator; the migrate login cannot)",
            *(
                f"database {database}: {role} lacks USAGE on schema public"
                for role in EXTENSION_USERS
            ),
        }
    )


def _extensions_upgrade(findings: Sequence[str], database: str) -> tuple[list[str], bool]:
    """``findings`` less those ``ensure_extensions`` resolves, and whether there were any.

    An install bootstrapped before oaf-api#45 lacks the ``vector`` extension and the ``USAGE`` on
    schema ``public`` that goes with it, and nothing else of it is wrong for that reason. The plain
    run every start makes adds them; it never drops anything.
    """
    known = _extension_findings(database)
    rest = [f for f in findings if f not in known]
    return rest, len(rest) != len(findings)


def _upgrade_extensions(superuser_url: str, database: str, *, needed: bool) -> None:
    """``ensure_extensions`` on an existing install, as the administrator.

    Run on every upgrade, since ``verify`` stops before the database-level checks while a role is
    still missing. A managed administrator that cannot reach the database once bootstrap took its
    self-grants back is reported only when the extension was seen to be missing; otherwise the
    final ``verify`` says what is left. On such a host the operator runs the two statements of
    ``ensure_extensions`` once by hand (phase 3 plan Gaps 14).
    """
    target = psycopg.conninfo.make_conninfo(superuser_url, dbname=database)
    try:
        with psycopg.connect(target, autocommit=True) as conn:
            ensure_extensions(conn)
    except psycopg.Error as failed:
        if needed:
            raise BootstrapError(
                f"could not create the vector extension in {database} as the administrator "
                f"({type(failed).__name__}): run `CREATE EXTENSION IF NOT EXISTS vector SCHEMA "
                f"public` and `GRANT USAGE ON SCHEMA public TO {', '.join(EXTENSION_USERS)}` "
                f"in {database} as a role that may, then start again"
            ) from None


def _sweeper_login_upgrade(findings: Sequence[str], secrets_dir: Path, database: str) -> bool:
    """Whether ``findings`` are exactly the install oaf-api#24 upgrades, before its first step or
    after it.

    Before oaf-api#24, ``oaf_sweeper`` was ``NOLOGIN`` with no password file and no ``CONNECT``.
    Every start runs a plain ``oaf-migrate bootstrap``, so an upgrade meets that state on its first
    boot; it is a known prior state, not damage, and a plain run finishes it the way ``--resume``
    would (write the file, make the role a login with that password, grant ``CONNECT``). The upgrade
    writes the file first, so the same state with the file present is accepted too. Nothing else is:
    not one of those findings alone (a revoked ``CONNECT`` on a login, or a login turned off, is
    drift for an operator to look at), not a sweeper that logs in while its file is missing (nobody
    holds that password), and not either state with anything else wrong. :func:`_upgrade_sweeper`
    makes the role a login and grants ``CONNECT`` in one transaction, so no upgrade stops in
    between: a sweeper missing only ``CONNECT`` is always drift.
    """
    nologin = f"role {SWEEPER}: login=False (pinned True)"
    no_connect = f"database {database}: {SWEEPER} lacks CONNECT"
    before = {f"{secrets_dir / f'{SWEEPER}.password'}: missing", nologin, no_connect}
    file_written = {nologin, no_connect}
    return set(findings) in (before, file_written)


def _maint_membership_upgrade(
    admin: psycopg.Connection, findings: Sequence[str], pins: Sequence[RolePin]
) -> tuple[list[str], list[str]]:
    """Recognise an install bootstrapped before ``oaf_maint`` became a member of every owner role.

    Returns the findings that remain once that state is accounted for, and the roles ``oaf_maint``
    must be granted. Before oaf-api#134, ``oaf_maint`` was a member of ``oaf_owner``,
    ``oaf_fleet`` and ``oaf_minting`` alone (ADR 0010 point 7a's original list), so every existing
    install meets the wider pin with exactly one finding: its membership set is short. That is a
    known prior state, not damage, and a plain run finishes it the way the sweeper upgrade above
    is finished. Nothing else is: a membership ``oaf_maint`` holds that is **not** pinned, a pinned
    one held with the wrong inherit option, or a role that does not exist yet all leave the finding
    in place, and the run refuses as before.
    """
    want = {g for p in pins if p.name == MAINT for g in p.member_of} & {p.name for p in pins}
    rows = admin.execute(
        "SELECT g.rolname, bool_or(a.inherit_option) FROM pg_auth_members a "
        "JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid "
        "WHERE m.rolname = %s AND (a.set_option OR a.inherit_option) GROUP BY 1",
        (MAINT,),
    ).fetchall()
    have = {str(name): bool(inherit) for name, inherit in rows}
    missing = want - set(have)
    existing = {
        str(r[0])
        for r in admin.execute(
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (sorted(missing),)
        ).fetchall()
    }
    if not missing or set(have) - want or not all(have.values()) or existing != missing:
        return list(findings), []
    # The finding `check_roles` writes for exactly this state, and only that one, is taken away.
    short = f"role {MAINT}: member of {sorted(have)} (pinned {sorted(want)})"
    if short not in findings:
        return list(findings), []
    return [f for f in findings if f != short], sorted(missing)


def _phase_advance_upgrade(
    admin: psycopg.Connection,
    findings: Sequence[str],
    pins: Sequence[RolePin],
    *,
    handled: Collection[str] = (),
) -> tuple[list[str], list[str], list[str]]:
    """Recognise an install bootstrapped at an earlier phase than this release's (oaf-api#25).

    Every start runs a plain ``oaf-migrate bootstrap``, so the first start of a release that
    raised ``CURRENT_PHASE`` meets an install whose roster stops at the previous phase. That is a
    known prior state, not damage, and it has exactly three marks, each of them **short** and none
    of them **wrong**:

    * ``role X: missing`` for roles of the roster that do not exist, every one ``NOLOGIN`` and
      either of a phase after 1 or one of ``PHASE_1_ROLES_ADDED_AT_PHASE_2`` -- roles pinned at
      phase 1 that the phase 1 release never created, so an install from v0.7.3 lacks them (a
      missing login would need a password file nobody has; any other missing phase 1 role is
      damage);
    * ``oaf_maint``'s membership set short by exactly those roles;
    * ``oaf_owner``'s ADMIN OPTION set short of its pin **only** by grants this release adds
      (``OWNER_ADMIN_ADDED_AT_PHASE_2``) and holding nothing outside the pin. Any other missing
      grant -- a phase 1 one revoked, say -- is drift, and the run refuses.

    Returns the findings left once that state is accounted for, the roles to create, and the
    roles ``oaf_owner`` must be granted ADMIN OPTION on. Anything else -- an extra membership, a
    role that exists with the wrong attributes, a missing login -- stays a finding and the run
    refuses as before.

    ``handled``: missing logins another recogniser has already accounted for, with their password
    files (``_maintenance_logins_upgrade``, oaf-api#402). They are not this one's to judge, so an
    install from a phase 1 release, which lacks both the phase 2 owners and those logins, is
    advanced rather than refused for the logins alone.
    """
    by_name = {p.name: p for p in pins}
    rows = admin.execute(
        "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (sorted(by_name),)
    ).fetchall()
    missing = sorted(set(by_name) - {str(r[0]) for r in rows} - set(handled))
    if not missing or any(
        by_name[n].login or (by_name[n].phase < 2 and n not in PHASE_1_ROLES_ADDED_AT_PHASE_2)
        for n in missing
    ):
        return list(findings), [], []
    # Those phase 1 roles are missing on an install from v0.7.3 only all together and beside
    # every phase 2 role, since that release created none of either. Any other gap -- one of them
    # alone, or either beside a phase 2 role that exists -- is a role dropped later: drift. The
    # ``handled`` logins are phase 2 roles that release lacked too, accounted for elsewhere.
    if set(missing) & PHASE_1_ROLES_ADDED_AT_PHASE_2 and not (
        PHASE_1_ROLES_ADDED_AT_PHASE_2 | {p.name for p in pins if p.phase >= 2}
    ) <= set(missing) | set(handled):
        return list(findings), [], []
    rest = [f for f in findings if f not in {f"role {n}: missing" for n in missing}]

    maint = by_name.get(MAINT)
    if maint is not None:
        want = maint.member_of & set(by_name)
        have = sorted(want - set(missing))
        short = f"role {MAINT}: member of {have} (pinned {sorted(want)})"
        if short in rest:
            rest.remove(short)

    owner_grants: list[str] = []
    owner = by_name.get(OWNER)
    if owner is not None:
        want_admin = owner.admin_of & set(by_name)
        held = {
            str(r[0])
            for r in admin.execute(
                "SELECT g.rolname FROM pg_auth_members a "
                "JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid "
                "WHERE m.rolname = %s AND a.admin_option "
                "AND NOT a.set_option AND NOT a.inherit_option",
                (OWNER,),
            ).fetchall()
        }
        # Missing may only be grants this release adds. Not "all of them": an install
        # bootstrapped at phase 1 by this release's own code already holds the ones on phase 1
        # roles (``_converge`` grants every pinned role of its roster).
        if held < want_admin and want_admin - held <= OWNER_ADMIN_ADDED_AT_PHASE_2:
            short = f"role {OWNER}: admin option on {sorted(held)} (pinned {sorted(want_admin)})"
            if short in rest:
                rest.remove(short)
                owner_grants = sorted(want_admin - held)
    return rest, missing, owner_grants


def _advance_phase(
    admin: psycopg.Connection,
    pins: Sequence[RolePin],
    create: Sequence[str],
    owner_grants: Sequence[str],
) -> None:
    """Finish what :func:`_phase_advance_upgrade` recognised, in one transaction: each new role
    created as ``_converge`` creates it, ``oaf_maint`` made a member of it, and ``oaf_owner``
    given ADMIN OPTION on every role its pin names and it lacks. A non-superuser admin takes the
    self-grants it needs inside the transaction and gives them back before it commits."""
    by_name = {p.name: p for p in pins}
    with admin.transaction():
        for name in create:
            admin.execute(
                sql.SQL("CREATE ROLE {} " + _attributes(by_name[name])).format(sql.Identifier(name))
            )
            _checkpoint(f"advance:{name}")
        _ensure_self_grants(admin, [*create, *owner_grants, MAINT, OWNER])
        for name in create:
            admin.execute(
                sql.SQL("GRANT {} TO {} WITH INHERIT TRUE, SET TRUE").format(
                    sql.Identifier(name), sql.Identifier(MAINT)
                )
            )
        for name in owner_grants:
            admin.execute(
                sql.SQL("GRANT {} TO {} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE").format(
                    sql.Identifier(name), sql.Identifier(OWNER)
                )
            )
        revoke_admin_self_grants(admin, [*create, *owner_grants, MAINT, OWNER])


def _maintenance_logins_upgrade(
    findings: Sequence[str], secrets_dir: Path, database: str, pins: Sequence[RolePin]
) -> tuple[list[str], list[str]]:
    """Recognise an install bootstrapped before some of its service logins existed (oaf-api#402,
    oaf-triggers#24).

    Every start runs a plain ``oaf-migrate bootstrap``, so the first start of a release that adds
    logins meets an install that has none of them. ``ADDED_LOGINS`` lists them one set per release
    that added them: the maintenance logins (oaf-api#402), then the trigger service's
    (oaf-triggers#24). For each login that is missing, the install has
    exactly these findings and no others of that role: its password file missing, the role missing,
    and the role lacking ``CONNECT``. ``_add_maintenance_logins`` writes the file before anything
    else, so the same state with the file present (a run that stopped after the file) is accepted
    too. Nothing else is: a role that exists in any shape, a file that is there but not a regular
    ``0400`` file, a ``CONNECT`` missing on a role that exists. Each of those stays a finding, and
    the run refuses unless every other finding is accounted for as well (oaf-api#368's rule).

    **Whole sets, and every later set with them** (the exact prior-release shape, as
    oaf-api#403's rule is for the phase 1 owners). A release before oaf-api#402 created none of
    these logins, so an install from one lacks every set; one from a release between oaf-api#402
    and oaf-triggers#24 lacks the trigger service's two and nothing else. Any other combination --
    one login of a set missing beside the rest of it, or an earlier set missing while a later one
    exists -- is a login dropped after deployment: recreating it here would bring it back without
    the grants its revisions already made, so that is drift for an operator, and the run refuses.

    Returns the findings left, and the logins to add.
    """
    roster_names = {p.name for p in pins}
    rest = list(findings)
    add: list[str] = []
    added = [frozenset(group & roster_names) for group in ADDED_LOGINS]
    for name in sorted(frozenset().union(*added)):
        missing_role = f"role {name}: missing"
        no_connect = f"database {database}: {name} lacks CONNECT"
        no_file = f"{secrets_dir / f'{name}.password'}: missing"
        if missing_role not in rest or no_connect not in rest:
            continue
        mine = {missing_role, no_connect} | ({no_file} if no_file in rest else set())
        # Anything else naming this role or its file means it is not simply absent.
        if any(f not in mine and (name in f) for f in rest):
            continue
        rest = [f for f in rest if f not in mine]
        add.append(name)
    # The prior-release shapes: every set from some release on, and nothing else.
    shapes = [frozenset().union(*added[start:]) for start in range(len(added))]
    if not add or frozenset(add) not in shapes:
        return list(findings), []
    return rest, add


def _add_maintenance_logins(
    admin: psycopg.Connection,
    secrets_dir: Path,
    database: str,
    pins: Sequence[RolePin],
    names: Sequence[str],
) -> dict[str, Path]:
    """Finish what :func:`_maintenance_logins_upgrade` recognised.

    The files first, outside any transaction, each whole or absent, so a crash leaves a state the
    next plain run accepts. Then one transaction: each role created as ``_converge`` creates it,
    with the password its file holds, and ``CONNECT`` on the database, or nothing. A non-superuser
    admin takes ``oaf_maint``'s privileges for the grant inside the transaction and gives back
    those and its self-grants on the new roles before it commits.
    """
    by_name = {p.name: p for p in pins}
    files: dict[str, Path] = {}
    passwords: dict[str, str] = {}
    for name in names:
        path = files[name] = secrets_dir / f"{name}.password"
        if not path.exists() and not path.is_symlink():
            _write_secret(path, secrets.token_urlsafe(32))
        passwords[name] = _read_secret(path)
        _checkpoint(f"logins:file:{name}")
    _refuse_shared_passwords(secrets_dir, pins, passwords)
    with admin.transaction():
        for name in names:
            admin.execute(
                sql.SQL("CREATE ROLE {} " + _attributes(by_name[name]) + " PASSWORD {}").format(
                    sql.Identifier(name), sql.Literal(scram_verifier(passwords[name]))
                )
            )
            _checkpoint(f"logins:role:{name}")
        _ensure_self_grants(admin, [MAINT])
        admin.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(database), sql.SQL(", ").join(sql.Identifier(n) for n in names)
            )
        )
        revoke_admin_self_grants(admin, [MAINT, *names])
    return files


def _refuse_shared_passwords(
    secrets_dir: Path, pins: Sequence[RolePin], passwords: dict[str, str]
) -> None:
    """Refuse when a login being added would share a password with another login.

    A file kept from a run that stopped part-way is reused as it is, and nothing else says what
    it holds: one copied over from another login's file would give two logins one password, and
    whoever holds either could log in as both. Compared against every other login's file on the
    volume and among themselves; the message names the files and never the value.
    """
    held: dict[str, str] = {}
    for pin in pins:
        if not pin.password_file or pin.name in passwords:
            continue
        path = secrets_dir / f"{pin.name}.password"
        if path.is_file() and not path.is_symlink():
            held[pin.name] = path.read_text()
    seen: dict[str, str] = {}
    for name, value in sorted({**held, **passwords}.items()):
        other = seen.get(value)
        if other is not None and (name in passwords or other in passwords):
            raise BootstrapError(
                f"{secrets_dir / f'{other}.password'} and {secrets_dir / f'{name}.password'} "
                "hold the same password; remove the file of the login being added and run "
                "`oaf-migrate bootstrap` again"
            )
        seen[value] = name


def _grant_maint_memberships(admin: psycopg.Connection, roles: Sequence[str]) -> None:
    """Finish what :func:`_maint_membership_upgrade` recognised: each grant as ``_converge`` makes
    it, in one transaction, so no upgrade stops half-way."""
    with admin.transaction():
        for granted in roles:
            admin.execute(
                sql.SQL("GRANT {} TO {} WITH INHERIT TRUE, SET TRUE").format(
                    sql.Identifier(granted), sql.Identifier(MAINT)
                )
            )
            _checkpoint(f"maint:{granted}")


def _upgrade_sweeper(admin: psycopg.Connection, secrets_dir: Path, database: str) -> Path:
    """Finish the oaf-api#24 upgrade that :func:`_sweeper_login_upgrade` recognised.

    The file is written first, outside any transaction, so a crash leaves the ``file_written``
    state, which the next plain run accepts. Everything in the database is then one transaction:
    the role becomes a login with the file's password and gets ``CONNECT``, or nothing changes.
    A non-superuser admin takes ``oaf_maint``'s privileges for the grant inside that transaction
    and gives them back before it commits.
    """
    path = secrets_dir / f"{SWEEPER}.password"
    if not path.exists() and not path.is_symlink():
        _write_secret(path, secrets.token_urlsafe(32))
    password = _read_secret(path)
    role = sql.Identifier(SWEEPER)
    with admin.transaction():
        _ensure_self_grants(admin, [MAINT])
        admin.execute(
            sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                role, sql.Literal(scram_verifier(password))
            )
        )
        _checkpoint("sweeper:login")
        admin.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database), role)
        )
        revoke_admin_self_grants(admin, [MAINT])
    return path


def bootstrap(
    superuser_url: str,
    secrets_dir: Path,
    *,
    database: str = "oaf",
    phase: int = CURRENT_PHASE,
    operator_out: TextIO | None = None,
    resume: bool = False,
) -> BootstrapResult:
    """Create the roster, the database and the password files; print ``oaf_maint``'s password.

    On an empty cluster it installs. On a complete install (``verify`` finds nothing) it changes
    nothing but the ``vector`` extension's version, when the database image carries a newer one,
    and returns ``created=False``. Anything in between is a partial install: refused with
    every missing piece named, unless ``resume`` is set, in which case the missing pieces are
    created and the result verified. The known prior states are finished without ``resume``, alone
    or together: an install from before ``oaf_sweeper`` became a login
    (``_sweeper_login_upgrade``), one from before ``oaf_maint`` was a member of every owner role,
    one bootstrapped at an earlier phase (``_phase_advance_upgrade``), and one from before the
    maintenance logins (``_maintenance_logins_upgrade``, oaf-api#402). Nothing is ever dropped.
    """
    if not _DATABASE_NAME.fullmatch(database):
        raise BootstrapError(f"{database!r} is not an acceptable database name")
    pins = roster(phase)
    names = [p.name for p in pins]
    out = sys.stdout if operator_out is None else operator_out
    with psycopg.connect(superuser_url, autocommit=True) as admin:
        admin.execute("SET createrole_self_grant = 'set, inherit'")
        # One bootstrap at a time (held until this connection closes): two runs would race on
        # the same roles and password files. Advisory locks are per database, so this
        # serialises runs that connect to the same admin database, which is how it is run.
        admin.execute("SELECT pg_advisory_lock(%s)", (_LOCK_KEY,))
        existing = _role_state(admin, names)
        db_exists = _database_owner(admin, database) is not None
        files_exist = secrets_dir.exists() and any(
            (secrets_dir / f"{p.name}.password").exists() for p in pins if p.password_file
        )
        fresh = not existing and not db_exists and not files_exist
        upgrade = False
        sweeper = False
        extensions = False
        maint_grants: list[str] = []
        advance: list[str] = []
        owner_grants: list[str] = []
        logins: list[str] = []
        if not fresh:
            findings = _verify(superuser_url, secrets_dir, database, phase)
            if not findings:
                return BootstrapResult(
                    database=database,
                    created=False,
                    vector_note=reconcile_vector_version(superuser_url, secrets_dir, database),
                )
            if not resume:
                # The known prior states a plain run finishes on its own, alone or together.
                rest, extensions = _extensions_upgrade(findings, database)
                rest, logins = _maintenance_logins_upgrade(rest, secrets_dir, database, pins)
                rest, advance, owner_grants = _phase_advance_upgrade(
                    admin, rest, pins, handled=logins
                )
                rest, maint_grants = _maint_membership_upgrade(admin, rest, pins)
                sweeper = bool(rest) and _sweeper_login_upgrade(rest, secrets_dir, database)
                upgrade = not rest or sweeper
            if not resume and not upgrade:
                raise BootstrapError(
                    "partial install; finish it with `oaf-migrate bootstrap --resume` "
                    "(it creates only what is missing and drops nothing). Missing or wrong:\n  "
                    + "\n  ".join(findings)
                )
        files: dict[str, Path]
        if upgrade:
            files = {}
            if advance or owner_grants:
                _advance_phase(admin, pins, advance, owner_grants)
            if logins:
                files.update(_add_maintenance_logins(admin, secrets_dir, database, pins, logins))
            if maint_grants:
                _grant_maint_memberships(admin, maint_grants)
            if sweeper:
                files[SWEEPER] = _upgrade_sweeper(admin, secrets_dir, database)
            _upgrade_extensions(superuser_url, database, needed=extensions)
            ensure_template_extension(superuser_url)
        else:
            files = _converge(
                admin, superuser_url, secrets_dir, database, pins, out, resuming=not fresh
            )
        # Checked on every run, a first one included, while still holding the lock.
        findings = _verify(superuser_url, secrets_dir, database, phase)
        vector_note = (
            None if findings else reconcile_vector_version(superuser_url, secrets_dir, database)
        )
    if findings:
        raise BootstrapError(
            "bootstrap finished but the install is still incomplete:\n  " + "\n  ".join(findings)
        )
    return BootstrapResult(
        database=database,
        created=True,
        roles=tuple(names),
        password_files=dict(files),
        resumed=not fresh,
        vector_note=vector_note,
    )


def main(argv: Sequence[str]) -> int:
    """``oaf-migrate bootstrap --secrets-dir DIR [--database oaf] [--resume]``; admin URL from the
    env."""
    parser = argparse.ArgumentParser(prog="oaf-migrate bootstrap")
    parser.add_argument("--secrets-dir", type=Path, required=True)
    parser.add_argument("--database", default="oaf")
    parser.add_argument(
        "--resume",
        action="store_true",
        help="finish a bootstrap that failed half-way: create only what is missing",
    )
    ns = parser.parse_args(list(argv))
    url = os.environ.get(ADMIN_URL_ENV)
    if not url:
        print(
            f"oaf-migrate bootstrap: set {ADMIN_URL_ENV} (used once, never stored)", file=sys.stderr
        )
        return 2
    try:
        result = bootstrap(url, ns.secrets_dir, database=ns.database, resume=ns.resume)
    except BootstrapError as exc:
        print(f"oaf-migrate bootstrap: {exc}", file=sys.stderr)
        return 1
    except (psycopg.Error, sa.exc.DBAPIError) as exc:
        # The driver's message may quote the statement; report its class only.
        print(f"oaf-migrate bootstrap: database error ({type(exc).__name__})", file=sys.stderr)
        return 1
    except OSError as exc:
        print(
            f"oaf-migrate bootstrap: {exc.strerror or type(exc).__name__}: {exc.filename}",
            file=sys.stderr,
        )
        return 1
    if result.vector_note is not None:
        print(f"oaf-migrate bootstrap: {result.vector_note}", file=sys.stderr)
    if not result.created:
        print(
            f"oaf-migrate bootstrap: {result.database} is already bootstrapped and complete"
            + ("; nothing changed" if result.vector_note is None else "")
        )
    elif result.resumed:
        print(f"oaf-migrate bootstrap: {result.database} resumed; the install is complete")
    return 0
