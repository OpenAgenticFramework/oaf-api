# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin first-boot``: the one-shot that makes an install usable (contract M17 section 2b).

Three things, in this order, and each one safe to run again:

1. **bootstrap**, when an administrator URL is given. On the compose install it is **not**: a
   `bootstrap` service runs `oaf-migrate bootstrap` before the migrate step, and this command runs
   after both, so it finds the roster already there and says so. An operator running it by hand with
   ``OAF_BOOTSTRAP_ADMIN_URL`` gets the roster created here -- and then still has to run the
   **migrations** before the rest of this command can work, because the two functions it calls are
   created by them. This command does not run them and does not pretend to.
2. **one service token per mounted token directory**, registered by hash (ADR 0020 point 3).
3. **the setup link**, printed once.

**Where the two secrets it prints are allowed to be read is not this command's decision**, and
it is worth saying because both go to **stdout**, which in a container is the log:

* the **setup link** is printed by contract M17 section 2b, once, in those exact words, and the
  install's phase-1 exit criterion is that a clean ``docker compose up`` shows it in the one-shot's
  log. It is one-use, 24 hours, and stored only as a sha256, and ``oaf-admin setup-link`` replaces
  it. Printing it is the delivery channel the contract chose.
* the **``oaf_maint`` password** is printed by ``bootstrap`` (ADR 0010 point 7), once, and written
  nowhere -- that is how the operator receives the credential that is deliberately kept off the
  secrets volume. On the compose install this command does not run bootstrap at all; the
  ``bootstrap`` service does, in its own log.

A review round called both of these defects of this command. They are not: a command that withheld
either would break the criterion it exists to satisfy. What *was* this command's to get right is
that neither reaches a **caller's** stream or a structured report, and that is enforced and tested.
Whether an operator's first credential and a first-run link should be delivered through a container
log at all is an ADR-level question, and it is filed rather than answered here.

**It never creates a master key.** Nothing here reaches M3: the first key is step 3 of the setup
screens, created by the operator after they have signed in, because the screen has to tell them in
plain words that a lost key and a lost backup mean every stored secret is gone (contract M17
section 3). A command that created one silently would make that screen a lie.

**The rules about the token files are the install's, not this command's preference.** The glue
repository's compose generator states them where it mounts the volumes, and they are here because
getting any of them wrong is a broken install rather than a failed command:

* **write a token only where a volume is mounted.** A release emits only the volumes its services
  need. A directory that is not a mount point is **skipped and reported**: writing into the
  container's own filesystem would produce a token that vanishes on restart while the reader, which
  mounts a volume, sees nothing -- an install that looks finished and is not.
* **never rewrite a token file that already holds one.** A regenerated token moves the registered
  hash while a running reader still holds the old value, and a second ``up`` does not recreate a
  service whose configuration has not changed -- so every internal call would answer 401 until
  somebody restarted it by hand. The file is created with ``O_EXCL``, so this command **cannot**
  replace one, and two runs at once cannot both write: the loser reads the winner's file.
* **the file is the source of truth.** A run that wrote a token and then died before registering it
  leaves a file whose hash is nowhere, so this registers the hash of whatever each file holds on
  every run. Registering a hash a service already holds changes nothing (ADR 0020 point 3), so that
  is free. A file that is there but **not a token** -- empty, truncated by a crash mid-write, or
  something else entirely -- is a hard failure naming the path: it cannot be rewritten (that would
  break a running reader) and it must not be registered, so it needs a person.

**A service the release added, on a finished install** (oaf-api#439). Its volume is new, so this
command writes its token, and this login registers nothing after setup. The definer answers
``pending_upgrade`` when the service holds no identity at all; the run reports it and **succeeds**,
and ``oaf-admin upgrade``, which runs as ``oaf_maint``, registers the hash once the new release is
up (reading the file through ``token_hashes``). A file whose service **already** holds another
hash is still a failure: ``upgrade`` never replaces an existing identity.

**The login is ``oaf_firstboot``** (the ruling on oaf-api#133). Both of its capabilities are
**gated in SQL** on setup not being finished -- the mint, and a wrapper over M1's service-identity
writer -- so on a running installation this password reads no application data and writes none.

Not "nothing at all", which is the claim it would be convenient to make and is false in two ways
worth naming, because somebody will otherwise reason from it: a login can **change its own
password** (which locks first boot out of its own install and gains nothing), and ``pg_catalog`` is
readable by ``PUBLIC``, so it can see role, database and table **names**. Neither reaches a row of
anybody's data. Both are measured in ``tests/db/test_m17_first_boot_writer.py`` rather than argued
here.

This command checks neither gate: a check here would be a comment on a credential anyone holding
the volume can use directly. It reads the answers.
"""

import hashlib
import os
import re
import secrets
import sys
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from oaf_kernel.db import no_tenant_transaction
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.db.bootstrap import ADMIN_URL_ENV, BootstrapError, bootstrap
from oaf_api.db.guard.manifest import MAINT
from oaf_api.db.login import login_engine
from oaf_api.m01_identity.service_identity import (
    generate_service_token,
    service_token_hash,
)
from oaf_api.m17_setup.origins import is_origin
from oaf_api.settings import Settings

__all__ = [
    "DEFAULT_SECRETS_DIR",
    "DEFAULT_UI_ORIGIN",
    "LINK_PREFIX",
    "REDACTED_LINK",
    "TOKENS_ROOT",
    "TOKEN_FILE",
    "FirstBootError",
    "FirstBootReport",
    "first_boot",
    "TOKEN_HASHES_MARKER",
    "setup_link_text",
    "token_hashes",
    "ui_origin",
]

# The install's paths, from the compose generator (OpenAgenticFramework, scripts/gen_compose.py):
# the writer holds each token volume whole at ``<TOKENS_ROOT>/<service>`` and creates
# ``service.token`` in it; a reader mounts only its own file by subpath.
TOKENS_ROOT = Path("/run/oaf/tokens")
TOKEN_FILE = "service.token"
DEFAULT_SECRETS_DIR = Path("/run/oaf/secrets")

# What ``generate_service_token`` produces: ``secrets.token_urlsafe(32)``, 256 bits as 43
# characters. A file holding anything else is not a token this install wrote.
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_SERVICE = re.compile(r"[a-z][a-z0-9_-]{0,62}")
_HASH = re.compile(r"[0-9a-f]{64}")

# The UI's address, for the link. ``OAF_UI_ORIGIN`` when the install sets it, and otherwise the
# documented local layout of ADR 0009 point 11 -- which is what a one-file ``docker compose up``
# serves. This command cannot read the recorded origins: that read is ``oaf_app``'s, and widening
# this login to make it possible would trade away the property it exists for.
UI_ORIGIN_ENV = "OAF_UI_ORIGIN"
DEFAULT_UI_ORIGIN = "http://localhost:8080"

# Contract M17 section 2b: the link is printed, once, exactly like this.
LINK_PREFIX = "Setup link (valid 24 hours): "
# What the report keeps in place of that line. The link is a bearer value and the report is for a
# log: the operator reads the link from the command's output, once, and nothing else keeps it.
REDACTED_LINK = f"{LINK_PREFIX}<the link was printed to the operator>"

_MINT = text("SELECT oaf.create_first_run_setup_token(:hash) AS answer")
_REGISTER = text("SELECT oaf.first_boot_register_service(:service, :hash) AS answer")
_EXPECTED_LOGIN = "oaf_firstboot"


class FirstBootError(Exception):
    """First boot refused or failed. The message is for the operator and holds no secret."""


@dataclass(frozen=True)
class FirstBootReport:
    """What a run did, for the operator's log. Holds no token and no link.

    ``lines`` is what was printed **with the link line redacted** -- the link itself goes to the
    command's output and nowhere else, so logging this report cannot log the secret.
    """

    bootstrapped: bool = False
    roster_already_there: bool = False
    tokens_written: tuple[str, ...] = ()
    tokens_registered: tuple[str, ...] = ()
    tokens_already_registered: tuple[str, ...] = ()
    #: Written (or already there) on a finished install for a service that has no identity yet:
    #: a service the new release added, which ``oaf-admin upgrade`` registers as ``oaf_maint``.
    tokens_pending_upgrade: tuple[str, ...] = ()
    skipped_not_mounted: tuple[str, ...] = ()
    link: str = "not_attempted"  # minted | link_live | setup_finished | not_attempted
    lines: list[str] = field(default_factory=list)


def setup_link_text(origin: str, token: SecretStr) -> str:
    """The one line this command prints for the operator (contract M17 section 2b)."""
    return f"{LINK_PREFIX}{origin}/setup#{token.get_secret_value()}"


def ui_origin() -> str:
    """The UI's origin for the link, checked by the same grammar the install records.

    Read **before anything is written**: an invalid value discovered after the link was minted
    would leave a live link nobody was given, which first boot cannot replace and only
    ``setup-link`` or its expiry can clear.
    """
    origin = os.environ.get(UI_ORIGIN_ENV) or DEFAULT_UI_ORIGIN
    if not is_origin(origin):
        raise FirstBootError(
            f"{UI_ORIGIN_ENV} is not an origin: it must be a scheme, host and optional port with "
            "no path, such as https://ui.example.com"
        )
    return origin


def _token_directories(tokens_root: Path, *, require_mounts: bool) -> tuple[list[str], list[str]]:
    """The services to write a token for, and the directories skipped for not being a mount.

    ``require_mounts`` is false only where mounts cannot exist -- the tests, which use a temporary
    directory. The install's own volumes are mount points, so production never takes that path.
    """
    if not tokens_root.is_dir():
        return [], []
    use: list[str] = []
    skipped: list[str] = []
    for entry in sorted(tokens_root.iterdir()):
        if entry.is_symlink() or not entry.is_dir():
            skipped.append(entry.name)
        elif require_mounts and not os.path.ismount(entry):
            skipped.append(entry.name)
        else:
            use.append(entry.name)
    return use, skipped


def _read_or_write_token(directory: Path) -> tuple[SecretStr, bool]:
    """The token in ``directory``, writing one only if the file is absent.

    Written and synced under a unique temporary name, then published with ``os.link``, which is
    atomic and **refuses to replace** an existing destination. So the two rules hold at once:

    * the file a reader mounts never exists in a half-written state -- ``O_EXCL`` on the final path
      alone would publish the name before the contents, and a reader or a concurrent run could read
      an empty file, or a crash mid-write could leave one permanently;
    * and an existing token is never replaced -- of two runs at once exactly one links, and the
      loser reads the winner's finished file.

    A crash between the write and the link leaves only the temporary file. Readers mount
    ``service.token`` by subpath and never see it, the name carries random bytes so no later run
    collides with it, and the next run writes its own.

    A file that exists and is not a token is a failure rather than something to overwrite.
    """
    path = directory / TOKEN_FILE
    if path.exists():
        return _existing_token(path), False
    token = generate_service_token()
    temporary = directory / f".{TOKEN_FILE}.{secrets.token_hex(8)}"
    try:
        try:
            handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(handle, "w") as writing:
                writing.write(token.get_secret_value())
                writing.flush()
                os.fsync(writing.fileno())
            _sync_directory(directory)
        except OSError as exc:
            raise FirstBootError(f"{path}: cannot be written ({exc.strerror})") from None
        try:
            os.link(temporary, path)
        except FileExistsError:
            # Another run published first. Its file is complete, and it registered the hash of
            # that file, so this one reads it rather than owning anything.
            return _existing_token(path), False
        except OSError as exc:
            raise FirstBootError(f"{path}: cannot be created ({exc.strerror})") from None
        _sync_directory(directory)
    finally:
        with suppress(OSError):
            os.unlink(temporary)
    return token, True


def _sync_directory(directory: Path) -> None:
    """Make the directory entry itself durable, so a power loss cannot lose a published name."""
    with suppress(OSError):
        handle = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)


def _existing_token(path: Path) -> SecretStr:
    """What a file that is already there holds, or a failure naming the path and nothing else."""
    try:
        held = path.read_text()
    except OSError as exc:
        raise FirstBootError(f"{path}: cannot be read ({exc.strerror})") from None
    if not _TOKEN.fullmatch(held):
        raise FirstBootError(
            f"{path}: holds {len(held)} characters that are not a service token. It was not "
            "rewritten -- a service already running may hold the value a reader mounted -- and it "
            "was not registered. Remove the file if no service is using it and run this again."
        )
    return SecretStr(held)


#: The line ``oaf-admin token-hashes`` prints its answer on, so the caller reading a container's
#: output through ``docker compose run`` finds it among anything else the run printed.
TOKEN_HASHES_MARKER = "OAF_TOKEN_HASHES "


def token_hashes(tokens_root: Path = TOKENS_ROOT, *, require_mounts: bool = True) -> dict[str, Any]:
    """The sha256 of each mounted service token, for ``oaf-admin upgrade`` (oaf-api#439).

    It runs inside the first-boot service's own container (``docker compose run``), so it sees the
    token volumes exactly as first boot does and reads each file **the way first boot reads it**:
    the same mount rule, the same "not a token is a failure naming the path". It writes nothing,
    connects to nothing and needs no credential. Only hashes leave it -- what
    ``oaf.service_identities`` stores -- never a token.

    ``missing`` names a mounted directory with no file in it, which after first boot ran is a fault
    for the caller to report, not something to repair here.
    """
    services, skipped = _token_directories(tokens_root, require_mounts=require_mounts)
    hashes: dict[str, str] = {}
    missing: list[str] = []
    for service in services:
        if not _SERVICE.fullmatch(service):
            raise FirstBootError(f"{service!r} is not a service name")
        path = tokens_root / service / TOKEN_FILE
        if not path.exists():
            missing.append(service)
            continue
        hashes[service] = service_token_hash(_existing_token(path))
    return {"hashes": hashes, "missing": missing, "skipped": skipped}


async def first_boot(
    settings: Settings | None = None,
    *,
    tokens_root: Path = TOKENS_ROOT,
    secrets_dir: Path = DEFAULT_SECRETS_DIR,
    require_mounts: bool = True,
    out: TextIO | None = None,
) -> FirstBootReport:
    """Bootstrap if asked, write and register the service tokens, print the setup link."""
    settings = settings or Settings()
    stream = sys.stdout if out is None else out
    lines: list[str] = []

    def say(line: str, *, logged: str | None = None) -> None:
        lines.append(line if logged is None else logged)
        print(line, file=stream)

    # Before anything is written: a bad origin found after the mint leaves a live link nobody has.
    origin = ui_origin()
    role = settings.database_role()
    if role != _EXPECTED_LOGIN:
        raise FirstBootError(
            f"first-boot must log in as {_EXPECTED_LOGIN} and this process is configured as "
            f"{role!r}: it is the one login whose two functions are gated on setup being open, "
            "and neither works once setup is finished"
        )

    bootstrapped = False
    admin_url = os.environ.get(ADMIN_URL_ENV)
    if admin_url:
        refused: str | None = None
        result = None
        try:
            # ``operator_out`` is this process's stdout and never the caller's stream: bootstrap
            # prints the oaf_maint password there, once, for the operator -- and a caller that
            # captured it would be capturing that password. (Where that line may be read at all is
            # ADR 0010 point 7's decision, not this command's; see the module docstring.)
            result = bootstrap(
                admin_url, secrets_dir, database=settings.database_name, operator_out=sys.stdout
            )
        except BootstrapError as exc:
            # Read in the handler, raised outside it: ``from None`` hides the chain from a
            # traceback and leaves the original on ``__context__``, and a bootstrap failure can
            # carry a connection string.
            refused = str(exc)
        if refused is not None or result is None:
            raise FirstBootError(refused or "bootstrap returned nothing")
        bootstrapped = result.created
        say(
            "Bootstrap: the roster and the database were created"
            if result.created
            else "Bootstrap: already done, nothing changed"
        )
    else:
        say(f"Bootstrap: skipped, no {ADMIN_URL_ENV} (the install runs it as its own step)")

    engine = login_engine(settings.database_conninfo())
    written: list[str] = []
    registered: list[str] = []
    already: list[str] = []
    pending: list[str] = []
    unregistered: list[str] = []
    answer = "not_attempted"
    try:
        services, skipped = _token_directories(tokens_root, require_mounts=require_mounts)
        for name in skipped:
            say(f"Service token for {name}: skipped, {tokens_root / name} is not a mounted volume")
        if not services:
            say("Service tokens: no token volume is mounted, so none was written")
        for service in services:
            token, fresh = _read_or_write_token(tokens_root / service)
            if fresh:
                written.append(service)
            answer = await _register(engine, service, service_token_hash(token))
            if answer == "registered":
                registered.append(service)
                say(
                    f"Service token for {service}: written and registered"
                    if fresh
                    else f"Service token for {service}: already there, hash registered"
                )
            elif answer == "already_registered":
                # The ordinary restart of a finished install: setup is closed, so nothing is
                # registered, and the definer confirms the hash in the file is this service's.
                already.append(service)
                say(
                    f"Service token for {service}: already registered, and setup is finished, so "
                    "nothing was written"
                )
            elif answer == "pending_upgrade":
                # Setup is finished and this service has no identity at all: a service the new
                # release added (oaf-api#439). This login registers nothing after the finish, and
                # does not here either. ``oaf-admin upgrade`` runs as oaf_maint and registers it
                # once this run has ended, so the install is allowed to start.
                pending.append(service)
                say(
                    f"Service token for {service}: "
                    + ("written" if fresh else "already there")
                    + ", pending registration by `oaf-admin upgrade` (setup is finished, so "
                    "this login registers nothing)"
                )
            else:
                # Setup is finished, this service already holds an identity, and this file's hash
                # is **not** it. Whether this run
                # wrote the file is irrelevant and must not be consulted: a previous run that
                # wrote one and failed here leaves exactly the file that would make this look
                # settled. The database answered, so a retry cannot turn the failure into a pass.
                unregistered.append(service)
                say(
                    f"Service token for {service}: NOT registered -- the service already holds "
                    "another token, and setup is finished on this install, so no credential on "
                    "the secrets volume can register it"
                )
        if unregistered:
            raise FirstBootError(
                "the token held by "
                + ", ".join(unregistered)
                + " does not match the identity that service already holds, and cannot be "
                "registered: setup is already finished on this install. `oaf-admin upgrade` "
                "never replaces an existing identity; the operator can rotate it with the "
                f"{MAINT} credential. Until then that service cannot authenticate, so this run has "
                "failed rather than let it start. Nothing was changed."
            )

        token = generate_service_token()
        answer = await _mint(engine, hashlib.sha256(token.get_secret_value().encode()).hexdigest())
        if answer == "minted":
            say(setup_link_text(origin, token), logged=REDACTED_LINK)
        elif answer == "link_live":
            say(
                "Setup link: a usable one already exists and cannot be printed again -- only its "
                "hash is stored. Run `oaf-admin setup-link` for a fresh one."
            )
        else:
            say(
                "Setup link: setup is already finished on this install, so no first-run link was "
                "made. `oaf-admin setup-link` prints a recovery link, which needs the operator's "
                "own credential."
            )
    finally:
        await engine.dispose()
    return FirstBootReport(
        bootstrapped=bootstrapped,
        roster_already_there=not bootstrapped,
        tokens_written=tuple(written),
        tokens_registered=tuple(registered),
        tokens_already_registered=tuple(already),
        tokens_pending_upgrade=tuple(pending),
        skipped_not_mounted=tuple(skipped),
        link=answer,
        lines=lines,
    )


async def _register(engine: object, service: str, token_hash: str) -> str:
    """One service identity, through this module's gated wrapper over M1's writer.

    Answers ``registered``; on a finished install, where this login may register nothing,
    ``already_registered`` (the ordinary restart), ``pending_upgrade`` (the service has no identity
    yet: ``oaf-admin upgrade`` registers it) or ``setup_finished`` (the service holds another
    hash). Facts to report, not failures of the call.

    The shapes are checked here as well so a malformed call does not reach the database, and only
    the SQLSTATE of a refusal leaves this function: the statement's parameters include the token's
    hash, and an exception raised **inside** the handler would keep the original on ``__context__``
    even with ``from None``.
    """
    if not _SERVICE.fullmatch(service):
        raise FirstBootError(f"{service!r} is not a service name")
    if not _HASH.fullmatch(token_hash):
        raise FirstBootError("the token's hash is not a sha256 digest")
    failure: str | None = None
    try:
        async with no_tenant_transaction(engine) as conn:  # type: ignore[arg-type]
            return str(
                (
                    await conn.execute(_REGISTER, {"service": service, "hash": token_hash})
                ).scalar_one()
            )
    except DBAPIError as exc:
        failure = _refusal(exc)
    raise FirstBootError(f"service {service}: {failure}")


async def _mint(engine: object, token_hash: str) -> str:
    """The setup link's hash, and which of the three things happened."""
    failure: str | None = None
    try:
        async with no_tenant_transaction(engine) as conn:  # type: ignore[arg-type]
            return str((await conn.execute(_MINT, {"hash": token_hash})).scalar_one())
    except DBAPIError as exc:
        failure = _refusal(exc)
    raise FirstBootError(f"the setup link could not be created: {failure}")


def _refusal(exc: DBAPIError) -> str:
    """A refusal in words that carry nothing of the statement or its parameters."""
    orig = exc.orig
    state = getattr(orig, "sqlstate", None) or "unknown"
    code = getattr(getattr(orig, "diag", None), "message_primary", None)
    if state == "P0001" and isinstance(code, str):
        return code
    return f"the database refused it (SQLSTATE {state})"
