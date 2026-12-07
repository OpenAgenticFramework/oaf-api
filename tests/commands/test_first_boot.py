# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Contract M17 section 7 *Commands*: the six this ticket owns, on a disposable install.

**All six are deselected by name in ``conftest.py`` and none is skipped**; oaf-api#247 builds the
job that can run them, and oaf-api#133 does not close until it has. Each one names the local test
that covers the half of it reachable without an install, so what is deferred is the **install**
rather than the behaviour.

**Nothing here puts a secret in an argument or in an assertion message.** A value passed to
``docker compose exec`` is in the container's process list and in the daemon's record of the exec;
a value in an assertion message is in the CI log of the failing run. Both are the thing two of
these tests exist to check, so the secrets go in on stdin and the messages name counts and paths.
"""

import json
import re
import subprocess
from pathlib import Path

import pytest

from oaf_api.m17_setup.commands.first_boot import LINK_PREFIX, TOKEN_FILE, TOKENS_ROOT
from tests.commands.conftest import ANCESTOR, EXPECTED_PASSWORD_FILES, TOKEN_SERVICES, Install

pytestmark = pytest.mark.install

#: What the operator is given, and the only thing in the log that is a secret.
LINK = re.compile(re.escape(LINK_PREFIX) + r"(?P<origin>\S+)/setup#(?P<token>[A-Za-z0-9_-]{43})$")
#: ``secrets.token_urlsafe(32)``: what bootstrap generates and what first boot writes.
GENERATED = re.compile(r"[A-Za-z0-9_-]{43}")


def test_compose_up_starts_everything_with_no_edits_and_prints_link(install: Install) -> None:
    """The install's central claim, and this ticket's exit-check line 1.

    No file edited, no ``.env``, nothing passed: every service reaches a healthy state and the
    log holds exactly one setup link, whose token is 43 characters of URL-safe text.

    The link's **format** is asserted without an install in
    ``tests/m17/test_commands.py::test_the_link_is_printed_once_in_the_contract_s_words``,
    together with the fact that its token's sha256 is the hash the row holds. What only an install
    can show is that the line reaches the log of a clean ``up`` at all -- and where that token
    then is, which is the half with no local equivalent.
    """
    up = install.up()
    assert up.returncode == 0, up.stderr
    log = install.logs("first-boot")
    links = [m for line in log.splitlines() if (m := LINK.search(line))]
    # The count and nothing else: the log holds the link, so it is not an assertion message.
    assert len(links) == 1, f"the first-boot log holds {len(links)} setup links, expected 1"
    token = links[0].group("token")
    # The origin is a real one and not an empty interpolation, which a `{}`-shaped link would
    # still have matched: an operator pastes this into a browser.
    assert links[0].group("origin").startswith(("http://", "https://"))
    # **And it points at the port this install actually published.** The scheme check above is
    # satisfied by `http://localhost:0`, which is what an install publishing on a kernel-chosen
    # port would print if the link were built from the same `OAF_UI_PORT` -- a link an operator
    # cannot paste, passing the assertion written to stop exactly that. This is the only place the
    # printed authority is compared with the listening one; the format and the token's hash are
    # checked without an install in `tests/m17/test_commands.py`, which is how the gap survived.
    published = install.published_port("ui", 80)
    assert links[0].group("origin").endswith(f":{published}"), (
        f"the link says {links[0].group('origin')} and the ui is published on port {published}"
    )

    # The link is a bearer value that admits whoever holds it to the setup screens. It belongs in
    # the one log line the operator reads, and nowhere a later reader can find it: not in another
    # service's log, and not on any volume a container can reach.
    for service in ("api", *TOKEN_SERVICES):
        # The membership is computed first and the assertion is on a bool: `assert token not in
        # log` hands pytest both operands to print on failure, which would put the live link and
        # the whole log into the CI output of the run that failed.
        leaked = token in install.logs(service)
        assert not leaked, f"the setup token is in the {service} log"
    found = install.run_in("api", "grep", "-r", "-l", "-F", "-f", "-", "/run/oaf", stdin=token)
    # 1 is "no match"; 2 is "I could not look", which must not pass as an answer.
    assert found.returncode == 1, f"grep answered {found.returncode}: {found.stderr[:200]}"
    assert found.stdout == ""

    # And every service that declares a health check is **healthy**, which is what the token it
    # was given is for. ``up --wait`` returning 0 already requires that, so this reads it back
    # from compose rather than inferring it -- and running `python -c print(...)` in a container,
    # which an earlier version of this test did, proves only that the image has an interpreter.
    health = install.health()
    assert health, "compose reported no services"
    unhealthy = {name: state for name, state in health.items() if state not in ("healthy", "")}
    assert unhealthy == {}, f"services not healthy: {unhealthy}"
    assert "healthy" in set(health.values()), f"no service declares a health check: {health}"


def test_first_boot_writes_one_login_per_service_and_no_superuser_password(
    install: Install,
) -> None:
    """ADR 0010 point 7: one password file per login on the secrets volume, and the generated
    superuser password is **not** among them -- it is used for bootstrap and discarded.

    ``tests/db/test_bootstrap.py`` asserts the roster, the file modes and that ``oaf_maint`` has no
    file at all, against a real cluster. What needs an install is where those files end up: on one
    volume, with no superuser password on it, **and each service seeing only its own** -- which is
    the half with no local equivalent, because it is a property of the generated mounts.

    **Two assertions, and the second one is why the first was wrong before.** This test used to
    `ls` inside the running `api` container and compare against the whole roster. The generated
    compose file mounts the secrets volume **by subpath, one password file per service**, so that
    listing reports `api`'s three and could never equal the eight -- for any install, at any time.
    Three-not-eight is least privilege working, so the old assertion demanded the opposite of what
    ADR 0010 point 7 is for.
    """
    assert install.up().returncode == 0
    # The volume, read through a service that mounts it whole rather than by subpath.
    files = install.listing_from("bootstrap", "/run/oaf/secrets")
    # The whole set, written out: "oaf_app.password is there" would also pass on a volume holding
    # a file for every role in the cluster, which is the failure to catch.
    assert files == EXPECTED_PASSWORD_FILES
    assert "oaf_maint.password" not in files  # named, because it is the property of ADR 0010 7a

    # `api` is given exactly the three passwords it uses, written out here as a second, independent
    # copy: `test_each_service_mounts_exactly_the_secrets_its_compose_declares` asserts the same
    # equality for EVERY service, derived from the compose file, so a generator change that widened
    # `api` would move that test's expectation with it -- and not this one. The subset relation is
    # not enough -- a service handed the whole volume would also satisfy it -- so this is an
    # equality, paired with the count above so that "the volume holds its files" and "this service
    # sees three" are both claims.
    api_files = install.run_in("api", "ls", "-A", "/run/oaf/secrets")
    assert api_files.returncode == 0, api_files.stderr
    assert set(api_files.stdout.split()) == {
        "oaf_app.password",
        "oaf_notify.password",
        "oaf_vault_service.password",
    }

    # And each one `api` holds is readable by the user the image runs as, which is the only reason
    # it is mounted: a file the process cannot open fails at connection time with no useful message.
    for name in sorted(api_files.stdout.split()):
        readable = install.run_in("api", "test", "-r", f"/run/oaf/secrets/{name}")
        assert readable.returncode == 0, name


def test_each_service_reads_only_its_own_service_token(install: Install) -> None:
    """ADR 0020 point 3: a per-service secret, and **no shared volume holding every token**.

    So each reader sees its own file at ``<TOKENS_ROOT>/service.token`` and cannot see another
    service's. The writer's side -- one file per mounted directory, never rewritten, hash
    registered -- is asserted without an install in ``tests/m17/test_commands.py``.
    """
    assert install.up().returncode == 0
    seen: dict[str, str] = {}
    for service in TOKEN_SERVICES:
        own = install.run_in(service, "cat", f"{TOKENS_ROOT}/{TOKEN_FILE}")
        assert own.returncode == 0, own.stderr
        # No strip: the file's bytes are what the reader authenticates with, so a trailing
        # newline here is a 401 nobody can see. ``fullmatch`` on the raw output says so.
        # ``fullmatch`` on the raw output, and the message names the service only: the operand
        # pytest would print on failure is the token file's contents.
        well_formed = GENERATED.fullmatch(own.stdout) is not None
        assert well_formed, f"{service}: the token file does not hold a 43-character token"
        seen[service] = own.stdout
        # Nothing else is reachable from there: no directory of another service's token.
        listed = install.run_in(service, "ls", "-A", str(TOKENS_ROOT))
        assert listed.stdout.split() == [TOKEN_FILE], listed.stdout
    assert len(set(seen.values())) == len(seen), "two services hold the same token"
    # And the separation is a fact about what each container can read, not only about what it was
    # told to read: every other service's token is absent from this one's whole mount.
    for service, token in seen.items():
        for other in TOKEN_SERVICES:
            if other == service:
                continue
            found = install.run_in(
                other, "grep", "-r", "-l", "-F", "-f", "-", "/run/oaf", stdin=token
            )
            assert found.returncode == 1, f"{other} can read {service}'s token"


def test_first_boot_never_creates_a_master_key(install: Install) -> None:
    """M3's first key is step 3 of the setup screens, after the operator has signed in, because
    that screen has to say what a lost key means. A command that created one silently would make
    the screen a lie.

    Asserted against a real database in
    ``tests/m17/test_commands.py::test_first_boot_never_creates_a_master_key``; here it is the
    install's own volume that must be empty, since that is where a key file would land.
    """
    assert install.up().returncode == 0
    # The **mount** first, not the directory. An absent mount makes ``ls`` fail and an empty
    # listing from a failed ``ls`` reads exactly like a volume with no key on it -- and a plain
    # empty directory inside the image reads the same way again, which is what `test -d` would
    # have accepted. A key written into that directory would vanish on restart.
    mounted = install.run_in(
        "api", "python", "-c", "import os;print(os.path.ismount('/run/oaf/master-keys'))"
    )
    assert mounted.returncode == 0, mounted.stderr
    assert mounted.stdout.strip() == "True", "/run/oaf/master-keys is not a mounted volume"
    keys = install.run_in("api", "ls", "-A", "/run/oaf/master-keys")
    assert keys.returncode == 0, keys.stderr
    assert keys.stdout.strip() == "", keys.stdout


def test_commands_refuse_without_maint_credential(install: Install) -> None:
    """Contract M17 section 2b: every command that touches the database as a whole takes
    ``oaf_maint`` from the operator at run time. ``setup-link`` is the one in this release.

    The refusal and its message key are asserted in
    ``tests/m17/test_commands.py::test_setup_link_refuses_without_the_operator_s_credential``.
    What an install adds is that there is nowhere in a running container to read that password
    from, so the refusal is the only thing that can happen.
    """
    assert install.up().returncode == 0
    # The premise: the install does not hand the container the credential by another route. A
    # refusal proves nothing if the only reason was an environment variable nobody happened to set.
    environment = install.run_in("api", "printenv")
    assert environment.returncode == 0, environment.stderr
    assert not [
        line for line in environment.stdout.splitlines() if line.startswith("OAF_MAINT_URL=")
    ]
    refused = install.run_in("api", "oaf-admin", "setup-link", "--no-prompt")
    # Never ``refused.stdout`` in the message: the failure mode this guards against is the command
    # printing a link instead of refusing, so the diagnostic would publish the link.
    assert refused.returncode == 2, f"oaf-admin exited {refused.returncode}, expected 2"
    assert "maintenance.credential_required" in refused.stderr
    # And it refused rather than half-ran: no link was printed on the way out.
    printed_a_link = LINK_PREFIX in refused.stdout
    assert not printed_a_link, "setup-link printed a link without the operator's credential"


def test_maint_credential_not_on_secrets_volume(install: Install) -> None:
    """ADR 0010 point 7a, the property the whole login decision of this ticket rests on: the
    operator holds ``oaf_maint``, and no service can read it.

    ``tests/db/test_bootstrap.py::test_maint_password_not_on_secrets_volume`` asserts it against
    the directory bootstrap writes. Here it is asserted of the install as it runs -- every file on
    the volume, from inside a container, searched for the password bootstrap printed.
    """
    up = install.up()
    assert up.returncode == 0
    # `bootstrap` writes the label and the value on SEPARATE lines
    # (`src/oaf_api/db/bootstrap.py`):
    #
    #     oaf_maint password (shown once, stored nowhere; keep it in the operator's own secret
    #     store):
    #     <the password>
    #
    # This used to match on `"oaf_maint password:"` and split that line on `password:`. Neither
    # holds: the parenthetical sits between the word and the colon, so that substring does not
    # occur at all, and the value is on the next line regardless. It found nothing and failed at
    # the setup of its own evidence, before reaching the check below.
    #
    # **This test harvests a disclosed credential in order to prove the credential is not on
    # disk, so its own method depends on the disclosure.** If `bootstrap` ever stops printing the
    # password -- which would be an improvement -- this fails in exactly the way a broken parser
    # does.
    #
    # **An absent label has more than one cause, and this test does not classify them.** An
    # earlier comment here claimed two outcomes "read differently" when they did not, and the
    # version after it claimed three were separable by whether a 43-character URL-safe token
    # appears anywhere in the log. That is not a sound discriminator either, in both directions: a
    # rewording that prints `password=<token>` leaves the disclosure intact with no whitespace-
    # delimited token to find, and any unrelated value of that shape elsewhere in the log reads as
    # a disclosure that is actually gone. Claiming nothing else in that output can have the shape
    # was an assertion nobody had measured.
    #
    # So the failure **reports both observations and names the authoritative place to look**,
    # rather than deciding. `src/oaf_api/db/bootstrap.py` is what settles whether the disclosure
    # still happens; a log heuristic is not, and two patches to it were two attempts to make one
    # the equal of the other.
    lines = install.logs("bootstrap").splitlines()
    labels = [i for i, line in enumerate(lines) if "oaf_maint password (shown once" in line]
    if not labels:
        # A hint, explicitly not a verdict: `search`, not `fullmatch` on split fields, so a value
        # with punctuation against it still counts -- at the cost of also matching a 43-character
        # run inside something longer. Both directions of that error are why this is not a
        # classification.
        hint = sum(1 for line in lines if GENERATED.search(line))
        raise AssertionError(
            "the maintenance password label was not printed, so this test could not harvest the "
            f"credential it exists to search for. Lines holding a token-shaped run: {hint} -- a "
            "hint only, reliable in neither direction. Read `src/oaf_api/db/bootstrap.py` to "
            "establish which "
            "of these happened before changing anything here: the label wording moved (repair the "
            "anchor), or the disclosure was REMOVED -- which is an improvement, and would mean "
            "this test needs a new method, because it cannot prove a secret is off disk by "
            "harvesting a secret nobody prints."
        )
    assert len(labels) == 1, (
        f"bootstrap printed the maintenance password label {len(labels)} times, expected 1"
    )
    following = [line for line in lines[labels[0] + 1 :] if line.strip()]
    assert following, "the maintenance password label was the last line; no value followed it"
    # The last whitespace-separated field, because `compose logs` prefixes each line with
    # `<service>-1  | ` and the token itself contains no spaces.
    secret = following[0].split()[-1]
    # The parse, checked before it is used as a needle: a truncated or empty capture would make
    # the search below trivially find nothing, and this test would pass by not looking.
    assert GENERATED.fullmatch(secret), "the printed password was not parsed whole"
    # On stdin, never in argv: an argument is in the container's process list and in the daemon's
    # record of the exec, which is a second copy of exactly what this test says must not exist.
    found = install.run_in("api", "grep", "-r", "-l", "-F", "-f", "-", "/run/oaf", stdin=secret)
    # Three outcomes, and only one of them is a pass. 0 is a match, 1 is "no match", 2 is "I could
    # not look" -- an unreadable path, a missing directory -- which must never read as absence.
    assert found.returncode == 1, (
        f"grep answered {found.returncode} rather than 1 (no match): {found.stderr[:200]}"
    )
    assert found.stdout == "", "the maintenance password is readable from a service container"
    # The negative above has a positive control: the same search, in the same place, for a value
    # that IS on the volume. Without it, a grep that cannot see the mount at all passes.
    own = install.run_in("api", "cat", "/run/oaf/secrets/oaf_app.password")
    assert own.returncode == 0, own.stderr
    control = install.run_in(
        "api", "grep", "-r", "-l", "-F", "-f", "-", "/run/oaf", stdin=own.stdout
    )
    assert control.returncode == 0, "the search cannot see the volume it is meant to be searching"
    assert "/run/oaf/secrets/oaf_app.password" in control.stdout


#: The volume ADR 0010 point 7 puts every login password on, by its key in the compose file.
SECRETS_VOLUME = "oaf-secrets"


def declared_secrets(config: dict[str, object]) -> dict[str, frozenset[str]]:
    """``{service: the names in the secrets volume its compose entry mounts}``, for EVERY service.

    Derived from the resolved compose file, never from a roster: a roster is a second copy of the
    fact, and the predecessor of these assertions failed by comparing a container against one.
    A whole-volume mount declares the whole volume, which is ``EXPECTED_PASSWORD_FILES`` --
    pinned as an equality against the volume itself by
    ``test_first_boot_writes_one_login_per_service_and_no_superuser_password``.

    A declaration this cannot classify raises rather than counting as nothing: "this service
    declares nothing" is one of the answers the caller asserts on.
    """
    services = config.get("services")
    assert isinstance(services, dict), "the resolved compose file declares no services"
    declared: dict[str, frozenset[str]] = {}
    for name, body in services.items():
        names: set[str] = set()
        for mount in (body or {}).get("volumes") or []:
            if not isinstance(mount, dict):
                raise AssertionError(f"{name}: unresolved volume entry {mount!r}")
            if mount.get("type") != "volume" or mount.get("source") != SECRETS_VOLUME:
                continue
            subpath = (mount.get("volume") or {}).get("subpath") or ""
            if not subpath:
                names |= EXPECTED_PASSWORD_FILES
            elif subpath in EXPECTED_PASSWORD_FILES:
                names.add(subpath)
            else:
                raise AssertionError(
                    f"{name}: mounts {SECRETS_VOLUME} subpath {subpath!r}, which is not one of the "
                    "volume's files; this test does not know what that declares"
                )
        declared[str(name)] = frozenset(names)
    return declared


def nonconforming(
    declared: dict[str, frozenset[str]], measured: dict[str, tuple[str, frozenset[str]]]
) -> dict[str, dict[str, list[str]]]:
    """Every **container** whose runtime set is not EQUAL to its service's declared set.

    ``measured`` is ``{container: (service, names it mounts)}``, so a service with two
    containers is two entries and each must conform on its own. Every declared service must have
    at least one container, and no container may belong to an undeclared service: a service that
    was never measured would otherwise conform by absence.

    **An equality, and it must stay one.** "Contains its three" is true of a container that
    mounts three files and of one that mounts eight hundred, so a subset check here would pass a
    service handed the whole volume -- the exact fault oaf-api#323 was filed for. Both directions
    are reported: ``extra`` is a widened mount, ``missing`` a narrowed one.
    """
    services = {service for service, _ in measured.values()}
    assert services == set(declared), (
        f"declared but no container: {sorted(set(declared) - services)}; "
        f"a container of an undeclared service: {sorted(services - set(declared))}"
    )
    return {
        container: {
            "missing": sorted(declared[service] - seen),
            "extra": sorted(seen - declared[service]),
        }
        for container, (service, seen) in measured.items()
        if seen != declared[service]
    }


def _write_override(path: Path, service: str, volumes: str) -> Path:
    path.write_text(f"services:\n  {service}:\n    volumes: {volumes}\n")
    return path


def test_each_service_mounts_exactly_the_secrets_its_compose_declares(
    install: Install, tmp_path: Path
) -> None:
    """ADR 0020 point 3 and ADR 0010 point 7, **as conformance**: every container of every
    service mounts from ``oaf-secrets`` exactly the set the generated compose file declares for
    that service -- an equality per container, and a service that declares nothing mounts
    **nothing** from it.

    **This proves conformance, not minimality.** The expectation is derived from the compose file,
    so this can only ever show that the install matches its declaration; it cannot audit the
    declaration. Whether each declared password is one that service actually needs is oaf-api#323
    *Claim B*: a written per-service reconciliation, reviewed by a person against those ADRs and
    recorded beside the mounts in the glue repository's ``scripts/gen_compose.py``. Until that
    review exists, a green run here says "the mounts are the ones declared" and nothing more.

    **Where the runtime side comes from** (``Install.exposure``), for each container the install
    actually created, found by the project label:

    * a **running** container: its own ``/proc/self/mountinfo``, read with ``docker exec``;
    * a container that **exited** (the one-shots): ``docker inspect`` of that same container,
      whose mounts were fixed at creation -- never a new container standing in for it.

    Either way a mount of the volume counts whatever its target, and a mount of an **ancestor**
    of the volume's data directory counts as exposing all of it and always fails.

    **Then four planted controls**, because an equality that has only ever seen correct mounts
    proves nothing. Each starts one extra container of a service with an override while the
    declaration stays as read, measures it running and again after it is killed -- so both
    sources are exercised -- and each must turn **that container** red and no other: widen a
    service to the whole volume, give a service that declares nothing one file, narrow a service
    by one file, and bind an ancestor of the volume into a service.
    """
    assert install.up().returncode == 0
    config = install.config()
    volumes = config.get("volumes")
    assert isinstance(volumes, dict) and SECRETS_VOLUME in volumes, volumes
    facts = install.volume_facts(str(volumes[SECRETS_VOLUME]["name"]))
    # What a whole-volume mount exposes, measured, is what the declaration assumes it holds.
    assert facts.contents == EXPECTED_PASSWORD_FILES
    declared = declared_secrets(config)
    # Both branches exist in this install, so both are exercised rather than vacuously true.
    assert [s for s, names in declared.items() if names], "no service declares a secret mount"
    assert [s for s, names in declared.items() if not names], "every service declares one"

    containers = install.project_containers()
    # Both sources are used, or one of them is untested by this run.
    states = {state == "running" for _, _, state, _ in containers}
    assert states == {True, False}, f"container states: {containers}"
    measured = {
        name: (service, install.exposure(cid, state, facts))
        for cid, name, state, service in containers
    }
    assert nonconforming(declared, measured) == {}

    # ------------------------------------------------------------------- planted controls
    # Named services, each checked for the premise its control needs; none has a fixed address,
    # which a second container of it would collide with.
    widened, empty, narrowed = "auth", "ui", "api"
    assert declared[widened] and declared[widened] != EXPECTED_PASSWORD_FILES, declared[widened]
    assert declared[empty] == frozenset(), declared[empty]
    assert len(declared[narrowed]) > 1, declared[narrowed]
    dropped = sorted(declared[narrowed])[0]
    services = config["services"]
    assert isinstance(services, dict)
    kept = [
        mount
        for mount in services[narrowed]["volumes"]
        if not (
            mount.get("source") == SECRETS_VOLUME
            and (mount.get("volume") or {}).get("subpath") == dropped
        )
    ]
    assert len(kept) == len(services[narrowed]["volumes"]) - 1
    volume_dir = str(Path(facts.data).parent)

    def whole(names: frozenset[str]) -> dict[str, list[str]]:
        return {"missing": [], "extra": sorted(EXPECTED_PASSWORD_FILES - names)}

    plants = [
        # Widen: the whole volume, appended at a target of its own.
        (
            "widen",
            widened,
            json.dumps([{"type": "volume", "source": SECRETS_VOLUME, "target": "/planted"}]),
            whole(declared[widened]),
        ),
        # From nothing to one file, by subpath, the way the generator mounts one.
        (
            "from-nothing",
            empty,
            json.dumps(
                [
                    {
                        "type": "volume",
                        "source": SECRETS_VOLUME,
                        "target": "/planted/oaf_app.password",
                        "read_only": True,
                        "volume": {"subpath": "oaf_app.password"},
                    }
                ]
            ),
            {"missing": [], "extra": ["oaf_app.password"]},
        ),
        # Narrow: the service's own list, minus one file. `!override` replaces the list rather
        # than merging into it, which is the only way an override can take a mount away.
        ("narrow", narrowed, "!override " + json.dumps(kept), {"missing": [dropped], "extra": []}),
        # An ancestor: the volume's own directory, one level above `_data`, read-only.
        (
            "ancestor",
            widened,
            json.dumps(
                [{"type": "bind", "source": volume_dir, "target": "/planted", "read_only": True}]
            ),
            None,  # checked by shape below: the reported path differs between the two sources
        ),
    ]
    for label, service, mounts, expected in plants:
        planted = install.with_plant(_write_override(tmp_path / f"{label}.yaml", service, mounts))
        name = f"{install.project}-planted-{label}"
        cid = planted.start_planted(service, name)
        try:
            for source in ("running", "exited"):
                if source == "exited":
                    subprocess.run(["docker", "kill", cid], check=True, capture_output=True)  # noqa: S603, S607
                state = subprocess.run(  # noqa: S603, S607
                    ["docker", "inspect", "-f", "{{.State.Status}}", cid],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                assert (state == "running") == (source == "running"), (label, state)
                seen = install.exposure(cid, state, facts)
                got = nonconforming(declared, {**measured, name: (service, seen)})
                if expected is None:
                    assert list(got) == [name], f"{label}/{source}: {got}"
                    assert got[name]["missing"] == [], f"{label}/{source}: {got}"
                    extra = got[name]["extra"]
                    assert len(extra) == 1 and extra[0].startswith(ANCESTOR), extra
                    assert extra[0].endswith(f"volumes/{facts.name}"), extra
                else:
                    assert got == {name: expected}, f"the {label} control, {source}: {got}"
        finally:
            subprocess.run(["docker", "rm", "-f", cid], check=False, capture_output=True)  # noqa: S603, S607
