# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two deployments the cross-site session gate runs against, and the deselection until it runs.

**What this suite is for.** ADR 0009 point 3 derives the refresh cookie's ``SameSite`` from the
deployment: *same site* gets ``Strict``, *cross site* gets ``None; Partitioned``. The ADR's own
status line calls that a **phase 1 gate** and names two things it has not checked — ``Partitioned``
cookie handling (point 3) and ``http://localhost`` as a secure context (point 11). The two layouts
below are those two questions, not a test and a control: the cross-site layout asks point 3, the
same-site ``localhost`` layout asks point 11.

**Run with ``--e2e`` and nowhere else.** Everywhere else these are **deselected, never skipped**.
The distinction is the whole reason the flag exists: a skip is reported as a skip and reads, at a
glance and in a count, as a suite that ran and was fine; a deselection is reported as a deselection
and the number says so. oaf-api#132's Done-when asks for **0 skipped** for exactly that reason.

**Why a flag and not ``-m "not e2e"`` in ``addopts``** -- the same reason ``tests/commands`` gives
for ``--install``, and it is not a style preference: a marker expression in ``addopts`` is
*replaceable*. ``pytest -m "not slow"`` is one ``-m``, the last one wins, and the exclusion is gone
-- so an ordinary run would start pulling images and browsers. A flag cannot be switched off by a
command line that was about something else.

**What this suite needs, and what it does when it is missing.** The UI is the published ``oaf-ui``
image **pinned by digest** (:data:`UI_IMAGE_ENV`), never a local build and never a tag: a local
build is not the artifact that ships, and a tag moves under the run. When the image is not supplied
the fixtures raise :class:`pytest.UsageError` rather than skipping, because a cross-site session
test that never reached a browser has not passed.

**It has not been run, and that is not a detail to find out later** (measured 2026-11-13 on two
machines). Pulling the pinned image needs a credential carrying ``read:packages``; no token
available has one. ``gh`` reports scopes ``admin:public_key, gist, read:org, repo``; the stored
stored ghcr credential answers **403** for ``oaf-ui`` and ``oaf-api`` alike; the runner host has no
``ghcr.io`` entry at all. ``tests/commands/conftest.py`` records the same wall for oaf-api on
2026-11-05, and oaf-api#247 answered it by moving that suite into a workflow where a runner-scoped
token exists. So **read the fixtures below as the shape, not as something measured** -- the same
standing this repository already gives the install fixtures. The decision on which route this
suite takes is on oaf-api#132.

**Containers are ``oaf-smoke-<id>``**, one project per test, and the teardown asserts that neither a
container nor a volume of that project survives it. The prefix is overridable because the teardown
**deletes by name on a shared host**: a bare ``oaf-smoke-`` would match another session's live
project and remove it.
"""

from __future__ import annotations

import json
import os
import subprocess
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

#: The published oaf-ui image to serve, **pinned by digest**. Never a tag: a tag is resolved at pull
#: time, so two runs quoting "the same image" can be two different builds, and the Done-when asks
#: for the sha the run used.
UI_IMAGE_ENV = "OAF_E2E_UI_IMAGE"
#: The api image under test. Separate from the UI's so a run can pin one and build the other.
API_IMAGE_ENV = "OAF_E2E_API_IMAGE"

#: Per-run project prefix. The teardown removes by name and the host is shared between sessions.
PROJECT_PREFIX = os.environ.get("OAF_E2E_PROJECT_PREFIX") or "oaf-smoke-"

#: The three engines. WebKit is the one the ADR is unsure about; it is **not** Safari, and the
#: difference is recorded on the issue rather than buried here: Playwright's WebKit on Linux is a
#: WebKit build with Playwright's patches and no Apple ITP/CHIPS stack, so a result from it is
#: evidence about that build. The ADR's sentence is about Safari.
BROWSERS = ("chromium", "firefox", "webkit")


@dataclass(frozen=True)
class Layout:
    """One deployment topology, and the question ADR 0009 asks of it."""

    name: str
    ui_origin: str
    api_origin: str
    #: What point 3 derives for this topology. Written out rather than computed from the code under
    #: test: a value derived from the resolver would agree with it however the resolver changed.
    expected_samesite: str
    #: The ADR point this layout is the gate for.
    adr_point: str

    @property
    def config_json(self) -> dict[str, str]:
        """The ``/config.json`` the oaf-ui image reads: its API origin, per layout."""
        return {"apiBaseUrl": self.api_origin}


#: Cross site: different registrable domains, so point 3 gives ``None; Partitioned``.
CROSS_SITE = Layout(
    name="cross_site",
    ui_origin="https://ui.oaf.test:8443",
    api_origin="https://api.other.test:8444",
    expected_samesite="None",
    adr_point="point 3 (Partitioned)",
)
#: Same site: the documented default, and point 11's ``http://localhost`` question.
SAME_SITE = Layout(
    name="same_site",
    ui_origin="http://localhost:5173",
    api_origin="http://localhost:8000",
    expected_samesite="Strict",
    adr_point="point 11 (http://localhost as a secure context)",
)

LAYOUTS = (CROSS_SITE, SAME_SITE)


def _required(name: str, what: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise pytest.UsageError(
            f"{name} is not set, so there is no {what} to test against. This suite serves the "
            f"published oaf-ui image pinned by digest; see oaf-api#132 for why no developer host "
            f"can pull it today. This is an error and not a skip: a cross-site session test that "
            f"never reached a browser has not passed."
        )
    return value


def _require_digest(reference: str) -> str:
    """Refuse a tag. The ticket says pinned by sha, and a tag cannot keep that promise."""
    if "@sha256:" not in reference:
        raise pytest.UsageError(
            f"{UI_IMAGE_ENV}={reference!r} is not pinned by digest. A tag is resolved at pull "
            f"time, so the sha this run reports would not be the sha it tested. Pass "
            f"ghcr.io/openagenticframework/oaf-ui@sha256:<digest>."
        )
    return reference


@dataclass
class Deployment:
    """One disposable two-origin deployment, torn down with its volumes."""

    project: str
    layout: Layout
    workdir: Path
    #: The oaf-ui image this deployment serves, pinned by digest. Held on the deployment rather
    #: than read from the environment again at use: the fixture already refused a tag, and a
    #: second read could pick up a different value than the one that was checked.
    ui_image: str
    #: The api image under test.
    api_image: str

    def _compose(self, *argv: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - a fixed program and a generated project name
            # `--env-file /dev/null`: a .env beside the compose file -- a developer's, a runner's,
            # a leftover -- cannot supply a value this deployment is being tested without.
            [
                "docker",
                "compose",
                "--env-file",
                "/dev/null",
                "-p",
                self.project,
                "-f",
                str(self.workdir / "compose.yaml"),
                *argv,
            ],
            capture_output=True,
            text=True,
            check=check,
            timeout=600,
        )

    def containers(self) -> list[str]:
        out = self._compose("ps", "-a", "--format", "json", check=False).stdout.strip()
        return [json.loads(line)["Name"] for line in out.splitlines() if line]

    def volumes(self) -> list[str]:
        out = subprocess.run(  # noqa: S603 - a fixed program
            ["docker", "volume", "ls", "--format", "{{.Name}}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        return [name for name in out.split() if name.startswith(f"{self.project}_")]

    def down(self) -> None:
        self._compose("down", "-v", "--remove-orphans", check=False)


@pytest.fixture(params=LAYOUTS, ids=lambda layout: layout.name)
def layout(request: pytest.FixtureRequest) -> Layout:
    """Each of the two topologies ADR 0009's gate names."""
    chosen: Layout = request.param
    return chosen


@pytest.fixture
def deployment(layout: Layout, tmp_path: Path) -> Iterator[Deployment]:
    """Refuse, naming what is missing: **this fixture does not bring a deployment up yet.**

    It validated its inputs and yielded, and `_compose` ran only in teardown -- so `page.goto`
    reached nothing and every case would have failed at the first navigation, with a timeout that
    reads like a browser fault rather than a fixture that was never finished. Found in review.

    It refuses instead of yielding, because the three states this suite distinguishes are only
    meaningful against a running deployment: with nothing serving, "signed out and silent" is what
    every engine produces, and that is the state the gate is supposed to catch. A fixture that
    cannot start the thing must not let the assertions run at all.

    **What is still needed** -- none of it is in oaf-api#132's three named files, which is why it
    is surfaced on the issue rather than guessed at here:

    * a compose file for the two origins per layout, serving ``ui_image`` with this layout's
      ``/config.json`` and ``api_image`` behind it;
    * TLS for the cross-site layout: ``ui.oaf.test:8443`` and ``api.other.test:8444`` are
      self-signed and need name resolution on the host running the browsers;
    * a seeded user to sign in as, and where its credentials come from.
    """
    raise pytest.UsageError(
        "tests/e2e: the deployment fixture is not implemented -- it cannot bring up the two "
        "origins this gate signs in against, so no case can run. oaf-api#132 names three files "
        "and none of them is a compose file; the missing pieces (compose for both layouts, TLS "
        "and name resolution for the cross-site origins, and a seeded user) are listed on that "
        "issue. This refuses rather than yielding, because against nothing-serving every engine "
        "produces 'signed out and silent', which is precisely the defect this suite exists to "
        "catch -- so an unfinished fixture would manufacture the failure it is meant to detect."
    )
    # Unreachable until the above lands; kept so the teardown contract stays visible.
    ui_image = _require_digest(_required(UI_IMAGE_ENV, "oaf-ui image"))
    api_image = _require_digest(_required(API_IMAGE_ENV, "api image"))
    project = f"{PROJECT_PREFIX}{uuid.uuid4().hex[:8]}"
    # The per-layout /config.json is a fixture of this test, named in the Done-when, so it is
    # written where the run can show it rather than baked into the image.
    (tmp_path / "config.json").write_text(json.dumps(layout.config_json, indent=2) + "\n")
    running = Deployment(
        project=project,
        layout=layout,
        workdir=tmp_path,
        ui_image=ui_image,
        api_image=api_image,
    )
    try:
        yield running
    finally:
        running.down()
        left, volumes = running.containers(), running.volumes()
        assert left == [], f"{project}: containers left behind: {left}"
        assert volumes == [], f"{project}: volumes left behind: {volumes}"


# --- what an e2e run must have selected -------------------------------------------------------

#: Written out, like ``INSTALL_TESTS`` next door and for the same measured reason: ``-m e2e`` that
#: selects **nothing** exits 5 and is a failure, but one that selects *some* of them -- a rename, a
#: merge that dropped a case -- exits 0 and reads exactly like a passing gate. Zero announces
#: itself; a short count does not.
E2E_TESTS = ("test_cross_site_session_survives_reload_or_says_why",)

#: 3 engines x 2 layouts, **written out and never derived from BROWSERS or LAYOUTS**.
#:
#: It was ``len(BROWSERS) * len(LAYOUTS)`` first, which is the obvious spelling and **cannot
#: fail**: deleting ``"webkit"`` from BROWSERS moves this constant to 4 in the same instant, the
#: run collects 4, the two agree and the gate passes having dropped the engine it exists for.
#: Measured 2026-11-13 by doing exactly that -- the check below returned **exit 0** on the
#: mutation its own error message describes, and the same held for deleting a layout. An
#: expectation computed from the thing it checks has no reader.
EXPECTED_CASES = 6
#: The engines and layouts, written out for the same reason, so a changed tuple is **reported**
#: rather than absorbed. These are what the gate's published result is quoted against.
EXPECTED_BROWSERS = ("chromium", "firefox", "webkit")
EXPECTED_LAYOUT_NAMES = ("cross_site", "same_site")


#: This directory. Used to decide what the suite owns, so the answer does not depend on a
#: decorator that can be deleted.
HERE = Path(__file__).resolve().parent


def _e2e_names(items: list[pytest.Item]) -> list[str]:
    return sorted(
        {
            getattr(item, "originalname", item.name)
            for item in items
            if item.get_closest_marker("e2e") is not None
        }
    )


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Deselect unless ``--e2e``; then refuse unless the selection is exactly what is expected.

    ``trylast`` so pytest's own marker filtering has already run and the item list is the one the
    run would have used. A ``UsageError`` rather than a failing test, because there is no test to
    fail when the **selection** is what is wrong, and it exits before a single container starts.
    """

    # **Membership of this directory, not the marker, decides what this suite owns.** The marker
    # was the only test before, and deleting it escaped the whole mechanism in both directions,
    # measured 2026-11-13: without the flag the cases were no longer deselected and ran in the
    # ordinary suite; with it, `selected` came back empty and the hook returned before every check
    # below. One edit disabled all of it, and a green run looked normal either way. A file under
    # tests/e2e cannot stop being this suite's by losing a decorator.
    def mine(item: pytest.Item) -> bool:
        return item.get_closest_marker("e2e") is not None or HERE in Path(str(item.fspath)).parents

    if not config.getoption("--e2e"):
        keep = [item for item in items if not mine(item)]
        dropped = [item for item in items if mine(item)]
        if dropped:
            config.hook.pytest_deselected(items=dropped)
            items[:] = keep
        return
    unmarked = sorted(
        {
            getattr(item, "originalname", item.name)
            for item in items
            if mine(item) and item.get_closest_marker("e2e") is None
        }
    )
    if unmarked:
        raise pytest.UsageError(
            f"these tests/e2e cases carry no `e2e` marker: {unmarked}. The marker is what keeps "
            "them out of an ordinary run, so an unmarked case here both runs when it should not "
            "and slips past every check below."
        )
    chosen = [item for item in items if item.get_closest_marker("e2e") is not None]
    selected = _e2e_names(items)
    if not selected:
        return
    missing = sorted(set(E2E_TESTS) - set(selected))
    unexpected = sorted(set(selected) - set(E2E_TESTS))
    if missing or unexpected:
        raise pytest.UsageError(
            f"an e2e run selected {len(selected)} test(s), expecting {len(E2E_TESTS)} by name. "
            f"Missing: {missing or 'none'}. Not in E2E_TESTS: {unexpected or 'none'}. "
            "Either a test lost its marker or was renamed without updating E2E_TESTS in "
            "tests/e2e/conftest.py -- and a short selection exits 0 and reads like a passing gate."
        )
    if tuple(BROWSERS) != EXPECTED_BROWSERS:
        raise pytest.UsageError(
            f"this suite runs engines {tuple(BROWSERS)}; the gate is written against "
            f"{EXPECTED_BROWSERS}. Change both in the same commit and say on oaf-api#132 which "
            "engine stopped being covered. ADR 0009's open question is about webkit in "
            "particular, so dropping it quietly is the one change that must not pass here."
        )
    if tuple(a.name for a in LAYOUTS) != EXPECTED_LAYOUT_NAMES:
        raise pytest.UsageError(
            f"this suite runs layouts {tuple(a.name for a in LAYOUTS)}; the gate is written "
            f"against {EXPECTED_LAYOUT_NAMES}. The two layouts are ADR 0009's two separate open "
            "questions -- point 3 and point 11 -- so losing one silently drops a question, not a "
            "duplicate."
        )
    if len(chosen) != EXPECTED_CASES:
        raise pytest.UsageError(
            f"an e2e run collected {len(chosen)} cases, expecting {EXPECTED_CASES} "
            f"({len(BROWSERS)} engines x {len(LAYOUTS)} layouts: "
            f"{', '.join(BROWSERS)} across {', '.join(a.name for a in LAYOUTS)}). "
            "A parametrisation that lost an engine or a layout still passes, with a count nobody "
            "reads -- and the engine most likely to be dropped is webkit, which is the one this "
            "gate exists for."
        )
    # A skipped test is COLLECTED, so the count above cannot see one: the name is selected and the
    # body never runs. A skip is also the first thing anyone reaches for to make a red gate green.
    not_running = sorted(
        getattr(item, "originalname", item.name)
        for item in chosen
        if any(item.get_closest_marker(m) is not None for m in ("skip", "skipif", "xfail"))
    )
    if not_running:
        raise pytest.UsageError(
            f"these e2e tests carry a skip, skipif or xfail marker: {not_running}. All three leave "
            "the name selected, the body unexecuted and the run exiting 0, so all three read as a "
            "gate that passed. If an engine cannot run, say so on oaf-api#132 rather than here."
        )


def pytest_addoption(parser: pytest.Parser) -> None:
    """``--e2e``: run the cross-site session gate. Nothing else turns it on."""
    parser.addoption(
        "--e2e",
        action="store_true",
        default=False,
        help=(
            "run the ADR 0009 cross-site session gate: Playwright across chromium, firefox and "
            f"webkit against two layouts. Needs {UI_IMAGE_ENV} (pinned by digest) and "
            f"{API_IMAGE_ENV}; see oaf-api#132."
        ),
    )


def pytest_report_collectionfinish(
    config: pytest.Config, items: list[pytest.Item]
) -> list[str] | None:
    """Name the count in the run's own output, both directions, so nobody looks it up."""
    selected = _e2e_names(items)
    if selected:
        cases = len([i for i in items if i.get_closest_marker("e2e") is not None])
        return [f"e2e cases selected: {cases} of {EXPECTED_CASES} ({', '.join(selected)})"]
    if not config.getoption("--e2e"):
        return [
            f"e2e cases deselected: {EXPECTED_CASES} (pass --e2e to run them; they need docker, "
            f"Playwright and {UI_IMAGE_ENV} -- see oaf-api#132)"
        ]
    return None
