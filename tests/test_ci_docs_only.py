# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""OpenAgenticFramework#698 and #700: the decision that lets a pull request the heavy jobs cannot
test skip them, and the gate the four workflows carry.

Two halves.

**The rules**, in ``scripts/ci_docs_only.py``, including the ways of not knowing, which must all
answer ``false``; and this repository's own exception lists, including the enumeration of every
tracked ``*.md`` file that stops the deny list going quietly stale.

Two shapes answer ``true``. The documentation-only one is #698's. The second is #700's: a change
confined to workflow files this pull request cannot reach. Its ``on:`` blocks are read from the
BASE revision, so a pull request cannot be believed when it says a workflow is out of reach, and
from the HEAD revision too, so a pull request that GIVES a workflow a reachable trigger loses the
skip. Its tests are under "workflows this pull request cannot reach" below, and they are in THIS
file for the reason the third note gives -- the ``test`` job that runs it is ungated, so it runs on
exactly the pull requests both rules let through.

**The gate**, read as workflow text the way ``tests/test_workflows.py`` reads it. The shape this
guards is a gated job that stops reading the answer, or reads it without ``!cancelled()`` -- so a
*failed* ``changes`` job skips it, and GitHub counts a skipped required check as **passing**. Of the
five gated jobs, ``db-tests``, ``isolation`` and ``image`` are required status checks on ``main``
(measured 2026-11-29: ``Validate Repository Files``, ``test``, ``image``, ``guard``, ``db-tests``,
``openapi``, ``isolation``), so for those three the ``!cancelled()`` rule is the difference between
a change that was tested and one that merged because a decision job crashed.

The gated jobs are **listed**, not derived: every job in this repository is ``ubuntu-latest``, so
there is no runner label to read as glue reads ``self-hosted, heavy``. A list written against
today's jobs would pass for ever while a sixth heavy job was added beside it, so
``test_every_job_in_a_gated_workflow_is_classified`` requires the lists below to account for
**every** job in those four workflows: a new one fails this test until somebody decides which it is.

**And a third thing, because both halves above are only as strong as the job that runs them:** the
``test`` job of ``test.yml`` carries no gate, so this file runs on exactly the documentation-only
pull request its markdown inventory is about. That was true by accident rather than by assertion --
one ``--ignore`` of this path, or ``test`` later gaining ``db-tests``' gate, would switch the
inventory off without touching the inventory. ``test_an_ungated_job_runs_this_suite`` states it.
"""

import importlib.util
import re
import subprocess
import sys
from collections.abc import Callable
from fnmatch import fnmatch
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPT = ROOT / "scripts" / "ci_docs_only.py"

GATE = "(github.event_name != 'pull_request' || needs.changes.outputs.docs_only != 'true')"
PREFIX = "${{ !cancelled() && "

# The jobs that read the decision, and the jobs in the same workflows that must not. `changes`
# itself is neither.
GATED = {
    "test.yml": {"db-shard", "isolation"},
    "image.yml": {"image"},
    "e2e.yml": {"session-gate"},
    "install.yml": {"install"},
}
LIGHT = {
    "test.yml": {"test", "guard"},
    "image.yml": set[str](),
    "e2e.yml": set[str](),
    "install.yml": set[str](),
}
# `db-tests` reads the decision to REPORT it: it always runs, and fails unless the shards passed or
# the decision excuses them. tests/test_ci_select.py runs its script over every case.
REPORTS = {"test.yml": {"db-tests"}}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ci_docs_only", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


cdo = _load()


# --------------------------------------------------------------------------------- the rules


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "CONTRIBUTING.md",
        "SUPPORT.md",
        "docs/index.md",
        "docs/SPEC.md",
        "docs/development.md",
        "docs/i18n-es.md",
        "docs/platform.md",
        "docs/how-it-works.md",
        "docs/operations/install-evidence.md",
        "docs/operations/backup-restore.md",
        "docs/operations/bootstrap.md",
        # No image exists under docs/ today; the extension rule is what admits one.
        "docs/diagram.svg",
        "docs/img/flow.png",
    ],
)
def test_plain_documentation_is_light(path: str) -> None:
    assert cdo.classify(path)[0], path


@pytest.mark.parametrize(
    "path",
    [
        # Shipped runtime assets, loaded by m15_assistant/definition.py and asserted by
        # tests/m15/test_prompts.py inside db-tests. The entry src/ exists for these two.
        "src/oaf_api/m15_assistant/prompts/en.md",
        "src/oaf_api/m15_assistant/prompts/es.md",
        # Suite data.
        "tests/m01/fixtures/oidc/README.md",
        # Templates and the workflows' own prose.
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/pull_request_template.md",
        ".github/ISSUE_TEMPLATE/bug_report.md",
        "scripts/licences/notes.md",
        "measurements/results/2026-11-29.md",
        "platform-packages/README.md",
    ],
)
def test_markdown_that_is_not_documentation_is_heavy(path: str) -> None:
    assert not cdo.classify(path)[0], path


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/test.yml",
        "pyproject.toml",
        "uv.lock",
        "Dockerfile",
        "LICENSE",
        "NOTICE",
        "openapi/v1.json",
        "scripts/ci_docs_only.py",
        "src/oaf_api/main.py",
        # By extension: only .md anywhere, and .svg/.png under docs/, are light. Everything else
        # under docs/ is heavy -- docs/_config.yml is the one that exists.
        "docs/_config.yml",
        "docs/a.txt",
        "docs/a.json",
        "docs/a.py",
        "docs/a.sh",
        "docs/Makefile",
        "docs/a.jpg",
        "logo.svg",
        "assets/a.png",
        # Case-sensitively: an unexpected spelling is a reason to run, not to skip.
        "README.MD",
        "docs/a.SVG",
        "docs/a.PNG",
        "docs.md.bak",
        "docsx/a.md.txt",
    ],
)
def test_everything_else_is_heavy(path: str) -> None:
    assert not cdo.classify(path)[0], path


def test_a_prefix_is_a_directory_not_a_string_prefix() -> None:
    # `srcs/` is not `src/`, and `tests-old/` is not `tests/`. Both are plain documentation.
    assert cdo.classify("srcs/notes.md")[0]
    assert cdo.classify("tests-old/notes.md")[0]


def test_heavy_docs_is_empty_because_no_check_here_reads_a_page() -> None:
    """The derived list, asserted so that emptying it by accident is not the same as deriving it.

    Every reference to a ``docs/`` path in ``scripts/``, ``tests/``, ``src/`` and the workflows is
    prose -- a comment or an error message pointing a person at a document. The only check that
    reads markdown is the ``Validate markdown files`` step of ``ci.yml``, which is light, is never
    gated, and lints ``**/*.md`` on every pull request. If that ever stops being true, this
    assertion is the place that has to change, with the new path added to ``HEAVY_DOCS``.
    """
    assert cdo.HEAVY_DOCS == ()
    ci = (WORKFLOWS / "ci.yml").read_text()
    assert "globs: '**/*.md'" in ci
    validate = ci.split("\n  validate:\n", 1)[1]
    assert "needs.changes" not in validate, "the markdown lint must not be gated"


def _tracked_markdown() -> list[str]:
    r = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.md", "*.MD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, f"git ls-files could not answer: {r.stderr}"
    paths = [p for p in r.stdout.split("\0") if p]
    assert len(paths) >= 20, f"too few markdown files to be the whole list: {paths}"
    return paths


def test_every_tracked_markdown_file_outside_docs_and_the_root_is_heavy() -> None:
    """The deny list's silent failure mode, made loud.

    ``HEAVY_MD_DIRS`` is a deny list, so a ``*.md`` added in a directory nobody listed is light by
    default -- and nothing would say so. This classifies every tracked markdown file in the
    repository and requires anything that is neither at the root nor under ``docs/`` to be heavy.
    Adding one somewhere new fails here, in a light job, and the fix is a decision recorded in
    ``scripts/ci_docs_only.py`` rather than a default nobody chose.
    """
    stray = [
        p
        for p in _tracked_markdown()
        if "/" in p and not p.startswith("docs/") and cdo.classify(p)[0]
    ]
    assert stray == [], (
        "these markdown files are outside docs/ and classified light, so a change to one would "
        f"skip db-tests, isolation and image: {stray}. Name their directory in HEAVY_MD_DIRS, or "
        "say in scripts/ci_docs_only.py why it is documentation."
    )


def test_the_markdown_under_docs_and_the_root_is_light() -> None:
    light = [p for p in _tracked_markdown() if not p.startswith("docs/") and "/" not in p]
    assert light, "the root markdown files are what a documentation pull request usually touches"
    for path in light + [p for p in _tracked_markdown() if p.startswith("docs/")]:
        assert cdo.classify(path)[0], path


@pytest.mark.parametrize(
    ("paths", "docs_only"),
    [
        (["README.md"], True),
        (["docs/index.md", "docs/operations/bootstrap.md"], True),
        (["docs/index.md", "pyproject.toml"], False),
        (["docs/index.md", "src/oaf_api/m15_assistant/prompts/en.md"], False),
        (["docs/_config.yml"], False),
        ([], False),
    ],
)
def test_decide(paths: list[str], docs_only: bool) -> None:
    assert cdo.decide(paths)[0] is docs_only


# --------------------------------------------------- the script end to end, on a throwaway repo


class _Repo:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.env = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(path),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.com",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }

    def git(self, *args: str) -> str:
        r = subprocess.run(
            ["git", *args], cwd=self.path, env=self.env, capture_output=True, text=True
        )
        assert r.returncode == 0, f"git {args}: {r.stderr}"
        return r.stdout.strip()

    def commit(self, files: dict[str, str]) -> str:
        for name, text in files.items():
            (self.path / name).parent.mkdir(parents=True, exist_ok=True)
            (self.path / name).write_text(text)
            self.git("add", "--", name)
        self.git("commit", "-q", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def report(self, *args: str, output: Path | None = None) -> list[str]:
        """Every line the script printed, not only the decision."""
        env = dict(self.env)
        if output is not None:
            env["GITHUB_OUTPUT"] = str(output)
        r = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), *args],
            cwd=self.path,
            env=env,
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, r.stderr
        return r.stdout.splitlines()

    def run(self, *args: str, output: Path | None = None) -> str:
        return self.report(*args, output=output)[-1]


@pytest.fixture
def repo(tmp_path: Path) -> _Repo:
    r = _Repo(tmp_path)
    r.git("init", "-q", "-b", "main")
    r.commit({"pyproject.toml": "x\n", "docs/a.md": "a\n"})
    return r


def test_a_docs_only_range_is_true_and_reaches_github_output(repo: _Repo, tmp_path: Path) -> None:
    base = repo.git("rev-parse", "HEAD")
    head = repo.commit({"docs/a.md": "b\n", "README.md": "c\n"})
    out = tmp_path / "out"
    assert repo.run(base, head, output=out) == "docs_only=true"
    assert out.read_text() == "docs_only=true\n"


def test_a_range_touching_a_shipped_prompt_is_false(repo: _Repo) -> None:
    base = repo.git("rev-parse", "HEAD")
    head = repo.commit({"docs/a.md": "b\n", "src/oaf_api/m15_assistant/prompts/en.md": "p\n"})
    assert repo.run(base, head) == "docs_only=false"


def test_a_rename_out_of_a_heavy_path_is_false(repo: _Repo) -> None:
    base = repo.git("rev-parse", "HEAD")
    repo.git("mv", "pyproject.toml", "docs/pyproject.md")
    repo.git("commit", "-q", "-m", "mv")
    assert repo.run(base, repo.git("rev-parse", "HEAD")) == "docs_only=false"


def test_the_base_is_the_merge_base_not_the_base_tip(repo: _Repo) -> None:
    """main moves on with a heavy change after the branch is cut; the branch is docs only."""
    repo.git("checkout", "-q", "-b", "topic")
    head = repo.commit({"docs/c.md": "c\n"})
    repo.git("checkout", "-q", "main")
    tip = repo.commit({"pyproject.toml": "moved\n"})
    assert repo.run(tip, head) == "docs_only=true"


def test_every_way_of_not_knowing_is_false(repo: _Repo, tmp_path: Path) -> None:
    base = repo.git("rev-parse", "HEAD")
    head = repo.commit({"docs/a.md": "b\n"})
    out = tmp_path / "out"
    cases: list[tuple[str, ...]] = [
        (),  # no arguments (a dispatch passes two empty ones)
        ("", ""),  # dispatch
        ("0" * 40, head),  # a new branch's push
        ("f" * 40, head),  # a base git does not have
        (base, "not-a-sha"),  # a malformed head
        (head, head),  # an empty range
    ]
    for args in cases:
        assert repo.run(*args, output=out) == "docs_only=false", args
    assert out.read_text() == "docs_only=false\n" * len(cases)


# ------------------------------- workflows this pull request cannot reach (#700)


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/e2e.yml",
        ".github/workflows/test.yml",
        ".github/workflows/a.yaml",
    ],
)
def test_a_workflow_file_is_recognised(path: str) -> None:
    assert cdo.is_workflow(path)


@pytest.mark.parametrize(
    "path",
    [
        # A composite action is reached by whatever workflow uses it: heavy, and #700 must not even
        # consider it.
        ".github/actions/setup/action.yml",
        # GitHub reads only files DIRECTLY in .github/workflows/, so a path one level deeper is not
        # a workflow and its `on:` block means nothing.
        ".github/workflows/lib/shared.yml",
        ".github/workflows/",
        # Right directory, wrong kind of file.
        ".github/workflows/README.md",
        ".github/workflows/notes.txt",
        # Not that directory at all.
        "workflows/test.yml",
        ".github/dependabot.yml",
        "src/oaf_api/main.py",
    ],
)
def test_what_is_not_a_workflow_file(path: str) -> None:
    assert not cdo.is_workflow(path)


@pytest.mark.parametrize(
    ("text", "triggers"),
    [
        # The block form, which is how every workflow in this repository is written.
        ("on:\n  workflow_dispatch:\n", {"workflow_dispatch"}),
        ("on:\n  push:\n    branches: [ main ]\n  pull_request:\n", {"push", "pull_request"}),
        # Filters indented under a trigger are not triggers.
        (
            "on:\n  workflow_dispatch:\n    inputs:\n      ui_ref:\n        required: false\n",
            {"workflow_dispatch"},
        ),
        # A nested key that happens to be an event name is still not a trigger.
        ("on:\n  schedule:\n    - cron: '30 2 * * *'\n  push:\n", {"schedule", "push"}),
        # The scalar and flow forms.
        ("on: push\n", {"push"}),
        ("on: [push, pull_request]\n", {"push", "pull_request"}),
        ("on: [ workflow_dispatch ]\n", {"workflow_dispatch"}),
        # The block-sequence form.
        ("on:\n  - push\n  - workflow_dispatch\n", {"push", "workflow_dispatch"}),
        # YAML 1.1 reads a bare `on` as the boolean true, so the quoted spellings are legal.
        ("'on':\n  workflow_call:\n", {"workflow_call"}),
        ('"on":\n  workflow_run:\n', {"workflow_run"}),
        # Keys before and after the block, and a comment at column 0 inside it.
        (
            "name: T\n\non:\n  workflow_dispatch:\n# column 0\n  push:\n\njobs:\n  a:\n",
            {"workflow_dispatch", "push"},
        ),
        # A trailing comment on an unquoted trigger line.
        ("on:\n  workflow_dispatch:  # by hand only\n", {"workflow_dispatch"}),
        ("on: push  # only this\n", {"push"}),
    ],
)
def test_the_trigger_reader_handles_these_forms(text: str, triggers: set[str]) -> None:
    assert cdo.workflow_triggers(text) == frozenset(triggers)


@pytest.mark.parametrize(
    "text",
    [
        # No `on:` key at all.
        "name: T\njobs:\n  a:\n",
        # Two of them: which one GitHub reads is not this reader's guess to make.
        "on:\n  push:\non:\n  workflow_dispatch:\n",
        # An `on:` with nothing under it.
        "on:\n\njobs:\n  a:\n",
        "on:\n",
        # A tab anywhere: illegal YAML indentation, so the block structure cannot be trusted.
        "on:\n\tworkflow_dispatch:\n",
        "name:\tT\non:\n  workflow_dispatch:\n",
        # An event name in a form this reader does not handle.
        "on:\n  Workflow_Dispatch:\n",
        "on:\n  workflow-dispatch:\n",
        "on: 'workflow_dispatch'\n",
        # A `#` inside a quoted scalar is not a comment, and rather than parse YAML quoting the
        # whole line is refused: an apostrophe anywhere in it is enough to answer "cannot tell".
        "on: push  # don't guess at this\n",
        'on: "workflow_dispatch"\n',
        "on: [workflow_dispatch, 'push']\n",
        "on: {workflow_dispatch: null}\n",
        "on: !!str push\n",
        "on: *triggers\n",
        "on: &anchor\n  workflow_dispatch:\n",
        "on:\n  <<: *base\n",
        "on: []\n",
        # A line in the block that is neither `name:` nor `- name`.
        "on:\n  workflow_dispatch\n",
        # `on:` indented, so it is some other mapping's key rather than the workflow's triggers.
        "jobs:\n  a:\n    on:\n      workflow_dispatch:\n",
    ],
)
def test_the_trigger_reader_refuses_to_guess(text: str) -> None:
    assert cdo.workflow_triggers(text) is None


def test_unreachable_triggers_is_an_allow_list_of_one() -> None:
    """Asserted so that widening it is a decision somebody makes here, with an argument.

    Every event name outside this set is reachable, including one GitHub has not invented yet. The
    script's comment says why ``schedule`` is deliberately outside it.
    """
    assert cdo.UNREACHABLE_TRIGGERS == frozenset({"workflow_dispatch"})


def test_every_workflow_in_this_repository_is_readable_by_the_trigger_reader() -> None:
    """The reader must agree with this repository's own formatting, on every file.

    A workflow whose ``on:`` block this reader cannot parse is heavy, which is safe -- and silent.
    This fails instead, in a light job, so an ``on:`` block written in a form the reader does not
    handle is a choice rather than a saving that quietly stopped happening.
    """
    files = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    assert len(files) >= 8, f"too few workflows to be the whole set: {files}"
    unreadable = [f.name for f in files if cdo.workflow_triggers(f.read_text()) is None]
    assert unreadable == [], (
        "the trigger reader cannot parse these workflows' `on:` blocks, so a bump to one of them "
        f"pays the full suite even when this pull request cannot reach it: {unreadable}"
    )


def test_the_two_dispatch_only_workflows_here_read_as_dispatch_only() -> None:
    """The rule, measured against the two files in this repository it exists for.

    Not an assertion about what their triggers OUGHT to be -- adding ``pull_request:`` to either is
    a legitimate change, and the right outcome then is that this test changes with it. It is an
    assertion that the reader agrees with the text, so the saving is real rather than theoretical.
    """
    for name in ("e2e.yml", "install.yml"):
        assert cdo.workflow_triggers((WORKFLOWS / name).read_text()) == frozenset(
            {"workflow_dispatch"}
        ), name


_DISPATCH = "on:\n  workflow_dispatch:\n"
_TRIGGERED = "on:\n  pull_request:\n    branches: [ main ]\n"


_Revs = tuple[Callable[[str], str | None], Callable[[], list[str]], Callable[[str], str | None]]


def _revs(base: dict[str, str], head: dict[str, str] | None = None) -> _Revs:
    """The three readers the rule takes, from a base revision and a head revision made of files.

    ``head`` defaults to ``base``: the change edits those files without touching their ``on:``
    blocks, which is the action-sha bump this rule exists for. The cases that DO change a trigger
    block pass both explicitly.
    """
    at_head = base if head is None else head
    return base.get, lambda: sorted(base), at_head.get


@pytest.mark.parametrize(
    ("paths", "base", "light", "reason"),
    [
        # The real case: oaf-api#672's shape, one dispatch-only workflow.
        (
            [".github/workflows/e2e.yml"],
            {".github/workflows/e2e.yml": _DISPATCH},
            True,
            "base on: workflow_dispatch -- cannot reach a pull request",
        ),
        # A workflow that DOES fire on a pull request: that workflow is what is running.
        (
            [".github/workflows/test.yml"],
            {".github/workflows/test.yml": _TRIGGERED},
            False,
            "base on: pull_request -- reachable by pull_request",
        ),
        # One reachable trigger beside workflow_dispatch is enough.
        (
            [".github/workflows/test.yml"],
            {".github/workflows/test.yml": "on:\n  workflow_dispatch:\n  push:\n"},
            False,
            "base on: push, workflow_dispatch -- reachable by push",
        ),
        # Something else can invoke these two.
        (
            [".github/workflows/r.yml"],
            {".github/workflows/r.yml": "on:\n  workflow_call:\n"},
            False,
            "base on: workflow_call -- reachable by workflow_call",
        ),
        (
            [".github/workflows/r.yml"],
            {".github/workflows/r.yml": "on:\n  workflow_run:\n    workflows: [ Test ]\n"},
            False,
            "base on: workflow_run -- reachable by workflow_run",
        ),
        # `schedule` is outside the allow list on purpose.
        (
            [".github/workflows/nightly.yml"],
            {".github/workflows/nightly.yml": "on:\n  schedule:\n    - cron: '0 2 * * *'\n"},
            False,
            "base on: schedule -- reachable by schedule",
        ),
        # An event name this rule has never heard of is reachable, not light.
        (
            [".github/workflows/x.yml"],
            {".github/workflows/x.yml": "on:\n  some_future_event:\n"},
            False,
            "base on: some_future_event -- reachable by some_future_event",
        ),
        # An `on:` block the reader will not guess at.
        (
            [".github/workflows/x.yml"],
            {".github/workflows/x.yml": "on: *triggers\n"},
            False,
            "base `on:` block cannot be parsed: cannot tell, so run",
        ),
        # A workflow this pull request ADDS has no trusted copy to read.
        (
            [".github/workflows/new.yml"],
            {".github/workflows/test.yml": _TRIGGERED},
            False,
            "no copy at the base revision: cannot tell, so run",
        ),
        # Declaring `workflow_call:` is what makes a `uses:` legal, so this case is already heavy by
        # its triggers; the reference check does not rest on that staying true.
        (
            [".github/workflows/r.yml"],
            {
                ".github/workflows/r.yml": _DISPATCH,
                ".github/workflows/caller.yml": _TRIGGERED
                + "jobs:\n  c:\n    uses: ./.github/workflows/r.yml\n",
            },
            False,
            "called as a reusable workflow by .github/workflows/caller.yml",
        ),
    ],
)
def test_the_reachability_rule(
    paths: list[str], base: dict[str, str], light: bool, reason: str
) -> None:
    got_light, lines = cdo.unreachable_workflows_only(paths, *_revs(base))
    assert got_light is light
    assert lines[-1] == f"{'light' if light else 'heavy'}  {paths[-1]}  ({reason})", lines


def test_several_dispatch_only_workflows_together_are_light() -> None:
    base = {".github/workflows/e2e.yml": _DISPATCH, ".github/workflows/install.yml": _DISPATCH}
    light, lines = cdo.unreachable_workflows_only(sorted(base), *_revs(base))
    assert light
    assert [line.split()[0] for line in lines[1:]] == ["light", "light"]


def test_one_reachable_workflow_makes_the_whole_change_heavy() -> None:
    base = {".github/workflows/e2e.yml": _DISPATCH, ".github/workflows/test.yml": _TRIGGERED}
    light, _ = cdo.unreachable_workflows_only(sorted(base), *_revs(base))
    assert not light


def test_a_mixed_change_does_not_reach_the_rule_at_all() -> None:
    """A workflow plus any other path stays heavy on the other path."""
    light, lines = cdo.unreachable_workflows_only(
        [".github/workflows/e2e.yml", "src/oaf_api/main.py"],
        *_revs({".github/workflows/e2e.yml": _DISPATCH}),
    )
    assert not light
    assert lines == ["heavy  <not every changed path is a workflow file: #700 cannot apply>"]


@pytest.mark.parametrize(
    "paths",
    [
        [],
        ["README.md"],
        ["src/oaf_api/main.py", "pyproject.toml"],
        # Right directory, not a workflow: the rule must not read its `on:` block.
        [".github/workflows/lib/shared.yml"],
        [".github/actions/setup/action.yml"],
    ],
)
def test_a_change_with_no_workflow_file_in_it_is_silent(paths: list[str]) -> None:
    revs = _revs({".github/workflows/e2e.yml": _DISPATCH})
    assert cdo.unreachable_workflows_only(paths, *revs) == (False, [])


def test_a_change_that_gives_a_workflow_a_reachable_trigger_is_heavy() -> None:
    """The hole base-alone leaves, and the reason the head copy is read at all.

    GitHub reads a `pull_request` run's workflow files from the HEAD of the branch, so a pull
    request that ADDS `pull_request:` to a dispatch-only workflow makes that workflow fire on
    itself -- while the base copy still says `workflow_dispatch` only. Both `install.yml` and
    `e2e.yml` carry a note saying `pull_request:` is to be put back, so this is a change somebody
    is going to make on purpose, not a hypothetical.
    """
    wf = ".github/workflows/install.yml"
    light, lines = cdo.unreachable_workflows_only(
        [wf], *_revs({wf: _DISPATCH}, {wf: _DISPATCH + "  pull_request:\n    branches: [ main ]\n"})
    )
    assert not light
    assert lines[-1] == (
        f"heavy  {wf}  (head on: pull_request, workflow_dispatch -- "
        "this change makes it reachable by pull_request)"
    ), lines


def test_a_head_copy_whose_triggers_cannot_be_read_is_heavy() -> None:
    """What it now fires on is unknown, which is a reason to run."""
    wf = ".github/workflows/e2e.yml"
    light, lines = cdo.unreachable_workflows_only(
        [wf], *_revs({wf: _DISPATCH}, {wf: "on: *triggers\n"})
    )
    assert not light
    assert lines[-1] == (
        f"heavy  {wf}  (head `on:` block cannot be parsed: cannot tell what it now fires on, "
        "so run)"
    ), lines


def test_deleting_a_dispatch_only_workflow_leaves_the_base_verdict_standing() -> None:
    """No head copy is a deletion: nothing new can fire, so the base answer is the answer."""
    wf = ".github/workflows/e2e.yml"
    light, lines = cdo.unreachable_workflows_only([wf], *_revs({wf: _DISPATCH}, {}))
    assert light
    assert lines[-1] == (
        f"light  {wf}  (base on: workflow_dispatch -- cannot reach a pull request)"
    ), lines


def test_the_head_copy_can_only_take_a_skip_away() -> None:
    """A head copy saying `workflow_dispatch` cannot EARN a skip that the base refuses.

    Each of these has a reachable or unreadable base copy and a dispatch-only head copy -- which is
    what a pull request would write if it were trying to be believed about its own triggers.
    """
    wf = ".github/workflows/x.yml"
    for base in ({wf: _TRIGGERED}, {wf: "on: *triggers\n"}, {}):
        light, _ = cdo.unreachable_workflows_only([wf], *_revs(base, {wf: _DISPATCH}))
        assert not light, base


def test_a_base_listing_git_cannot_give_is_heavy() -> None:
    light, lines = cdo.unreachable_workflows_only(
        [".github/workflows/e2e.yml"], lambda p: _DISPATCH, lambda: None, lambda p: _DISPATCH
    )
    assert not light
    assert lines == ["heavy  <cannot list the base revision's workflows: cannot tell, so run>"]


def test_a_sibling_the_base_listing_names_but_cannot_read_is_heavy() -> None:
    """The listing and the read are two git calls, and they can disagree."""
    light, lines = cdo.unreachable_workflows_only(
        [".github/workflows/e2e.yml"],
        lambda p: _DISPATCH if p == ".github/workflows/e2e.yml" else None,
        lambda: [".github/workflows/e2e.yml", ".github/workflows/gone.yml"],
        lambda p: _DISPATCH,
    )
    assert not light
    assert lines == [
        "heavy  <cannot read .github/workflows/gone.yml at the base: cannot tell, so run>"
    ]


def test_the_rule_can_only_turn_a_heavy_into_a_light() -> None:
    """``decide()`` owns the documentation answer; the reachability rule is only ever consulted
    after it has said ``false``, and is never allowed to widen a ``true``.

    Read off the source rather than through a run, because the thing being guarded is the ORDER of
    the two passes in ``main()`` -- a future edit that calls the rule first, or that lets it
    override ``decide()``, is the fault this catches.
    """
    body = SCRIPT.read_text().split("def main(", 1)[1]
    before, sep, after = body.partition("if not docs_only:")
    assert sep, "main() no longer consults the reachability rule conditionally"
    assert "docs_only, lines = decide(paths)" in before
    assert "unreachable_workflows_only" not in before
    assert "unreachable_workflows_only" in after


# ------------- the reachability rule end to end, on a throwaway repo with real git objects
#
# The cases above inject the two base readers, so they say nothing about `base_file_reader` and
# `base_workflow_lister` -- the git plumbing that decides which bytes the rule sees. These plant
# each case as a commit and run the script, so the `git show` and `git ls-tree` calls are the ones
# under test, and each case's REASON STRING is asserted rather than only its verdict.

_CALLER = _TRIGGERED + "jobs:\n  c:\n    uses: ./.github/workflows/r.yml\n"


@pytest.fixture
def wf_repo(tmp_path: Path) -> _Repo:
    """A base revision holding a dispatch-only workflow, a triggered one, and a non-workflow file.

    Each precondition is asserted here rather than assumed: a fixture that silently did not plant
    what its tests read would make every one of them pass for the wrong reason.
    """
    r = _Repo(tmp_path)
    r.git("init", "-q", "-b", "main")
    r.commit(
        {
            ".github/workflows/e2e.yml": _DISPATCH,
            ".github/workflows/install.yml": _DISPATCH,
            ".github/workflows/test.yml": _TRIGGERED,
            "src/oaf_api/main.py": "x = 1\n",
        }
    )
    tree = r.git("ls-tree", "-r", "--name-only", "HEAD")
    assert sorted(tree.splitlines()) == [
        ".github/workflows/e2e.yml",
        ".github/workflows/install.yml",
        ".github/workflows/test.yml",
        "src/oaf_api/main.py",
    ], tree
    assert cdo.workflow_triggers(r.git("show", "HEAD:.github/workflows/e2e.yml") + "\n") == (
        frozenset({"workflow_dispatch"})
    )
    assert cdo.workflow_triggers(r.git("show", "HEAD:.github/workflows/test.yml") + "\n") == (
        frozenset({"pull_request"})
    )
    return r


def test_a_dispatch_only_bump_is_true_end_to_end(wf_repo: _Repo, tmp_path: Path) -> None:
    """oaf-api#672's exact shape: one workflow file, `workflow_dispatch:` only at the base."""
    base = wf_repo.git("rev-parse", "HEAD")
    head = wf_repo.commit({".github/workflows/e2e.yml": _DISPATCH + "# sha bumped\n"})
    out = tmp_path / "out"
    assert wf_repo.report(base, head, output=out) == [
        "heavy  .github/workflows/e2e.yml  (not documentation)",
        "-- not documentation; trying the workflow-reachability rule (#700)",
        "light  .github/workflows/e2e.yml  "
        "(base on: workflow_dispatch -- cannot reach a pull request)",
        "docs_only=true",
    ]
    assert out.read_text() == "docs_only=true\n"


def test_two_dispatch_only_workflows_together_are_true_end_to_end(wf_repo: _Repo) -> None:
    base = wf_repo.git("rev-parse", "HEAD")
    head = wf_repo.commit(
        {
            ".github/workflows/e2e.yml": _DISPATCH + "# a\n",
            ".github/workflows/install.yml": _DISPATCH + "# b\n",
        }
    )
    assert wf_repo.run(base, head) == "docs_only=true"


def test_deleting_a_dispatch_only_workflow_is_true_end_to_end(wf_repo: _Repo) -> None:
    """The base still has the file, which is the copy the triggers are read from."""
    base = wf_repo.git("rev-parse", "HEAD")
    wf_repo.git("rm", "-q", "--", ".github/workflows/e2e.yml")
    wf_repo.git("commit", "-q", "-m", "rm")
    assert wf_repo.run(base, wf_repo.git("rev-parse", "HEAD")) == "docs_only=true"


@pytest.mark.parametrize(
    ("files", "reason"),
    [
        # A workflow plus any other path: heavy on the other path, and the rule never applies.
        (
            {".github/workflows/e2e.yml": _DISPATCH + "# x\n", "src/oaf_api/main.py": "x = 2\n"},
            "heavy  <not every changed path is a workflow file: #700 cannot apply>",
        ),
        # A workflow that does fire on a pull request.
        (
            {".github/workflows/test.yml": _TRIGGERED + "# x\n"},
            "heavy  .github/workflows/test.yml  "
            "(base on: pull_request -- reachable by pull_request)",
        ),
        # An `on:` block at the base that cannot be parsed.
        (
            {".github/workflows/broken.yml": _DISPATCH + "# x\n"},
            "heavy  .github/workflows/broken.yml  "
            "(base `on:` block cannot be parsed: cannot tell, so run)",
        ),
        # A workflow this change ADDS: no trusted copy at the base to read.
        (
            {".github/workflows/new.yml": _DISPATCH},
            "heavy  .github/workflows/new.yml  (no copy at the base revision: cannot tell, so run)",
        ),
    ],
)
def test_the_heavy_cases_end_to_end(wf_repo: _Repo, files: dict[str, str], reason: str) -> None:
    if ".github/workflows/broken.yml" in files:
        # The unparseable copy has to exist AT THE BASE, so it is planted in a commit of its own
        # first; `on: *triggers` is an alias this reader will not resolve.
        wf_repo.commit({".github/workflows/broken.yml": "on: *triggers\n"})
        assert cdo.workflow_triggers(wf_repo.git("show", "HEAD:.github/workflows/broken.yml")) is (
            None
        )
    base = wf_repo.git("rev-parse", "HEAD")
    head = wf_repo.commit(files)
    lines = wf_repo.report(base, head)
    assert lines[-1] == "docs_only=false", lines
    assert reason in lines, lines


@pytest.mark.parametrize("trigger", ["workflow_call", "workflow_run"])
def test_a_callable_workflow_is_heavy_end_to_end(wf_repo: _Repo, trigger: str) -> None:
    """`workflow_call:` and `workflow_run:` are reachable: something else can invoke them."""
    wf_repo.commit({".github/workflows/r.yml": f"on:\n  {trigger}:\n"})
    base = wf_repo.git("rev-parse", "HEAD")
    head = wf_repo.commit({".github/workflows/r.yml": f"on:\n  {trigger}:\n# bumped\n"})
    lines = wf_repo.report(base, head)
    assert lines[-1] == "docs_only=false", lines
    assert (
        f"heavy  .github/workflows/r.yml  (base on: {trigger} -- reachable by {trigger})" in lines
    ), lines


def test_a_reusable_workflow_a_triggered_one_calls_is_heavy_end_to_end(wf_repo: _Repo) -> None:
    """The reference check, exercised with git rather than a dictionary.

    `r.yml` is written as dispatch-only so that ONLY the `uses:` reference can make it heavy -- a
    real reusable workflow would declare `workflow_call:` and be heavy by its triggers alone, which
    would not test this path at all.
    """
    wf_repo.commit({".github/workflows/r.yml": _DISPATCH, ".github/workflows/caller.yml": _CALLER})
    base = wf_repo.git("rev-parse", "HEAD")
    assert "uses: ./.github/workflows/r.yml" in wf_repo.git(
        "show", "HEAD:.github/workflows/caller.yml"
    )
    head = wf_repo.commit({".github/workflows/r.yml": _DISPATCH + "# bumped\n"})
    lines = wf_repo.report(base, head)
    assert lines[-1] == "docs_only=false", lines
    assert (
        "heavy  .github/workflows/r.yml  "
        "(called as a reusable workflow by .github/workflows/caller.yml)" in lines
    ), lines


def test_enabling_pull_request_on_a_dispatch_only_workflow_is_false_end_to_end(
    wf_repo: _Repo,
) -> None:
    """The change `install.yml`'s own note says is coming: `pull_request:` put back.

    Base alone would read `workflow_dispatch` only and skip the heavy jobs on the very pull request
    that makes the workflow fire on pull requests.
    """
    base = wf_repo.git("rev-parse", "HEAD")
    head = wf_repo.commit(
        {".github/workflows/install.yml": _DISPATCH + "  pull_request:\n    branches: [ main ]\n"}
    )
    lines = wf_repo.report(base, head)
    assert lines[-1] == "docs_only=false", lines
    assert (
        "heavy  .github/workflows/install.yml  (head on: pull_request, workflow_dispatch -- "
        "this change makes it reachable by pull_request)" in lines
    ), lines


# A reader that calls every git failure "no such file" reads a broken clone as a deletion, and a
# deleted dispatch-only workflow is light.
def test_the_reader_says_absent_only_when_git_says_so(
    wf_repo: _Repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(wf_repo.path)
    read = cdo.base_file_reader(wf_repo.git("rev-parse", "HEAD"))
    assert read(".github/workflows/e2e.yml") == _DISPATCH
    assert read(".github/workflows/nothing.yml") is None
    with pytest.raises(RuntimeError):
        cdo.base_file_reader("0123456789" * 4)(".github/workflows/e2e.yml")


def test_a_head_copy_git_cannot_read_is_false_end_to_end(wf_repo: _Repo) -> None:
    """The head blob is listed but its object is gone: not a deletion, so not a skip."""
    base = wf_repo.git("rev-parse", "HEAD")
    head = wf_repo.commit({".github/workflows/e2e.yml": _DISPATCH + "# lost\n"})
    assert wf_repo.run(base, head) == "docs_only=true"  # the control: readable, and light
    blob = wf_repo.git("rev-parse", f"{head}:.github/workflows/e2e.yml")
    (wf_repo.path / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
    lines = wf_repo.report(base, head)
    assert lines[-1] == "docs_only=false", lines
    assert any("git show" in line for line in lines), lines


def test_an_empty_workflow_range_is_false_end_to_end(wf_repo: _Repo) -> None:
    head = wf_repo.git("rev-parse", "HEAD")
    lines = wf_repo.report(head, head)
    assert lines == ["heavy  <no changed paths: cannot tell, so run>", "docs_only=false"]


# ------------------------------------------------------------------------------- the gate


_JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")


def job_blocks(text: str) -> dict[str, list[str]]:
    """Each job's own lines, keyed by job id, read as indented text rather than as YAML.

    Nothing in ``tests/`` may depend on a YAML parser for this: the shape being guarded is a line
    of workflow text, and a reader that agrees with the file's own formatting is the point.
    """
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line == "jobs:") + 1
    blocks: dict[str, list[str]] = {}
    name: str | None = None
    for line in lines[start:]:
        m = _JOB.match(line)
        if m:
            name = m[1]
            blocks[name] = []
        elif name is not None:
            blocks[name].append(line)
    return blocks


def _key(block: list[str], name: str) -> str | None:
    for line in block:
        if line.startswith(f"    {name}:"):
            return line.split(":", 1)[1].strip()
    return None


def gate_problems(workflow: str, text: str) -> list[str]:
    """What is wrong with how this workflow reads the decision; empty when nothing is."""
    problems = []
    blocks = job_blocks(text)
    gated = GATED[workflow]
    if "changes" not in blocks:
        problems.append("no `changes` job")
    for name in sorted(gated):
        if name not in blocks:
            problems.append(f"no `{name}` job")
            continue
        block = blocks[name]
        needs = (_key(block, "needs") or "").translate(str.maketrans("[],", "   ")).split()
        if "changes" not in needs:
            problems.append(f"{name} does not need `changes`")
        cond = _key(block, "if") or ""
        if not cond.startswith(PREFIX):
            problems.append(
                f"{name}: `if:` does not start with !cancelled(), so a failed `changes` skips it"
            )
        if GATE not in cond:
            problems.append(f"{name}: `if:` does not carry the documentation-only gate")
    if "changes" in blocks:
        body = "\n".join(line for line in blocks["changes"] if not line.lstrip().startswith("#"))
        if (
            'git show "$BASE:scripts/ci_docs_only.py" > "$cls"' not in body
            or 'python3 -I "$cls"' not in body
        ):
            problems.append("`changes` does not run the classifier from the base revision")
        # Listing the WHOLE suite is the one thing the checkout's own copy is asked for.
        body = body.replace("python3 -I scripts/ci_select.py --full", "")
        if 'scripts/ci_docs_only.py "$BASE"' in body or "python3 -I scripts/" in body:
            problems.append("`changes` runs the pull request's own copy of the classifier")
        if "docs_only: ${{ steps.decide.outputs.docs_only }}" not in body:
            problems.append("`changes` does not publish the decision as an output")
    for name, block in blocks.items():
        if name in REPORTS.get(workflow, ()):
            if _key(block, "if") != "${{ always() }}":
                problems.append(f"{name} does not always report")
            continue
        if name not in gated and name != "changes" and "needs.changes" in "\n".join(block):
            problems.append(f"light job {name} reads the decision")
    return problems


@pytest.mark.parametrize("workflow", sorted(GATED))
def test_the_workflow_has_no_problem(workflow: str) -> None:
    assert gate_problems(workflow, (WORKFLOWS / workflow).read_text()) == []


@pytest.mark.parametrize("workflow", sorted(GATED))
def test_every_job_in_a_gated_workflow_is_classified(workflow: str) -> None:
    """A sixth heavy job cannot be added beside these and be silently ungated."""
    jobs = set(job_blocks((WORKFLOWS / workflow).read_text()))
    known = GATED[workflow] | LIGHT[workflow] | REPORTS.get(workflow, set())
    assert jobs == known | {"changes"}


def _plant(
    workflow: str,
    old: str,
    new: str,
    problems: Callable[[str, str], list[str]] = gate_problems,
) -> list[str]:
    text = (WORKFLOWS / workflow).read_text()
    planted = text.replace(old, new, 1)
    assert planted != text, f"could not plant: {old!r} not found in {workflow}"
    return problems(workflow, planted)


def test_it_reports_a_light_job_that_reads_the_decision() -> None:
    got = _plant(
        "test.yml",
        "  test:\n    name: test\n    runs-on: ubuntu-latest\n",
        "  test:\n    name: test\n    runs-on: ubuntu-latest\n"
        "    if: ${{ needs.changes.outputs.docs_only != 'true' }}\n",
    )
    assert got == ["light job test reads the decision"]


def test_it_reports_a_gated_job_that_dropped_the_gate() -> None:
    # `!cancelled()` kept, the gate itself replaced by a condition that always runs the job: the
    # one fault, so the reader must report exactly the one problem.
    got = _plant(
        "test.yml",
        f"    if: {PREFIX}{GATE} && ",
        f"    if: {PREFIX}github.event_name != 'schedule' && ",
    )
    assert got == ["db-shard: `if:` does not carry the documentation-only gate"]


def test_it_reports_a_gated_job_that_dropped_cancelled() -> None:
    got = _plant("test.yml", f"    if: {PREFIX}{GATE}", f"    if: ${{{{ {GATE}")
    assert got == [
        "db-shard: `if:` does not start with !cancelled(), so a failed `changes` skips it"
    ]


def test_it_reports_the_classifier_run_from_the_pull_requests_own_copy() -> None:
    got = _plant(
        "test.yml",
        'python3 -I "$cls" "$BASE" "$HEAD"',
        'python3 -I scripts/ci_docs_only.py "$BASE" "$HEAD"',
    )
    assert got == [
        "`changes` does not run the classifier from the base revision",
        "`changes` runs the pull request's own copy of the classifier",
    ]


def test_it_reports_a_gated_job_that_does_not_need_the_decision() -> None:
    got = _plant("image.yml", "    needs: changes\n", "")
    assert got == ["image does not need `changes`"]


def test_it_reports_a_required_job_that_stopped_reporting() -> None:
    got = _plant("test.yml", "    if: ${{ always() }}\n", "    if: ${{ success() }}\n")
    assert got == ["db-tests does not always report"]


def test_it_reports_a_missing_decision_job() -> None:
    assert "no `changes` job" in _plant("test.yml", "\n  changes:\n", "\n  decide-later:\n")


# --------------------------------------------- the suite itself must run on a gated change

SUITE = "tests/test_ci_docs_only.py"

# pytest options whose value is the NEXT token rather than something after an `=`.
_TAKES_A_VALUE = ("-k", "-m", "-n", "-p", "--ignore", "--ignore-glob", "--deselect", "--junitxml")
# Options that select a subset by name or by marker. Neither names this file, so a command
# carrying one cannot be SHOWN to run it, and "cannot be shown" is reported, not assumed away.
_FILTERS = ("-k", "-m")
_EXCLUDES = ("--ignore", "--ignore-glob", "--deselect")


def _logical_lines(block: list[str]) -> list[str]:
    """A job's steps with comments dropped and backslash continuations joined.

    A `run:` command split over several lines is one command, and reading it line by line would
    see a `pytest` with no paths after it and answer the opposite of the truth.
    """
    out: list[str] = []
    for line in block:
        if line.lstrip().startswith("#"):
            continue
        if out and out[-1].rstrip().endswith("\\"):
            out[-1] = out[-1].rstrip().removesuffix("\\") + " " + line.strip()
        else:
            out.append(line)
    return out


def _collects(args: list[str]) -> bool:
    """Whether a `pytest` invoked with these arguments collects SUITE."""
    excluded: list[str] = []
    positionals: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("-"):
            name, eq, value = arg.partition("=")
            if name in _FILTERS:
                return False
            if name in _TAKES_A_VALUE and not eq:
                value = args[i + 1] if i + 1 < len(args) else ""
                i += 1
            if name in _EXCLUDES:
                excluded.append(value)
        else:
            positionals.append(arg)
        i += 1

    def covers(pattern: str) -> bool:
        return (
            SUITE == pattern
            or SUITE.startswith(pattern.rstrip("/") + "/")
            or fnmatch(SUITE, pattern)
        )

    # No paths at all means the whole rootdir, so only an exclusion can leave this file out.
    if positionals and not any(covers(p) for p in positionals):
        return False
    return not any(covers(p) for p in excluded)


def ungated_suite_problems(workflow: str, text: str) -> list[str]:
    """What is wrong with the claim *some ungated job in this workflow runs SUITE*; empty when
    nothing is.

    Everything above this line is only as strong as the job it runs in. The rules and the gate are
    read by THIS file, and this file is collected by the `test` job of `test.yml`, which carries no
    `needs: changes` and no `if:` -- so it runs on a documentation-only pull request, which is the
    one kind of pull request on which the every-tracked-markdown inventory above has anything to
    say. That `test` happens to be ungated was an UNSTATED property: one
    `--ignore=tests/test_ci_docs_only.py`, or `test` later gaining the same gate as `db-tests`,
    would switch the inventory off without touching the inventory, and a deny list that is not
    classified is a deny list nobody is watching. This is that property, stated.

    The closing argument, worth writing down because it is what makes one assertion enough: this
    property can only be broken by editing a workflow or the suite, and a `*.yml` or `*.py` change
    is heavy by the classifier's own extension rule -- so the pull request that breaks it runs
    `test` and reads this. The limit of that argument: pytest's own configuration (`pyproject.toml`
    `addopts`) is not read here, though a change to it is heavy for the same reason.
    """
    runners, gated, toothless = [], [], []
    for name, block in sorted(job_blocks(text).items()):
        lines = _logical_lines(block)
        if not any(
            _collects(line.partition("pytest")[2].split()) for line in lines if "pytest" in line
        ):
            continue
        body = "\n".join(lines)
        if "continue-on-error: true" in body or any(
            "|| true" in line for line in lines if "pytest" in line
        ):
            toothless.append(name)
        elif "needs.changes" in body:
            gated.append(name)
        else:
            runners.append(name)
    if runners:
        return []
    problems = []
    if gated:
        problems.append(
            f"{SUITE} runs only in gated job(s) {', '.join(gated)}, which a documentation-only "
            "pull request skips: nothing would classify the markdown such a pull request adds"
        )
    if toothless:
        problems.append(
            f"{SUITE} runs in {', '.join(toothless)}, where a failure cannot fail the job"
        )
    if not problems:
        problems.append(f"no job in {workflow} runs {SUITE}")
    return problems


def test_an_ungated_job_runs_this_suite() -> None:
    assert ungated_suite_problems("test.yml", (WORKFLOWS / "test.yml").read_text()) == []


def test_it_reports_this_suite_excluded_from_the_ungated_job() -> None:
    got = _plant(
        "test.yml",
        "pytest -q -rA --ignore=tests/db",
        f"pytest -q -rA --ignore={SUITE} --ignore=tests/db",
        problems=ungated_suite_problems,
    )
    assert got == [f"no job in test.yml runs {SUITE}"]


def test_it_reports_this_suite_running_only_in_a_gated_job() -> None:
    got = _plant(
        "test.yml",
        "  test:\n    name: test\n    runs-on: ubuntu-latest\n",
        "  test:\n    name: test\n    runs-on: ubuntu-latest\n"
        f"    needs: changes\n    if: {PREFIX}{GATE} }}}}\n",
        problems=ungated_suite_problems,
    )
    assert got == [
        f"{SUITE} runs only in gated job(s) test, which a documentation-only pull request skips: "
        "nothing would classify the markdown such a pull request adds"
    ]
