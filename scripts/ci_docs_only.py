# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Decide whether a change is one the heavy jobs cannot say anything about (#698, #700).

Usage:
    python3 -I scripts/ci_docs_only.py <base> <head>

Prints one line per changed path (``light`` or ``heavy``, with the reason), then ``docs_only=true``
or ``docs_only=false``, and appends the same ``docs_only=`` line to ``$GITHUB_OUTPUT`` when it is
set. It always exits 0: the answer is the output, and any doubt is ``false``.

TWO shapes answer ``true``, and a change must be entirely one of them:

* **documentation only** (#698) -- the extension rule below;
* **workflows this pull request cannot reach** (#700) -- every changed path is a file directly in
  ``.github/workflows/`` whose ``on:`` block holds nothing but ``workflow_dispatch``. The BASE
  revision's copy is the only one trusted to say that, and the HEAD revision's copy can take the
  skip away by showing a reachable trigger the change adds. See `UNREACHABLE_TRIGGERS` for the
  whole argument.

The output is still called ``docs_only``, which is now narrower than what it decides. The name is
the wire protocol between this script and the ``if:`` line of five gated jobs in four workflows,
three of which are required status checks, and a skipped required check counts as passing -- so the
name is left alone deliberately and said plainly here instead. It means *the heavy jobs may skip*.

This is glue's ``scripts/ci_docs_only.py`` (OpenAgenticFramework#351) with this repository's own
exception lists below. The three parts of its design that make it safe are kept exactly:

1. **Light by EXTENSION, not by directory.** A ``*.md`` file, or a ``*.svg``/``*.png`` file under
   ``docs/``, and none of the paths below. Any other file type is heavy wherever it is, including
   under ``docs/`` -- a YAML, JSON or script there may be something a check or the install reads
   (``docs/_config.yml`` is the one that exists today). A change is documentation-only when it has
   at least one path and every path is light.

2. **Which copy of this script runs.** CI never runs the pull request's own copy: the ``changes``
   job takes this file from the trusted base revision (``git show <base>:scripts/ci_docs_only.py``),
   so a pull request cannot edit the classifier to skip its own heavy jobs. A base with no copy of
   the script answers ``false``.

3. **Fail safe toward running.** Every way of not knowing answers ``false``, which runs the heavy
   jobs: an all-zero base (a new branch or a first push), a base or head git cannot find, a failed
   diff, an empty diff, and any exception. A wrong ``false`` costs one heavy run; a wrong ``true``
   merges an untested change.

HOW THIS REPOSITORY'S LISTS WERE DERIVED, and what they came out as. glue's list is
``docs/overview/README.md``, ``docs/operations/`` and ``docs/reviews/``; **none of it applies here**
and none of it is copied.

``HEAVY_DOCS`` is EMPTY, and that is the finding rather than an omission. Searching ``scripts/``
and ``tests/`` for ``docs`` returns, after the ``docstring`` noise, only prose: a comment or an
error message pointing a person at ``docs/operations/install-evidence.md``,
``docs/operations/backup-restore.md``, ``docs/development.md``, ``docs/SPEC.md`` or
``docs/i18n-es.md``. Nothing opens, parses or asserts the contents of any file under ``docs/``
(there is no ``open``, ``read_text`` or ``glob`` of one anywhere in ``scripts/``, ``tests/`` or
``src/``), and no workflow reads one either. The one check that does read markdown is the
``Validate markdown files`` step of ``ci.yml``'s ``Validate Repository Files``, which lints
``**/*.md`` -- and that job is light, is never gated, and so still runs on every documentation
pull request. So there is no markdown path under ``docs/`` that a gated job needs.

``HEAVY_MD_DIRS`` is where this repository differs from glue, and ``src/`` is the entry that
matters: ``src/oaf_api/m15_assistant/prompts/en.md`` and ``es.md`` are **shipped runtime assets**,
loaded by ``m15_assistant/definition.py`` through ``importlib.resources`` and asserted line by line
by ``tests/m15/test_prompts.py``, which runs inside ``db-tests``. They are also packaged into the
wheel and therefore into the image. A ``*.md`` under ``src/`` is product, not documentation, and a
change to one must run everything.

The known limit, stated rather than left silent: this is a deny list, so a ``*.md`` in a directory
nobody has listed is light. ``tests/test_ci_docs_only.py`` closes that by classifying **every**
tracked ``*.md`` in the repository and failing on any outside ``docs/`` and the root that is not
heavy -- so adding one somewhere new fails a light job and forces a decision here.

Paths and extensions are compared case-sensitively, and a ``.MD`` or ``.PNG`` file is heavy: git
paths are case-sensitive and an unexpected spelling is a reason to run, not to skip. Renames are
split into their two paths (``--no-renames``), so moving a heavy file into ``docs/`` is still heavy.
"""

import os
import re
import subprocess
import sys
from collections.abc import Callable

# Markdown paths under docs/ that a check in THIS repository reads. Empty, deliberately: see the
# module docstring. An entry ending in `/` is a directory prefix; anything else is one file.
HEAVY_DOCS: tuple[str, ...] = ()

DOCS_IMAGE_EXTS = (".svg", ".png")

# Directories in which a `*.md` file is code, a fixture, a template or a shipped asset rather than
# documentation. One reason each, all of them read off this repository as it stands:
#
# * `src/`       -- the M15 assistant prompts (`prompts/en.md`, `prompts/es.md`): loaded at runtime,
#                   asserted by tests/m15/test_prompts.py, and packaged into the wheel.
# * `tests/`     -- `tests/m01/fixtures/oidc/README.md` is suite data.
# * `.github/`   -- the issue and pull request templates, and the workflows' own prose.
# * `scripts/`   -- none today; a markdown file beside a script is that script's data, not a page.
# * `measurements/` -- recorded evidence runs and their results, not documentation.
# * `platform-packages/` -- a build input directory the platform image reads.
HEAVY_MD_DIRS = (
    "src/",
    "tests/",
    ".github/",
    "scripts/",
    "measurements/",
    "platform-packages/",
)

_ZERO = re.compile(r"^0+$")
_SHA = re.compile(r"^[0-9a-f]{7,64}$")


def classify(path: str) -> tuple[bool, str]:
    """(light, reason) for one changed path."""
    for heavy in HEAVY_DOCS:
        if path == heavy or (heavy.endswith("/") and path.startswith(heavy)):
            return False, f"read by a check ({heavy})"
    if path.startswith("docs/") and path.endswith(DOCS_IMAGE_EXTS):
        return True, "image under docs/"
    if path.endswith(".md"):
        for heavy in HEAVY_MD_DIRS:
            if path.startswith(heavy):
                return False, f"markdown under {heavy}"
        return True, "markdown file"
    return False, "not documentation"


# ------------------------------------- workflows this pull request cannot reach (#700)
#
# A `*.yml` is heavy by the extension rule above, deliberately, and that default does not change.
# One shape inside it is provably free, and it is the commonest Dependabot pull request this
# repository gets: a bump to a workflow that NEVER FIRES ON A PULL REQUEST. oaf-api#672 changed
# exactly one file, `.github/workflows/e2e.yml`, whose trigger block is `workflow_dispatch:` only.
# It paid about 44 billed minutes -- db-tests 27m04, isolation 9m19, test 2m08, merge-result 2m27,
# image 1m16 -- and not one of those jobs executed `e2e.yml` before or after the edit.
#
# The claim, stated as narrowly as it is implemented: if EVERY changed path is a workflow file, and
# none of them can be reached by this pull request, then this pull request's own checks cannot
# exercise the change, so running the expensive ones proves nothing.
#
# WHY THE TRIGGERS ARE READ FROM THE BASE REVISION, and not from the checkout. The checkout is the
# pull request's own tree. A pull request that could be believed about its own `on:` block could
# delete `pull_request:` from a workflow -- a change that is the opposite of unreachable, since it
# turns a running check off -- and have that edit classify itself as light. So the trigger block
# comes from `git show <base>:<path>`, exactly as the `changes` job takes this script from the base,
# and a workflow with no copy at the base (one this pull request ADDS) is heavy because there is no
# trusted text to read.
#
# AND WHY THE BASE ALONE IS NOT THE WHOLE ANSWER. GitHub reads a `pull_request` run's workflow files
# from the HEAD of the branch, so a pull request that ADDS `pull_request:` to a dispatch-only
# workflow makes that workflow fire on itself -- while the base copy still says `workflow_dispatch`
# only. Base alone would call that change unreachable, and the claim this gate rests on ("this pull
# request's own checks cannot exercise the change") would be false for it. That is not hypothetical
# here: the note above `on:` in both `install.yml` and `e2e.yml` says `pull_request:` is to be put
# back, so this is a change somebody is going to make on purpose.
#
# So a path is light only when BOTH copies read as out of reach, and the two reads answer different
# questions:
#
#   * the BASE copy is the authority on whether the workflow was already out of reach, and it is the
#     only copy trusted to say `workflow_dispatch` -- the head copy cannot earn a skip;
#   * the HEAD copy can only take a skip AWAY, by showing that this change gives the workflow a
#     reachable trigger it did not have.
#
# A head copy that does not exist is a deletion: nothing new can fire, so the base answer stands. A
# head copy whose `on:` block cannot be parsed is heavy, because what it now fires on is unknown.
#
# WHY THIS IS AN ALLOW LIST OF ONE. `UNREACHABLE_TRIGGERS` names the triggers this rule is willing
# to call out of reach, and every other event name -- known, unknown or misspelt -- is reachable.
# The inverse (a deny list of reachable events) would make each newly invented GitHub event light
# by default, and the whole point of this gate is that not knowing runs the jobs.
#
#   * `workflow_dispatch` is in: it fires only when a person or an API call asks for it by name on
#     a ref, never as part of a pull request's checks.
#   * `pull_request`, `pull_request_target` and `merge_group` are out: that workflow is what is
#     running.
#   * a bare or branch-filtered `push` is out: a push to the pull request's own branch fires it, and
#     a push to `main` is the merge.
#   * `workflow_call` and `workflow_run` are out: something else can invoke them.
#   * `schedule` is out, and this is the deliberate conservative edge of the rule rather than an
#     oversight. A nightly is not reached by a pull request's checks either, so including it would
#     extend the saving to `kernel-contract.yml`; it is left out because oaf-api#700 enumerated the
#     reachable triggers and did not bless it, and widening the set is a one-line decision with its
#     own argument rather than something to assume here.
#
# AND ONE MORE WAY A WORKFLOW IS REACHED, independent of its own triggers: a reusable workflow is
# invoked by a caller with `uses: ./.github/workflows/<name>`. Declaring `workflow_call:` is what
# makes that legal, so the trigger rule above should already catch every such file -- but the
# reference is cheap to look for and is checked as well, against every workflow at the base
# revision, so the rule does not rest on GitHub continuing to require that declaration.
UNREACHABLE_TRIGGERS = frozenset({"workflow_dispatch"})

WORKFLOW_DIR = ".github/workflows/"
WORKFLOW_EXTS = (".yml", ".yaml")

# `on:`, `'on':` or `"on":` at column 0, with whatever follows on the same line.
_TOP_ON = re.compile(r"""^(?:on|'on'|"on")\s*:\s*(.*)$""")
# An event name as GitHub spells them. Anything else is a form this reader does not handle.
_EVENT = re.compile(r"^[a-z_]+$")
# A caller naming a reusable workflow in this repository.
_USES_LOCAL = re.compile(r"uses:\s*\./(\.github/workflows/[A-Za-z0-9._/-]+\.ya?ml)")


def is_workflow(path: str) -> bool:
    """Whether GitHub would read this path as a workflow.

    Only a file DIRECTLY in `.github/workflows/`. A path in a subdirectory of it is not a workflow,
    and neither is anything under `.github/actions/` -- a composite action is reached by whatever
    workflow uses it, so it stays heavy by the extension rule.
    """
    if not path.startswith(WORKFLOW_DIR) or not path.endswith(WORKFLOW_EXTS):
        return False
    name = path[len(WORKFLOW_DIR) :]
    return bool(name) and "/" not in name


def _uncomment(value: str) -> str:
    """A value with its trailing `# ...` dropped, and no guess made when it is quoted.

    A `#` inside a quoted scalar is not a comment. Rather than parse quoting, a quoted value is
    returned whole, fails to match `_EVENT`, and so answers "cannot tell" -- which runs the jobs.
    """
    if '"' in value or "'" in value:
        return value.strip()
    return value.split("#", 1)[0].strip()


def _inline_triggers(value: str) -> frozenset[str] | None:
    """`on: push` and `on: [push, pull_request]`; None for any other inline form."""
    if value.startswith("[") and value.endswith("]"):
        items = [t.strip() for t in value[1:-1].split(",") if t.strip()]
        if not items or not all(_EVENT.match(t) for t in items):
            return None
        return frozenset(items)
    return frozenset({value}) if _EVENT.match(value) else None


def workflow_triggers(text: str) -> frozenset[str] | None:
    """The event names in a workflow's `on:` block, or None when this reader cannot say.

    None is the answer -- and therefore `heavy` -- for every way of not knowing: a tab anywhere
    (illegal YAML indentation, so the block structure cannot be trusted), no top-level `on:` key,
    more than one, an empty block, a quoted or otherwise unrecognised scalar, an anchor, an alias,
    a merge key, or an event name spelt in any form other than lower-case words and underscores.

    Read as indented text, not through a YAML parser: this script is standard library only, so it
    runs from the base revision with nothing installed.
    """
    if "\t" in text:
        return None
    lines = text.splitlines()
    tops = [
        i
        for i, line in enumerate(lines)
        if line[:1].strip() and not line.startswith("#") and _TOP_ON.match(line)
    ]
    if len(tops) != 1:
        return None
    m = _TOP_ON.match(lines[tops[0]])
    assert m is not None
    inline = _uncomment(m[1])
    if inline:
        return _inline_triggers(inline)

    # The block form: every line below `on:` up to the next key at column 0. A comment at column 0
    # does not end the block.
    block: list[str] = []
    for line in lines[tops[0] + 1 :]:
        if line[:1].strip() and not line.startswith("#"):
            break
        block.append(line)
    body = [line for line in block if line.strip() and not line.lstrip().startswith("#")]
    if not body:
        return None
    base = min(len(line) - len(line.lstrip(" ")) for line in body)
    names: set[str] = set()
    for line in body:
        if len(line) - len(line.lstrip(" ")) > base:
            continue  # a trigger's own filters (branches:, types:, inputs:, cron:)
        item = line.strip()
        if item.startswith("- "):
            name = _uncomment(item[2:])
        else:
            key, sep, rest = item.partition(":")
            if not sep:
                return None
            name = key.strip()
        if not _EVENT.match(name):
            return None
        names.add(name)
    # `or None` is defence, not a reachable branch: `base` is the MINIMUM indentation of `body`, so
    # at least one line is read, and that line either adds a name or has already returned None. It
    # is kept because an edit to the loop above that stopped adding names would otherwise answer
    # "no triggers", and an empty trigger set subtracts to nothing and reads as LIGHT. A mutation
    # that deletes it is a proven no-op today rather than a surviving mutant.
    return frozenset(names) or None


def _newly_reachable(head_text: str | None) -> str | None:
    """Why this change makes a workflow reachable, or None when it does not.

    `head_text` is the path's contents at the head revision, or None when the change deletes it.
    A deletion makes nothing fire, so it answers None and the base verdict stands.
    """
    if head_text is None:
        return None
    head = workflow_triggers(head_text)
    if head is None:
        return "head `on:` block cannot be parsed: cannot tell what it now fires on, so run"
    if gained := sorted(head - UNREACHABLE_TRIGGERS):
        return (
            f"head on: {', '.join(sorted(head))} -- this change makes it reachable by "
            f"{', '.join(gained)}"
        )
    return None


def unreachable_workflows_only(
    paths: list[str],
    read_at_base: Callable[[str], str | None],
    list_at_base: Callable[[], list[str] | None],
    read_at_head: Callable[[str], str | None],
) -> tuple[bool, list[str]]:
    """(light, report lines) for the #700 rule. Every way of not knowing answers False.

    `read_at_base` returns a path's contents at the base revision, or None when it has none.
    `list_at_base` returns every workflow path at the base revision, or None when git cannot say.
    `read_at_head` is the same read at the head revision, and is used ONLY to take a skip away --
    see the comment above. It has no default: a reader that defaulted to "no head copy" would
    silently opt a caller out of the check it exists for.

    All three are injected so the rule is testable without a repository, and so that nothing here
    can accidentally read the working tree.
    """
    if not paths or not all(is_workflow(p) for p in paths):
        # decide() has already said why each path is heavy; say why this rule did not apply.
        if any(is_workflow(p) for p in paths):
            return False, ["heavy  <not every changed path is a workflow file: #700 cannot apply>"]
        return False, []

    siblings = list_at_base()
    if siblings is None:
        return False, ["heavy  <cannot list the base revision's workflows: cannot tell, so run>"]
    callers: dict[str, str] = {}
    for sibling in siblings:
        if not is_workflow(sibling):
            continue
        text = read_at_base(sibling)
        if text is None:
            return False, [f"heavy  <cannot read {sibling} at the base: cannot tell, so run>"]
        for called in _USES_LOCAL.findall(text):
            callers.setdefault(called, sibling)

    # The documentation rule has already printed a `heavy` line per path; say which rule these
    # next lines come from, so the job log reads as two passes rather than one contradicting itself.
    lines: list[str] = ["-- not documentation; trying the workflow-reachability rule (#700)"]
    light_all = True
    for path in paths:
        text = read_at_base(path)
        if text is None:
            light, reason = False, "no copy at the base revision: cannot tell, so run"
        elif (triggers := workflow_triggers(text)) is None:
            light, reason = False, "base `on:` block cannot be parsed: cannot tell, so run"
        elif reachable := sorted(triggers - UNREACHABLE_TRIGGERS):
            light, reason = False, f"base on: {', '.join(sorted(triggers))} -- reachable by "
            reason += ", ".join(reachable)
        elif path in callers:
            light, reason = False, f"called as a reusable workflow by {callers[path]}"
        elif (added := _newly_reachable(read_at_head(path))) is not None:
            light, reason = False, added
        else:
            light = True
            reason = f"base on: {', '.join(sorted(triggers))} -- cannot reach a pull request"
        light_all = light_all and light
        lines.append(f"{'light' if light else 'heavy'}  {path}  ({reason})")
    return light_all, lines


def base_file_reader(base: str) -> Callable[[str], str | None]:
    """A reader of a path's contents at `base`: None ONLY when the revision has no such file.

    A failed `git show` is not evidence of a missing file: a corrupt or partial clone, a killed
    process or an unreadable object fails the same way, and the head reader's None means "deleted",
    which leaves a skip standing. So absence is asked for (`ls-tree` succeeds and lists nothing)
    and every other failure raises, which `main` turns into `docs_only=false`.
    """

    def read(path: str) -> str | None:
        listed = subprocess.run(
            ["git", "ls-tree", "-z", "--name-only", base, "--", path], capture_output=True
        )
        if listed.returncode != 0:
            raise RuntimeError(f"git ls-tree {base} {path}: {listed.stderr.decode()!r}")
        if not listed.stdout:
            return None
        r = subprocess.run(["git", "show", f"{base}:{path}"], capture_output=True)
        if r.returncode != 0:
            raise RuntimeError(f"git show {base}:{path}: {r.stderr.decode()!r}")
        return r.stdout.decode(errors="replace")

    return read


def revision_file_reader(rev: str) -> Callable[[str], str | None]:
    """The same read as `base_file_reader`, at any revision. Used for the head copy."""
    return base_file_reader(rev)


def base_workflow_lister(base: str) -> Callable[[], list[str] | None]:
    def listing() -> list[str] | None:
        r = subprocess.run(
            ["git", "ls-tree", "-r", "-z", "--name-only", base, "--", WORKFLOW_DIR],
            capture_output=True,
        )
        if r.returncode != 0:
            sys.stderr.write(r.stderr.decode(errors="replace"))
            return None
        return [p for p in r.stdout.decode(errors="replace").split("\0") if p]

    return listing


def decide(paths: list[str]) -> tuple[bool, list[str]]:
    """(docs_only, report lines). An empty change is not documentation-only."""
    if not paths:
        return False, ["heavy  <no changed paths: cannot tell, so run>"]
    lines, light_all = [], True
    for path in paths:
        light, reason = classify(path)
        light_all = light_all and light
        lines.append(f"{'light' if light else 'heavy'}  {path}  ({reason})")
    return light_all, lines


def changed_paths(base: str, head: str) -> list[str] | None:
    """The paths changed from the merge base of base and head to head.

    None when git cannot say, which the caller turns into `docs_only=false`.
    """
    if not (_SHA.match(base) and _SHA.match(head)) or _ZERO.match(base):
        return None
    r = subprocess.run(
        ["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}"],
        capture_output=True,
    )
    if r.returncode != 0:
        sys.stderr.write(r.stderr.decode(errors="replace"))
        return None
    return [p for p in r.stdout.decode(errors="replace").split("\0") if p]


def main(argv: list[str]) -> int:
    docs_only = False
    try:
        if len(argv) != 3:
            print("usage: ci_docs_only.py <base> <head>", file=sys.stderr)
            print("heavy  <bad arguments: cannot tell, so run>")
        else:
            paths = changed_paths(argv[1], argv[2])
            if paths is None:
                print(f"heavy  <no usable range {argv[1]!r}...{argv[2]!r}: cannot tell, so run>")
            else:
                docs_only, lines = decide(paths)
                if not docs_only:
                    # The second light shape (#700). It runs only when the documentation rule has
                    # already said no, and it can only turn a `false` into a `true` -- never the
                    # other way -- so #698's answer is never widened by a fault in here.
                    docs_only, extra = unreachable_workflows_only(
                        paths,
                        base_file_reader(argv[1]),
                        base_workflow_lister(argv[1]),
                        revision_file_reader(argv[2]),
                    )
                    lines += extra
                print("\n".join(lines))
    except Exception as exc:  # any doubt runs the heavy jobs
        print(f"heavy  <error: {exc!r}: cannot tell, so run>")
        docs_only = False
    line = f"docs_only={'true' if docs_only else 'false'}"
    print(line)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
