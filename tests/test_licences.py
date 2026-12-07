# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The local licence check (scripts/licences/) on fake installed distributions (audit G56)."""

import importlib.util
from importlib import metadata
from pathlib import Path

LICENCES = Path(__file__).resolve().parent.parent / "scripts" / "licences"


def _checker():
    spec = importlib.util.spec_from_file_location("check_licences", LICENCES / "check_licences.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lic = _checker()
ALLOWED = lic.load_allowlist((LICENCES / "allowlist.txt").read_text())

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "licences.yml"


def _repo_licence() -> str:
    """The --repo-licence the licences workflow actually passes.

    Read from the workflow rather than written here, so this suite cannot run the checker in a
    mode CI does not. It ran scope "agpl" against an Apache-2.0 repository until 2026-11-29,
    which pinned the rejection message to a licence this repository does not carry.
    """
    for line in WORKFLOW.read_text().splitlines():
        head, _, rest = line.strip().partition("--repo-licence ")
        if head == "" and rest:
            return rest.rstrip("\\").strip()
    raise AssertionError(f"no --repo-licence argument found in {WORKFLOW}")


REPO_LICENCE = _repo_licence()
REPO_SCOPE = lic.REPO_LICENCES[REPO_LICENCE]


def _run(site: Path, name: str, *fields: str) -> list[str]:
    info = site / f"{name.replace('-', '_')}-1.0.dist-info"
    info.mkdir(parents=True)
    lines = ["Metadata-Version: 2.1", f"Name: {name}", "Version: 1.0", *fields]
    (info / "METADATA").write_text("\n".join(lines) + "\n")
    dists = metadata.distributions(path=[str(site)])
    failures, checked, own = lic.check(dists, ALLOWED, REPO_SCOPE, None)
    assert checked == [f"{name} 1.0"] and own == []
    return failures


def test_mit_0_is_allowed(tmp_path: Path) -> None:
    # Ruled allowed 2026-11-01 (cffi, via cryptography); the allowlist is the glue repository's.
    # An entry is (scope, packages); packages is None when it covers every distribution.
    assert ALLOWED.get("MIT-0") == ("all", None)
    assert _run(tmp_path, "cffi", "License-Expression: MIT-0") == []


def test_lgpl_is_admitted_for_psycopg_by_name_only(tmp_path: Path) -> None:
    # glue#587. The allowlist names the distributions, so the licence alone is not enough.
    # The second half is the guard: drop the package list and it passes, and nothing else
    # in this file would notice.
    assert ALLOWED.get("LGPL-3.0-only") == ("all", frozenset({"psycopg", "psycopg-binary"}))
    assert _run(tmp_path, "psycopg", "License-Expression: LGPL-3.0-only") == []
    assert _run(tmp_path / "b", "psycopg-binary", "License-Expression: LGPL-3.0-only") == []

    failures = _run(tmp_path / "c", "some-other-library", "License-Expression: LGPL-3.0-only")
    assert len(failures) == 1, failures
    assert "some-other-library 1.0" in failures[0]
    assert "permitted only for psycopg, psycopg-binary" in failures[0]


def test_protobuf_licence_field_is_read(tmp_path: Path) -> None:
    # protobuf's wheels carry this field and nothing else; the shared v0.1.0 check cannot read it.
    assert _run(tmp_path, "protobuf", "License: 3-Clause BSD License") == []


def test_a_disallowed_licence_fails_naming_the_package(tmp_path: Path) -> None:
    failures = _run(tmp_path, "bad-pkg", "License-Expression: GPL-3.0-only")
    assert failures == [
        "bad-pkg 1.0: licence 'GPL-3.0-only' (from License-Expression) is not allowed "
        f"in an {REPO_LICENCE} repository"
    ]


def test_an_unreadable_licence_fails(tmp_path: Path) -> None:
    failures = _run(tmp_path, "mystery", "License: see the website")
    assert len(failures) == 1 and failures[0].startswith("mystery 1.0: no licence metadata")


def test_the_suite_runs_the_scope_ci_runs() -> None:
    # glue#587 made every repository Apache-2.0. The checker is shared and still carries the
    # "agpl" scope, so running the wrong one here is silent: no allowlist entry is scoped "agpl"
    # today, which makes every verdict identical and only the rejection message differ. This
    # pins the pair so the suite cannot drift from the workflow again.
    assert REPO_LICENCE == "Apache-2.0", REPO_LICENCE
    assert REPO_SCOPE == "apache", REPO_SCOPE
    assert lic.REPO_LICENCES[REPO_LICENCE] == "apache"


def test_no_allowlist_entry_is_agpl_scoped() -> None:
    # The allowlist says so in a comment; this asserts it. The moment an entry is scoped "agpl",
    # the two scopes stop agreeing on what passes and the test above stops being cosmetic.
    agpl_only = sorted(i for i, (scope, _) in ALLOWED.items() if scope == "agpl")
    assert agpl_only == [], agpl_only
