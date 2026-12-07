# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The exact S10-1 allowlist a ``github_token`` connection's route specs must carry, and the
forms of its token that must never appear anywhere. Plain helpers with no database, so the unit
suite and the database suite assert the same thing."""

import base64
from collections.abc import Iterable

from oaf_kernel.contracts.m05_tools import AllowedRequest, RouteSpec


def token_forms(token: str) -> dict[str, str]:
    """Every form the broker could inject (S10-3), by label: the raw token, ``Bearer <t>``, the
    ``x-access-token`` pair base64-encoded, and ``Basic <b64>``. A label is what a failure prints,
    never the value."""
    pair = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {
        "raw token": token,
        "bearer header": f"Bearer {token}",
        "x-access-token base64": pair,
        "basic header": f"Basic {pair}",
    }


def leaked(token: str, surfaces: Iterable[str]) -> list[str]:
    """The labels of the token forms found in any of ``surfaces``; empty when none is."""
    text = "\n".join(surfaces)
    return sorted(label for label, form in token_forms(token).items() if form in text)


def assert_github_allowlist(specs: list[RouteSpec], connection_id: str, repository: str) -> None:
    """Both routes, every entry exactly (method, path, free query keys, fixed query pairs), and
    the requests each route must refuse."""
    by = {s.template: s for s in specs}
    assert set(by) == {"github_api", "github_git"}
    api, git = by["github_api"], by["github_git"]
    assert (api.route, git.route) == (f"{connection_id}.github_api", f"{connection_id}.github_git")
    assert (api.base_url, api.inject_header, api.inject_scheme, api.inject_encoding) == (
        "https://api.github.com",
        "Authorization",
        "Bearer",
        "raw",
    )
    assert (git.base_url, git.inject_header, git.inject_scheme, git.inject_encoding) == (
        "https://github.com",
        "Authorization",
        None,
        "basic_x_access_token",
    )
    pulls = f"/repos/{repository}/pulls"
    issues = f"/repos/{repository}/issues"
    assert sorted(api.allowed, key=repr) == sorted(
        [
            AllowedRequest(method="GET", path=pulls, query_keys=frozenset({"head", "state"})),
            AllowedRequest(method="POST", path=pulls),
            # Slices 3 and 4 (S30-5): the reviewer's reads and its review, with ``{number}`` left
            # for the matcher to admit one path segment of 1 to 10 digits, no leading zero.
            AllowedRequest(
                method="GET",
                path=f"{pulls}/{{number}}/files",
                query_keys=frozenset({"per_page", "page"}),
            ),
            AllowedRequest(
                method="GET",
                path=f"{pulls}/{{number}}/reviews",
                query_keys=frozenset({"per_page", "page"}),
            ),
            AllowedRequest(method="POST", path=f"{pulls}/{{number}}/reviews"),
            # oaf-kernel#177: the built-in issue tools' reads, the new issue and its comments.
            AllowedRequest(method="GET", path=f"{issues}/{{number}}"),
            AllowedRequest(
                method="GET",
                path=issues,
                query_keys=frozenset({"state", "sort", "direction", "per_page", "page"}),
            ),
            AllowedRequest(method="POST", path=issues),
            AllowedRequest(
                method="GET",
                path=f"{issues}/{{number}}/comments",
                query_keys=frozenset({"per_page", "page"}),
            ),
            AllowedRequest(method="POST", path=f"{issues}/{{number}}/comments"),
            AllowedRequest(method="GET", path="/user"),
        ],
        key=repr,
    )
    refs = f"/{repository}.git/info/refs"
    assert sorted(git.allowed, key=repr) == sorted(
        [
            AllowedRequest(method="GET", path=refs, query_fixed=(("service", "git-upload-pack"),)),
            AllowedRequest(method="POST", path=f"/{repository}.git/git-upload-pack"),
            AllowedRequest(method="GET", path=refs, query_fixed=(("service", "git-receive-pack"),)),
            AllowedRequest(method="POST", path=f"/{repository}.git/git-receive-pack"),
        ],
        key=repr,
    )

    a, g = api.upstream_route(), git.upstream_route()
    # Admitted: the controls, so the refusals below are about the rule and not a dead route.
    assert a.admits("GET", pulls, [("head", "acme:oaf/run-1"), ("state", "open")])
    assert a.admits("GET", pulls, [])
    assert a.admits("POST", pulls, [])
    assert a.admits("GET", f"{pulls}/7/files", [("per_page", "100"), ("page", "2")])
    assert a.admits("GET", f"{pulls}/1234567890/reviews", [])
    assert a.admits("POST", f"{pulls}/7/reviews", [])
    assert a.admits("GET", "/user", [])
    assert a.admits("GET", f"{issues}/7", [])
    assert a.admits("GET", issues, [("state", "open"), ("per_page", "100"), ("page", "2")])
    assert a.admits("POST", issues, [])
    assert a.admits("GET", f"{issues}/7/comments", [("per_page", "100")])
    assert a.admits("POST", f"{issues}/7/comments", [])
    assert g.admits("GET", refs, [("service", "git-upload-pack")])
    assert g.admits("GET", refs, [("service", "git-receive-pack")])
    assert g.admits("POST", f"/{repository}.git/git-upload-pack", [])
    assert g.admits("POST", f"/{repository}.git/git-receive-pack", [])
    refused_api = [
        ("GET", pulls, [("head", "x"), ("per_page", "100")]),  # an extra key
        ("PATCH", pulls, []),  # a wrong method
        ("DELETE", pulls, []),
        ("POST", pulls, [("state", "open")]),  # a query on the POST
        ("PATCH", f"/repos/{repository}/git/refs/heads/main", []),  # moving main
        ("GET", f"/repos/{repository}/contents/README.md", []),
        ("GET", "/repos/acme/other/pulls", []),  # another repository
        ("GET", f"{pulls}/0/files", []),  # {number}: zero, a leading zero, eleven digits
        ("GET", f"{pulls}/01/files", []),
        ("GET", f"{pulls}/12345678901/files", []),
        ("GET", f"{pulls}/1/2/files", []),  # two segments
        ("GET", f"{pulls}/%31/files", []),  # an encoded digit is not decoded
        ("GET", f"{pulls}/7/comments", []),
        ("DELETE", f"{pulls}/7/reviews", []),
        ("POST", f"{pulls}/7/reviews", [("page", "1")]),  # a query on the POST
        ("GET", "/user", [("x", "1")]),
        ("GET", "/users/someone", []),
        ("GET", "/repos/acme/other/pulls/7/files", []),
        # Nothing about an issue but the five: no edit, no close, no labels, no other repository.
        ("PATCH", f"{issues}/7", []),
        ("GET", f"{issues}/7", [("state", "open")]),  # the read of one issue takes no key
        ("POST", f"{issues}/7/labels", []),
        ("GET", f"{issues}/0", []),
        ("POST", issues, [("state", "open")]),
        ("GET", "/repos/acme/other/issues/7", []),
        ("GET", "/search/issues", [("q", "x")]),
    ]
    for method, path, query in refused_api:
        assert not a.admits(method, path, query), (method, path, query)
    refused_git = [
        ("GET", refs, []),  # service missing
        ("GET", refs, [("service", "git-upload-archive")]),  # another service
        ("GET", refs, [("service", "git-upload-pack"), ("service", "git-upload-pack")]),
        ("GET", refs, [("service", "git-upload-pack"), ("extra", "1")]),  # an extra key
        ("POST", refs, [("service", "git-receive-pack")]),  # a wrong method
        ("PUT", f"/{repository}.git/git-receive-pack", []),
        ("POST", f"/{repository}.git/git-receive-pack", [("service", "git-receive-pack")]),
        ("GET", "/acme/other.git/info/refs", [("service", "git-upload-pack")]),
    ]
    for method, path, query in refused_git:
        assert not g.admits(method, path, query), (method, path, query)
