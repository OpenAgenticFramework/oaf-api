# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Cut the API catalogue's GitHub entry from GitHub's published OpenAPI description.

Contract M05 *Amendments (2026-11-27, OpenAgenticFramework#598)* B2: the shipped document is a
curated subset of GitHub's description at a named version, trimmed to the listed operations and
the components they use, so it stays far below the import's 4 MiB bound. This script is how that
subset is made, so a reviewer can make it again and compare digests:

    curl -sSfL -o /tmp/api.github.com.json \\
      https://raw.githubusercontent.com/github/rest-api-description/<commit>/descriptions/api.github.com/api.github.com.json
    uv run python scripts/cut_catalogue_github.py /tmp/api.github.com.json --commit <commit>

It writes ``src/oaf_api/m05_tools/shipped_apis/github.openapi.json`` (the document) and
``github.json`` (the entry, carrying the document's digest). A changed entry or document is a
reviewed change, and the migration that seeds ``m05_tools.api_catalogue`` must carry the same
values (``tests/m05/test_api_catalogue_shipped.py`` holds the three equal).
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parents[1] / "src/oaf_api/m05_tools/shipped_apis"
SOURCE = "https://github.com/github/rest-api-description"

#: M05 B2's first list: read-only, every one answered for public data without a credential.
OPERATIONS = (
    "orgs/get",
    "repos/list-for-org",
    "repos/list-for-user",
    "repos/get",
    "repos/list-languages",
    "repos/list-contributors",
    "repos/list-tags",
    "repos/list-releases",
    "repos/get-latest-release",
    "search/repos",
    "issues/list-for-repo",
    "pulls/list",
    "users/get-by-username",
    "activity/list-stargazers-for-repo",
)

ENTRY_HEAD: dict[str, Any] = {
    "slug": "github",
    "title": "GitHub",
    "description": (
        "Public repositories, organisations, users, releases, issues and pull requests on GitHub, "
        "with their stars, languages and contributors."
    ),
    "keywords": [
        "github",
        "repository",
        "repo",
        "organization",
        "organisation",
        "org",
        "star",
        "stargazer",
        "release",
        "issue",
        "pull",
        "user",
        "contributor",
        "language",
        "tag",
        "git",
    ],
    "server_host": "api.github.com",
    "connection_kinds": ["github_token"],
    "default_enabled": True,
}

_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _refs(value: Any, found: set[str]) -> None:
    if isinstance(value, dict):
        ref = value.get("$ref")
        if isinstance(ref, str):
            found.add(ref)
        for item in value.values():
            _refs(item, found)
    elif isinstance(value, list):
        for item in value:
            _refs(item, found)


def _component(document: dict[str, Any], ref: str) -> tuple[str, str, Any]:
    parts = ref.split("/")
    if len(parts) != 4 or parts[:2] != ["#", "components"]:
        raise SystemExit(f"not a local component reference: {ref}")
    return parts[2], parts[3], document["components"][parts[2]][parts[3]]


def cut(document: dict[str, Any], operations: tuple[str, ...]) -> dict[str, Any]:
    """The subset: the chosen operations (each on its own path, other methods dropped), every
    component they reach, and the document's ``openapi``, ``info`` and ``servers``."""
    paths: dict[str, Any] = {}
    wanted = set(operations)
    for path, item in document["paths"].items():
        for method in _METHODS:
            op = item.get(method)
            if isinstance(op, dict) and op.get("operationId") in wanted:
                kept = paths.setdefault(path, {k: v for k, v in item.items() if k not in _METHODS})
                kept[method] = op
                wanted.discard(op["operationId"])
    if wanted:
        raise SystemExit(f"not in the description: {sorted(wanted)}")
    components: dict[str, dict[str, Any]] = {}
    pending: set[str] = set()
    _refs(paths, pending)
    seen: set[str] = set()
    while pending:
        ref = pending.pop()
        if ref in seen:
            continue
        seen.add(ref)
        section, name, value = _component(document, ref)
        components.setdefault(section, {})[name] = value
        _refs(value, pending)
    return {
        "openapi": document["openapi"],
        "info": document["info"],
        "servers": document["servers"],
        "paths": dict(sorted(paths.items())),
        "components": {s: dict(sorted(v.items())) for s, v in sorted(components.items())},
    }


def entry_for(subset: dict[str, Any], body: bytes, commit: str) -> dict[str, Any]:
    by_key: dict[str, dict[str, Any]] = {}
    for path, item in subset["paths"].items():
        for method in _METHODS:
            op = item.get(method)
            if isinstance(op, dict):
                by_key[op["operationId"]] = {
                    "key": op["operationId"],
                    "method": method.upper(),
                    "path": path,
                    "summary": str(op.get("summary") or "")[:200],
                    "effect": "read" if method in ("get", "head") else "write_act",
                    "needs_connection": False,
                }
    return {
        **ENTRY_HEAD,
        "upstream": {
            "source": SOURCE,
            "commit": commit,
            "version": str(subset["info"].get("version", "")),
        },
        "document_digest": "sha256:" + hashlib.sha256(body).hexdigest(),
        "operations": [by_key[key] for key in OPERATIONS],
    }


def encode(value: Any) -> bytes:
    return (json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("description", type=Path, help="GitHub's api.github.com.json")
    parser.add_argument("--commit", required=True, help="the rest-api-description commit")
    args = parser.parse_args(argv)
    if len(args.commit) != 40 or any(c not in "0123456789abcdef" for c in args.commit):
        raise SystemExit("--commit is the full 40-character commit")
    subset = cut(json.loads(args.description.read_bytes()), OPERATIONS)
    body = encode(subset)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "github.openapi.json").write_bytes(body)
    (OUT / "github.json").write_bytes(encode(entry_for(subset, body, args.commit)))
    print(f"{len(body)} bytes, sha256:{hashlib.sha256(body).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
