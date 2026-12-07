# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Write or check the public API document, ``openapi/v1.json`` (ADR 0011 point 1).

``--write`` regenerates the file from the code. ``--check`` (CI) fails when the checked-in file
differs from what the code generates, or when the document names a tenant outside the allowlist
(``check_openapi``) or has a schema name the kernel refuses (``check_schema_names``).
"""

import argparse
import difflib
import sys

from oaf_kernel.openapi_rules import TENANT_NAMING_OPERATIONS

from oaf_api.m12_outside_doors.openapi_document import (
    checked_in_path,
    dumps,
    export_openapi,
    problems,
    public_surfaces,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="regenerate openapi/v1.json")
    mode.add_argument("--check", action="store_true", help="fail on drift or a rule finding")
    args = parser.parse_args(argv)

    document = export_openapi(*public_surfaces(), version="v1")
    text = dumps(document)
    path = checked_in_path("v1")
    found = problems(document, TENANT_NAMING_OPERATIONS)
    for problem in found:
        print(f"openapi: {problem}", file=sys.stderr)
    if args.write:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path}")
        return 1 if found else 0
    try:
        current = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"openapi: cannot read {path} ({type(exc).__name__})", file=sys.stderr)
        return 1
    if current != text:
        print(
            f"openapi: {path} differs from the code; run scripts/export_openapi.py --write",
            file=sys.stderr,
        )
        sys.stderr.writelines(
            difflib.unified_diff(
                current.splitlines(keepends=True),
                text.splitlines(keepends=True),
                "checked in",
                "generated",
            )
        )
        return 1
    if found:
        return 1
    print(f"openapi: {path} matches the code; no rule findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
