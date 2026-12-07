# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``python -m oaf_api.db.guard --phase N``: run the guard against a database at a phase.

The migrate step runs the same check at ``CURRENT_PHASE`` after every module's upgrade
(``check.migrate_hook``). This entry point is for asking about another phase, or about a database
without migrating it -- phase 2 Task 0i's "clean at phase 2 on a phase 1 database", and the phase's
exit task, which asks the same at the phase it closes.

The database URL comes from ``--database-url`` or ``OAF_DATABASE_URL`` and is never printed: it
holds a password. Connect as ``oaf_owner``, the identity the migrate step's guard has. Exit 0 when
there is no finding, 1 with every finding on stderr, 2 when the guard could not run.
"""

import argparse
import os
import sys
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.engine import make_url

from oaf_api.db.guard.check import GuardError, check
from oaf_api.db.guard.manifest import CURRENT_PHASE, MANIFEST

URL_ENV = "OAF_DATABASE_URL"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m oaf_api.db.guard")
    parser.add_argument("--phase", type=int, default=CURRENT_PHASE)
    parser.add_argument("--database-url", default=None, help=f"default: ${URL_ENV}")
    args = parser.parse_args(argv)
    url = args.database_url or os.environ.get(URL_ENV)
    if not url:
        print(f"guard: pass --database-url or set {URL_ENV}", file=sys.stderr)
        return 2
    engine = sa.create_engine(make_url(url).set(drivername="postgresql+psycopg"))
    try:
        with engine.connect() as conn:
            findings = check(conn, MANIFEST, phase=args.phase)
            conn.rollback()
    except (GuardError, sa.exc.DBAPIError) as exc:
        # The driver's message may quote the connection string; report the class only.
        print(f"guard: could not run ({type(exc).__name__})", file=sys.stderr)
        return 2
    finally:
        engine.dispose()
    if findings:
        print(
            f"guard at phase {args.phase}: {len(findings)} finding(s):\n  " + "\n  ".join(findings),
            file=sys.stderr,
        )
        return 1
    print(f"guard at phase {args.phase}: clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
