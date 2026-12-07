# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Re-measure the tenant wall's overhead on a quiet host (ADR 0014 *Not measured*).

Builds a scratch install on the given server (the real bootstrap and the real ``oaf`` migration,
so the policy calls the product's ``oaf.current_tenant()``), adds two copies of one table in a
benchmark schema, one under the pinned policy (``ENABLE``, ``FORCE``) and one with no row-level
security, fills both with the same rows, and times transactions as ``oaf_app``:

* ``policy``: the scope statement ``scoped_transaction`` sends, then N point lookups by id;
* ``none``: N point lookups by tenant and id on the copy without a policy, no scope statement.

The two shapes are timed round-robin in one loop, so load on the host lands on both alike.
Microseconds, measured at the client. Everything it creates is dropped at the end; it refuses to
run on a server that already has the platform's roles.

    uv run python measurements/rls_overhead.py --statements 1,5,20 \\
        [--admin-url URL] [--iterations 3000] [--out measurements/results/rls-overhead-<date>.txt]
"""

import argparse
import hashlib
import io
import os
import platform
import random
import statistics
import sys
import tempfile
import time
import uuid
from pathlib import Path

import psycopg
from oaf_kernel.db.migrate import upgrade
from psycopg import sql
from sqlalchemy.engine import make_url

from oaf_api.db.bootstrap import bootstrap, roster
from oaf_api.db.guard.check import migrate_hook
from oaf_api.db.guard.manifest import ROLES

DATABASE = "oaf_rls_bench"
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
WALL = "tenant_id = (SELECT oaf.current_tenant())"


def _url(admin_url: str, user: str, password: str, database: str) -> str:
    url = make_url(admin_url).set(username=user, password=password, database=database)
    return url.render_as_string(hide_password=False)


def _cleanup(admin_url: str) -> None:
    with psycopg.connect(admin_url, autocommit=True) as c:
        c.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(DATABASE))
        )
        for role in ROLES:
            c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role.name)))


def _build(admin_url: str, secrets_dir: Path, tenants: int, rows: int) -> tuple[str, str, str]:
    """The scratch install; returns oaf_app's URL, tenant A and A's session hash."""
    bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    owner_pw = (secrets_dir / "oaf_owner.password").read_text()
    app_pw = (secrets_dir / "oaf_app.password").read_text()
    upgrade(
        "oaf",
        "oaf_api.db.migrations.oaf",
        _url(admin_url, "oaf_owner", owner_pw, DATABASE),
        "30s",
        guard=migrate_hook,
    )
    tenant_ids = [str(uuid.UUID(int=i + 1)) for i in range(tenants)]
    tenant_a = tenant_ids[0]
    session_hash = hashlib.sha256(b"rls-bench-session-a").hexdigest()
    with psycopg.connect(_url(admin_url, "oaf_owner", owner_pw, DATABASE), autocommit=True) as o:
        o.execute("CREATE SCHEMA m97_bench")
        for table in ("items_policy", "items_none"):
            o.execute(
                f"CREATE TABLE m97_bench.{table} (id bigint PRIMARY KEY, tenant_id uuid NOT NULL, "
                "name text NOT NULL)"
            )
            o.execute(f"CREATE INDEX {table}_tenant_idx ON m97_bench.{table} (tenant_id, id)")
        o.execute(
            f"CREATE POLICY tenant_wall ON m97_bench.items_policy USING ({WALL}) "
            f"WITH CHECK ({WALL})"
        )
        o.execute("ALTER TABLE m97_bench.items_policy ENABLE ROW LEVEL SECURITY")
        o.execute("ALTER TABLE m97_bench.items_policy FORCE ROW LEVEL SECURITY")
        o.execute("GRANT USAGE ON SCHEMA m97_bench TO oaf_app")
        o.execute("GRANT SELECT ON m97_bench.items_policy, m97_bench.items_none TO oaf_app")
    # Filled by the administrator: the owner is under FORCE and has no credential.
    admin_db = psycopg.conninfo.make_conninfo(admin_url, dbname=DATABASE)
    with psycopg.connect(admin_db, autocommit=True) as a:
        for table in ("items_policy", "items_none"):
            a.execute(
                f"INSERT INTO m97_bench.{table} (id, tenant_id, name) "
                "SELECT g, (%s::uuid[])[1 + (g - 1) / %s], 'row ' || g "
                "FROM generate_series(1, %s) g",
                (tenant_ids, rows, tenants * rows),
            )
            a.execute(f"ANALYZE m97_bench.{table}")
        a.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind) VALUES (%s, %s, 'session')",
            (session_hash, tenant_a),
        )
    return _url(admin_url, "oaf_app", app_pw, DATABASE), tenant_a, session_hash


def _measure(
    app_url: str, tenant_a: str, session_hash: str, rows: int, counts: list[int], iterations: int
) -> dict[str, list[float]]:
    rnd = random.Random(14)
    own_ids = [rnd.randint(1, rows) for _ in range(iterations * max(counts))]
    foreign_id = rows + 1  # tenant 2's first row
    out: dict[str, list[float]] = {
        f"{shape}_{n}": [] for n in counts for shape in ("policy", "none")
    }
    with psycopg.connect(app_url) as c:
        # Refuse to time a wall that is not there.
        c.execute(SCOPE, (session_hash, tenant_a))
        own = c.execute("SELECT count(*) FROM m97_bench.items_policy").fetchone()
        foreign = c.execute(
            "SELECT count(*) FROM m97_bench.items_policy WHERE id = %s", (foreign_id,)
        ).fetchone()
        c.rollback()
        unscoped = c.execute("SELECT count(*) FROM m97_bench.items_policy").fetchone()
        c.rollback()
        if own != (rows,) or foreign != (0,) or unscoped != (0,):
            raise SystemExit(
                f"the wall is not working (own={own}, foreign={foreign}, "
                f"unscoped={unscoped}); refusing to time it"
            )
        for i in range(iterations):
            for n in counts:
                ids = own_ids[i * max(counts) : i * max(counts) + n]
                t0 = time.perf_counter_ns()
                c.execute(SCOPE, (session_hash, tenant_a))
                for k in ids:
                    c.execute(
                        "SELECT id, name FROM m97_bench.items_policy WHERE id = %s", (k,)
                    ).fetchall()
                c.commit()
                out[f"policy_{n}"].append((time.perf_counter_ns() - t0) / 1000)
                t0 = time.perf_counter_ns()
                for k in ids:
                    c.execute(
                        "SELECT id, name FROM m97_bench.items_none "
                        "WHERE tenant_id = %s AND id = %s",
                        (tenant_a, k),
                    ).fetchall()
                c.commit()
                out[f"none_{n}"].append((time.perf_counter_ns() - t0) / 1000)
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--statements", default="1,5,20")
    p.add_argument("--admin-url", default=os.environ.get("OAF_TEST_DATABASE_URL"))
    p.add_argument("--iterations", type=int, default=3000)
    p.add_argument("--tenants", type=int, default=100)
    p.add_argument("--rows", type=int, default=10_000, help="rows per tenant")
    p.add_argument("--warmup", type=int, default=200)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    if not a.admin_url:
        print("set --admin-url or OAF_TEST_DATABASE_URL", file=sys.stderr)
        return 2
    counts = [int(x) for x in a.statements.split(",")]
    names = [r.name for r in roster()]
    with psycopg.connect(a.admin_url, autocommit=True) as c:
        present = c.execute(
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (names,)
        ).fetchall()
        version = c.execute("SHOW server_version").fetchone()
    if present:
        print(
            f"refusing: the server already has platform roles {sorted(r[0] for r in present)}",
            file=sys.stderr,
        )
        return 2
    try:
        with tempfile.TemporaryDirectory() as tmp:
            app_url, tenant_a, h = _build(a.admin_url, Path(tmp) / "s", a.tenants, a.rows)
            _measure(app_url, tenant_a, h, a.rows, counts, a.warmup)
            started = time.strftime("%Y-%m-%d %H:%M:%S %Z")
            load_before = os.getloadavg()
            t0 = time.perf_counter()
            res = _measure(app_url, tenant_a, h, a.rows, counts, a.iterations)
            elapsed = time.perf_counter() - t0
            load_after = os.getloadavg()
    finally:
        _cleanup(a.admin_url)
    lines = [
        "RLS overhead, oaf-api measurements/rls_overhead.py",
        f"started {started}; client {platform.node()}; server PostgreSQL "
        f"{version[0] if version else '?'}",
        f"load average before {load_before[0]:.2f} {load_before[1]:.2f} {load_before[2]:.2f}; "
        f"after {load_after[0]:.2f} {load_after[1]:.2f} {load_after[2]:.2f}",
        f"fixture {a.tenants} tenants x {a.rows} rows per table; {a.iterations} transactions per "
        f"shape after {a.warmup} warm-up; {elapsed:.1f} s; shapes interleaved round-robin",
        "policy = scope statement + N point lookups on the table under the pinned policy",
        "none   = N point lookups by (tenant_id, id) on the same table without row-level security",
        "",
        "  statements   shape     p50 us    p95 us    p50 per stmt",
    ]
    for n in counts:
        for shape in ("policy", "none"):
            v = res[f"{shape}_{n}"]
            p50, p95 = statistics.median(v), statistics.quantiles(v, n=20)[18]
            lines.append(f"  {n:>10}   {shape:<6} {p50:9.1f} {p95:9.1f} {p50 / n:12.1f}")
        d50 = statistics.median(res[f"policy_{n}"]) - statistics.median(res[f"none_{n}"])
        d95 = (
            statistics.quantiles(res[f"policy_{n}"], n=20)[18]
            - statistics.quantiles(res[f"none_{n}"], n=20)[18]
        )
        lines.append(f"  {n:>10}   overhead {d50:7.1f} {d95:9.1f}")
    report = "\n".join(lines) + "\n"
    print(report)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
