# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Re-measures the vault lock (L22; ADR 0016 point 3b) on the product's own tables.

The phase 0 spike (``spikes/vault/locking.py`` in the glue repository) measured the pairing on
throwaway tables. This runs the same two forced interleavings against a database migrated with
``m03_vault``: the wrap takes ``LOCK_ACTIVE_KEY_SQL`` (the statement the vault runs) and writes a
``tenant_keys`` row under the key it read; the activation takes ``vault_state`` ``FOR UPDATE`` and
moves ``active_key_id``.

  case 1  the wrap holds its lock; the activation arrives while it does
  case 2  the activation holds its lock; the wrap arrives while it does

A round is **forced** only if the second session was seen in a ``Lock`` wait blocked by the
first and waited at least HOLD/2. A wrap is a **violation** if the key it stored is not the one
active when it committed, decided from commit timestamps (``track_commit_timestamp = on``). Exit 0
only when the locked run is forced in every round with 0 violations. ``--control no-lock`` reads
the active key without ``FOR SHARE``; it must show violations (a wrap under a retired key), or the
measurement cannot tell a lock from no lock.

    uv run --with psycopg python measurements/vault_locking.py --dsn postgresql://…/oaf
    uv run --with psycopg python measurements/vault_locking.py --dsn … --control no-lock  # FAIL

Run it on the database host (a watcher polling over a slow link can miss a short wait). The DSN is
the cluster administrator on a scratch install (rows are truncated each round).
"""

import argparse
import sys
import threading
import time
import uuid
from typing import Any

import psycopg

# The vault's own wrap statement (``oaf_api.m03_vault.vault.LOCK_ACTIVE_KEY_SQL``; a unit test
# keeps the two equal). Written out so the script runs on the database host with psycopg alone.
LOCK_ACTIVE_KEY_SQL = "SELECT active_key_id FROM m03_vault.vault_state WHERE id = 1 FOR SHARE"

HOLD = 0.6
LAG = 0.15
OLD, NEW = "mk-00000000000a", "mk-00000000000b"
NO_LOCK_SQL = "SELECT active_key_id FROM m03_vault.vault_state WHERE id = 1"


def setup(dsn: str) -> None:
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute(
            "TRUNCATE m03_vault.tenant_keys, m03_vault.vault_state, m03_vault.master_keys CASCADE"
        )
        c.execute(
            "INSERT INTO m03_vault.master_keys (key_id, state) VALUES (%s, 'active'), "
            "(%s, 'pending')",
            (OLD, NEW),
        )
        c.execute("INSERT INTO m03_vault.vault_state VALUES (1, %s, 1)", (OLD,))


def worker(dsn: str) -> psycopg.Connection:
    c = psycopg.connect(dsn)
    c.isolation_level = psycopg.IsolationLevel.READ_COMMITTED
    return c


def wrap(dsn: str, control: bool, hold: float, out: dict[str, Any]) -> None:
    try:
        with worker(dsn) as c:
            out["wrap_pid"] = c.info.backend_pid
            t0 = time.monotonic()
            row = c.execute(NO_LOCK_SQL if control else LOCK_ACTIVE_KEY_SQL).fetchone()
            out["wrap_got_lock"] = time.monotonic()
            out["wrap_waited"] = out["wrap_got_lock"] - t0
            if hold:
                time.sleep(hold)
            c.execute(
                "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, "
                "wrapped_dek) VALUES (%s, 1, %s, '\\x00')",
                (uuid.uuid4(), row[0] if row else OLD),
            )
            c.commit()
    except Exception as e:  # surfaced as a run failure
        out["error"] = f"wrap: {type(e).__name__}: {e}"


def activate(dsn: str, hold: float, out: dict[str, Any]) -> None:
    try:
        with worker(dsn) as c:
            out["act_pid"] = c.info.backend_pid
            t0 = time.monotonic()
            locked = c.execute(
                "SELECT active_key_id FROM m03_vault.vault_state WHERE id = 1 FOR UPDATE"
            ).fetchone()[0]
            out["act_got_lock"] = time.monotonic()
            out["act_waited"] = out["act_got_lock"] - t0
            if locked != OLD:
                raise RuntimeError(f"locked active_key_id {locked!r}, expected {OLD!r}")
            c.execute("UPDATE m03_vault.vault_state SET active_key_id = %s WHERE id = 1", (NEW,))
            c.execute(
                "UPDATE m03_vault.master_keys SET state = CASE key_id WHEN %s THEN "
                "'active' ELSE 'retired' END",
                (NEW,),
            )
            if hold:
                time.sleep(hold)
            c.commit()
    except Exception as e:  # surfaced as a run failure
        out["error"] = f"activation: {type(e).__name__}: {e}"


def watch(dsn: str, out: dict[str, Any], first: str, second: str) -> bool:
    end = time.monotonic() + HOLD * 4
    while f"{second}_pid" not in out and time.monotonic() < end:
        time.sleep(0.005)
    pid, first_pid = out.get(f"{second}_pid"), out.get(f"{first}_pid")
    blocked = False
    with psycopg.connect(dsn, autocommit=True) as c:
        while f"{second}_got_lock" not in out and "error" not in out and time.monotonic() < end:
            r = c.execute(
                "SELECT wait_event_type, pg_blocking_pids(pid) FROM pg_stat_activity "
                "WHERE pid = %s",
                (pid,),
            ).fetchone()
            if r and r[0] == "Lock" and first_pid in (r[1] or []):
                blocked = True
            time.sleep(0.01)
    return blocked


def verdict(dsn: str) -> tuple[bool, str]:
    """(violation, key) from the database: the wrap's key against the key active at its commit."""
    with psycopg.connect(dsn, autocommit=True) as c:
        wrap_key, wrap_ts = c.execute(
            "SELECT master_key_id, pg_xact_commit_timestamp(xmin) FROM m03_vault.tenant_keys"
        ).fetchone()
        act_ts = c.execute(
            "SELECT pg_xact_commit_timestamp(xmin) FROM m03_vault.vault_state WHERE id = 1"
        ).fetchone()[0]
    if wrap_ts is None or act_ts is None:
        raise RuntimeError("no commit timestamp; is track_commit_timestamp on?")
    at_commit = NEW if act_ts < wrap_ts else OLD
    return wrap_key != at_commit, wrap_key


def run_case(dsn: str, case: int, control: bool) -> tuple[bool, bool, str]:
    setup(dsn)
    out: dict[str, Any] = {}
    if case == 1:
        first = threading.Thread(target=wrap, args=(dsn, control, HOLD, out))
        second = threading.Thread(target=activate, args=(dsn, 0, out))
        names = ("wrap", "act")
    else:
        first = threading.Thread(target=activate, args=(dsn, HOLD, out))
        second = threading.Thread(target=wrap, args=(dsn, control, 0, out))
        names = ("act", "wrap")
    first.start()
    time.sleep(LAG)
    second.start()
    blocked = watch(dsn, out, *names)
    first.join()
    second.join()
    if "error" in out:
        raise RuntimeError(out["error"])
    forced = blocked and out[f"{names[1]}_waited"] >= HOLD / 2
    violation, key = verdict(dsn)
    return forced, violation, key


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--control", choices=("none", "no-lock"), default="none")
    a = ap.parse_args()
    control = a.control == "no-lock"
    with psycopg.connect(a.dsn) as c:
        print(
            "server:",
            c.execute("SHOW server_version").fetchone()[0],
            " track_commit_timestamp:",
            c.execute("SHOW track_commit_timestamp").fetchone()[0],
        )
    print(f"wrap statement: {NO_LOCK_SQL if control else LOCK_ACTIVE_KEY_SQL}")
    fails: list[str] = []
    for case in (1, 2):
        forced_n = bad = 0
        for _ in range(a.rounds):
            forced, violation, _key = run_case(a.dsn, case, control)
            forced_n += forced
            bad += violation
        what = (
            "wrap holds lock, activation arrives"
            if case == 1
            else ("activation holds lock, wrap arrives")
        )
        print(
            f"case {case} ({what}): forced {forced_n}/{a.rounds}, "
            f"wraps under a non-active key {bad}/{a.rounds}"
        )
        if not control and forced_n != a.rounds:
            fails.append(f"case {case}: {a.rounds - forced_n} unforced round(s)")
        if bad:
            fails.append(f"case {case}: {bad} wrap(s) under a non-active key")
    print("== " + ("FAIL" if fails else "PASS") + (" (control: must FAIL)" if control else ""))
    for f in fails:
        print(f"  {f}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
