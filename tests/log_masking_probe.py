# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A process started the way the image starts it, which then logs remembered values (oaf-api#205).

Run by ``tests/test_process_log_masking.py`` as ``python -m tests.log_masking_probe <factory>
<port> <mode> <filters>``. It runs uvicorn's own command line, ``uvicorn <factory> --factory
--host 127.0.0.1 --port <port>``, so uvicorn configures its loggers and handlers exactly as it does
in the container, and then calls the app factory. A thread waits until the server answers, then
remembers a value in each named filter and logs it through every kind of logger the process has:
the app's own (no handler of its own, so the record reaches the last-resort handler), the root
logger, uvicorn's error logger, a ``log.exception`` whose exception message carries the value,
uvicorn's access logger (the value in the request path), and a handler added only after start.
Everything goes to the process's real stdout and stderr, which the test reads.

``mode`` ``control`` puts back the standard record factory after start, which is the process with
the install taken out: the same lines then carry the value, so the test can see a leak when there is
one.
"""

import logging
import os
import signal
import sys
import threading
import time
import urllib.parse
import urllib.request

from oaf_kernel.internal.http import internal_masking_filter

from oaf_api.m03_vault import masking

SECRETS = {"vault": "vault-plant-7c41e9b2d5f0", "kernel": "bearer-plant-3a9f60c1e8d4"}


def _wait_until_serving(port: int) -> None:
    deadline = time.monotonic() + 60
    while True:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2):
                return
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)


def _drive(port: int, mode: str, filters: list[str]) -> None:
    try:
        _wait_until_serving(port)
        if mode == "control":
            logging.setLogRecordFactory(logging.LogRecord)
        for name in filters:
            value = SECRETS[name]
            if name == "vault":
                masking.remember(value)
            else:
                internal_masking_filter.remember(value)
            logging.getLogger("oaf_api.app").warning("APP-LINE %s %s", name, value)
            logging.getLogger().warning("ROOT-LINE %s %s", name, value)
            logging.getLogger("uvicorn.error").info("UVICORN-LINE %s %s", name, value)
            try:
                raise RuntimeError(f"TRACE-VALUE {value}")
            except RuntimeError:
                logging.getLogger("uvicorn.error").exception("TRACE-LINE %s", name)
            query = urllib.parse.urlencode({"probe": value})
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz?{query}", timeout=5):
                pass
        late = logging.StreamHandler(sys.stdout)
        late.setFormatter(logging.Formatter("LATE %(message)s"))
        logging.getLogger("oaf_api").addHandler(late)  # added after start
        for name in filters:
            logging.getLogger("oaf_api.m03_vault").warning("LATE-LINE %s %s", name, SECRETS[name])
        print("PROBE-DONE", flush=True)
    except BaseException as exc:
        print(f"PROBE-FAILED {type(exc).__name__}", flush=True)
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os.kill(os.getpid(), signal.SIGINT)


def main() -> None:
    factory, port, mode, names = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    threading.Thread(target=_drive, args=(port, mode, names.split(",")), daemon=True).start()
    from uvicorn.main import main as uvicorn_main

    sys.argv = ["uvicorn", factory, "--factory", "--host", "127.0.0.1", "--port", str(port)]
    uvicorn_main()


if __name__ == "__main__":
    main()
