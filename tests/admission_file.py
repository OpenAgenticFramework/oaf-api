# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The admission cache's password file every test's app is configured with (oaf-api#460)."""

import os
import tempfile
from pathlib import Path

#: The admission cache's password file for every app a test builds (oaf-api#460): the processes
#: refuse to start without ``OAF_ADMISSION_PASSWORD_FILE``. One per test process, so xdist's
#: workers do not share it. It holds a placeholder until ``Install.ensure`` writes the real
#: ``oaf_admission`` password into it, so a test over the real database polls as that login.
ADMISSION_PASSWORD_FILE = Path(tempfile.gettempdir()) / f"oaf-test-admission-{os.getpid()}.password"


def write_admission_password(value: str) -> Path:
    ADMISSION_PASSWORD_FILE.write_text(value)
    ADMISSION_PASSWORD_FILE.chmod(0o600)
    return ADMISSION_PASSWORD_FILE
