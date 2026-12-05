"""Plugin tests must never be able to write into a live Hermes home.

Why: on 1 Dec 2026 the push plugin tests ran as the `hermes` user. A Bot's terminal puts temp folders
in ~/.hermes/cache/scratch, so the tests' throwaway HERMES_HOME sat inside the live home, Hermes read
the live root as the test root, and Pattu's cron/jobs.json was overwritten (13 jobs stopped for 2 h).

One guard, one rule: no test home, and no temp folder, may be a real Hermes root or sit under any
`.hermes` folder. `Tools/conftest.py` applies it to every plugin suite; the entry points that make
their own home call `enforce()` first, so a single test file run alone is covered too. The plugin
publish scripts copy this file into the published tests folder.
"""
from __future__ import annotations

import os
import sys
import tempfile

REAL_ROOTS = ("/Users/hermes/.hermes", "~/.hermes")  # the shared Hermes root, and the running user's own


class LiveHermesHome(Exception):
    """A test home or temp folder is, or sits inside, a real Hermes home."""


def _real(path) -> str:
    return os.path.realpath(os.path.expanduser(str(path)))


def is_live(path) -> bool:
    p = _real(path)
    if any(p == r or p.startswith(r + os.sep) for r in map(_real, REAL_ROOTS)):
        return True
    return f"{os.sep}.hermes{os.sep}" in p + os.sep  # any `.hermes` folder, whoever's it is


def check(path, what: str = "test home") -> None:
    if is_live(path):
        raise LiveHermesHome(f"{what} {_real(path)} is, or sits inside, a real Hermes home (.hermes). Nothing was written.")


def safe_tempdir() -> str:
    """The system temp dir, unless it sits inside a `.hermes` folder (a Bot's terminal sets TMPDIR there)."""
    candidates = [os.environ.get("TMPDIR"), tempfile.gettempdir()]
    if hasattr(os, "confstr"):
        try:
            candidates.append(os.confstr("CS_DARWIN_USER_TEMP_DIR"))
        except (ValueError, OSError):
            pass
    candidates += ["/private/tmp", "/tmp"]
    for c in filter(None, candidates):
        if os.path.isdir(c) and os.access(c, os.W_OK) and not is_live(c):
            return _real(c)
    raise LiveHermesHome("no temp folder outside a .hermes folder is writable")


def enforce(home=None) -> None:
    """Call first in a test entry point, before any temp folder or HERMES_HOME is made. Pass the test
    home once it exists to check it too. Stops the whole run (pytest.exit) before any write."""
    try:
        tmp = safe_tempdir()
        for var in ("TMPDIR", "TEMP", "TMP"):
            os.environ[var] = tmp
        tempfile.tempdir = tmp
        for path, what in ((home, "test home"), (os.environ.get("HERMES_HOME"), "HERMES_HOME")):
            if path:
                check(path, what)
        if "hermes_constants" in sys.modules:  # the way Hermes itself resolves the root
            check(sys.modules["hermes_constants"].get_default_hermes_root(), "Hermes root")
    except LiveHermesHome as e:
        import pytest

        pytest.exit(str(e), returncode=2)
