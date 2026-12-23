"""Runs the GUI cases (window_cases.py) in their own pytest process.

Qt must not share a process with the rest of the suite: with a QApplication
alive, later tests that run Starlette's TestClient (an asyncio loop in a
background thread) aborted the interpreter on Windows. In its own process the
GUI is tested against a real uvicorn relying party, as it is used.
"""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

CASES = Path(__file__).with_name("window_cases.py")


def test_gui_cases_pass_in_their_own_process():
    if importlib.util.find_spec("PySide6") is None:
        pytest.skip("PySide6 is not installed (pip install -r phase2/requirements.lock.txt)")
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    # Qt needs system libraries (libEGL, libxkbcommon, ...). The bare CI runner
    # lacks them; the Docker image installs them and runs these cases there.
    probe = subprocess.run([sys.executable, "-c", "import PySide6.QtWidgets"],
                           capture_output=True, text=True, env=env, timeout=120)
    if probe.returncode != 0 and "cannot open shared object file" in probe.stderr:
        pytest.skip("Qt's system libraries are missing: " + probe.stderr.strip().splitlines()[-1])
    root = Path(__file__).resolve().parents[2]
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(CASES)],
        cwd=root, capture_output=True, text=True, timeout=600, env=env,
    )
    summary = run.stdout.strip().splitlines()[-1] if run.stdout.strip() else ""
    assert run.returncode == 0, run.stdout[-4000:] + run.stderr[-2000:]
    assert " passed" in summary and "skipped" not in summary, summary
