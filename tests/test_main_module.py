"""python -m reldoctor must work (pip's Scripts folder is often not on PATH on Windows)."""

import os
import subprocess
import sys
from pathlib import Path

SRC = str(Path(__file__).resolve().parents[1] / "src")


def test_python_dash_m_prints_help():
    env = {**os.environ, "PYTHONPATH": SRC + os.pathsep + os.environ.get("PYTHONPATH", "")}
    r = subprocess.run(
        [sys.executable, "-m", "reldoctor", "--help"], capture_output=True, text=True, env=env
    )
    assert r.returncode == 0
    assert "reldoctor" in r.stdout.lower()


def test_default_dist_dir_and_helpful_missing_message(tmp_path):
    env = {**os.environ, "PYTHONPATH": SRC}
    r = subprocess.run(
        [sys.executable, "-m", "reldoctor"], capture_output=True, text=True, env=env, cwd=tmp_path
    )
    assert r.returncode == 2
    assert "python -m build" in r.stderr
