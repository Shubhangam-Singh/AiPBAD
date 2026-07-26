"""Repo-relative path resolution.

Every path in this project is derived from the location of this file, never
from the process working directory and never from an absolute path baked in at
authoring time. This is what makes the submission runnable on another machine:
unzip anywhere, run anything, from any cwd.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CODE = ROOT / "code"
DATA = ROOT / "data"
DASHBOARD = ROOT / "dashboard"
REPORT = ROOT / "report"

for _d in (DATA, DASHBOARD, REPORT):
    _d.mkdir(parents=True, exist_ok=True)
