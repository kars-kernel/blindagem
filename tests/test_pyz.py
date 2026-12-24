"""blindagem.pyz has to behave like the installed package, resources included.

Inside a zip there is no directory to list or open, so code that finds its files with
``Path(__file__)`` works everywhere except in the file people copy to a server.

Run with ``pytest -m pyz``. It builds the file with pip (needs the network), or tests the
one named in ``BLINDAGEM_PYZ``.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

pytestmark = pytest.mark.pyz

REPO = Path(__file__).parent.parent
ROOTFS = REPO / "tests" / "fixtures" / "rootfs"

Run = Callable[..., subprocess.CompletedProcess[str]]


@pytest.fixture(scope="module")
def pyz(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if prebuilt := os.environ.get("BLINDAGEM_PYZ"):
        return Path(prebuilt).resolve(strict=True)
    target = tmp_path_factory.mktemp("pyz") / "blindagem.pyz"
    subprocess.run(["bash", str(REPO / "scripts" / "build_pyz.sh"), str(target)], check=True)
    return target


@pytest.fixture
def zipped(pyz: Path, tmp_path: Path) -> Run:
    # -S leaves out site-packages: whatever is missing from the file has to show.
    return _runner([sys.executable, "-S", str(pyz)], tmp_path / "zipped")


@pytest.fixture
def installed(tmp_path: Path) -> Run:
    start = "from blindagem.cli import app; app(prog_name='blindagem')"
    return _runner([sys.executable, "-c", start], tmp_path / "installed")


def _runner(command: list[str], workdir: Path) -> Run:
    workdir.mkdir()

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [*command, *args], cwd=workdir, capture_output=True, text=True, check=False
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return result

    return run


def _without_timing(text: str) -> str:
    """Drop what differs between any two runs: when it ran and how long it took."""
    text = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*", "<time>", text)
    return re.sub(r"in \d+ ms\.", "in <duration>.", text)


def test_the_playbook_is_the_same(zipped: Run, installed: Run, tmp_path: Path):
    for run in (zipped, installed):
        run("fix", "--root", str(ROOTFS), "-o", "fix.yml")
    from_zip, from_package = (
        _without_timing((tmp_path / name / "fix.yml").read_text())
        for name in ("zipped", "installed")
    )
    assert "Disable SSH root login" in from_package, "the fixture should need this fix"
    assert from_zip == from_package


def test_the_html_report_is_the_same(zipped: Run, installed: Run, tmp_path: Path):
    for run in (zipped, installed):
        run("audit", "--root", str(ROOTFS), "--html", "report.html")
    from_zip, from_package = (
        _without_timing((tmp_path / name / "report.html").read_text())
        for name in ("zipped", "installed")
    )
    assert "ssh.root_login" in from_package
    assert from_zip == from_package


def test_explain_knows_which_fixes_are_automated(zipped: Run, installed: Run):
    answer = zipped("explain", "ssh.root_login").stdout
    assert "Automated fix available" in answer
    assert answer == installed("explain", "ssh.root_login").stdout
