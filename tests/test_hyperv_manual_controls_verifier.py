"""End-to-end tests for the Windows BIOS/UPS evidence verifier, on made-up dossiers."""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/ci"))

from hyperv_manual_controls_cases import (  # noqa: E402
    PWSH, REFUSALS, SCRIPT, Dossier, check_accepted, check_refused, run_script,
)

pytestmark = pytest.mark.skipif(PWSH is None, reason="PowerShell 7 is required")


@pytest.fixture
def dossier(tmp_path: Path) -> Dossier:
    return Dossier(tmp_path)


def test_complete_dossier_is_eligible_for_human_review_only(dossier: Dossier) -> None:
    check_accepted(dossier)


@pytest.mark.parametrize("case", REFUSALS)
def test_incomplete_or_untrue_dossier_is_refused(dossier: Dossier, case: str) -> None:
    check_refused(dossier, case)


def test_existing_verification_is_never_overwritten(dossier: Dossier) -> None:
    dossier.write()
    dossier.verification.write_text("keep me", encoding="utf-8")
    result = dossier.run()
    assert result.returncode != 0
    assert "refusing to overwrite" in " ".join((result.stdout + result.stderr).split())
    assert dossier.verification.read_text(encoding="utf-8") == "keep me"


def _is_windows_admin() -> bool:
    if os.name != "nt":
        return False
    import ctypes

    return bool(ctypes.windll.shell32.IsUserAnAdmin())


@pytest.mark.skipif(_is_windows_admin(), reason="needs an account without administrator rights")
def test_shipped_script_refuses_to_run_without_administrator_rights(dossier: Dossier) -> None:
    dossier.write()
    shutil.copy(SCRIPT, dossier.script)
    result = run_script(dossier.script, dossier.root / "ProgramData")
    assert result.returncode != 0
    assert not dossier.verification.exists()
