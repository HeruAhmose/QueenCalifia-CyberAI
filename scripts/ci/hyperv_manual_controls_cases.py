#!/usr/bin/env python3
"""Made-up dossiers that run the Windows BIOS/UPS evidence verifier end to end.

Each case copies the verifier into a temporary folder beside a stand-in
``qc.ps1`` and points ``ProgramData`` at that folder, so no real evidence, VM or
authorization state is read or written. The copy differs from the shipped script
by one line: the call to ``Assert-Administrator``, which pytest covers separately.

Standard library only: the CI contract check runs these on a runner that has
PowerShell, because the contained pytest image does not.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/edge/windows/Verify-QueenCalifia-FinalHostManualControlsV2.ps1"
PWSH = shutil.which("pwsh")
FINGERPRINT = "ab" * 32
ATTESTATION = (
    "I attest that the BIOS restore-after-power-loss and UPS results in this request describe "
    "physical tests performed on the selected Queen Califia Windows Hyper-V final production host, "
    "and that this verifier only prepares those assertions for human review."
)
CLOSED_GATE = (
    "VM_STATE=Running",
    "CONTROL_PLANE=systemd-hyperv-v1",
    "QUEEN_CALIFIA=BLOCKED",
    "DETAIL=runtime authorization gate is closed",
)


class Dossier:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.evidence = root / "ProgramData/QueenCalifia/evidence"
        self.folder = self.evidence / "hyperv-final-host-manual-controls"
        self.verification = self.folder / "verification.json"
        self.status_lines = CLOSED_GATE
        self.status_exit = 0
        self.host = {
            "schema": "queen-califia-hyperv-final-host-evidence-v2",
            "architecture": "windows-physical-host-with-hyperv-ubuntu-guest",
            "automated_host_evidence_ready_for_review": True,
            "collected_at_utc": "2027-01-02T10:00:00.0000000+00:00",
            "host_identity": {"fingerprint_sha256": FINGERPRINT},
            "guest_control_boundary": {"authorization_gate_closed": True, "vm_running": True},
        }
        self.request = {
            "schema": "queen-califia-hyperv-final-host-manual-controls-request-v2",
            "host_identity_fingerprint_sha256": FINGERPRINT,
            "bios_restore_after_power_loss": {
                "firmware_setting_observed": True,
                "controlled_ac_loss_test_performed": True,
                "automatic_power_restore_observed": True,
                "observed_at_utc": "2026-12-20T15:04:05Z",
                "evidence_reference": "made-up BIOS test record",
            },
            "ups": {
                "physical_ups_present": True,
                "controlled_utility_interruption_test_performed": True,
                "host_power_continuity_or_graceful_shutdown_observed": True,
                "post_test_normal_operation_observed": True,
                "observed_at_utc": "2026-12-20T16:04:05.25Z",
                "evidence_reference": "made-up UPS test record",
            },
            "operator_attestation": ATTESTATION,
        }
        self.files = {"bios-evidence/bios.txt": b"made-up", "ups-evidence/ups.txt": b"made-up too"}

    def write(self) -> None:
        for folder in ("bios-evidence", "ups-evidence"):
            (self.folder / folder).mkdir(parents=True, exist_ok=True)
        for name, content in self.files.items():
            (self.folder / name).write_bytes(content)
        (self.evidence / "hyperv-final-host").mkdir(exist_ok=True)
        self.host_path = self.evidence / "hyperv-final-host/hyperv-final-host-v2-20270102T100000Z.json"
        self.host_path.write_text(json.dumps(self.host), encoding="utf-8")
        self.request_path = self.folder / "request.json"
        self.request_path.write_text(json.dumps(self.request), encoding="utf-8")
        text = SCRIPT.read_text(encoding="utf-8")
        assert text.count("\nAssert-Administrator\n") == 1
        self.script = self.root / SCRIPT.name
        self.script.write_text(text.replace("\nAssert-Administrator\n", "\n"), encoding="utf-8")
        status = "".join(f"Write-Host '{line}' -ForegroundColor Cyan\n" for line in self.status_lines)
        (self.root / "qc.ps1").write_text(
            "param([string]$Action,[string]$Hypervisor,[string]$VmName)\n"
            "if ($Action -ne 'status' -or $Hypervisor -ne 'hyperv') { exit 9 }\n"
            f"{status}exit {self.status_exit}\n",
            encoding="utf-8",
        )

    def run(self) -> subprocess.CompletedProcess:
        self.write()
        return run_script(self.script, self.root / "ProgramData")


def run_script(script: Path, program_data: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={**os.environ, "ProgramData": str(program_data), "NO_COLOR": "1"},
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90, check=False,
    )


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_accepted(dossier: Dossier) -> None:
    result = dossier.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "HYPERV_FINAL_HOST_MANUAL_CONTROLS=ELIGIBLE_FOR_HUMAN_REVIEW" in result.stdout
    assert "HYPERV_FINAL_HOST_MANUAL_CONTROLS_AUTHORIZATION_UPDATED=NO" in result.stdout

    record = json.loads(dossier.verification.read_text(encoding="utf-8"))
    assert record["host_identity_fingerprint_sha256"] == FINGERPRINT
    assert record["request_sha256"] == sha256(dossier.request_path)
    assert record["source_final_host_evidence"] == {
        "name": dossier.host_path.name, "sha256": sha256(dossier.host_path),
    }
    for key, name in (("bios_evidence_files", "bios.txt"), ("ups_evidence_files", "ups.txt")):
        path = dossier.folder / key.replace("_evidence_files", "-evidence") / name
        assert record[key] == [
            {"relative_path": name, "size": path.stat().st_size, "sha256": sha256(path)}
        ]
    assert record["human_review_required"] is True
    for key in ("physical_truth_automatically_verified", "automatic_ledger_promotion",
                "authorization_modified", "deployment_ledger_modified"):
        assert record[key] is False


def _set(section: str, key: str, value):
    def change(d: Dossier) -> None:
        d.request[section][key] = value
    return change


def _top(key: str, value):
    def change(d: Dossier) -> None:
        d.request[key] = value
    return change


def _host(key: str, value):
    def change(d: Dossier) -> None:
        d.host[key] = value
    return change


def _attr(key: str, value):
    def change(d: Dossier) -> None:
        setattr(d, key, value)
    return change


def _files(**kept: bytes):
    def change(d: Dossier) -> None:
        d.files = {f"{k}-evidence/{k}.txt": v for k, v in kept.items()}
    return change


FUTURE = (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
BIOS, UPS = "bios_restore_after_power_loss", "ups"
REFUSALS = {
    "bios setting not seen": (_set(BIOS, "firmware_setting_observed", False), "firmware setting"),
    "ac loss not tested": (_set(BIOS, "controlled_ac_loss_test_performed", False), "AC-loss test"),
    "no automatic restart": (_set(BIOS, "automatic_power_restore_observed", False), "automatic power restoration"),
    "assertion as text": (_set(BIOS, "automatic_power_restore_observed", "no"), "automatic power restoration"),
    "no ups": (_set(UPS, "physical_ups_present", False), "physical UPS presence"),
    "ups not tested": (_set(UPS, "controlled_utility_interruption_test_performed", False), "utility interruption"),
    "ups did not hold": (_set(UPS, "host_power_continuity_or_graceful_shutdown_observed", False), "UPS continuity"),
    "not normal after": (_set(UPS, "post_test_normal_operation_observed", False), "post-test normal operation"),
    "bios time missing": (_set(BIOS, "observed_at_utc", None), "observed_at_utc"),
    "ups time missing": (_set(UPS, "observed_at_utc", None), "observed_at_utc"),
    "time has an offset": (_set(BIOS, "observed_at_utc", "2026-12-20T15:04:05+02:00"), "observed_at_utc"),
    "time has no zone": (_set(BIOS, "observed_at_utc", "2026-12-20T15:04:05"), "observed_at_utc"),
    "impossible date": (_set(BIOS, "observed_at_utc", "2026-99-99T15:04:05Z"), "observed_at_utc"),
    "future date": (_set(UPS, "observed_at_utc", FUTURE), "observed_at_utc"),
    "empty reference": (_set(UPS, "evidence_reference", "ok"), "evidence_reference"),
    "other host": (_top("host_identity_fingerprint_sha256", "cd" * 32), "does not match"),
    "changed attestation": (_top("operator_attestation", "I attest."), "attestation"),
    "old request schema": (_top("schema", "v1"), "request schema"),
    "host not ready": (_host("automated_host_evidence_ready_for_review", False), "not review-ready"),
    "no bios file": (_files(ups=b"x"), "BIOS evidence file is required"),
    "no ups file": (_files(bios=b"x"), "UPS evidence file is required"),
    "empty ups file": (_files(bios=b"x", ups=b""), "non-empty"),
    "vm stopped": (_attr("status_lines", ("VM_STATE=Off", "QUEEN_CALIFIA=OFFLINE")), "VM is not running"),
    "gate open": (_attr("status_lines", ("VM_STATE=Running", "QUEEN_CALIFIA=BACKEND_ONLY_READY")), "gate is not closed"),
    "status failed": (_attr("status_exit", 1), "qc status failed"),
}


def check_refused(dossier: Dossier, case: str) -> None:
    change, expected = REFUSALS[case]
    change(dossier)
    result = dossier.run()
    output = " ".join((result.stdout + result.stderr).split())
    assert result.returncode != 0
    assert "FINAL_HOST_MANUAL_CONTROLS_ERROR=" in output
    assert expected.replace(" ", "") in output.replace(" ", "").replace("|", "")
    assert not dossier.verification.exists()
