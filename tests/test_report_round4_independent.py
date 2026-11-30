"""Focused independent Round 4 regressions for CybrX task 1.6.

Run inside the synchronized CybrX repository:
    python -m pytest -q tests/test_report_round4_independent.py

All inputs are synthetic. These tests assert desired secure behavior and
fail on the supplied 2026-11-29 Round 4 code.
"""
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
from cybrx import report as rp
from cybrx.normalize import Asset, Evidence, Finding

T = "2026-11-29T12:00:00Z"


def verified_finding():
    return Finding(
        title="Synthetic weakness", category="misconfiguration", severity="high",
        cvss=8.0, cve=(), likelihood="high", business_impact="medium",
        risk_rating="high", asset="192.168.56.101", port=80, protocol="tcp",
        tool="nuclei", rule_id="synthetic-check", description="Synthetic only",
        evidence=(Evidence("proof", "192.168.56.101:80", "nuclei", T),),
        remediation="Fix", references=(), first_seen=T, last_seen=T,
        fingerprint="0" * 64, needs_validation=False, status="verified",
    )


@pytest.mark.parametrize("asset_value", [1234, True, b"\xc0\xa8\x38\x65"])
def test_customer_rejects_non_string_finding_asset(asset_value):
    with pytest.raises(rp.ReportRefused):
        rp.render_report([replace(verified_finding(), asset=asset_value)], mode="customer")


@pytest.mark.parametrize("asset_value", [1234, True, b"\xc0\xa8\x38\x65"])
def test_customer_rejects_non_string_inventory_asset(asset_value):
    with pytest.raises(rp.ReportRefused):
        rp.render_report([verified_finding()], mode="customer",
                         assets=[Asset("ip", asset_value, ())])


@pytest.mark.parametrize("field", ["first_seen", "last_seen"])
def test_customer_rejects_impossible_finding_calendar_date(field):
    with pytest.raises(rp.ReportRefused):
        rp.render_report([replace(verified_finding(), **{field: "2026-99-99T99:99:99Z"})],
                         mode="customer")


def test_customer_rejects_reversed_finding_dates():
    f = replace(verified_finding(), first_seen="2026-11-30T12:00:00Z", last_seen=T)
    with pytest.raises(rp.ReportRefused):
        rp.render_report([f], mode="customer")


@pytest.mark.parametrize("problem", ["invalid", "reversed"])
def test_customer_rejects_impossible_or_reversed_scan_dates(problem):
    start, finish = (("2026-99-99T99:99:99Z", "2026-99-99T99:99:99Z") if problem == "invalid"
                     else ("2026-11-30T12:00:00Z", T))
    scan = {"started_at": start, "finished_at": finish,
            "tools": '["nuclei"]', "targets": '["192.168.56.101"]',
            "stopped_reason": "completed"}
    with pytest.raises(rp.ReportRefused):
        rp.render_report([verified_finding()], mode="customer", scans=[scan])


def test_write_report_does_not_follow_raced_parent_symlink(tmp_path, monkeypatch):
    """Deterministically simulate a symlink swap after validation, before open.

    This is a filesystem race requiring an attacker who can rename an ancestor
    directory. It is not a claim of an unauthenticated remote exploit.
    """
    trusted = tmp_path / "trusted"
    alternative = tmp_path / "alternative"
    trusted.mkdir(mode=0o700)
    alternative.mkdir(mode=0o700)
    (trusted / "out").mkdir(mode=0o700)
    (alternative / "out").mkdir(mode=0o700)

    original = rp._no_symlink
    calls = [0]

    def swap_after_check(path):
        original(path)
        calls[0] += 1
        if calls[0] == 2:
            trusted.rename(tmp_path / "trusted_old")
            trusted.symlink_to(alternative, target_is_directory=True)

    monkeypatch.setattr(rp, "_no_symlink", swap_after_check)
    try:
        rp.write_report(trusted / "out" / "report.html", "Synthetic confidential report")
    except (ValueError, OSError):
        pass  # Safe failure is acceptable

    assert not (alternative / "out" / "report.html").exists(), "report redirected through raced parent"
