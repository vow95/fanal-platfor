"""Independent CybrX 1.6 Round 3 security boundary regression tests.

Place in the project tests/ directory and run: pytest -q tests/task16_round3_regressions.py
Synthetic inputs only; current Round 3 implementation is expected to fail these assertions.
"""
from dataclasses import replace

import pytest

from cybrx import report as rp
from cybrx.normalize import Evidence, Finding

NOW = "2026-11-29T12:00:00Z"


def verified_high():
    return Finding(
        title="Synthetic issue", category="misconfiguration", severity="high",
        cvss=8.0, cve=(), likelihood="high", business_impact="medium", risk_rating="high",
        asset="192.168.56.101", port=80, protocol="tcp", tool="nuclei", rule_id="synthetic-check",
        description="Synthetic description", evidence=(Evidence("safe proof", "192.168.56.101:80", "nuclei", NOW),),
        remediation="Fix configuration", references=(), first_seen=NOW, last_seen=NOW,
        fingerprint="0" * 64, needs_validation=False, status="verified")


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_customer_rejects_conflicting_verified_and_needs_validation(layout):
    f = replace(verified_high(), needs_validation=True)
    with pytest.raises(rp.ReportRefused):
        rp.render_report([f], mode="customer", layout=layout)


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_customer_rejects_wrong_risk_matrix_rating(layout):
    f = replace(verified_high(), business_impact="high", risk_rating="low")
    with pytest.raises(rp.ReportRefused):
        rp.render_report([f], mode="customer", layout=layout)


def test_customer_rejects_invalid_likelihood():
    f = replace(verified_high(), likelihood="bogus")
    with pytest.raises(rp.ReportRefused):
        rp.render_report([f], mode="customer")


def test_customer_rejects_invalid_finding_protocol():
    f = replace(verified_high(), protocol="key=TOPSECRET")
    with pytest.raises(rp.ReportRefused):
        rp.render_report([f], mode="customer")


def test_customer_rejects_non_dict_scan_record_instead_of_dropping():
    with pytest.raises(rp.ReportRefused):
        rp.render_report([verified_high()], mode="customer", scans=["not a scan record"])


@pytest.mark.parametrize("field", ["tools", "targets"])
def test_customer_rejects_malformed_scan_json_list(field):
    record = {
        "started_at": NOW, "finished_at": NOW,
        "tools": '["nmap"]', "targets": '["192.168.56.101"]', "stopped_reason": "completed"
    }
    record[field] = "not json"
    with pytest.raises(rp.ReportRefused):
        rp.render_report([verified_high()], mode="customer", scans=[record])


@pytest.mark.parametrize("field", ["evidence", "cve", "references"])
def test_customer_refuses_malformed_finding_collection_without_crashing(field):
    f = replace(verified_high(), **{field: None})
    with pytest.raises(rp.ReportRefused):
        rp.render_report([f], mode="customer")
