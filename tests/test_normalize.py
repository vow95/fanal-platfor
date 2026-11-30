"""Tests for the normalizer (SPEC.md task 1.4) and the risk matrix.

The repeated-match cases copy the shapes seen in the first real lab scan (2026-11-28):
8 x ftp-weak-credentials, 4 x pgsql-default-db, the vsftpd backdoor reported on port 6200.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cybrx import normalize as nz
from cybrx import risk
from cybrx.normalize import CATEGORIES, from_nmap, from_nuclei, mask, redact_text
from cybrx.runners import nmap_runner, nuclei_runner
from cybrx.runners.common import load_raw, save_raw
from cybrx.runners.nuclei_runner import NucleiResult, NucleiRun

FIX = Path(__file__).parent / "fixtures"
WHEN = datetime(2026, 11, 28, 22, 46, tzinfo=timezone.utc)
HOST = "192.168.56.104"

LOGINS = [("msfadmin", "msfadmin"), ("user", "user"), ("postgres", "postgres"), ("service", "service"),
          ("ftp", "ftp"), ("anonymous", ""), ("root", "toor"), ("admin", "password123")]


def result(template_id: str, *, name="", severity="high", port=21, matched_at=None, tags=(), cve=(),
           extracted=(), meta=(), timestamp="2026-11-28T17:40:11-05:00", **kw) -> NucleiResult:
    base = dict(template_id=template_id, name=name or template_id, severity=severity, type="tcp",
                host=HOST, port=port, matched_at=matched_at or f"{HOST}:{port}", cve=tuple(cve), cwe=(),
                cvss_score=None, cvss_metrics=None, description="", remediation="", references=(),
                tags=tuple(tags), extracted_results=tuple(extracted), matcher_name=None,
                timestamp=timestamp, meta=tuple(meta))
    base.update(kw)
    return NucleiResult(**base)


def weak_ftp_run() -> NucleiRun:
    rows = [result("ftp-weak-credentials", name="FTP Service - Credential Weakness", tags=("network", "ftp", "default-login"),
                   meta=(("username", u), ("password", p))) for u, p in LOGINS]
    return NucleiRun(tuple(rows), False, 0, 0)


# --- Masking and redaction (SBD-44) ---------------------------------------------------------------

@pytest.mark.parametrize("value, masked", [("msfadmin", "m*****"), ("123456", "1*****"), ("password123", "p*****"),
                                           ("ab", "a*****"), ("", "")])
def test_mask(value, masked):
    assert mask(value) == masked


def test_redact_passwd_output():
    text = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh"
    assert redact_text(text) == "[command output removed: 2 passwd-style lines]"


def test_redact_inline_secrets_and_long_text():
    assert redact_text("db password=hunter2 ok") == "db password=h***** ok"
    assert redact_text("token: abcdef123") == "token=a*****"
    assert len(redact_text("x" * 1000)) <= nz.MAX_DETAIL_CHARS + 1


# --- One finding, many proofs (D-13) ------------------------------------------------------------------

def by_rule(findings):
    return {f.rule_id: f for f in findings}


def test_repeated_matches_become_one_finding_with_proofs():
    finding = by_rule(from_nuclei(weak_ftp_run(), WHEN))["ftp-weak-credentials"]
    assert finding.port == 21
    assert len(finding.evidence) == 6          # 8 logins minus the 2 anonymous ones
    details = [e.detail for e in finding.evidence]
    assert "login accepted: msfadmin / m*****" in details


# --- FTP anonymous accounts (real lab run: 4 x "ftp / <any password>") --------------------------------

def test_anonymous_ftp_logins_fold_into_anonymous_finding():
    found = by_rule(from_nuclei(weak_ftp_run(), WHEN))
    anon = found["ftp-anonymous-login"]
    assert anon.severity == "medium" and anon.title == "FTP Anonymous Login"
    details = [e.detail for e in anon.evidence]
    assert "login accepted: ftp / f*****; anonymous account (accepts any password)" in details
    assert "login accepted: anonymous / (empty password); anonymous account (accepts any password)" in details
    assert all("ftp /" not in e.detail and "anonymous /" not in e.detail
               for e in found["ftp-weak-credentials"].evidence)


def test_only_anonymous_logins_leave_no_weak_credential_finding():
    rows = tuple(result("ftp-weak-credentials", name="FTP Service - Credential Weakness",
                        meta=(("username", "ftp"), ("password", p))) for p in ("123456", "pass", "demo", "x"))
    anon_check = result("ftp-anonymous-login", name="FTP Anonymous Login", severity="medium")
    (finding,) = from_nuclei(NucleiRun((anon_check,) + rows, False, 0, 0), WHEN)
    assert finding.rule_id == "ftp-anonymous-login" and finding.severity == "medium"
    assert finding.risk_rating == "medium" and not finding.needs_validation
    assert len(finding.evidence) == 5
    assert finding.fingerprint == nz.fingerprint(HOST, "tcp", 21, "ftp-anonymous-login")


def test_anonymous_fold_works_without_the_anonymous_check():
    row = result("ftp-weak-credentials", meta=(("username", "Anonymous"), ("password", "guest")))
    (finding,) = from_nuclei(NucleiRun((row,), False, 0, 0), WHEN)
    assert finding.rule_id == "ftp-anonymous-login" and finding.cvss is None


def test_no_real_password_anywhere_in_the_finding():
    dumped = json.dumps([dataclasses.asdict(f) for f in from_nuclei(weak_ftp_run(), WHEN)])
    for user, password in LOGINS:
        if password:
            # the username is shown; the password after "/" never is (msfadmin/msfadmin shares the text)
            assert f"{user} / {password}" not in dumped, user
    assert "toor" not in dumped and "password123" not in dumped


def test_identical_proofs_are_not_repeated():
    row = result("pgsql-default-db", port=5432, tags=("network", "postgres"), extracted=("template1",))
    (finding,) = from_nuclei(NucleiRun((row,) * 4, False, 0, 0), WHEN)
    assert len(finding.evidence) == 1


def test_different_hosts_stay_separate_findings():
    a = result("ssh-weak-algo-supported", severity="medium", port=22, tags=("ssh",))
    b = dataclasses.replace(a, host="192.168.56.105", matched_at="192.168.56.105:22")
    assert len(from_nuclei(NucleiRun((a, b), False, 0, 0), WHEN)) == 2


# --- The vsftpd backdoor (port 6200 -> 21, /etc/passwd removed) -----------------------------------------

def test_vsftpd_backdoor_reported_on_ftp_port_without_passwd_lines():
    row = result("CVE-2011-2523", name="VSFTPD 2.3.4 - Backdoor Command Execution", severity="critical",
                 port=6200, cve=("CVE-2011-2523",), tags=("backdoor", "vsftpd"),
                 extracted=("root:x:0:0:root:/root:/bin/bash",))
    (f,) = from_nuclei(NucleiRun((row,), False, 0, 0), WHEN)
    assert f.port == 21 and f.fingerprint == nz.fingerprint(HOST, "tcp", 21, "CVE-2011-2523")
    assert "backdoor shell reachable on port 6200" in f.evidence[0].detail
    assert "command output removed" in f.evidence[0].detail
    assert "root:x:0:0" not in json.dumps(dataclasses.asdict(f))
    assert f.evidence[0].matched_at == f"{HOST}:6200"     # where nuclei actually matched


# --- Fields, risk and validation -------------------------------------------------------------------------

def fixture_findings():
    run = nuclei_runner.parse((FIX / "nuclei_metasploitable2.jsonl").read_bytes(), scanned=[HOST])
    return from_nuclei(run, WHEN)


def test_every_finding_has_all_required_fields():
    _, nmap_findings = from_nmap(nmap_runner.parse((FIX / "nmap_metasploitable2.xml").read_bytes()), WHEN)
    for f in fixture_findings() + from_nuclei(weak_ftp_run(), WHEN) + nmap_findings:
        assert f.title and f.category in CATEGORIES and f.severity in nz.SEVERITY_ORDER
        assert f.likelihood in risk.LEVELS and f.business_impact in risk.LEVELS
        assert f.risk_rating in ("critical", "high", "medium", "low")
        assert f.asset and f.tool and f.rule_id and f.remediation and f.evidence
        assert re.fullmatch(r"[0-9a-f]{64}", f.fingerprint)
        assert f.first_seen.endswith("Z") and f.first_seen <= f.last_seen
        assert f.status == "open"


def test_high_and_critical_need_validation():
    by_id = {f.rule_id: f for f in fixture_findings()}
    assert by_id["CVE-2011-2523"].needs_validation
    assert not by_id["ftp-anonymous-login"].needs_validation
    assert not by_id["phpinfo-files"].needs_validation


def test_risk_follows_the_matrix():
    by_id = {f.rule_id: f for f in fixture_findings()}
    vs = by_id["CVE-2011-2523"]
    assert (vs.severity, vs.likelihood, vs.business_impact, vs.risk_rating) == ("critical", "high", "medium", "high")
    assert risk.risk_rating("high", "high") == "critical" and risk.risk_rating("low", "medium") == "low"
    with pytest.raises(ValueError):
        risk.risk_rating("extreme", "low")


@pytest.mark.parametrize("template_id, tags, cve, category", [
    ("ftp-weak-credentials", ("default-login",), (), "authentication"),
    ("pgsql-empty-password", ("network",), (), "authentication"),
    ("ftp-anonymous-login", ("network", "ftp", "misconfig"), (), "authentication"),
    ("CVE-2020-1938", ("cve", "tomcat"), ("CVE-2020-1938",), "vulnerable-component"),
    ("phpinfo-files", ("config", "exposure"), (), "exposure"),
    ("ssh-weak-algo-supported", ("ssh",), (), "misconfiguration"),
    ("apache-mod-negotiation-listing", ("listing",), (), "misconfiguration"),
    ("some-sqli-check", ("sqli",), (), "injection"),
])
def test_categories(template_id, tags, cve, category):
    assert nz.category_for(result(template_id, tags=tags, cve=cve)) == category


def test_fingerprint_is_stable_across_scans():
    first = {f.fingerprint for f in from_nuclei(weak_ftp_run(), WHEN)}
    later = {f.fingerprint for f in from_nuclei(weak_ftp_run(), datetime(2026, 12, 5, tzinfo=timezone.utc))}
    assert first == later


def test_findings_sorted_by_risk_then_severity():
    findings = nz.sort_findings(fixture_findings() + from_nuclei(weak_ftp_run(), WHEN))
    order = [("critical", "high", "medium", "low").index(f.risk_rating) for f in findings]
    assert order == sorted(order)


# --- nmap: inventory + risky open services ---------------------------------------------------------------

def test_nmap_inventory_and_service_findings():
    assets, findings = from_nmap(nmap_runner.parse((FIX / "nmap_metasploitable2.xml").read_bytes()), WHEN)
    (asset,) = assets
    assert asset.value == HOST and len(asset.services) == 23
    by_port = {f.port: f for f in findings}
    assert set(by_port) == {23, 512, 513, 514, 1524}
    assert by_port[1524].severity == "critical" and by_port[1524].rule_id == "cybrx-open-bind-shell"
    assert by_port[23].severity == "medium" and by_port[513].severity == "high"


# --- Saved raw runs (lab) -------------------------------------------------------------------------------

def _saved(tmp_path, tool, body: bytes, targets):
    now = datetime.now(timezone.utc)     # the CLI checks retention against the real clock
    raw = nuclei_runner.RawResult(("nuclei",), tuple(targets), (), body, "", 0, now, now, None) if tool == "nuclei" \
        else nmap_runner.RawResult(("nmap",), tuple(targets), (), body, "", 0, now, now, None)
    return save_raw(tmp_path / f"{tool}.json", tool, raw)


def test_save_raw_is_owner_only_and_never_overwrites(tmp_path):
    path = _saved(tmp_path, "nuclei", (FIX / "nuclei_metasploitable2.jsonl").read_bytes(), [HOST])
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert load_raw(path)["targets"] == [HOST]
    with pytest.raises(FileExistsError):
        _saved(tmp_path, "nuclei", b"", [HOST])


def test_cli_normalises_saved_runs(tmp_path, capsys):
    n = _saved(tmp_path, "nuclei", (FIX / "nuclei_metasploitable2.jsonl").read_bytes(), [HOST])
    m = _saved(tmp_path, "nmap", (FIX / "nmap_metasploitable2.xml").read_bytes(), [HOST])
    assert nz.main([str(m), str(n)]) == 0
    out = capsys.readouterr().out
    assert "Open command shell on port 1524" in out
    assert "VSFTPD 2.3.4 - Backdoor Command Execution" in out and "192.168.56.104:21" in out
    assert "root:x:0:0" not in out
    assert "8 finding(s)" in out


def test_nuclei_meta_is_parsed():
    line = json.dumps({"template-id": "ftp-weak-credentials", "info": {"name": "x", "severity": "high"},
                       "host": f"{HOST}:21", "ip": HOST, "port": "21", "matched-at": f"{HOST}:21",
                       "meta": {"username": "msfadmin", "password": "msfadmin"}}) + "\n"
    (r,) = nuclei_runner.parse(line.encode(), scanned=[HOST]).results
    assert dict(r.meta) == {"username": "msfadmin", "password": "msfadmin"}


# --- Shapes from the real lab scan (2026-11-28) -------------------------------------------------------

def test_mask_hides_length():
    assert mask("123456") == mask("1234567890") == "1*****"


def test_real_postgres_meta_shape():
    # Real nuclei: plural keys plus request variables (FQDN, Host, Hostname, Port).
    meta = (("FQDN", HOST), ("Host", HOST), ("Hostname", f"{HOST}:5432"), ("Port", "5432"),
            ("database", "template1"), ("passwords", "postgres"), ("usernames", "postgres"))
    (f,) = from_nuclei(NucleiRun((result("pgsql-default-db", port=5432, meta=meta),), False, 0, 0), WHEN)
    assert f.evidence[0].detail == "login accepted: postgres / p*****; database: template1"


def test_real_vnc_meta_without_username():
    meta = (("FQDN", HOST), ("Port", "5900"), ("passwords", "password123"))
    (f,) = from_nuclei(NucleiRun((result("vnc-default-login", port=5900, meta=meta),), False, 0, 0), WHEN)
    assert f.evidence[0].detail == "login accepted: (password only) / p*****"


def test_version_only_match_says_so():
    row = result("CVE-2021-30047", extracted=("2.3.4",), cve=("CVE-2021-30047",))
    (f,) = from_nuclei(NucleiRun((row,), False, 0, 0), WHEN)
    assert f.evidence[0].detail == "version detected: 2.3.4 (version match, not an active test)"


def test_proof_without_details_names_the_check():
    (f,) = from_nuclei(NucleiRun((result("CVE-2004-2687", port=3632),), False, 0, 0), WHEN)
    assert f.evidence[0].detail == "confirmed by check CVE-2004-2687"


def test_port_comes_from_matched_at_not_nucleis_port_field():
    # Real Ghostcat line: matched at :8009 while nuclei's "port" field said 80.
    line = json.dumps({"template-id": "CVE-2020-1938", "info": {"name": "Ghostcat", "severity": "critical"},
                       "host": HOST, "port": "80", "ip": HOST, "matched-at": f"{HOST}:8009"}) + "\n"
    (r,) = nuclei_runner.parse(line.encode(), scanned=[HOST]).results
    assert r.port == 8009
    url = json.dumps({"template-id": "phpinfo-files", "info": {"name": "x", "severity": "low"},
                      "host": f"http://{HOST}", "port": "80", "ip": HOST,
                      "matched-at": f"http://{HOST}:8180/phpinfo.php"}) + "\n"
    assert nuclei_runner.parse(url.encode(), scanned=[HOST]).results[0].port == 8180
