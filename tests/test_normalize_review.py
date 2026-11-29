"""Regression tests for the independent review of task 1.4 (ChatGPT, 2026-11-28).

Each test names the review item it covers (C1-C3, H1-H8, P1-1..P1-10). All secrets are fake
("TOPSECRET"); because a masked value keeps its first character, tests look for "OPSECRET".
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cybrx import normalize as nz
from cybrx.normalize import from_nmap, from_nuclei
from cybrx.runners import nmap_runner, nuclei_runner
from cybrx.runners.common import load_raw, purge_raw, save_raw
from cybrx.runners.nuclei_runner import NucleiResult, NucleiRun
from cybrx.sanitize import is_secret_key, mask, redact_text, sanitize_url

FIX = Path(__file__).parent / "fixtures"
WHEN = datetime(2026, 11, 28, 22, 46, tzinfo=timezone.utc)
HOST = "192.168.56.104"
LEAK = "OPSECRET"          # "TOPSECRET" minus the first character a mask may keep


def result(template_id="check-x", *, name="", severity="high", port=21, matched_at=None, tags=(), cve=(),
           extracted=(), meta=(), timestamp="2026-11-28T17:40:11-05:00", **kw) -> NucleiResult:
    base = dict(template_id=template_id, name=name or template_id, severity=severity, type="network",
                host=HOST, port=port, matched_at=matched_at or f"{HOST}:{port}", cve=tuple(cve), cwe=(),
                cvss_score=None, cvss_metrics=None, description="", remediation="", references=(),
                tags=tuple(tags), extracted_results=tuple(extracted), matcher_name=None,
                timestamp=timestamp, meta=tuple(meta))
    base.update(kw)
    return NucleiResult(**base)


def run(*rows) -> NucleiRun:
    return NucleiRun(tuple(rows), False, 0, 0)


def dump(findings) -> str:
    return json.dumps([dataclasses.asdict(f) for f in findings])


def parse_lines(*items, scanned=(f"{HOST}/32",)) -> nuclei_runner.NucleiRun:
    body = b"".join((i if isinstance(i, bytes) else json.dumps(i).encode()) + b"\n" for i in items)
    return nuclei_runner.parse(body, scanned=scanned)


def item(**kw) -> dict:
    base = {"template-id": "check-x", "info": {"name": "X", "severity": "high"}, "ip": HOST,
            "host": f"{HOST}:21", "matched-at": f"{HOST}:21", "type": "network"}
    base.update(kw)
    return base


# --- C1/C2: no secret reaches any Finding field ---------------------------------------------------------

SECRET_SAMPLES = [
    "password=TOPSECRET",
    "Authorization: Bearer TOPSECRET",
    "sessionid=TOPSECRET",
    "https://host/path?token=TOPSECRET",
    'password="TOP SECRET"',
    "root:x:0:0:root:/root:/bin/bash",
    "root:$6$SALTTOPSECRET$HASHTOPSECRET:19288:0:99999:7:::",
    "Cookie: PHPSESSID=TOPSECRET; theme=dark",
    "api_key: TOPSECRET",
    "key=TOPSECRET",
    "http://admin:TOPSECRET@192.168.56.104/x#TOPSECRET",
    "-----BEGIN RSA PRIVATE KEY-----\nTOPSECRET\n-----END RSA PRIVATE KEY-----",
]


@pytest.mark.parametrize("sample", SECRET_SAMPLES)
def test_redact_text_removes_every_secret_shape(sample):
    out = redact_text(sample)
    assert LEAK not in out and "OP SECRET" not in out and "SALT" not in out, out


@pytest.mark.parametrize("sample", SECRET_SAMPLES)
def test_secret_in_every_scanner_field_never_reaches_the_finding(sample):
    row = result(
        name=f"Check {sample}", description=f"Desc {sample}", remediation=f"Fix {sample}",
        references=(f"https://ref.example/a?token=TOPSECRET", sample), matched_at=f"http://{HOST}/a?{sample}",
        port=80, extracted=(sample,), matcher_name=sample, cvss_metrics=sample,
        meta=(("username", f"admin {sample}"), ("password", "TOPSECRET"), ("notes", sample),
              ("session_token", "TOPSECRET")),
    )
    text = dump(from_nuclei(run(row), WHEN))
    assert LEAK not in text and "OP SECRET" not in text and "root:x:0:0" not in text, text


def test_matched_at_and_references_are_sanitized():
    assert sanitize_url("http://u:TOPSECRET@10.0.0.1:8080/a;jsessionid=TOPSECRET?token=TOPSECRET&x=1#f") \
        == "http://10.0.0.1:8080/a?token=T*****&x=1"
    assert sanitize_url(f"{HOST}:21") == f"{HOST}:21"


def test_command_execution_output_is_a_fixed_summary():
    rce = result("CVE-2004-2687", tags=("rce",), extracted=("uid=0(root) gid=0(root)", "Linux metasploitable"))
    (f,) = from_nuclei(run(rce), WHEN)
    assert f.evidence[0].detail == "[command output not stored: 2 value(s)]"


def test_passwd_and_shadow_output_is_summarised():
    out = "root:x:0:0:root:/root:/bin/bash\nroot:$6$SALT$HASH:19288:0:99999:7:::\ndaemon:*:19288:0:99999:7:::"
    (f,) = from_nuclei(run(result("CVE-2011-2523", port=6200, extracted=(out,))), WHEN)
    assert f.evidence[0].detail.startswith("[command output removed: 3 passwd-style lines]")
    assert "SALT" not in dump([f])


def test_unknown_extracted_values_are_withheld_not_regex_filtered():
    row = result(extracted=("index.php", "dGhpc2lzYXNlY3JldHRva2VuMTIzNDU2", "a\nb"))
    (f,) = from_nuclei(run(row), WHEN)
    assert f.evidence[0].detail == "extracted: index.php (+2 withheld)"


# --- C3: usernames, matcher names, password format --------------------------------------------------

def test_password_format_is_first_char_and_five_stars():
    assert mask("msfadmin") == "m*****" and mask("123456") == mask("1234567890123") == "1*****"
    assert mask("\x1b[31mX") == "*****"


@pytest.mark.parametrize("user", ["admin password=TOPSECRET", "a\nb", "x" * 65, "Bearer TOPSECRET", "évil"])
def test_unsafe_username_is_withheld(user):
    (f,) = from_nuclei(run(result(meta=(("username", user), ("password", "pw")))), WHEN)
    assert f.evidence[0].detail == "login accepted: (username withheld) / p*****"


def test_unsafe_matcher_name_is_dropped():
    (f,) = from_nuclei(run(result(matcher_name="x; password=TOPSECRET")), WHEN)
    assert "matcher" not in f.evidence[0].detail and LEAK not in dump([f])
    (g,) = from_nuclei(run(result(matcher_name="status-200")), WHEN)
    assert g.evidence[0].detail == "matcher: status-200"


# --- H1: ports --------------------------------------------------------------------------------------

@pytest.mark.parametrize("matched, port_field, expected", [
    (f"{HOST}:8009", "80", 8009),                 # explicit port wins over nuclei's port field (Ghostcat)
    (f"https://{HOST}/path", "80", 443),          # https default, not the port field
    (f"http://{HOST}/path", "", 80),
    (f"http://{HOST}:8180/manager", "80", 8180),
    (f"{HOST}", "5432", 5432),                    # no port in matched-at: port field
])
def test_port_attribution(matched, port_field, expected):
    (r,) = parse_lines(item(**{"matched-at": matched, "host": HOST, "port": port_field})).results
    assert r.port == expected


@pytest.mark.parametrize("matched", [f"{HOST}:0", f"{HOST}:99999", f"{HOST}:21a", f"http://{HOST}:70000/x"])
def test_invalid_ports_are_rejected(matched):
    parsed = parse_lines(item(**{"matched-at": matched, "host": HOST}))
    assert parsed.results == () and parsed.invalid_lines == 1


def test_invalid_port_field_is_ignored():
    (r,) = parse_lines(item(**{"matched-at": HOST, "host": HOST, "port": "99999"})).results
    assert r.port is None


# --- H2: CVE-2011-2523 port override only with matching evidence ------------------------------------------

def test_vsftpd_backdoor_on_6200_belongs_to_ftp_21():
    (f,) = from_nuclei(run(result("CVE-2011-2523", port=6200)), WHEN)
    assert f.port == 21 and f.evidence[0].detail == "backdoor shell reachable on port 6200"
    assert f.evidence[0].matched_at == f"{HOST}:6200"          # real proof location kept


@pytest.mark.parametrize("port", [21, 2121, 6201])
def test_vsftpd_backdoor_elsewhere_keeps_its_port(port):
    (f,) = from_nuclei(run(result("CVE-2011-2523", port=port)), WHEN)
    assert f.port == port and "backdoor shell" not in f.evidence[0].detail


# --- H3: merge policy ------------------------------------------------------------------------------

def test_merged_finding_takes_metadata_from_the_most_severe_result():
    low = result(name="Low title", severity="low", cvss_score=2.0, description="low desc", cve=("CVE-2000-0001",),
                 references=("https://a.example",), meta=(("v", "1"),))
    crit = result(name="Critical title", severity="critical", cvss_score=9.8, description="crit desc",
                  cve=("CVE-2020-0002",), references=("https://b.example",), meta=(("v", "2"),))
    for order in ((low, crit), (crit, low)):
        (f,) = from_nuclei(run(*order), WHEN)
        assert (f.title, f.severity, f.cvss, f.description) == ("Critical title", "critical", 9.8, "crit desc")
        assert f.cve == ("CVE-2000-0001", "CVE-2020-0002")
        assert set(f.references) == {"https://a.example", "https://b.example"} and len(f.evidence) == 2


# --- H4: invalid severity -------------------------------------------------------------------------------

def test_unknown_severity_uses_cvss_and_needs_validation():
    (f,) = from_nuclei(run(result(severity="bogus", cvss_score=9.8)), WHEN)
    assert f.severity == "critical" and f.needs_validation
    assert f.description.startswith("[Severity not reported by nuclei; rated critical until validated.]")


def test_unknown_severity_without_cvss_fails_safe_high():
    (f,) = from_nuclei(run(result(severity="unknown")), WHEN)
    assert f.severity == "high" and f.needs_validation and f.risk_rating == "high"


def test_valid_low_severity_is_kept():
    (f,) = from_nuclei(run(result(severity="low", cvss_score=3.1)), WHEN)
    assert f.severity == "low" and not f.needs_validation


# --- H5: malformed nuclei records ------------------------------------------------------------------------

MALFORMED = [
    item(info="oops"),
    item(info={"classification": [1]}),
    item(info={"name": {"x": 1}, "severity": ["high"], "tags": {"a": 1}, "reference": 5}),
    item(**{"extracted-results": {"a": 1}, "matcher-name": ["x"], "timestamp": 12345, "meta": [1, 2]}),
    item(**{"template-id": {"x": 1}}),
    item(**{"template-id": "../../etc/passwd"}),
    item(**{"matched-at": 21, "host": None, "ip": ["x"]}),
    item(port=True),
    b"[1,2,3]",
    b"{not json",
    b"[" * 100_000,
]


def test_malformed_records_never_stop_the_batch():
    good = item(**{"template-id": "good-one"})
    parsed = parse_lines(*MALFORMED, good)
    assert "good-one" in {r.template_id for r in parsed.results}
    from_nuclei(parsed, WHEN)                                       # and normalizing them does not crash


def test_oversized_values_are_bounded():
    huge = "A" * 1_000_000
    parsed = parse_lines(item(info={"name": huge, "description": huge, "severity": "high",
                                    "reference": [huge] * 500}))
    (f,) = from_nuclei(parsed, WHEN)
    assert len(f.title) <= nz.MAX_TITLE_CHARS + 1 and len(f.description) <= nz.MAX_DESCRIPTION_CHARS + 1
    assert len(f.references) <= nz.MAX_REFERENCES and all(len(r) <= nz.MAX_REFERENCE_CHARS + 1 for r in f.references)


# --- H6: protocol ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("rtype, protocol", [("http", "tcp"), ("network", "tcp"), ("javascript", "tcp"),
                                             ("dns", "udp"), ("mystery", None)])
def test_protocol_comes_from_the_result_type(rtype, protocol):
    (f,) = from_nuclei(run(result(type=rtype)), WHEN)
    assert f.protocol == protocol


# --- H7: destination consistency ------------------------------------------------------------------------

@pytest.mark.parametrize("override", [
    {"matched-at": "http://192.168.56.105/a"},           # match on another (in-scope) host
    {"host": "192.168.56.105:21"},
    {"matched-at": "http://evil.example/a"},             # hostname: cannot be checked against scope
])
def test_inconsistent_destinations_are_dropped(override):
    parsed = parse_lines(item(**override), scanned=("192.168.56.0/24",))
    assert parsed.results == () and parsed.inconsistent == 1


# --- H8: bind shell needs nmap's positive identification ---------------------------------------------------

def _nmap_xml(ports: str, extra_host: str = "") -> bytes:
    host = (f'<host><status state="up"/><address addr="{HOST}" addrtype="ipv4"/>'
            f'<ports>{ports}</ports></host>')
    return (f'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.99">{host}{extra_host}'
            f'<runstats><hosts up="1" down="0" total="1"/></runstats></nmaprun>').encode()


def _port(portid, name, product="", method="probed", proto="tcp"):
    return (f'<port protocol="{proto}" portid="{portid}"><state state="open"/>'
            f'<service name="{name}" product="{product}" method="{method}"/></port>')


def test_root_shell_text_alone_is_not_a_bind_shell():
    _, findings = from_nmap(nmap_runner.parse(_nmap_xml(_port(2222, "ssh", "OpenSSH (no root shell login)"))), WHEN)
    assert findings == []


def test_bind_shell_guessed_from_port_table_is_not_reported():
    _, findings = from_nmap(nmap_runner.parse(_nmap_xml(_port(1524, "bindshell", "", method="table"))), WHEN)
    assert findings == []


def test_probed_bind_shell_is_critical():
    _, (f,) = from_nmap(nmap_runner.parse(_nmap_xml(_port(1524, "bindshell", "Metasploitable root shell"))), WHEN)
    assert f.severity == "critical" and f.port == 1524


# --- P1 bugs ---------------------------------------------------------------------------------------------

def test_p1_1_missing_password_is_not_an_empty_password():
    (f,) = from_nuclei(run(result(meta=(("username", "admin"),))), WHEN)
    assert f.evidence[0].detail == "login accepted: admin / (password not reported)"
    (g,) = from_nuclei(run(result(meta=(("username", "admin"), ("password", "")))), WHEN)
    assert g.evidence[0].detail == "login accepted: admin / (empty password)"


def test_p1_2_unrelated_key_names_are_not_credentials():
    assert not any(is_secret_key(k) for k in ("keyexchange", "monkey", "database", "paths", "kex"))
    assert all(is_secret_key(k) for k in ("password", "api_key", "accessToken", "PHPSESSID", "ssh_key"))
    (f,) = from_nuclei(run(result(meta=(("keyexchange", "diffie-hellman-group1-sha1"),))), WHEN)
    assert f.evidence[0].detail == "keyexchange: diffie-hellman-group1-sha1"


def test_p1_3_first_and_last_seen_use_real_time_order():
    rows = [result(meta=(("n", str(i)),), timestamp=ts) for i, ts in enumerate([
        "2026-11-28T22:40:11.500000Z",      # fractional seconds sorted before "…11Z" as text
        "2026-11-28T22:40:11Z",
        "2026-11-28T18:00:00-05:00",        # 23:00 UTC: the latest, though "18" sorts first as text
    ])]
    (f,) = from_nuclei(run(*rows), WHEN)
    assert (f.first_seen, f.last_seen) == ("2026-11-28T22:40:11Z", "2026-11-28T23:00:00Z")


def test_p1_4_proofs_beyond_the_limit_are_counted_not_lost():
    rows = [result(meta=(("n", str(i)),)) for i in range(60)]
    (f,) = from_nuclei(run(*rows), WHEN)
    assert len(f.evidence) == nz.MAX_EVIDENCE_ITEMS
    assert f.evidence[-1].detail == "… 11 more distinct proof(s) not kept (limit 50)"


@pytest.mark.parametrize("score, expected", [(9.8, 9.8), ("7.5", 7.5), (0, 0.0), (float("nan"), None),
                                             (float("inf"), None), (11, None), (-1, None), (True, None), ("x", None)])
def test_p1_5_cvss_is_validated(score, expected):
    assert nuclei_runner.valid_cvss(score) == expected


def test_p1_5_nan_cvss_from_json_is_dropped():
    (r,) = parse_lines(b'{"template-id":"x","ip":"%s","matched-at":"%s:21",'
                       b'"info":{"severity":"high","classification":{"cvss-score":NaN}}}'
                       % (HOST.encode(), HOST.encode())).results
    assert r.cvss_score is None


def test_p1_6_malformed_nmap_ports_are_skipped():
    xml = _nmap_xml(_port("abc", "ftp") + _port("70000", "ftp") + _port("0", "ftp") + _port(23, "telnet"))
    xml = xml.replace(b'up="1"', b'up="x"')
    parsed = nmap_runner.parse(xml)
    assert [s.port for s in parsed.hosts[0].services] == [23] and parsed.hosts_up is None


def _saved(tmp_path, tool, body: bytes, targets, name=None, finished=None):
    # Default "now": the CLI checks retention against the real clock.
    finished = finished or datetime.now(timezone.utc)
    cls = nuclei_runner.RawResult if tool == "nuclei" else nmap_runner.RawResult
    raw = cls((tool,), tuple(targets), (), body, "", 0, finished, finished, None)
    return save_raw(tmp_path / (name or f"{tool}.json"), tool, raw)


def test_p1_7_raw_files_are_private_expire_and_purge(tmp_path):
    folder = tmp_path / "scans"
    old = _saved(folder, "nuclei", b"", [HOST], "old.json", finished=WHEN - timedelta(days=40))
    new = _saved(folder, "nuclei", b"", [HOST], "new.json", finished=WHEN)
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(new).st_mode) == 0o600
    assert json.loads(new.read_text())["expires_at"].startswith("2026-12-28")
    with pytest.raises(ValueError, match="expired"):
        load_raw(old, now=WHEN)
    other = folder / "notes.json"
    other.write_text("{}")
    assert purge_raw(folder, now=WHEN) == [old]
    assert new.exists() and other.exists() and not old.exists()


def test_p1_7_load_raw_refuses_shared_files_and_symlinks(tmp_path):
    path = _saved(tmp_path, "nuclei", b"", [HOST])
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(ValueError):
        load_raw(link, now=WHEN)
    os.chmod(path, 0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        load_raw(path, now=WHEN)


def test_p1_7_save_raw_does_not_follow_a_symlink(tmp_path):
    target = tmp_path / "elsewhere.txt"
    target.write_text("keep")
    (tmp_path / "nuclei.json").symlink_to(target)
    with pytest.raises(OSError):
        _saved(tmp_path, "nuclei", b"x", [HOST])
    assert target.read_text() == "keep"


def test_p1_8_nmap_service_fields_are_sanitized_in_the_inventory():
    xml = _nmap_xml(_port(80, "http", "Apache password=TOPSECRET", method="probed"))
    (asset,), _ = from_nmap(nmap_runner.parse(xml), WHEN)
    assert LEAK not in json.dumps(dataclasses.asdict(asset))
    assert asset.services[0].product == "Apache password=T*****"


def test_p1_9_cve_ids_are_validated_and_bounded():
    (f,) = from_nuclei(run(result(cve=("CVE-2011-2523", "NOT-A-CVE", "CVE-2011-2523<script>"))), WHEN)
    assert f.cve == ("CVE-2011-2523",)


def test_p1_10_duplicate_nmap_entries_give_one_finding():
    xml = _nmap_xml(_port(23, "telnet") + _port(23, "telnet"),
                    extra_host=f'<host><status state="up"/><address addr="{HOST}" addrtype="ipv4"/>'
                               f'<ports>{_port(23, "telnet")}</ports></host>')
    assets, findings = from_nmap(nmap_runner.parse(xml), WHEN)
    assert len(assets) == 1 and len(assets[0].services) == 1 and len(findings) == 1


def test_tcp_and_udp_services_stay_separate_in_the_inventory():
    xml = _nmap_xml(_port(53, "domain") + _port(53, "domain", proto="udp"))
    (asset,), _ = from_nmap(nmap_runner.parse(xml), WHEN)
    assert {(s.port, s.protocol) for s in asset.services} == {(53, "tcp"), (53, "udp")}


# --- CLI: stdout and stderr never show secrets ---------------------------------------------------------

def test_cli_output_has_no_secrets(tmp_path, capsys):
    lines = [item(**{"template-id": f"check-{i}", "matched-at": f"http://{HOST}/a?{s}", "host": HOST,
                     "info": {"name": f"N {s}", "severity": "high", "description": s},
                     "meta": {"username": "admin", "password": "TOPSECRET", "note": s},
                     "extracted-results": [s]})
             for i, s in enumerate(SECRET_SAMPLES)]
    lines.append(item(**{"template-id": "bad", "matched-at": "http://192.168.56.105/x?token=TOPSECRET"}))
    body = b"".join(json.dumps(x).encode() + b"\n" for x in lines)
    path = _saved(tmp_path, "nuclei", body, [HOST])
    assert nz.main([str(path)]) == 0
    out, err = capsys.readouterr()
    assert LEAK not in out and LEAK not in err and "OP SECRET" not in out and "root:x:0:0" not in out
    assert f"{len(SECRET_SAMPLES)} finding(s)" in out and "1 inconsistent" in err


def test_cli_reports_bad_files_without_content(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"tool": "nuclei", "output": "password=TOPSECRET"}')
    os.chmod(bad, 0o600)
    assert nz.main([str(bad)]) == 2
    out, err = capsys.readouterr()
    assert "not a saved CybrX run" in err and LEAK not in out + err


def test_lab_fixtures_still_normalise_the_same(tmp_path, capsys):
    n = _saved(tmp_path, "nuclei", (FIX / "nuclei_metasploitable2.jsonl").read_bytes(), [HOST])
    m = _saved(tmp_path, "nmap", (FIX / "nmap_metasploitable2.xml").read_bytes(), [HOST])
    assert nz.main([str(m), str(n)]) == 0
    out = capsys.readouterr().out
    assert "Open command shell on port 1524" in out and "8 finding(s)" in out


def test_nmap_cli_output_is_sanitized(monkeypatch, capsys):
    xml = _nmap_xml(_port(80, "http", "Apache password=TOPSECRET"))
    raw = nmap_runner.RawResult(("nmap",), (HOST,), (), xml, "", 0, WHEN, WHEN, None)
    monkeypatch.setattr(nmap_runner, "run", lambda *a, **k: raw)
    nmap_runner.main(["--by", "test", HOST])
    out, err = capsys.readouterr()
    assert "Apache password=T*****" in out and LEAK not in out + err


# --- ADR-004: protocol is part of the fingerprint ------------------------------------------------------

def test_fingerprint_includes_protocol():
    assert nz.fingerprint(HOST, "tcp", 53, "x") != nz.fingerprint(HOST, "udp", 53, "x")
    assert nz.fingerprint(HOST, None, 53, "x") == nz.fingerprint(HOST, "bogus", 53, "x")


def test_same_check_on_tcp_and_udp_gives_two_findings():
    xml = _nmap_xml(_port(23, "telnet") + _port(23, "telnet", proto="udp"))
    _, findings = from_nmap(nmap_runner.parse(xml), WHEN)
    assert sorted(f.protocol for f in findings) == ["tcp", "udp"]
    assert len({f.fingerprint for f in findings}) == 2
    tcp_dns = result("dns-check", type="network", port=53)
    udp_dns = result("dns-check", type="dns", port=53)
    assert len(from_nuclei(run(tcp_dns, udp_dns), WHEN)) == 2
