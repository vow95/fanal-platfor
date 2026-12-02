"""Task 1.6: HTML report in two layouts, including the fixes from the independent review
(issues 1-10 of the 2026-11-29 review are named in the section headings below)."""

from __future__ import annotations

import dataclasses
import os
import re
import stat
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import pytest

from cybrx import report as rp
from cybrx.normalize import Asset, Evidence, ServiceInfo, from_nmap, from_nuclei
from cybrx.runners import nmap_runner, nuclei_runner
from cybrx.runners.common import save_raw
from cybrx.runners.nuclei_runner import NucleiResult, NucleiRun
from cybrx.store import Group, Store, main as store_main

FIX = Path(__file__).parent / "fixtures"
WHEN = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
H1, H2, H3 = "192.168.56.104", "192.168.56.105", "192.168.56.106"
LEAK = "OPSECRET"           # "TOPSECRET" minus the first character a mask may keep


def result(template_id="ssh-weak-algo", *, host=H1, port=22, severity="medium", name=None, **kw) -> NucleiResult:
    base = dict(template_id=template_id, name=name or template_id, severity=severity, type="network", host=host,
                port=port, matched_at=f"{host}:{port}", cve=(), cwe=(), cvss_score=None, cvss_metrics=None,
                description="desc", remediation="fix it", references=(), tags=(), extracted_results=(),
                matcher_name=None, timestamp="2026-11-29T11:00:00Z", meta=())
    base.update(kw)
    return NucleiResult(**base)


def findings(*rows):
    return from_nuclei(NucleiRun(tuple(rows), False, 0, 0), WHEN)


def validated(f):
    return dataclasses.replace(f, needs_validation=False, status="verified")


def lab():
    run = nuclei_runner.parse((FIX / "nuclei_metasploitable2.jsonl").read_bytes(), scanned=[H1])
    assets, nmap_found = from_nmap(nmap_runner.parse((FIX / "nmap_metasploitable2.xml").read_bytes()), WHEN)
    return from_nuclei(run, WHEN) + nmap_found, assets


class _Collect(HTMLParser):
    """Collects tags/attributes, and fails on anything that is not well nested."""

    def __init__(self):
        super().__init__()
        self.tags, self.attrs, self.stack = [], [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend((tag, k, v) for k, v in attrs)
        if tag not in ("meta", "br", "link", "img", "input"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        assert self.stack and self.stack[-1] == tag, f"bad nesting at </{tag}>: {self.stack[-3:]}"
        self.stack.pop()


def parse(html: str) -> _Collect:
    p = _Collect()
    p.feed(html)
    assert p.stack == []
    return p


# --- Both layouts ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_lab_report_is_well_formed_in_both_layouts(layout):
    found, assets = lab()
    html = rp.render_report(found, layout=layout, assets=assets, group_label="lab / metasploitable",
                            generated_at=WHEN)
    parse(html)
    for section in ("Executive summary", "Findings (by", "Appendix", "Scope as authorised", "Scan configuration",
                    "Glossary"):
        assert section in html
    assert "Open command shell on port 1524" in html and "[command output removed: 1 passwd-style line]" in html
    assert len(set(re.findall(r"FND-\d{3}", html))) == len(found)


def test_same_ids_and_locations_in_both_layouts():
    found, assets = lab()
    host = rp.render_report(found, layout="host", assets=assets)
    vuln = rp.render_report(found, layout="vuln", assets=assets)
    by_host = dict(re.findall(r'id="(FND-\d{3})"[^>]*><summary><span class="fid">FND-\d{3}</span> '
                              r'<span class="title">[^<]*</span> <span class="where">([^<]+)</span>', host))
    by_vuln = dict(re.findall(r'<div class="instance" id="(FND-\d{3})"><h4><span class="fid">FND-\d{3}</span> '
                              r'([^<]+?) <span', vuln))
    assert len(by_host) == len(found) and by_host == by_vuln


def test_by_host_groups_findings_under_each_host():
    rows = findings(result(host=H1), result("telnet-check", host=H2, port=23, severity="high"))
    html = rp.render_report(rows, layout="host")
    assert html.index(f"<h3>{H2}</h3>") < html.index(f"<h3>{H1}</h3>")      # riskier host first
    assert html.count('class="host"') == 2


def test_by_vulnerability_lists_each_vulnerability_once_with_all_locations():
    rows = findings(result(host=H1), result(host=H2), result(host=H2, port=2222))
    html = rp.render_report(rows, layout="vuln")
    assert html.count('<summary><span class="title">ssh-weak-algo</span>') == 1
    assert "3 location(s) on 2 host(s)" in html and html.count('class="instance"') == 3


def test_vulnerability_heading_is_common_to_all_locations():
    found, _ = lab()
    html = rp.render_report(found, layout="vuln")
    assert '<span class="title">Legacy remote shell service exposed</span>' in html
    assert html.count('class="ititle">Legacy remote shell service exposed (') == 3   # full titles per location
    assert rp._group_title(["Open shell on port 1524", "Open shell on port 4444"]) == "Open shell on port"


def test_repeated_matches_show_as_one_finding_with_several_proofs():
    rows = findings(result("pg-logins", port=5432, meta=(("username", "postgres"), ("password", "postgres"))),
                    result("pg-logins", port=5432, meta=(("username", "admin"), ("password", "admin"))))
    for layout in rp.LAYOUTS:
        html = rp.render_report(rows, layout=layout)
        assert "Proof (2)" in html and "postgres / p*****" in html and "admin / a*****" in html


# --- Issue 1: draft vs customer report ---------------------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_draft_with_unvalidated_high_findings_is_allowed_and_marked(layout):
    (high,) = findings(result(severity="high"))
    html = rp.render_report([high], layout=layout)
    assert "INTERNAL DRAFT — not for customer delivery." in html
    assert "1 High/Critical finding(s) are not yet verified" in html


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_customer_report_refuses_unvalidated_high_findings_in_any_layout(layout):
    (high, med) = findings(result(severity="critical"), result("m", port=23))
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([high, med], layout=layout, mode="customer")
    assert err.value.problems == ["FND-001 critical finding is not verified (status open)"]


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_customer_report_with_validated_findings_is_produced(layout):
    (high, med) = findings(result(severity="high"), result("m", port=23))
    html = rp.render_report([validated(high), med], layout=layout, mode="customer")
    assert "DRAFT" not in html and "Customer report" in html and "FND-002" in html


def test_customer_report_cannot_include_false_positives():
    with pytest.raises(ValueError):
        rp.render_report([], mode="customer", include_statuses=("open", "false-positive"))


def test_draft_is_always_marked_even_when_everything_is_validated():
    (high,) = findings(result(severity="high"))
    assert "INTERNAL DRAFT" in rp.render_report([validated(high)])


# --- Issue 2: safe file writing ---------------------------------------------------------------------------

def test_report_file_is_private(tmp_path):
    path = rp.write_report(tmp_path / "reports" / "r.html", "<p>x</p>")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700


def test_replacing_a_report_never_writes_through_a_hard_link(tmp_path):
    os.chmod(tmp_path, 0o700)
    important = tmp_path / "important.txt"
    important.write_text("keep")
    os.link(important, tmp_path / "report.html")
    rp.write_report(tmp_path / "report.html", "NEW REPORT")
    assert important.read_text() == "keep"
    assert (tmp_path / "report.html").read_text() == "NEW REPORT"
    assert stat.S_IMODE(os.stat(tmp_path / "report.html").st_mode) == 0o600


def test_replacing_a_report_is_atomic_and_keeps_owner_only_mode(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "r.html"
    rp.write_report(path, "old")
    os.chmod(path, 0o644)
    inode = os.stat(path).st_ino
    rp.write_report(path, "new")
    assert path.read_text() == "new" and os.stat(path).st_ino != inode
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["r.html"]        # no temp files left


def test_symlink_target_is_not_followed(tmp_path):
    os.chmod(tmp_path, 0o700)
    target = tmp_path / "elsewhere.txt"
    target.write_text("keep")
    (tmp_path / "link.html").symlink_to(target)
    with pytest.raises(ValueError, match="not a regular file"):
        rp.write_report(tmp_path / "link.html", "x")
    assert target.read_text() == "keep"


def test_symlinked_output_folder_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    (tmp_path / "linkdir").symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        rp.write_report(tmp_path / "linkdir" / "r.html", "x")
    assert list(real.iterdir()) == []


@pytest.mark.parametrize("bad", ["../r.html", "a/../../r.html"])
def test_path_traversal_is_refused(tmp_path, bad, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match=r"\.\."):
        rp.write_report(bad, "x")


def test_folder_writable_by_others_is_refused(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o777)
    with pytest.raises(ValueError, match="not writable by others"):
        rp.write_report(shared / "r.html", "x")


def test_failed_write_leaves_old_report_and_no_temp_file(tmp_path, monkeypatch):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "r.html"
    rp.write_report(path, "old")

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(rp.os, "fsync", boom)
    with pytest.raises(OSError):
        rp.write_report(path, "new")
    assert path.read_text() == "old" and [p.name for p in tmp_path.iterdir()] == ["r.html"]


def test_directory_target_is_refused(tmp_path):
    os.chmod(tmp_path, 0o700)
    (tmp_path / "r.html").mkdir()
    with pytest.raises(ValueError):
        rp.write_report(tmp_path / "r.html", "x")


# --- Issue 3: host-specific details survive in the vulnerability layout ---------------------------------------

def test_vulnerability_layout_keeps_host_specific_details():
    a, b = findings(result(host=H1, description="Affected version A", cve=("CVE-2026-0001",),
                           remediation="Upgrade A", references=("https://a.example/x",)),
                    result(host=H2, description="Affected version B", cve=("CVE-2026-0002",),
                           remediation="Upgrade B", references=("https://b.example/y",)))
    for layout in rp.LAYOUTS:
        html = rp.render_report([a, b], layout=layout)
        for text in ("Affected version A", "Affected version B", "CVE-2026-0001", "CVE-2026-0002",
                     "Upgrade A", "Upgrade B", "https://a.example/x", "https://b.example/y"):
            assert text in html, (layout, text)
    vuln = rp.render_report([a, b], layout="vuln")
    instance_a = vuln.split('<div class="instance" id="FND-001">')[1].split('<div class="instance"')[0]
    assert "version A" in instance_a and "version B" not in instance_a      # shown under the right host


def test_identical_details_are_shown_once():
    rows = findings(result(host=H1, description="Same text"), result(host=H2, description="Same text"))
    assert rp.render_report(rows, layout="vuln").count("Same text") == 1


# --- Issue 4: numeric ordering beyond 999 -----------------------------------------------------------------

def test_more_than_a_thousand_findings_stay_in_risk_order():
    sev = ["critical", "high", "medium", "low"]
    rows = [result(f"check-{i:04d}", host=f"10.0.{i // 250}.{i % 250 + 1}", port=1000 + i, severity=sev[i % 4])
            for i in range(1001)]
    found = findings(*rows)
    numbered = rp.number_findings(found)
    assert numbered[-1].id == "FND-1001"
    keys = [rp._order_key(rf.finding)[:2] for rf in numbered]
    assert keys == sorted(keys)
    for layout in rp.LAYOUTS:
        html = rp.render_report(found, layout=layout)
        seqs = [int(n) for n in re.findall(r'id="FND-(\d+)"', html)]
        assert seqs == sorted(seqs) and len(seqs) == 1001


def test_hosts_sort_numerically():
    rows = findings(result(host="192.168.56.10"), result(host="192.168.56.9"))
    assert rp.number_findings(rows)[0].finding.asset == "192.168.56.9"


# --- Issue 5: report boundary re-checks stored records ----------------------------------------------------

SECRETS = [
    "password=TOPSECRET", "Authorization: Bearer TOPSECRET", "Cookie: PHPSESSID=TOPSECRET",
    "sessionid=TOPSECRET", 'password="TOP SECRET"', "root:x:0:0:root:/root:/bin/bash",
    "root:$6$SALTTOPSECRET$HASH:19288:0:99999:7:::", "https://u:TOPSECRET@h.example/?token=TOPSECRET",
]


def _tainted(secret: str):
    (f,) = findings(result(severity="medium"))
    return dataclasses.replace(
        f, title=f"T {secret}", description=f"D {secret}", remediation=f"R {secret}",
        references=("https://ref.example/?token=TOPSECRET", secret),
        evidence=(Evidence(secret, f"http://{H1}/a?{secret}", "nuclei", "2026-11-29T12:00:00Z"),))


@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("secret", SECRETS)
def test_draft_redacts_secrets_that_reached_the_database(layout, secret):
    html = rp.render_report([_tainted(secret)], layout=layout, expanded=True)
    assert LEAK not in html and "OP SECRET" not in html and "root:x:0:0" not in html and "SALT" not in html
    assert "stored value(s) failed the sanitizing check" in html


@pytest.mark.parametrize("secret", SECRETS)
def test_customer_report_refuses_unsanitized_records(secret):
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([_tainted(secret)], mode="customer")
    assert all(LEAK not in p for p in err.value.problems) and "FND-001 evidence" in err.value.problems


def test_password_format_is_kept_at_the_boundary():
    (f,) = findings(result())
    f = dataclasses.replace(f, evidence=(Evidence("password=msfadmin", f"{H1}:21", "nuclei", "2026-11-29T12:00:00Z"),))
    html = rp.render_report([f])
    assert "password=m*****" in html and "msfadmin" not in html


@pytest.mark.parametrize("field, value", [("asset", "evil.example"), ("rule_id", "../x"), ("severity", "huge"),
                                          ("port", 70000), ("cvss", 99.0), ("cve", ("<b>",))])
def test_invalid_fields_block_a_customer_report(field, value):
    (f,) = findings(result())
    with pytest.raises(rp.ReportRefused):
        rp.render_report([dataclasses.replace(f, **{field: value})], mode="customer")
    rp.render_report([dataclasses.replace(f, **{field: value})])            # a draft still renders


def test_asset_and_scan_fields_are_sanitized():
    assets = [Asset("ip", H1, (ServiceInfo(80, "tcp", "http", "Apache password=TOPSECRET", "2.2"),))]
    scans = [{"started_at": "2026-11-29T10:00:00Z", "finished_at": "bad", "tools": '["nmap"]',
              "targets": '["10.0.0.1", "token=TOPSECRET"]', "stopped_reason": "Bearer TOPSECRET"}]
    html = rp.render_report([], assets=assets, scans=scans, group_label="g password=TOPSECRET")
    assert LEAK not in html


def test_lab_fixture_passes_the_boundary_unchanged():
    found, assets = lab()
    for f in found:
        safe, problems = rp._safe_finding(f)
        assert problems == [] and safe == f, f.rule_id
    html = rp.render_report([validated(f) for f in found], mode="customer", assets=assets)
    assert "Customer report" in html


# --- Issue 6: links ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://user:SECRET@external.example/report", "https://external.example/?token=TOPSECRET",
    "https://e.example/?session_id=x", "javascript:alert(1)", "data:text/html,x", "file:///etc/passwd",
    "https://e.example/a b", "https://e.example/\x00x", "https://e.example:99999/", "https:///nohost",
    "http://e.example/" + "a" * 600, "JaVaScRiPt:alert(1)", "https://e.example\\@evil.example/",
])
def test_unsafe_references_are_never_links(url):
    assert rp.safe_link_url(url) is None
    assert "<a " not in rp._link(url)


def test_safe_references_are_links():
    url = "https://nvd.nist.gov/vuln/detail/CVE-2011-2523?x=1&y=2"
    assert rp.safe_link_url(url) == url
    assert rp._link(url) == ('<a href="https://nvd.nist.gov/vuln/detail/CVE-2011-2523?x=1&amp;y=2" '
                             'rel="noopener noreferrer">https://nvd.nist.gov/vuln/detail/CVE-2011-2523?x=1&amp;y=2</a>')


# --- Issue 7: injection, CSP, self-contained -------------------------------------------------------------

HOSTILE = ('<script>alert(1)</script><img src=x onerror=alert(2)>"\'><a href="javascript:alert(3)">x</a>'
           '\x00\x1b[31m‮' + "X" * 5000)


@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("expanded", [False, True])
def test_all_text_is_escaped(layout, expanded):
    (f,) = findings(result())
    f = dataclasses.replace(
        f, title=HOSTILE, description=HOSTILE, remediation=HOSTILE, cve=(HOSTILE,), rule_id=HOSTILE[:40],
        references=("javascript:alert(4)", HOSTILE, "https://ok.example/a?b=1&c=2"),
        evidence=tuple(dataclasses.replace(ev, detail=HOSTILE, matched_at=HOSTILE) for ev in f.evidence))
    html = rp.render_report([f, f], layout=layout, expanded=expanded, group_label=HOSTILE,
                            assets=[Asset("ip", H1, (ServiceInfo(1, "tcp", HOSTILE, HOSTILE, HOSTILE),))],
                            scans=[{"started_at": HOSTILE, "finished_at": None, "tools": "[]",
                                    "targets": '["<b>x</b>"]', "stopped_reason": HOSTILE}],
                            metadata={"authorised_by": HOSTILE, "depth": HOSTILE})
    p = parse(html)
    assert not set(p.tags) & {"script", "img", "iframe", "object", "embed", "form", "base", "link"}
    assert not any(k.startswith("on") for _, k, _ in p.attrs)
    hrefs = [v for t, k, v in p.attrs if t == "a" and k == "href"]
    assert all(h.startswith(("#", "https://")) for h in hrefs), hrefs
    assert 'href="https://ok.example/a?b=1&amp;c=2"' in html
    assert "\x00" not in html and "‮" not in html and "\x1b" not in html
    assert len(html) < 200_000                                       # long values are capped


def test_report_is_self_contained_and_locked_down():
    found, assets = lab()
    html = rp.render_report(found, assets=assets)
    p = parse(html)
    assert not set(p.tags) & {"script", "link", "img", "iframe", "object", "embed", "form", "base"}
    csp = [v for t, k, v in p.attrs if t == "meta" and k == "content" and "default-src" in (v or "")]
    assert csp == [rp._CSP] and "default-src 'none'" in csp[0]
    assert ("meta", "name", "referrer") in p.attrs and ("meta", "content", "no-referrer") in p.attrs
    assert not re.search(r"url\(|@import|src=", html)
    assert all(v == "noopener noreferrer" for t, k, v in p.attrs if t == "a" and k == "rel")


def test_brand_name_comes_from_config(monkeypatch):
    monkeypatch.setattr(rp.config, "BRAND_NAME", "Acme<Scan>")
    assert "<h1>Acme&lt;Scan&gt; Vulnerability Report</h1>" in rp.render_report([])


# --- Issue 8: appendix metadata ------------------------------------------------------------------------------

def test_available_metadata_is_rendered():
    meta = {"tool_versions": [["nmap", "7.99"], ["nuclei", "3.11.1"]], "depth": "standard", "speed": "normal",
            "scope_allow": ["192.168.56.0/24"], "scope_deny": ["192.168.56.1"], "authorised_by": "A. Owner",
            "authorised_at": "2026-11-29T09:00:00Z", "scope_starts_at": "2026-11-29T09:00:00Z",
            "scope_ends_at": "2026-11-29T13:00:00Z"}
    html = rp.render_report([], metadata=meta)
    for text in ("nmap 7.99, nuclei 3.11.1", "<td>Standard</td>", "<td>Normal</td>", "192.168.56.0/24",
                 "192.168.56.1/32", "A. Owner", "2026-11-29T13:00:00Z"):
        assert text in html
    assert "<strong>Authorised scope:</strong> 192.168.56.0/24" in html and "Not recorded" not in html


def test_missing_metadata_is_shown_as_not_recorded():
    assert rp.render_report([]).count(rp._NOT_RECORDED) >= 9


def test_malformed_metadata_is_rejected_and_named():
    meta = rp.metadata_from({"depth": "insane", "speed": 5, "scope_allow": ["not-an-ip", "10.0.0.0/8"],
                             "tool_versions": [["nmap"], ["nuclei", "<b>"]], "authorised_by": "x password=y",
                             "scope_ends_at": "tomorrow"})
    assert meta.scope_allow == ("10.0.0.0/8",) and meta.depth is None and meta.tool_versions == ()
    assert meta.invalid == ("authorised_by", "depth", "scope_allow", "scope_ends_at", "speed", "tool_versions")
    assert "rejected as invalid: authorised_by, depth" in rp.render_report([], metadata=meta)
    assert rp.metadata_from("nonsense").invalid == ("metadata",)


def test_scan_records_are_rendered():
    scans = [{"started_at": "2026-11-29T10:00:00Z", "finished_at": "2026-11-29T10:30:00Z",
              "tools": '["nmap", "nuclei"]', "targets": f'["{H1}"]', "stopped_reason": None}]
    html = rp.render_report(findings(result()), scans=scans)
    assert f"<strong>Scanned targets:</strong> {H1}" in html
    assert "2026-11-29T10:00:00Z to 2026-11-29T10:30:00Z (1 scan(s))" in html
    assert "<td>nmap, nuclei</td>" in html


# --- Issue 9: clean hosts -----------------------------------------------------------------------------------

def test_scanned_hosts_without_findings_are_listed_but_not_counted():
    rows = findings(result(host=H1))
    assets = [Asset("ip", H1, ()), Asset("ip", H3, (ServiceInfo(22, "tcp", "ssh", "OpenSSH", "9.6"),))]
    html = rp.render_report(rows, layout="host", assets=assets)
    assert f"<h3>{H3}</h3>" in html and "No reportable findings on this host" in html
    assert "1 finding(s) on 1 of 2 host(s) scanned" in html
    assert html.index(f"<h3>{H1}</h3>") < html.index(f"<h3>{H3}</h3>")
    assert H2 not in html                                             # never invented


def test_hosts_with_only_false_positives_count_as_clean():
    (f,) = findings(result(host=H1))
    html = rp.render_report([dataclasses.replace(f, status="false-positive")], assets=[Asset("ip", H1, ())])
    assert "No reportable findings on this host" in html and "0 finding(s) on 0 of 1 host(s)" in html


# --- Issue 10: print mode ------------------------------------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_print_mode_has_nothing_collapsed(layout):
    found, assets = lab()
    found = [dataclasses.replace(f, references=("https://nvd.example/x",)) for f in found]
    html = rp.render_report(found, layout=layout, assets=assets, expanded=True)
    details = re.findall(r"<details[^>]*>", html)
    assert details and all(d.endswith(" open>") for d in details)
    assert 'class="refs"><summary>' not in html
    assert html.count("<tr><td>") >= sum(len(f.evidence) for f in found)


def test_interactive_mode_collapses_findings():
    rows = findings(result(), result("x", port=23))
    assert '" open>' not in rp.render_report(rows)


# --- Content rules kept from the first version ------------------------------------------------------------

def test_false_positives_and_fixed_are_left_out():
    a, b, c = findings(result("a"), result("b", port=23), result("c", port=24))
    rows = [a, dataclasses.replace(b, status="false-positive"), dataclasses.replace(c, status="fixed")]
    html = rp.render_report(rows)
    assert ">a<" in html and ">b<" not in html and ">c<" not in html
    assert "1 finding(s) on 1 of 1 host(s) scanned" in html


def test_accepted_risk_is_shown_and_labelled():
    (f,) = findings(result())
    assert "Accepted Risk" in rp.render_report([dataclasses.replace(f, status="accepted-risk")])


def test_executive_summary_counts_top_risks_and_recommendations():
    rows = findings(result("crit", severity="critical", remediation="Upgrade vsftpd"),
                    result("med", port=23), result("low", port=24, severity="low"))
    html = rp.render_report(rows)
    assert re.search(r'risk-high"><div class="n">1<', html) and re.search(r'risk-medium"><div class="n">1<', html)
    assert '<a href="#FND-001">FND-001</a> <strong>crit</strong>' in html
    assert "Upgrade vsftpd" in html.split("Key recommendations")[1]


def test_unknown_layout_or_mode_is_refused():
    with pytest.raises(ValueError):
        rp.render_report([], layout="pdf")
    with pytest.raises(ValueError):
        rp.render_report([], mode="public")


# --- CLI ----------------------------------------------------------------------------------------------------

def _saved(folder: Path, tool: str, body: bytes, name: str) -> Path:
    now = datetime.now(timezone.utc)
    cls = nuclei_runner.RawResult if tool == "nuclei" else nmap_runner.RawResult
    return save_raw(folder / name, tool, cls((tool,), (H1,), (), body, "", 0, now, now, None))


@pytest.fixture
def lab_db(tmp_path):
    os.chmod(tmp_path, 0o700)
    m = _saved(tmp_path, "nmap", (FIX / "nmap_metasploitable2.xml").read_bytes(), "nmap.json")
    n = _saved(tmp_path, "nuclei", (FIX / "nuclei_metasploitable2.jsonl").read_bytes(), "nuclei.json")
    db = str(tmp_path / "cybrx.db")
    assert store_main(["--db", db, "--group", "metasploitable", str(m), str(n)]) == 0
    return db


def test_cli_builds_drafts_in_both_layouts(lab_db, tmp_path, capsys):
    for layout in rp.LAYOUTS:
        out = tmp_path / "reports" / f"report-{layout}.html"
        assert rp.main(["--db", lab_db, "--group", "metasploitable", "--layout", layout, "--out", str(out)]) == 0
        html = out.read_text()
        parse(html)
        assert "8 finding(s) on 1 of 1 host(s) scanned" in html and "INTERNAL DRAFT" in html
    assert "internal draft" in capsys.readouterr().out


def test_cli_final_is_handed_to_the_audited_cli(lab_db, tmp_path, capsys):
    # Task 1.7 (R1-02/R1-10): customer reports are only built by `python -m cybrx report --final`, which
    # checks the scan history and audits the export. This lab CLI builds drafts only - even when every
    # finding is verified.
    out = tmp_path / "reports" / "final.html"
    group = Group("lab", "metasploitable")
    with Store(lab_db) as db:
        for f in db.findings(group):
            if f.needs_validation:
                db.set_status(group, f.fingerprint, "verified")
    for layout in rp.LAYOUTS:
        assert rp.main(["--db", lab_db, "--group", "metasploitable", "--layout", layout, "--final",
                        "--out", str(out)]) == 3
    assert not out.exists() and "python -m cybrx report --final" in capsys.readouterr().err


def test_cli_missing_database_is_an_error_and_creates_nothing(tmp_path, capsys):
    db = tmp_path / "none.db"
    assert rp.main(["--db", str(db), "--group", "g", "--out", str(tmp_path / "r.html")]) == 2
    assert not db.exists() and "no such database" in capsys.readouterr().err


def test_cli_empty_group_gives_an_empty_report(tmp_path):
    os.chmod(tmp_path, 0o700)
    db = tmp_path / "cybrx.db"
    Store(db).close()
    out = tmp_path / "r.html"
    assert rp.main(["--db", str(db), "--group", "empty", "--out", str(out)]) == 0
    assert "No findings." in out.read_text()


# === Round 2 review (R2-01 ... R2-07) =========================================================================

def _verified_high():
    (f,) = findings(result(severity="high"))
    return validated(f)


# --- R2-01: tool names are allow-listed -------------------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("bad", ["key=TOPSECRET", "nuclei password=TOPSECRET", "<b>x</b>", "", "NUCLEI", "nmap\n"])
def test_tool_fields_are_allow_listed(layout, bad):
    f = _verified_high()
    tainted = [dataclasses.replace(f, tool=bad),
               dataclasses.replace(f, evidence=(Evidence("ok", f"{H1}:80", bad, "2026-11-29T10:00:00Z"),))]
    for t in tainted:
        with pytest.raises(rp.ReportRefused) as err:
            rp.render_report([t], layout=layout, mode="customer")
        assert any(p.endswith("tool") for p in err.value.problems)
        html = rp.render_report([t], layout=layout, expanded=True)            # draft: shown as "unknown"
        assert LEAK not in html and "unknown" in html


# --- R2-02: the customer gate trusts the status, not the flag ------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("severity", ["high", "critical"])
@pytest.mark.parametrize("status", ["open", "accepted-risk"])
def test_unverified_high_findings_cannot_bypass_the_gate(layout, severity, status):
    (f,) = findings(result(severity=severity))
    sneaky = dataclasses.replace(f, needs_validation=False, status=status)
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([sneaky], layout=layout, mode="customer")
    assert err.value.problems == [f"FND-001 {severity} finding is not verified (status {status})"]


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_verified_high_finding_is_published(layout):
    html = rp.render_report([_verified_high()], layout=layout, mode="customer")
    assert "Customer report" in html and "FND-001" in html


def test_medium_accepted_risk_does_not_need_verification():
    (f,) = findings(result(severity="medium"))
    assert "Accepted Risk" in rp.render_report([dataclasses.replace(f, status="accepted-risk")], mode="customer")


def test_store_reopening_a_verified_finding_restores_validation(tmp_path):
    group = Group("lab", "g")
    (f,) = findings(result(severity="critical"))
    with Store() as db:
        db.save_findings(group, [f])
        db.set_status(group, f.fingerprint, "verified")
        assert db.findings(group)[0].needs_validation is False
        db.set_status(group, f.fingerprint, "open")
        (stored,) = db.findings(group)
        assert stored.needs_validation is True and stored.status == "open"
        with pytest.raises(rp.ReportRefused):
            rp.render_report(db.findings(group), mode="customer")
        db.set_status(group, f.fingerprint, "false-positive")
        db.set_status(group, f.fingerprint, "accepted-risk")
        assert db.findings(group)[0].needs_validation is True


def test_store_status_error_does_not_echo_input():
    group = Group("lab", "g")
    (f,) = findings(result())
    with Store() as db:
        db.save_findings(group, [f])
        with pytest.raises(ValueError) as err:
            db.set_status(group, f.fingerprint, "TOPSECRET")
    assert LEAK not in str(err.value)


# --- R2-03: a customer report is never filtered -----------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("statuses", [("verified",), ("open",), ("verified", "accepted-risk"), ()])
def test_filtered_customer_report_is_refused(layout, statuses):
    (crit,) = findings(result(severity="critical"))
    with pytest.raises(ValueError, match="always includes"):
        rp.render_report([crit], layout=layout, mode="customer", include_statuses=statuses)


@pytest.mark.parametrize("mode", rp.MODES)
def test_unknown_include_status_is_rejected(mode):
    with pytest.raises(ValueError, match="unknown status"):
        rp.render_report([], mode=mode, include_statuses=("open", "hidden"))


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_finding_with_unknown_status_blocks_customer_report_and_is_counted_in_draft(layout):
    good = _verified_high()
    odd = dataclasses.replace(findings(result("y", port=23))[0], status="archived")
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([good, odd], layout=layout, mode="customer")
    assert "1 finding(s) with an unknown status" in err.value.problems
    assert "failed the sanitizing check" in rp.render_report([good, odd], layout=layout)


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_standard_customer_report_includes_and_counts_every_reportable_finding(layout):
    a = _verified_high()
    by_id = {f.rule_id: f for f in findings(result("b", port=23), result("c", port=24, severity="low"),
                                            result("d", port=25), result("e", port=26))}
    rows = [a, by_id["b"], by_id["c"], dataclasses.replace(by_id["d"], status="accepted-risk"),
            dataclasses.replace(by_id["e"], status="fixed")]
    html = rp.render_report(rows, layout=layout, mode="customer")
    assert "4 finding(s) on 1 of 1 host(s) scanned" in html
    assert re.search(r'risk-high"><div class="n">1<', html) and re.search(r'risk-medium"><div class="n">2<', html)
    assert re.search(r'risk-low"><div class="n">1<', html)
    assert len(set(re.findall(r'id="(FND-\d+)"', html))) == 4


# --- R2-04: transport protocols are allow-listed ---------------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("proto", ["key=XYZTOPSECRET", "password=TOPSECRET", "tcp\x00", "TCP", "", "http"])
def test_malformed_service_protocol_is_never_shown(layout, proto):
    assets = [Asset("ip", H1, (ServiceInfo(80, proto, "http", "Apache", "2.2"),
                               ServiceInfo(22, "tcp", "ssh", "OpenSSH", "9.6")))]
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([], layout=layout, mode="customer", assets=assets)
    assert err.value.problems == [f"{H1} service"]
    html = rp.render_report([], layout="host", assets=assets)
    assert LEAK not in html and "XYZ" not in html and "22/tcp ssh" in html and "80/" not in html


def test_normalizer_drops_services_with_unknown_protocol():
    xml = (f'<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="{H1}" addrtype="ipv4"/>'
           '<ports><port protocol="key=XYZ" portid="80"><state state="open"/><service name="http" method="probed"/>'
           '</port><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="probed"/>'
           '</port></ports></host><runstats><hosts up="1" down="0" total="1"/></runstats></nmaprun>').encode()
    (asset,), _ = from_nmap(nmap_runner.parse(xml), WHEN)
    assert [(s.port, s.protocol) for s in asset.services] == [(22, "tcp")]


def test_service_text_that_fails_redaction_blocks_customer_report():
    assets = [Asset("ip", H1, (ServiceInfo(80, "tcp", "http", "Apache password=TOPSECRET", "2.2"),))]
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([], mode="customer", assets=assets)
    assert err.value.problems == [f"{H1} service product"]


# --- R2-05 / R2-06: metadata ---------------------------------------------------------------------------------

@pytest.mark.parametrize("invalid", [("key=TOPSECRET",), ("depth", "Bearer TOPSECRET"), "TOPSECRET", None])
def test_metadata_diagnostics_never_show_raw_strings(invalid):
    meta = rp.ReportMetadata(invalid=invalid)
    checked = rp.metadata_from(meta)
    assert set(checked.invalid) <= set(rp._META_FIELDS) | {"metadata"}
    html = rp.render_report([], metadata=meta)
    assert LEAK not in html
    with pytest.raises(rp.ReportRefused):
        rp.render_report([], mode="customer", metadata=meta)


@pytest.mark.parametrize("data, field", [
    ({"tool_versions": 42}, "tool_versions"), ({"scope_allow": 42}, "scope_allow"),
    ({"scope_deny": "10.0.0.1"}, "scope_deny"), ({"tool_versions": {"nmap": "7.99"}}, "tool_versions"),
    ({"tool_versions": [["nmap", "7.99", "x"]]}, "tool_versions"), ({"tool_versions": [None]}, "tool_versions"),
    ({"tool_versions": [["evil", "1.0"]]}, "tool_versions"), ({"depth": ["standard"]}, "depth"),
    ({"speed": None, "depth": 3}, "depth"), ({"scope_allow": [None, 5, {"a": 1}]}, "scope_allow"),
    ({"scope_allow": ["10.0.0.1"] * 101}, "scope_allow"), ({"authorised_by": "x" * 101}, "authorised_by"),
    ({"authorised_by": ["A"]}, "authorised_by"), ({"authorised_at": 1234}, "authorised_at"),
])
def test_malformed_metadata_never_crashes(data, field):
    meta = rp.metadata_from(data)
    assert field in meta.invalid
    assert "rejected as invalid" in rp.render_report([], metadata=data)
    with pytest.raises(rp.ReportRefused):
        rp.render_report([], mode="customer", metadata=data)


@pytest.mark.parametrize("data", [42, "x", [1, 2], ("a",)])
def test_metadata_that_is_not_a_mapping_is_rejected(data):
    assert rp.metadata_from(data).invalid == ("metadata",)


def test_valid_metadata_object_is_accepted_in_customer_mode():
    meta = rp.ReportMetadata(tool_versions=(("nmap", "7.99"),), depth="standard", speed="normal",
                             scope_allow=("192.168.56.0/24",))
    html = rp.render_report([_verified_high()], mode="customer", metadata=meta)
    assert "nmap 7.99" in html and "rejected" not in html


# --- R2-07: nothing is created through a symlinked parent ---------------------------------------------------------

def test_symlinked_parent_creates_nothing(tmp_path):
    os.chmod(tmp_path, 0o700)
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    (tmp_path / "link").symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        rp.write_report(tmp_path / "link" / "new" / "deeper" / "r.html", "x")
    assert list(real.iterdir()) == []


def test_file_in_the_folder_path_is_refused(tmp_path):
    os.chmod(tmp_path, 0o700)
    (tmp_path / "afile").write_text("x")
    with pytest.raises(ValueError):
        rp.write_report(tmp_path / "afile" / "r.html", "x")


def test_new_nested_folders_are_created_owner_only(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = rp.write_report(tmp_path / "a" / "b" / "r.html", "x")
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700 and path.read_text() == "x"


# --- Scan records ------------------------------------------------------------------------------------------

def test_bad_scan_records_block_customer_report_and_are_not_shown():
    scans = [{"started_at": "2026-11-29T10:00:00Z", "finished_at": "2026-11-29T10:30:00Z",
              "tools": '["nmap", "key=TOPSECRET"]', "targets": '["10.0.0.1", "token=TOPSECRET"]',
              "stopped_reason": "Bearer TOPSECRET"}]
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([], mode="customer", scans=scans)
    assert {"scan tool", "scan target", "scan stopped_reason"} <= set(err.value.problems)
    html = rp.render_report([], scans=scans)
    assert LEAK not in html and "10.0.0.1" in html


# === Round 3 review (R3-01 ... R3-05) =========================================================================

def _ok():
    """A consistent, verified High finding (risk high = matrix(high, medium))."""
    return _verified_high()


# --- R3-01: risk must match the matrix -----------------------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("likelihood, impact, stored", [("high", "high", "low"), ("high", "medium", "critical"),
                                                         ("low", "low", "medium"), ("medium", "high", "medium")])
def test_customer_refuses_risk_that_disagrees_with_the_matrix(layout, likelihood, impact, stored):
    f = dataclasses.replace(_ok(), likelihood=likelihood, business_impact=impact, risk_rating=stored)
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([f], layout=layout, mode="customer")
    assert "FND-001 risk_rating" in err.value.problems


@pytest.mark.parametrize("field, value", [("likelihood", "bogus"), ("likelihood", None), ("business_impact", 3),
                                          ("business_impact", "critical"), ("risk_rating", "extreme")])
def test_customer_refuses_invalid_risk_inputs(field, value):
    with pytest.raises(rp.ReportRefused):
        rp.render_report([dataclasses.replace(_ok(), **{field: value})], mode="customer")


def test_draft_shows_the_corrected_risk_and_sorts_by_it():
    low_but_critical = dataclasses.replace(findings(result("a", port=23, severity="low"))[0],
                                           likelihood="high", business_impact="high", risk_rating="low")
    medium = findings(result("b", port=24))[0]
    html = rp.render_report([medium, low_but_critical])
    assert "stored value(s) failed the sanitizing check" in html
    first = re.search(r'id="FND-001".*?class="title">([^<]+)<', html).group(1)
    assert first == "a" and 'risk-critical"><div class="n">1<' in html


def test_consistent_risk_passes():
    f = dataclasses.replace(_ok(), business_impact="high", risk_rating="critical")
    assert "Customer report" in rp.render_report([f], mode="customer")


# --- R3-02: malformed scan records are never dropped silently ---------------------------------------------------

GOOD_SCAN = {"started_at": "2026-11-29T12:00:00Z", "finished_at": "2026-11-29T12:00:00Z", "tools": '["nmap"]',
             "targets": f'["{H1}"]', "stopped_reason": None}


@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("scans", [["not a scan record"], [None], [GOOD_SCAN, 42], 42])
def test_non_dict_scan_records_refuse_customer_report(layout, scans):
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([_ok()], layout=layout, mode="customer", scans=scans)
    assert any("scan record" in p for p in err.value.problems)
    assert "failed the sanitizing check" in rp.render_report([_ok()], layout=layout, scans=scans)


@pytest.mark.parametrize("field", ["tools", "targets"])
@pytest.mark.parametrize("bad", ["not json", '{"a": 1}', "[1, 2]", '"nmap"', 7, ["nmap", None]])
def test_malformed_scan_lists_refuse_customer_report(field, bad):
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([_ok()], mode="customer", scans=[{**GOOD_SCAN, field: bad}])
    assert f"scan {field}" in err.value.problems


def test_absent_optional_scan_values_are_fine():
    scan = {"started_at": "2026-11-29T12:00:00Z"}
    html = rp.render_report([_ok()], mode="customer", scans=[scan])
    assert "Customer report" in html and "(1 scan(s))" in html


# --- R3-03: contradictory verification state ------------------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("severity", ["critical", "high", "medium", "low"])
def test_verified_but_needs_validation_is_refused(layout, severity):
    f = dataclasses.replace(_ok(), severity=severity, needs_validation=True)
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([f], layout=layout, mode="customer")
    assert "FND-001 verification state" in err.value.problems


@pytest.mark.parametrize("value", [None, 0, "false", 1])
def test_needs_validation_must_be_a_boolean(value):
    with pytest.raises(rp.ReportRefused):
        rp.render_report([dataclasses.replace(_ok(), needs_validation=value)], mode="customer")


@pytest.mark.parametrize("severity, status, flag, publishable", [
    ("critical", "verified", False, True), ("critical", "verified", True, False),
    ("critical", "open", False, False), ("critical", "open", True, False),
    ("high", "accepted-risk", False, False), ("medium", "open", True, True), ("medium", "open", False, True),
])
def test_state_combinations(severity, status, flag, publishable):
    f = dataclasses.replace(_ok(), severity=severity, status=status, needs_validation=flag)
    if publishable:
        assert "Customer report" in rp.render_report([f], mode="customer")
    else:
        with pytest.raises(rp.ReportRefused):
            rp.render_report([f], mode="customer")


def test_store_transitions_always_produce_publishable_states():
    group = Group("lab", "g")
    (f,) = findings(result(severity="critical"))
    with Store() as db:
        db.save_findings(group, [f])
        for status in ("verified", "open", "accepted-risk", "verified"):
            db.set_status(group, f.fingerprint, status)
            (stored,) = db.findings(group)
            _, problems = rp._safe_finding(stored)
            assert "verification state" not in problems, status
        assert "Customer report" in rp.render_report(db.findings(group), mode="customer")


# --- R3-04: finding protocol ---------------------------------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("proto", ["key=TOPSECRET", "TCP", "ip", "", "tcp\x00", 6])
def test_invalid_finding_protocol_is_refused_and_never_shown(layout, proto):
    f = dataclasses.replace(_ok(), protocol=proto)
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([f], layout=layout, mode="customer")
    assert "FND-001 protocol" in err.value.problems
    html = rp.render_report([f], layout=layout, expanded=True)
    assert LEAK not in html and "failed the sanitizing check" in html


@pytest.mark.parametrize("proto", [None, "tcp", "udp", "sctp"])
def test_valid_finding_protocols_pass(proto):
    assert "Customer report" in rp.render_report([dataclasses.replace(_ok(), protocol=proto)], mode="customer")


# --- R3-05: malformed collections and fields never crash --------------------------------------------------------

@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("field, value", [
    ("evidence", None), ("cve", None), ("references", None), ("evidence", "proof"), ("cve", "CVE-2011-2523"),
    ("references", 5), ("evidence", ("not evidence",)), ("evidence", ()), ("cve", (None,)),
    ("references", (None, b"x")), ("cve", ("CVE-2011-2523",) * 21), ("references", ("https://a.example",) * 21),
    ("evidence", (Evidence("p", f"{H1}:80", "nuclei", "2026-11-29T12:00:00Z"),) * 51),
    ("title", None), ("description", 5), ("remediation", ["x"]), ("first_seen", None), ("last_seen", 12),
    ("asset", None), ("rule_id", None), ("tool", None), ("port", "80"), ("cvss", "9.8"), ("category", None),
    ("severity", None),
])
def test_malformed_finding_fields_refuse_customer_report_without_crashing(layout, field, value):
    f = dataclasses.replace(_ok(), **{field: value})
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([f], layout=layout, mode="customer")
    assert err.value.problems and all(LEAK not in p for p in err.value.problems)
    html = rp.render_report([f], layout=layout, expanded=True)            # a draft renders, flagged
    assert "failed the sanitizing check" in html


@pytest.mark.parametrize("bad", [None, "x", 42, {"a": 1}])
def test_non_finding_records_refuse_customer_report(bad):
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([_ok(), bad], mode="customer")
    assert "1 malformed finding record(s)" in err.value.problems


@pytest.mark.parametrize("assets", [[None], ["x"], [Asset("ip", H1, None)], [Asset("ip", H1, ("svc",))]])
def test_malformed_assets_refuse_customer_report(assets):
    with pytest.raises(rp.ReportRefused):
        rp.render_report([_ok()], mode="customer", assets=assets)


def test_diagnostics_never_contain_values():
    f = dataclasses.replace(_ok(), protocol="key=TOPSECRET", tool="password=TOPSECRET", title="token=TOPSECRET",
                            evidence=(Evidence("Bearer TOPSECRET", "x?token=TOPSECRET", "TOPSECRET", "TOPSECRET"),))
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([f], mode="customer", scans=[{"tools": '["TOPSECRET"]', "targets": "TOPSECRET"}],
                         group_label="TOPSECRET", metadata={"depth": "TOPSECRET"})
    assert "TOPSECRET" not in str(err.value) and LEAK not in " ".join(err.value.problems)


# --- CLI: a refused customer export writes nothing and replaces nothing ------------------------------------------

def test_cli_refused_final_does_not_replace_an_existing_report(lab_db, tmp_path, capsys):
    out = tmp_path / "reports" / "final.html"
    out.parent.mkdir(mode=0o700)
    out.write_text("previous report")
    os.chmod(out, 0o600)
    for layout in rp.LAYOUTS:
        assert rp.main(["--db", lab_db, "--group", "metasploitable", "--layout", layout, "--final",
                        "--out", str(out)]) == 3
    assert out.read_text() == "previous report"
    assert [p.name for p in out.parent.iterdir()] == ["final.html"]
    assert "REFUSED" in capsys.readouterr().err


# === Round 4 review (R4-01 ... R4-03) =========================================================================

# --- R4-01: descriptor-relative traversal, no check/use race ----------------------------------------------------

def _two_trees(tmp_path):
    os.chmod(tmp_path, 0o700)
    for root in ("trusted", "elsewhere"):
        (tmp_path / root / "a" / "b").mkdir(parents=True, mode=0o700)
    return tmp_path / "trusted", tmp_path / "elsewhere"


@pytest.mark.parametrize("swap", ["trusted", "trusted/a", "trusted/a/b"])
def test_parent_swapped_after_the_checks_is_never_followed(tmp_path, monkeypatch, swap):
    trusted, elsewhere = _two_trees(tmp_path)
    original, calls = rp._no_symlink, [0]

    def swap_after_checks(path):
        original(path)
        calls[0] += 1
        if calls[0] == 2:                                           # after both pre-checks, before the walk
            victim = tmp_path / swap
            victim.rename(tmp_path / f"old-{calls[0]}")
            victim.symlink_to(elsewhere / Path(swap).relative_to("trusted"), target_is_directory=True)
    monkeypatch.setattr(rp, "_no_symlink", swap_after_checks)
    with pytest.raises((ValueError, OSError)):
        rp.write_report(trusted / "a" / "b" / "report.html", "confidential")
    assert not any(elsewhere.rglob("report.html")) and not any(elsewhere.rglob(".report.html.*"))


def test_folder_swapped_right_after_the_writer_creates_it_is_never_followed(tmp_path, monkeypatch):
    os.chmod(tmp_path, 0o700)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    real_mkdir = os.mkdir

    def mkdir_then_swap(name, mode=0o777, *, dir_fd=None):
        real_mkdir(name, mode, dir_fd=dir_fd)
        if name == "new":
            os.rename(name, "new-moved", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.symlink(str(elsewhere), name, dir_fd=dir_fd)
    monkeypatch.setattr(rp.os, "mkdir", mkdir_then_swap)
    with pytest.raises(OSError):
        rp.write_report(tmp_path / "new" / "report.html", "confidential")
    assert list(elsewhere.iterdir()) == []


def test_ordinary_replacement_still_works(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "deep" / "er" / "r.html"
    rp.write_report(path, "one")
    rp.write_report(path, "two")
    assert path.read_text() == "two" and stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700


# --- R4-02: addresses must be text ------------------------------------------------------------------------------

NOT_TEXT = [1234, True, False, 0, b"\xc0\xa8\x38\x65", b"\x00" * 16, 3.5, None, ["192.168.56.104"]]


@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("value", NOT_TEXT + ["not-an-ip", "192.168.56.999", ""])
def test_finding_asset_must_be_an_address_string(layout, value):
    f = dataclasses.replace(_ok(), asset=value)
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([f], layout=layout, mode="customer")
    assert "FND-001 asset" in err.value.problems
    html = rp.render_report([f], layout=layout)
    assert "0.0.4.210" not in html and "0.0.0.1" not in html and "192.168.56.101" not in html


@pytest.mark.parametrize("value", NOT_TEXT)
def test_inventory_address_must_be_a_string_and_is_never_invented(value):
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([_ok()], mode="customer", assets=[Asset("ip", value, ())])
    assert "asset address" in err.value.problems
    html = rp.render_report([_ok()], assets=[Asset("ip", value, ())])
    assert "0.0.4.210" not in html and "192.168.56.101" not in html and "1 of 1 host(s)" in html


@pytest.mark.parametrize("value", ["192.168.56.104", "fe80::1", "2001:db8::1"])
def test_valid_address_strings_pass(value):
    f = dataclasses.replace(_ok(), asset=value)
    assert "Customer report" in rp.render_report([f], mode="customer", assets=[Asset("ip", value, ())])


# --- R4-03: real UTC times, in order ----------------------------------------------------------------------------

BAD_TIMES = ["2026-99-99T99:99:99Z", "2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-02-29T00:00:00Z",
             "2026-04-31T00:00:00Z", "2026-11-29T24:00:00Z", "2026-11-29T12:60:00Z", "2026-11-29T12:00:60Z",
             "2026-11-29T12:00:00", "2026-11-29 12:00:00Z", "2026-11-29T12:00:00+00:00", "", None, 1234]


@pytest.mark.parametrize("value", BAD_TIMES)
def test_parse_utc_rejects_impossible_or_wrong_format_times(value):
    assert rp.parse_utc(value) is None


@pytest.mark.parametrize("value", ["2028-02-29T12:00:00Z", "2000-02-29T00:00:00Z", "2026-12-31T23:59:59Z"])
def test_parse_utc_accepts_real_times_including_leap_days(value):
    assert rp.parse_utc(value) is not None


@pytest.mark.parametrize("layout", rp.LAYOUTS)
@pytest.mark.parametrize("field", ["first_seen", "last_seen"])
@pytest.mark.parametrize("value", BAD_TIMES[:8])
def test_impossible_finding_times_refuse_customer_report(layout, field, value):
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([dataclasses.replace(_ok(), **{field: value})], layout=layout, mode="customer")
    assert f"FND-001 {field}" in err.value.problems


def test_impossible_evidence_time_refuses_customer_report():
    f = dataclasses.replace(_ok(), evidence=(Evidence("p", f"{H1}:80", "nuclei", "2026-02-30T00:00:00Z"),))
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([f], mode="customer")
    assert "FND-001 evidence time" in err.value.problems


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_first_seen_after_last_seen_is_refused_and_flagged(layout):
    f = dataclasses.replace(_ok(), first_seen="2026-11-30T12:00:00Z", last_seen="2026-11-29T12:00:00Z")
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([f], layout=layout, mode="customer")
    assert "FND-001 first_seen after last_seen" in err.value.problems
    assert "failed the sanitizing check" in rp.render_report([f], layout=layout)


def test_equal_first_and_last_seen_pass():
    f = dataclasses.replace(_ok(), first_seen="2026-11-29T12:00:00Z", last_seen="2026-11-29T12:00:00Z")
    assert "Customer report" in rp.render_report([f], mode="customer")


@pytest.mark.parametrize("start, finish, problem", [
    ("2026-11-30T12:00:00Z", "2026-11-29T12:00:00Z", "scan started_at after finished_at"),
    ("2026-02-30T00:00:00Z", None, "scan started_at"), (None, "2026-99-01T00:00:00Z", "scan finished_at"),
])
def test_bad_scan_times_refuse_customer_report(start, finish, problem):
    scan = {**GOOD_SCAN, "started_at": start, "finished_at": finish}
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([_ok()], mode="customer", scans=[scan])
    assert problem in err.value.problems


def test_scan_without_finish_time_is_fine():
    scan = {**GOOD_SCAN, "finished_at": None}
    assert "Customer report" in rp.render_report([_ok()], mode="customer", scans=[scan])


@pytest.mark.parametrize("meta, field", [
    ({"authorised_at": "2026-02-30T00:00:00Z"}, "authorised_at"),
    ({"scope_starts_at": "2026-13-01T00:00:00Z"}, "scope_starts_at"),
    ({"scope_starts_at": "2026-11-30T00:00:00Z", "scope_ends_at": "2026-11-29T00:00:00Z"}, "scope_ends_at"),
])
def test_bad_metadata_times_are_rejected(meta, field):
    assert field in rp.metadata_from(meta).invalid
    with pytest.raises(rp.ReportRefused):
        rp.render_report([_ok()], mode="customer", metadata=meta)


def test_lab_fixture_times_still_pass():
    found, assets = lab()
    for f in found:
        assert rp._safe_finding(f)[1] == [], f.rule_id


# --- Layout equivalence (own adversarial check) -----------------------------------------------------------------

def test_both_layouts_carry_the_same_finding_content():
    rows = findings(result(host=H1, description="Version A", cve=("CVE-2026-0001",), references=("https://a.example/x",),
                           meta=(("username", "admin"), ("password", "secret1"))),
                    result(host=H2, description="Version B", cve=("CVE-2026-0002",)),
                    result("other", host=H2, port=23, severity="high", remediation="Disable telnet"))
    texts = {}
    for layout in rp.LAYOUTS:
        html = rp.render_report(rows, layout=layout, expanded=True)
        texts[layout] = {t for t in ("Version A", "Version B", "CVE-2026-0001", "CVE-2026-0002", "https://a.example/x",
                                     "admin / s*****", "Disable telnet", "FND-001", "FND-002", "FND-003") if t in html}
    assert texts["host"] == texts["vuln"] and len(texts["host"]) == 10
