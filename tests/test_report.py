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
    assert "1 High/Critical finding(s) are not yet validated" in html


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_customer_report_refuses_unvalidated_high_findings_in_any_layout(layout):
    (high, med) = findings(result(severity="critical"), result("m", port=23))
    with pytest.raises(rp.ReportRefused) as err:
        rp.render_report([high, med], layout=layout, mode="customer")
    assert err.value.problems == ["FND-001 needs validation"]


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


def test_cli_final_is_refused_until_validated(lab_db, tmp_path, capsys):
    out = tmp_path / "reports" / "final.html"
    for layout in rp.LAYOUTS:
        assert rp.main(["--db", lab_db, "--group", "metasploitable", "--layout", layout, "--final",
                        "--out", str(out)]) == 3
    assert not out.exists() and "needs validation" in capsys.readouterr().err
    group = Group("lab", "metasploitable")
    with Store(lab_db) as db:
        for f in db.findings(group):
            if f.needs_validation:
                db.set_status(group, f.fingerprint, "verified")
    assert rp.main(["--db", lab_db, "--group", "metasploitable", "--final", "--print", "--out", str(out)]) == 0
    html = out.read_text()
    assert "Customer report" in html and "DRAFT" not in html and '" open>' in html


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
