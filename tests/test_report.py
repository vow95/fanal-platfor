"""Task 1.6: HTML report in two layouts."""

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
from cybrx.normalize import from_nmap, from_nuclei
from cybrx.runners import nmap_runner, nuclei_runner
from cybrx.runners.common import save_raw
from cybrx.runners.nuclei_runner import NucleiResult, NucleiRun
from cybrx.store import Group, Store, main as store_main

FIX = Path(__file__).parent / "fixtures"
WHEN = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
H1, H2 = "192.168.56.104", "192.168.56.105"


def result(template_id="ssh-weak-algo", *, host=H1, port=22, severity="medium", name=None, **kw) -> NucleiResult:
    base = dict(template_id=template_id, name=name or template_id, severity=severity, type="network", host=host,
                port=port, matched_at=f"{host}:{port}", cve=(), cwe=(), cvss_score=None, cvss_metrics=None,
                description="desc", remediation="fix it", references=(), tags=(), extracted_results=(),
                matcher_name=None, timestamp="2026-11-29T11:00:00Z", meta=())
    base.update(kw)
    return NucleiResult(**base)


def findings(*rows):
    return from_nuclei(NucleiRun(tuple(rows), False, 0, 0), WHEN)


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
    for section in ("Executive summary", "Findings (by", "Appendix", "Glossary"):
        assert section in html
    assert "Open command shell on port 1524" in html
    assert len(set(re.findall(r"FND-\d{3}", html))) == len(found)


def test_same_ids_in_both_layouts():
    found, assets = lab()
    host = rp.render_report(found, layout="host", assets=assets)
    vuln = rp.render_report(found, layout="vuln", assets=assets)
    by_host = dict(re.findall(r'id="(FND-\d{3})"[^>]*><summary><span class="fid">FND-\d{3}</span> '
                              r'<span class="title">[^<]*</span> <span class="where">([^<]+)</span>', host))
    by_vuln = dict(re.findall(r'<div class="instance" id="(FND-\d{3})"><h4><span class="fid">FND-\d{3}</span> '
                              r'([^<]+?) <span', vuln))
    assert len(by_host) == len(found) and by_host == by_vuln
    numbered = rp.number_findings(found)
    assert numbered[0].id == "FND-001" and numbered[0].finding.risk_rating == "high"


def test_by_host_groups_findings_under_each_host():
    rows = findings(result(host=H1), result("telnet-check", host=H2, port=23, severity="high"))
    html = rp.render_report(rows, layout="host")
    assert html.index(f"<h3>{H2}</h3>") < html.index(f"<h3>{H1}</h3>")      # riskier host first
    assert html.count('class="host"') == 2


def test_by_vulnerability_lists_each_vulnerability_once_with_all_locations():
    rows = findings(result(host=H1), result(host=H2), result(host=H2, port=2222))
    html = rp.render_report(rows, layout="vuln")
    assert html.count("<summary><span class=\"title\">ssh-weak-algo</span>") == 1
    assert "3 location(s) on 2 host(s)" in html
    assert html.count('class="instance"') == 3


def test_vulnerability_heading_is_common_to_all_locations():
    found, assets = lab()
    html = rp.render_report(found, layout="vuln")
    assert '<span class="title">Legacy remote shell service exposed</span>' in html
    assert rp._group_title(["Open shell on port 1524", "Open shell on port 4444"]) == "Open shell on port"
    assert rp._group_title(["Same", "Same"]) == "Same"


def test_vulnerability_layout_follows_id_order():
    found, _ = lab()
    html = rp.render_report(found, layout="vuln")
    first_ids = [m for m in re.findall(r'class="instance" id="(FND-\d{3})"', html)]
    groups = re.split(r'<details class="finding', html)[1:]
    firsts = [re.search(r'id="(FND-\d{3})"', g).group(1) for g in groups]
    assert firsts == sorted(firsts) and sorted(first_ids) == [f"FND-{i:03d}" for i in range(1, len(found) + 1)]


def test_repeated_matches_show_as_one_finding_with_several_proofs():
    rows = findings(result("pg-logins", port=5432, meta=(("username", "postgres"), ("password", "postgres"))),
                    result("pg-logins", port=5432, meta=(("username", "admin"), ("password", "admin"))))
    for layout in rp.LAYOUTS:
        html = rp.render_report(rows, layout=layout)
        assert "Proof (2)" in html and "postgres / p*****" in html and "admin / a*****" in html


def test_expanded_opens_every_finding_for_printing():
    rows = findings(result(), result("x", port=23))
    closed = rp.render_report(rows)
    opened = rp.render_report(rows, expanded=True)
    assert '" open>' not in closed and opened.count('" open>') == 2


# --- Content rules ---------------------------------------------------------------------------------------

def test_false_positives_and_fixed_are_left_out():
    a, b, c = findings(result("a"), result("b", port=23), result("c", port=24))
    rows = [a, dataclasses.replace(b, status="false-positive"), dataclasses.replace(c, status="fixed")]
    html = rp.render_report(rows)
    assert ">a<" in html and ">b<" not in html and ">c<" not in html
    assert "1 finding(s) on 1 host(s)" in html


def test_accepted_risk_is_shown_and_labelled():
    (f,) = findings(result())
    html = rp.render_report([dataclasses.replace(f, status="accepted-risk")])
    assert "Accepted Risk" in html


def test_unvalidated_high_findings_make_a_draft():
    (high,) = findings(result(severity="high"))
    assert "DRAFT:</strong> 1 High/Critical" in rp.render_report([high])
    verified = dataclasses.replace(high, needs_validation=False, status="verified")
    assert "DRAFT" not in rp.render_report([verified])


def test_executive_summary_counts_top_risks_and_recommendations():
    rows = findings(result("crit", severity="critical", remediation="Upgrade vsftpd"),
                    result("med", port=23), result("low", port=24, severity="low"))
    html = rp.render_report(rows)
    assert re.search(r'risk-high"><div class="n">1<', html) and re.search(r'risk-medium"><div class="n">1<', html)
    assert "<h3>Top risks</h3>" in html and '<a href="#FND-001">FND-001</a> <strong>crit</strong>' in html
    assert "Upgrade vsftpd" in html.split("Key recommendations")[1]


def test_scope_and_scan_period_come_from_scan_records():
    scans = [{"started_at": "2026-11-29T10:00:00Z", "finished_at": "2026-11-29T10:30:00Z",
              "tools": '["nmap", "nuclei"]', "targets": f'["{H1}"]', "stopped_reason": None}]
    html = rp.render_report(findings(result()), scans=scans)
    assert f"<strong>Scope:</strong> {H1}" in html
    assert "2026-11-29T10:00:00Z to 2026-11-29T10:30:00Z (1 scan(s))" in html
    assert "<td>nmap, nuclei</td>" in html


def test_unknown_layout_is_refused():
    with pytest.raises(ValueError):
        rp.render_report([], layout="pdf")


# --- Security --------------------------------------------------------------------------------------------

HOSTILE = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'><a href="javascript:alert(3)">x</a>'


@pytest.mark.parametrize("layout", rp.LAYOUTS)
def test_all_text_is_escaped(layout):
    (f,) = findings(result())
    f = dataclasses.replace(
        f, title=HOSTILE, description=HOSTILE, remediation=HOSTILE, cve=(HOSTILE,), rule_id="x",
        references=("javascript:alert(4)", HOSTILE, "https://ok.example/a?b=1&c=2"),
        evidence=tuple(dataclasses.replace(ev, detail=HOSTILE, matched_at=HOSTILE) for ev in f.evidence))
    html = rp.render_report([f], layout=layout, group_label=HOSTILE,
                            scans=[{"started_at": HOSTILE, "finished_at": None, "tools": "[]",
                                    "targets": f'["{HOSTILE.replace(chr(34), "")}"]', "stopped_reason": HOSTILE}])
    p = parse(html)
    assert "script" not in p.tags and "img" not in p.tags
    assert not any(k.startswith("on") for _, k, _ in p.attrs)
    hrefs = [v for t, k, v in p.attrs if t == "a" and k == "href"]
    assert all(h.startswith(("#", "https://")) for h in hrefs), hrefs
    assert 'href="https://ok.example/a?b=1&amp;c=2"' in html


def test_report_is_self_contained_and_locked_down():
    found, assets = lab()
    html = rp.render_report(found, assets=assets)
    p = parse(html)
    assert not set(p.tags) & {"script", "link", "img", "iframe", "object", "embed", "form", "base"}
    csp = [v for t, k, v in p.attrs if t == "meta" and k == "content" and "default-src" in (v or "")]
    assert csp == [rp._CSP] and "default-src 'none'" in csp[0]
    assert not re.search(r"url\(|@import|src=", html)
    assert all(v == "noopener noreferrer" for t, k, v in p.attrs if t == "a" and k == "rel")


def test_brand_name_comes_from_config(monkeypatch):
    monkeypatch.setattr(rp.config, "BRAND_NAME", "Acme<Scan>")
    html = rp.render_report([])
    assert "<h1>Acme&lt;Scan&gt; Vulnerability Report</h1>" in html


def test_report_file_is_private_and_not_written_through_symlinks(tmp_path):
    path = rp.write_report(tmp_path / "reports" / "r.html", "<p>x</p>")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    os.chmod(path, 0o644)
    rp.write_report(path, "<p>y</p>")                                  # overwrite re-tightens
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    target = tmp_path / "elsewhere.txt"
    target.write_text("keep")
    (tmp_path / "link.html").symlink_to(target)
    with pytest.raises(ValueError):
        rp.write_report(tmp_path / "link.html", "<p>z</p>")
    assert target.read_text() == "keep"


# --- CLI: database -> report -------------------------------------------------------------------------------

def _saved(folder: Path, tool: str, body: bytes, name: str) -> Path:
    now = datetime.now(timezone.utc)
    cls = nuclei_runner.RawResult if tool == "nuclei" else nmap_runner.RawResult
    return save_raw(folder / name, tool, cls((tool,), (H1,), (), body, "", 0, now, now, None))


def test_cli_builds_both_layouts_from_the_database(tmp_path, capsys):
    m = _saved(tmp_path, "nmap", (FIX / "nmap_metasploitable2.xml").read_bytes(), "nmap.json")
    n = _saved(tmp_path, "nuclei", (FIX / "nuclei_metasploitable2.jsonl").read_bytes(), "nuclei.json")
    db = str(tmp_path / "cybrx.db")
    assert store_main(["--db", db, "--group", "metasploitable", str(m), str(n)]) == 0
    for layout in rp.LAYOUTS:
        out = tmp_path / f"report-{layout}.html"
        assert rp.main(["--db", db, "--group", "metasploitable", "--layout", layout, "--out", str(out)]) == 0
        html = out.read_text()
        parse(html)
        assert "8 finding(s) on 1 host(s)" in html and f"<strong>Scope:</strong> {H1}" in html
    assert "report written:" in capsys.readouterr().out


def test_cli_missing_database_is_an_error_and_creates_nothing(tmp_path, capsys):
    db = tmp_path / "none.db"
    assert rp.main(["--db", str(db), "--group", "g", "--out", str(tmp_path / "r.html")]) == 2
    assert not db.exists() and "no such database" in capsys.readouterr().err


def test_cli_empty_group_gives_an_empty_report(tmp_path):
    db = tmp_path / "cybrx.db"
    Store(db).close()
    out = tmp_path / "r.html"
    assert rp.main(["--db", str(db), "--group", "empty", "--out", str(out)]) == 0
    assert "No findings." in out.read_text()
