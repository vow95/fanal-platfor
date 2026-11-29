"""HTML vulnerability report in two layouts (task 1.6, SPEC.md §7, D-13).

- Layout "host": each host, then every finding on it, sorted by risk then severity.
  Example: 192.168.56.104 -> FND-001 VSFTPD backdoor (High risk), FND-002 Samba RCE, ...
- Layout "vuln": each vulnerability (tool + check) once, sorted by its highest risk; expand it to
  see every affected host/port and its proofs.
  Example: "SSH Weak Algorithms Supported" -> expand -> 10.0.0.5:22, 10.0.0.9:22.
Both layouts show the same findings with the same IDs (FND-001 ...), assigned in risk order.

Structure (SPEC.md §7): executive summary -> findings -> appendix (scope, scans, glossary).

Security:
- Every value is HTML-escaped; scanner text was already redacted by the normalizer (SBD-44).
- One self-contained file: no scripts, no external fonts, images or styles, and a
  Content-Security-Policy that forbids them, so a report opened anywhere loads nothing.
- Links only for http/https references, with rel="noopener noreferrer".
- False positives and fixed findings are left out; unvalidated High/Critical findings make the
  report a DRAFT (SPEC.md §6, step 4: validate before it reaches a customer).
- Report files are written owner-only (0600) and never through a symlink.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Iterable

from cybrx import config
from cybrx import normalize as nz
from cybrx.normalize import Asset, Finding

LAYOUTS = ("host", "vuln")
REPORTED_STATUSES = ("open", "verified", "accepted-risk")
_RISK_ORDER = ("critical", "high", "medium", "low")
_SEVERITY_ORDER = nz.SEVERITY_ORDER
_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

_GLOSSARY = (
    ("Severity", "How serious the weakness is technically (from CVSS or the scanning tool)."),
    ("Risk", "What the weakness means for you: likelihood × business impact (risk matrix). "
             "Example: a High-severity flaw on an unimportant test server can be Medium risk."),
    ("Needs validation", "A High or Critical result that has not yet been re-checked by a person. "
                         "It may be a false positive."),
    ("Proof", "One observation that shows the finding, e.g. a default login that worked. Passwords are "
              "shown only as their first character followed by *****."),
    ("CVE", "Common Vulnerabilities and Exposures: the public ID of a known vulnerability."),
)


def e(value: object) -> str:
    """HTML-escape anything: e('<b>') -> '&lt;b&gt;'."""
    return escape("" if value is None else str(value), quote=True)


@dataclass(frozen=True)
class ReportFinding:
    """A finding with its report ID. Example: ReportFinding("FND-001", finding)."""

    id: str
    finding: Finding


def _risk_key(f: Finding) -> tuple:
    return (_RISK_ORDER.index(f.risk_rating) if f.risk_rating in _RISK_ORDER else 9,
            _SEVERITY_ORDER.index(f.severity) if f.severity in _SEVERITY_ORDER else 9)


def number_findings(findings: Iterable[Finding], include_statuses: Iterable[str] = REPORTED_STATUSES
                    ) -> list[ReportFinding]:
    """Keep reportable findings, sort them (risk, severity, host, port) and number them FND-001...."""
    wanted = set(include_statuses)
    kept = nz.sort_findings(f for f in findings if f.status in wanted)
    return [ReportFinding(f"FND-{i:03d}", f) for i, f in enumerate(kept, 1)]


# --- pieces -------------------------------------------------------------------------------------------

def _badge(kind: str, value: str) -> str:
    return f'<span class="badge {e(kind)}-{e(value)}">{e(value.replace("-", " ").title())}</span>'


def _location(f: Finding) -> str:
    port = f":{f.port}" if f.port else ""
    proto = f"/{f.protocol}" if f.protocol else ""
    return f"{f.asset}{port}{proto}"


def _link(url: str) -> str:
    if re.match(r"^https?://", url, re.I):
        return f'<a href="{e(url)}" rel="noopener noreferrer">{e(url)}</a>'
    return e(url)


def _proofs(f: Finding) -> str:
    rows = "".join(
        f"<tr><td>{e(ev.detail)}</td><td><code>{e(ev.matched_at)}</code></td><td>{e(ev.tool)}</td>"
        f"<td>{e(ev.observed_at)}</td></tr>" for ev in f.evidence)
    return (f'<table class="proofs"><thead><tr><th>Proof ({len(f.evidence)})</th><th>Where</th><th>Tool</th>'
            f"<th>Seen</th></tr></thead><tbody>{rows}</tbody></table>")


def _ratings(f: Finding) -> str:
    cvss = f" · CVSS {f.cvss:.1f}" if f.cvss is not None else ""
    flags = []
    if f.needs_validation:
        flags.append('<span class="flag">Needs validation</span>')
    if f.status != "open":
        flags.append(f'<span class="flag status">{e(f.status.replace("-", " ").title())}</span>')
    return (f'{_badge("risk", f.risk_rating)} risk · {_badge("sev", f.severity)} severity{e(cvss)} '
            + " ".join(flags))


def _finding_body(f: Finding) -> str:
    """Description, proofs, fix and references of one finding (shared by both layouts)."""
    parts = []
    if f.cve:
        parts.append(f"<p><strong>CVE:</strong> {e(', '.join(f.cve))}</p>")
    if f.description:
        parts.append(f'<p class="desc">{e(f.description)}</p>')
    parts.append(_proofs(f))
    if f.remediation:
        parts.append(f'<p><strong>How to fix:</strong> <span class="desc">{e(f.remediation)}</span></p>')
    if f.references:
        items = "".join(f"<li>{_link(r)}</li>" for r in f.references)
        parts.append(f"<details class=\"refs\"><summary>References ({len(f.references)})</summary><ul>{items}</ul>"
                     f"</details>")
    parts.append(f'<p class="meta">Category: {e(f.category)} · Check: <code>{e(f.rule_id)}</code> ({e(f.tool)}) · '
                 f"First seen {e(f.first_seen)} · Last seen {e(f.last_seen)}</p>")
    return "".join(parts)


def _finding_block(rf: ReportFinding, open_: bool) -> str:
    f = rf.finding
    return (f'<details class="finding risk-{e(f.risk_rating)}" id="{e(rf.id)}"{" open" if open_ else ""}>'
            f'<summary><span class="fid">{e(rf.id)}</span> <span class="title">{e(f.title)}</span> '
            f'<span class="where">{e(_location(f))}</span><br><span class="ratings">{_ratings(f)}</span></summary>'
            f'<div class="body">{_finding_body(f)}</div></details>')


# --- layouts ------------------------------------------------------------------------------------------

def _by_host(numbered: list[ReportFinding], assets: list[Asset], expanded: bool) -> str:
    hosts: dict[str, list[ReportFinding]] = {}
    for rf in numbered:
        hosts.setdefault(rf.finding.asset, []).append(rf)
    services = {a.value: a.services for a in assets}
    order = sorted(hosts, key=lambda h: (min(_risk_key(rf.finding) for rf in hosts[h]), h))
    out = []
    for host in order:
        items = hosts[host]
        counts = _counts(rf.finding for rf in items)
        svc = services.get(host, ())
        svc_line = (f'<p class="meta">{len(svc)} open port(s): '
                    + e(", ".join(f"{s.port}/{s.protocol} {s.name}".strip() for s in svc)) + "</p>") if svc else ""
        out.append(f'<section class="host"><h3>{e(host)}</h3><p>{len(items)} finding(s): {_count_badges(counts)}</p>'
                   f'{svc_line}{"".join(_finding_block(rf, expanded) for rf in items)}</section>')
    return "".join(out) or "<p>No findings.</p>"


def _by_vulnerability(numbered: list[ReportFinding], expanded: bool) -> str:
    vulns: dict[tuple[str, str], list[ReportFinding]] = {}
    for rf in numbered:
        vulns.setdefault((rf.finding.tool, rf.finding.rule_id), []).append(rf)
    # Same order as the IDs: a vulnerability sits where its first (riskiest) finding sits.
    order = sorted(vulns, key=lambda k: min(rf.id for rf in vulns[k]))
    out = []
    for key in order:
        items = vulns[key]
        worst = min((rf.finding for rf in items), key=_risk_key)
        where = "".join(
            f'<div class="instance" id="{e(rf.id)}"><h4><span class="fid">{e(rf.id)}</span> '
            f'{e(_location(rf.finding))} <span class="ratings">{_ratings(rf.finding)}</span></h4>'
            f"{_proofs(rf.finding)}"
            f'<p class="meta">First seen {e(rf.finding.first_seen)} · Last seen {e(rf.finding.last_seen)}</p></div>'
            for rf in items)
        shared = []
        if worst.cve:
            shared.append(f"<p><strong>CVE:</strong> {e(', '.join(worst.cve))}</p>")
        if worst.description:
            shared.append(f'<p class="desc">{e(worst.description)}</p>')
        if worst.remediation:
            shared.append(f'<p><strong>How to fix:</strong> <span class="desc">{e(worst.remediation)}</span></p>')
        if worst.references:
            shared.append('<details class="refs"><summary>References</summary><ul>'
                          + "".join(f"<li>{_link(r)}</li>" for r in worst.references) + "</ul></details>")
        hosts = len({rf.finding.asset for rf in items})
        heading = _group_title([rf.finding.title for rf in items]) or worst.rule_id
        out.append(
            f'<details class="finding risk-{e(worst.risk_rating)}"{" open" if expanded else ""}>'
            f'<summary><span class="title">{e(heading)}</span> '
            f'<span class="where">{len(items)} location(s) on {hosts} host(s)</span><br>'
            f'<span class="ratings">{_badge("risk", worst.risk_rating)} highest risk · '
            f'{_badge("sev", worst.severity)} severity · <code>{e(worst.rule_id)}</code></span></summary>'
            f'<div class="body">{"".join(shared)}<h4 class="sub">Affected locations</h4>{where}</div></details>')
    return "".join(out) or "<p>No findings.</p>"


def _group_title(titles: list[str]) -> str:
    """One heading for findings of the same check whose titles differ per port.

    Example: "Legacy remote shell service exposed (exec)", "(login)", "(shell)"
    -> "Legacy remote shell service exposed".
    """
    unique = sorted(set(titles))
    if len(unique) == 1:
        return unique[0]
    prefix = os.path.commonprefix(unique)
    if " " in prefix and not prefix.endswith(" "):
        prefix = prefix[:prefix.rfind(" ")]                  # never cut a word in half
    return prefix.rstrip(" -(:·")


# --- summary and appendix -------------------------------------------------------------------------------

def _counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {r: 0 for r in _RISK_ORDER}
    for f in findings:
        if f.risk_rating in counts:
            counts[f.risk_rating] += 1
    return counts


def _count_badges(counts: dict[str, int]) -> str:
    return " ".join(f'{_badge("risk", r)} {n}' for r, n in counts.items() if n)


def _summary(numbered: list[ReportFinding], scans: list[dict], targets: list[str]) -> str:
    findings = [rf.finding for rf in numbered]
    counts = _counts(findings)
    hosts = len({f.asset for f in findings})
    tiles = "".join(f'<div class="tile risk-{r}"><div class="n">{n}</div><div>{r.title()}</div></div>'
                    for r, n in counts.items())
    top = "".join(
        f"<li><a href=\"#{e(rf.id)}\">{e(rf.id)}</a> <strong>{e(rf.finding.title)}</strong> on "
        f"{e(_location(rf.finding))}: {e(rf.finding.risk_rating)} risk.</li>" for rf in numbered[:3])
    fixes: list[str] = []
    for f in findings:
        if f.remediation and f.remediation not in fixes and f.risk_rating in ("critical", "high"):
            fixes.append(f.remediation)
        if len(fixes) == 5:
            break
    recs = "".join(f'<li class="desc">{e(x)}</li>' for x in fixes)
    period = ""
    if scans:
        start = min(s["started_at"] for s in scans)
        end = max((s["finished_at"] or s["started_at"]) for s in scans)
        period = f"<p><strong>Scan period:</strong> {e(start)} to {e(end)} ({len(scans)} scan(s))</p>"
    return (f'<section><h2>Executive summary</h2>'
            f'<p><strong>Scope:</strong> {e(", ".join(targets) or "not recorded")}</p>{period}'
            f"<p>{len(findings)} finding(s) on {hosts} host(s), by risk:</p><div class=\"tiles\">{tiles}</div>"
            + (f"<h3>Top risks</h3><ol>{top}</ol>" if top else "")
            + (f"<h3>Key recommendations</h3><ul>{recs}</ul>" if recs else "")
            + "</section>")


def _appendix(scans: list[dict], numbered: list[ReportFinding], layout: str) -> str:
    rows = "".join(
        f"<tr><td>{e(s['started_at'])}</td><td>{e(s.get('finished_at') or '-')}</td>"
        f"<td>{e(', '.join(_json_list(s.get('tools'))))}</td><td>{e(', '.join(_json_list(s.get('targets'))))}</td>"
        f"<td>{e(s.get('stopped_reason') or 'completed')}</td></tr>" for s in scans)
    scans_table = (f"<table><thead><tr><th>Started</th><th>Finished</th><th>Tools</th><th>Targets</th><th>Result</th>"
                   f"</tr></thead><tbody>{rows}</tbody></table>") if rows else "<p>No scan records.</p>"
    glossary = "".join(f"<dt>{e(t)}</dt><dd>{e(d)}</dd>" for t, d in _GLOSSARY)
    statuses = ", ".join(s.replace("-", " ") for s in REPORTED_STATUSES)
    return (f"<section><h2>Appendix</h2><h3>Scans</h3>{scans_table}"
            f"<p class=\"meta\">Tool versions and scan profile are recorded from task 1.7 on. "
            f"Layout: {'by host' if layout == 'host' else 'by vulnerability'}. "
            f"Included statuses: {e(statuses)} (false positives and fixed findings are left out).</p>"
            f"<h3>Glossary</h3><dl>{glossary}</dl></section>")


def _json_list(value) -> list[str]:
    import json
    try:
        items = json.loads(value) if isinstance(value, str) else (value or [])
    except ValueError:
        return []
    return [str(i) for i in items] if isinstance(items, list) else []


_STYLE = """
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1f2328;max-width:1100px;margin:0 auto;padding:24px}
h1{font-size:26px;margin:0}h2{border-bottom:2px solid #d0d7de;padding-bottom:4px;margin-top:32px}
h3{margin:20px 0 8px}h4{margin:12px 0 6px;font-size:14px}.sub{margin-top:16px}
.meta{color:#57606a;font-size:12px}code{font:12px ui-monospace,Menlo,Consolas,monospace;background:#f6f8fa;padding:1px 4px;border-radius:4px}
.draft{background:#fff8c5;border:1px solid #d4a72c;padding:10px 14px;border-radius:6px;margin:16px 0}
.tiles{display:flex;gap:12px;margin:8px 0 16px}.tile{flex:1;border-radius:8px;padding:10px 14px;color:#fff}
.tile .n{font-size:28px;font-weight:700}
.risk-critical.tile,.badge.risk-critical,.badge.sev-critical{background:#7a1f1f}
.risk-high.tile,.badge.risk-high,.badge.sev-high{background:#c4314b}
.risk-medium.tile,.badge.risk-medium,.badge.sev-medium{background:#b7791f}
.risk-low.tile,.badge.risk-low,.badge.sev-low{background:#2f6f9f}
.badge.sev-info{background:#6e7781}
.badge{color:#fff;border-radius:10px;padding:1px 8px;font-size:12px;font-weight:600;white-space:nowrap}
.flag{border:1px solid #d4a72c;background:#fff8c5;border-radius:10px;padding:0 6px;font-size:12px}
.flag.status{border-color:#8c959f;background:#f6f8fa}
details.finding{border:1px solid #d0d7de;border-left:6px solid #8c959f;border-radius:6px;margin:8px 0;background:#fff}
details.finding.risk-critical{border-left-color:#7a1f1f}details.finding.risk-high{border-left-color:#c4314b}
details.finding.risk-medium{border-left-color:#b7791f}details.finding.risk-low{border-left-color:#2f6f9f}
details.finding>summary{cursor:pointer;padding:8px 12px;list-style-position:outside}
.fid{font-weight:700;color:#57606a}.title{font-weight:600}.where{color:#57606a;margin-left:6px}
.ratings{font-size:12px}.body{padding:0 14px 12px}.desc{white-space:pre-line}
table{border-collapse:collapse;width:100%;margin:6px 0;font-size:13px}
th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f6f8fa}.instance{border-top:1px dashed #d0d7de;padding-top:4px}
section.host{margin-bottom:24px}dt{font-weight:600}dd{margin:0 0 8px 0}
@media print{body{padding:0}details>summary{list-style:none}.tile{color:#000;border:1px solid #000}}
"""


def render_report(findings: Iterable[Finding], *, layout: str = "host", assets: Iterable[Asset] = (),
                  scans: Iterable[dict] = (), group_label: str = "", generated_at: datetime | None = None,
                  expanded: bool = False, include_statuses: Iterable[str] = REPORTED_STATUSES) -> str:
    """The full HTML report as a string.

    expanded=True prints every finding opened (for PDF/printing, where nothing can be clicked).
    """
    if layout not in LAYOUTS:
        raise ValueError(f"layout must be one of {LAYOUTS}")
    numbered = number_findings(findings, include_statuses)
    scans = list(scans)
    targets = sorted({t for s in scans for t in _json_list(s.get("targets"))})
    when = nz._fmt(generated_at or datetime.now(timezone.utc))
    unvalidated = sum(1 for rf in numbered
                      if rf.finding.needs_validation and rf.finding.severity in ("critical", "high"))
    draft = (f'<div class="draft"><strong>DRAFT:</strong> {unvalidated} High/Critical finding(s) are not yet '
             f"validated. Validate them before this report is given to a customer (SPEC §6).</div>"
             if unvalidated else "")
    body = (_by_host(numbered, list(assets), expanded) if layout == "host"
            else _by_vulnerability(numbered, expanded))
    view = "by host" if layout == "host" else "by vulnerability"
    title = f"{config.BRAND_NAME} Vulnerability Report"
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
        '<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{e(title)}{' — ' + e(group_label) if group_label else ''}</title><style>{_STYLE}</style></head><body>"
        f"<header><h1>{e(title)}</h1><p class=\"meta\">{e(group_label)} · Findings {e(view)} · Generated {e(when)}"
        f"</p></header>{draft}{_summary(numbered, scans, targets)}"
        f"<section><h2>Findings ({e(view)})</h2>{body}</section>{_appendix(scans, numbered, layout)}"
        "</body></html>\n"
    )


def write_report(path: str | Path, html: str) -> Path:
    """Write a report owner-only (0600); refuse symlinks. Replaces an existing report file."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"{path}: refusing to write through a symlink")
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700, parents=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(html)
    return path


def main(argv: list[str] | None = None) -> int:
    """Lab: build a report from the findings database.

    python -m cybrx.report --db scans/cybrx.db --group metasploitable --layout host --out scans/report-host.html
    """
    from cybrx.store import Group, Store

    ap = argparse.ArgumentParser(prog="python -m cybrx.report", description=main.__doc__)
    ap.add_argument("--db", required=True)
    ap.add_argument("--customer", default="lab")
    ap.add_argument("--group", required=True)
    ap.add_argument("--layout", choices=LAYOUTS, default="host")
    ap.add_argument("--expanded", action="store_true", help="open every finding (for printing)")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        if not Path(args.db).exists():
            raise ValueError(f"{args.db}: no such database")
        group = Group(args.customer, args.group)
        with Store(args.db) as db:
            html = render_report(db.findings(group), layout=args.layout, assets=db.assets(group),
                                 scans=db.scans(group), group_label=f"{group.customer} / {group.name}",
                                 expanded=args.expanded)
            count = len(number_findings(db.findings(group)))
        path = write_report(args.out, html)
    except (ValueError, KeyError, OSError) as exc:
        print(f"ERROR: {nz.clean(exc, 300)}", file=sys.stderr)
        return 2
    print(f"report written: {path} ({count} finding(s), layout {args.layout})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
