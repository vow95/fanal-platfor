"""CybrX command line (task 1.7): one command runs scope check -> nmap -> nuclei -> normalize -> store -> report.

    python -m cybrx scan --group metasploitable --targets 192.168.56.104 --by "Lab Owner"
    python -m cybrx findings --group metasploitable
    python -m cybrx set-status --group metasploitable --finding 3fa9c2d1 --status verified --by "Lab Owner"
    python -m cybrx report --group metasploitable --final
    python -m cybrx audit-verify

Phase 1 scope: the lab only. `scan` uses the lab scope (docs/lab.md) and refuses to run unless
CYBRX_MODE=development; customer scopes come from the database with the API in Phase 2.

Every command that changes something writes to the audit log (SBD-50/51/52): who ran it (OS user),
who authorised it, the group, targets, profile, tool versions, the exact command lines (captured from
the runners), blocked targets, the stored result, and the reports written or refused.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import re
import sqlite3
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cybrx import config, profiles
from cybrx import report as rp
from cybrx.audit import AuditHandler, AuditLog, blocked_events, verify
from cybrx.lab import lab_scope
from cybrx.normalize import _fmt, from_nmap, from_nuclei
from cybrx.runners import nmap_runner, nuclei_runner
from cybrx.runners.common import utcnow
from cybrx.sanitize import clean, redact_text
from cybrx.store import STATUSES, Group, Store

DEFAULT_DB = "scans/cybrx.db"
DEFAULT_AUDIT = "scans/audit.log"
DEFAULT_REPORTS = "scans/reports"
_PERSON_RE = re.compile(r"[A-Za-z][A-Za-z .'-]{0,99}")      # same rule as the report's authorised_by
_VERSION_RE = re.compile(r"v?[0-9][0-9A-Za-z.+-]{0,29}")
_MAX_TARGETS = 256


# --- Tool versions (SBD-50, report appendix) ---------------------------------------------------------------

def tool_versions(run: Callable[..., Any] = subprocess.run) -> dict[str, str | None]:
    """Ask the installed tools for their versions. Unknown -> None (never guessed).

    Example: {"nmap": "7.99", "nuclei": "3.11.1", "nuclei_templates": "10.5.3"}
    """
    found: dict[str, str | None] = {"nmap": None, "nuclei": None, "nuclei_templates": None}
    checks = (
        ("nmap", [config.NMAP_BINARY, "--version"], r"Nmap version\s+(\S+)"),
        ("nuclei", [config.NUCLEI_BINARY, "-version", "-duc"], r"Nuclei Engine Version:\s*(\S+)"),
        ("nuclei_templates", None, r"Nuclei Templates Version:\s*(\S+)"),
    )
    nuclei_text = ""
    for name, cmd, pattern in checks:
        if cmd is not None:
            try:
                out = run(cmd, capture_output=True, text=True, timeout=15, check=False)
                text = f"{out.stdout or ''}\n{out.stderr or ''}"
            except (OSError, subprocess.SubprocessError):
                text = ""
            if name == "nuclei":
                nuclei_text = text
        else:
            text = nuclei_text
        m = re.search(pattern, text)
        if m and _VERSION_RE.fullmatch(m.group(1)):
            found[name] = m.group(1).lstrip("v")
    return found


# --- Dependencies (tests replace them) ------------------------------------------------------------------------

@dataclass
class Deps:
    """What the CLI calls to do real work. Tests pass fakes, so no tool or network is needed."""

    nmap_run: Callable[..., Any] = nmap_runner.run
    nuclei_run: Callable[..., Any] = nuclei_runner.run
    versions: Callable[[], dict] = tool_versions
    clock: Callable[[], datetime] = utcnow
    out: Any = field(default_factory=lambda: sys.stdout)
    err: Any = field(default_factory=lambda: sys.stderr)


def _say(deps: Deps, text: str) -> None:
    print(text, file=deps.out)


def _warn(deps: Deps, text: str) -> None:
    print(text, file=deps.err)


def _slug(group: Group) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", f"{group.customer}-{group.name}".lower()).strip("-")
    return slug[:60] or "group"


def _person(value: str) -> str:
    if not isinstance(value, str) or not _PERSON_RE.fullmatch(value) or redact_text(value, 1000) != value:
        raise ValueError("--by must be a name: letters, spaces, . ' - (max 100), e.g. \"Lab Owner\"")
    return value


# --- scan ---------------------------------------------------------------------------------------------------

def _metadata(profile: profiles.Profile, versions: dict, scope) -> dict:
    """Report appendix facts (report.ReportMetadata fields). Unknown versions are left out, not invented."""
    return {
        "tool_versions": [[t, versions[t]] for t in ("nmap", "nuclei") if versions.get(t)],
        "depth": profile.depth, "speed": profile.speed,
        "scope_allow": list(scope.allow), "scope_deny": list(scope.deny),
        "scope_starts_at": _fmt(scope.starts_at), "scope_ends_at": _fmt(scope.ends_at),
        "authorised_by": scope.authorised_by, "authorised_at": _fmt(scope.authorised_at),
    }


def cmd_scan(args: argparse.Namespace, deps: Deps) -> int:
    if config.MODE != "development":
        _warn(deps, "ERROR: the Phase 1 CLI scans the lab only; it runs with CYBRX_MODE=development.")
        return 2
    group = Group(args.customer, args.group)
    by = _person(args.by)
    if not 1 <= len(args.targets) <= _MAX_TARGETS:
        raise ValueError(f"give 1-{_MAX_TARGETS} targets")
    if not 1 <= args.hours <= 12:
        raise ValueError("--hours must be 1-12")
    profile = profiles.options(args.depth, args.speed)
    run_id = str(uuid.uuid4())
    with AuditLog(args.audit, run_id) as log:
        audit_logger = logging.getLogger("cybrx.audit")
        handler = AuditHandler(log)
        saved = (audit_logger.level, audit_logger.propagate)
        audit_logger.addHandler(handler)
        audit_logger.setLevel(logging.INFO)
        audit_logger.propagate = False
        try:
            return _scan(args, deps, log, group, by, profile, run_id)
        except BaseException as exc:
            log.write("run_failed", error=type(exc).__name__)
            raise
        finally:
            audit_logger.removeHandler(handler)
            audit_logger.setLevel(saved[0])
            audit_logger.propagate = saved[1]


def _scan(args, deps: Deps, log: AuditLog, group: Group, by: str, profile: profiles.Profile, run_id: str) -> int:
    log.write("run_started", os_user=getpass.getuser(), authorised_by=by, customer=group.customer,
              group=group.name, targets=list(args.targets), depth=profile.depth, speed=profile.speed,
              mode=config.MODE)
    versions = deps.versions()
    log.write("tool_versions", **versions)
    scope = lab_scope(by, hours=args.hours, now=deps.clock())
    log.write("scope", allow=list(scope.allow), deny=list(scope.deny), starts_at=_fmt(scope.starts_at),
              ends_at=_fmt(scope.ends_at), authorised_by=scope.authorised_by,
              authorised_at=_fmt(scope.authorised_at))
    _say(deps, f"CybrX scan {run_id[:8]}: {group.customer}/{group.name}, {profile.depth} depth, {profile.speed} speed")

    _warn(deps, "[1/4] nmap: discovering hosts and services ...")
    nmap_raw = deps.nmap_run(scope, list(args.targets), profile.nmap)
    blocked = {}
    for d in nmap_raw.blocked:
        blocked[(d.target, d.reason)] = d
    if nmap_raw.stopped_reason == "no_targets":
        for event in blocked_events(blocked.values()):
            log.write("target_blocked", **event)
            _warn(deps, f"BLOCKED  {event['target']}: {event['reason']}")
        log.write("run_finished", status="nothing_in_scope")
        _warn(deps, "Nothing in scope to scan.")
        return 2

    _warn(deps, "[2/4] nuclei: checking for vulnerabilities (this can take a while) ...")
    nuclei_raw = deps.nuclei_run(scope, list(args.targets), profile.nuclei)
    for d in nuclei_raw.blocked:
        blocked.setdefault((d.target, d.reason), d)
    for event in blocked_events(blocked.values()):
        log.write("target_blocked", **event)
        _warn(deps, f"BLOCKED  {event['target']}: {event['reason']}")

    _warn(deps, "[3/4] normalizing and storing results ...")
    nmap_parsed = nmap_runner.parse(nmap_raw)
    if not versions.get("nmap") and nmap_parsed.nmap_version and _VERSION_RE.fullmatch(nmap_parsed.nmap_version):
        versions["nmap"] = nmap_parsed.nmap_version               # from nmap's own XML, not guessed
    assets, nmap_findings = from_nmap(nmap_parsed, nmap_raw.finished_at)
    nuclei_findings = []
    if nuclei_raw.stopped_reason != "no_targets":
        parsed = nuclei_runner.parse(nuclei_raw)
        nuclei_findings = from_nuclei(parsed, nuclei_raw.finished_at)
        dropped = parsed.invalid_lines + parsed.inconsistent + parsed.out_of_scope
        if dropped or parsed.truncated:
            log.write("nuclei_results_dropped", invalid=parsed.invalid_lines, inconsistent=parsed.inconsistent,
                      out_of_scope=parsed.out_of_scope, truncated=parsed.truncated)
            _warn(deps, f"WARNING: nuclei results dropped: {parsed.invalid_lines} invalid, {parsed.inconsistent} "
                        f"inconsistent, {parsed.out_of_scope} out of scope{', output truncated' if parsed.truncated else ''}")
    stopped = [f"{tool}: {raw.stopped_reason}" for tool, raw in (("nmap", nmap_raw), ("nuclei", nuclei_raw))
               if raw.stopped_reason and raw.stopped_reason != "no_targets"]
    metadata = _metadata(profile, versions, scope)
    targets = sorted(set(nmap_raw.targets) | set(nuclei_raw.targets))
    finished = max(nmap_raw.finished_at, nuclei_raw.finished_at)
    with Store(args.db) as db:
        scan_id = db.start_scan(group, ["nmap", "nuclei"], targets, nmap_raw.started_at, metadata)
        new_hosts = db.save_assets(group, assets, nmap_raw.finished_at)
        saved = db.save_findings(group, nmap_findings + nuclei_findings, scan_id)
        db.finish_scan(group, scan_id, finished, "; ".join(s.split(": ")[1] for s in stopped) or None)
        stored, all_assets, all_scans = db.findings(group), db.assets(group), db.scans(group)
    log.write("scan_stored", scan_id=scan_id, new=saved.new, updated=saved.updated, reopened=saved.reopened,
              new_hosts=new_hosts, findings_in_group=len(stored), stopped=stopped)

    _warn(deps, "[4/4] writing draft reports ...")
    stamp = finished.strftime("%Y%m%dT%H%M%SZ")
    paths = []
    for layout, name in (("host", "by-host"), ("vuln", "by-vulnerability")):
        html = rp.render_report(stored, layout=layout, mode="draft", assets=all_assets, scans=all_scans,
                                metadata=metadata, group_label=f"{group.customer} / {group.name}")
        paths.append(rp.write_report(Path(args.reports_dir) / f"{_slug(group)}-{stamp}-{name}.html", html))
    log.write("report_written", mode="draft", files=[str(p) for p in paths])
    status = "partial" if stopped else "completed"
    log.write("run_finished", status=status)

    hosts_up = len(assets)
    _say(deps, f"Hosts up: {hosts_up}; findings stored: {saved.new} new, {saved.updated} updated, "
               f"{saved.reopened} reopened ({len(stored)} in this group)")
    unverified = sum(1 for f in stored if f.severity in ("critical", "high") and f.status not in ("verified", "false-positive", "fixed"))
    for p in paths:
        _say(deps, f"Draft report: {p}")
    if unverified:
        _say(deps, f"{unverified} High/Critical finding(s) need verification before a customer report: "
                   f"python -m cybrx findings --group {group.name}")
    if nmap_parsed.hosts_down:
        _warn(deps, f"NOTE: {nmap_parsed.hosts_down} target host(s) did not answer.")
    for s in stopped:
        _warn(deps, f"WARNING: {s} - results may be incomplete")
    return 1 if stopped else 0


# --- findings / set-status / report / audit-verify ------------------------------------------------------------

def _existing_db(path: str) -> str:
    if not Path(path).is_file():
        raise ValueError(f"{path}: no such database (run a scan first)")
    return path


def cmd_findings(args: argparse.Namespace, deps: Deps) -> int:
    group = Group(args.customer, args.group)
    with Store(_existing_db(args.db)) as db:
        rows = db.findings(group)
    if not rows:
        _say(deps, "No findings in this group.")
        return 0
    _say(deps, f"{'ID':<12}  {'RISK':<8} {'SEVERITY':<8} {'STATUS':<14} {'LOCATION':<24} TITLE")
    for f in rows:
        flag = " *" if f.severity in ("critical", "high") and f.status not in ("verified", "false-positive", "fixed") else ""
        where = f"{f.asset}:{f.port}" if f.port else f.asset
        _say(deps, f"{f.fingerprint[:12]}  {clean(f.risk_rating, 8):<8} {clean(f.severity, 8):<8} "
                   f"{clean(f.status, 14):<14} {clean(where, 24):<24} {redact_text(f.title, 70)}{flag}")
    _say(deps, "* = High/Critical not yet verified. Verify: python -m cybrx set-status --group "
               f"{group.name} --finding <ID> --status verified --by \"Your Name\"")
    return 0


def cmd_set_status(args: argparse.Namespace, deps: Deps) -> int:
    group = Group(args.customer, args.group)
    by = _person(args.by)
    prefix = args.finding.lower()
    if not re.fullmatch(r"[0-9a-f]{8,64}", prefix):
        raise ValueError("--finding must be the ID shown by `findings` (8-64 hex characters)")
    db_path = _existing_db(args.db)
    # The audit log is opened first: if it cannot be written, nothing is changed (SBD-50).
    with AuditLog(args.audit, str(uuid.uuid4())) as log, Store(db_path) as db:
        matches = [f for f in db.findings(group) if f.fingerprint.startswith(prefix)]
        if len(matches) != 1:
            raise ValueError("no finding with that ID in this group" if not matches
                             else "that ID matches several findings; give more characters")
        f = matches[0]
        db.set_status(group, f.fingerprint, args.status)
        log.write("status_changed", os_user=getpass.getuser(), by=by, customer=group.customer, group=group.name,
                  fingerprint=f.fingerprint, rule_id=f.rule_id, asset=f.asset, port=f.port,
                  old_status=f.status, new_status=args.status)
    _say(deps, f"{f.fingerprint[:12]} {redact_text(f.title, 70)}: {f.status} -> {args.status}")
    return 0


def cmd_report(args: argparse.Namespace, deps: Deps) -> int:
    group = Group(args.customer, args.group)
    mode = "customer" if args.final else "draft"
    layouts = rp.LAYOUTS if args.layout == "both" else (args.layout,)
    with Store(_existing_db(args.db)) as db:
        findings, assets, scans = db.findings(group), db.assets(group), db.scans(group)
        metadata = db.latest_metadata(group)
    with AuditLog(args.audit, str(uuid.uuid4())) as log:
        try:
            pages = [(layout, rp.render_report(findings, layout=layout, mode=mode, assets=assets, scans=scans,
                                               metadata=metadata, group_label=f"{group.customer} / {group.name}",
                                               expanded=args.print_mode))
                     for layout in layouts]                 # all rendered before anything is written
        except rp.ReportRefused as exc:
            log.write("report_refused", os_user=getpass.getuser(), customer=group.customer, group=group.name,
                      mode=mode, problems=exc.problems[:50])
            _warn(deps, f"REFUSED: {clean(exc, 2000)}")
            _warn(deps, "Verify the findings first (python -m cybrx set-status ...), or build a draft without --final.")
            return 3
        stamp = deps.clock().strftime("%Y%m%dT%H%M%SZ")
        kind = "customer" if args.final else "draft"
        paths = []
        for layout, html in pages:
            name = "by-host" if layout == "host" else "by-vulnerability"
            paths.append(rp.write_report(Path(args.reports_dir) / f"{_slug(group)}-{stamp}-{kind}-{name}.html", html))
        log.write("report_written", os_user=getpass.getuser(), customer=group.customer, group=group.name,
                  mode=mode, files=[str(p) for p in paths])
    for p in paths:
        _say(deps, f"{'Customer' if args.final else 'Draft'} report: {p}")
    return 0


def cmd_audit_verify(args: argparse.Namespace, deps: Deps) -> int:
    if not Path(args.audit).is_file():
        raise ValueError(f"{args.audit}: no audit log yet")
    ok, lines, bad = verify(args.audit)
    if ok:
        _say(deps, f"Audit log intact: {lines} entries, hash chain verified.")
        return 0
    _warn(deps, f"AUDIT LOG BROKEN at line {bad}: an entry was edited, removed or reordered.")
    return 1


# --- argument parsing -----------------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m cybrx", description=f"{config.BRAND_NAME} vulnerability scanner (lab)")
    sub = ap.add_subparsers(dest="command", required=True)

    def common(p, group_required=True):
        p.add_argument("--customer", default="lab")
        p.add_argument("--group", required=group_required)
        p.add_argument("--db", default=DEFAULT_DB)
        p.add_argument("--audit", default=DEFAULT_AUDIT)

    s = sub.add_parser("scan", help="scope check -> nmap -> nuclei -> store -> draft reports")
    common(s)
    s.add_argument("--targets", nargs="+", required=True, help="lab IPs or CIDRs, e.g. 192.168.56.104")
    s.add_argument("--by", required=True, help="who authorised this scan (SBD-05), e.g. \"Lab Owner\"")
    s.add_argument("--depth", choices=profiles.DEPTHS, default=profiles.DEFAULT_DEPTH)
    s.add_argument("--speed", choices=profiles.SPEEDS, default=profiles.DEFAULT_SPEED)
    s.add_argument("--hours", type=int, default=4, help="how long the lab authorisation is valid (1-12)")
    s.add_argument("--reports-dir", default=DEFAULT_REPORTS)
    s.set_defaults(func=cmd_scan)

    f = sub.add_parser("findings", help="list stored findings and their IDs")
    common(f)
    f.set_defaults(func=cmd_findings)

    v = sub.add_parser("set-status", help="record a validation decision (audited)")
    common(v)
    v.add_argument("--finding", required=True, help="ID from `findings` (first 8+ characters)")
    v.add_argument("--status", required=True, choices=STATUSES)
    v.add_argument("--by", required=True, help="who made the decision")
    v.set_defaults(func=cmd_set_status)

    r = sub.add_parser("report", help="build reports from the database")
    common(r)
    r.add_argument("--layout", choices=("both",) + rp.LAYOUTS, default="both")
    r.add_argument("--final", action="store_true", help="customer report: refused while High/Critical are unverified")
    r.add_argument("--print", dest="print_mode", action="store_true", help="every finding open, for printing/PDF")
    r.add_argument("--reports-dir", default=DEFAULT_REPORTS)
    r.set_defaults(func=cmd_report)

    a = sub.add_parser("audit-verify", help="check the audit log's hash chain")
    a.add_argument("--audit", default=DEFAULT_AUDIT)
    a.set_defaults(func=cmd_audit_verify)
    return ap


def main(argv: list[str] | None = None, deps: Deps | None = None) -> int:
    deps = deps or Deps()
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(name)s %(message)s", stream=deps.err)
    try:
        return args.func(args, deps)
    except FileNotFoundError as exc:                       # e.g. nmap or nuclei not installed
        _warn(deps, f"ERROR: {clean(exc, 300)}")
        return 2
    except (ValueError, KeyError, OSError, sqlite3.Error) as exc:
        _warn(deps, f"ERROR: {clean(exc, 300)}")
        return 2
