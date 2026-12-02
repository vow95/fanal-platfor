"""CybrX command line (task 1.7): one command runs scope check -> nmap -> nuclei -> normalize -> store -> report.

    python -m cybrx scan --group metasploitable --targets 192.168.56.104 --by "Lab Owner"
    python -m cybrx findings --group metasploitable
    python -m cybrx set-status --group metasploitable --finding 3fa9c2d1 --status verified --by "Lab Owner"
    python -m cybrx report --group metasploitable --final
    python -m cybrx audit-verify

Phase 1 scope: the lab only. `scan` uses the lab scope (docs/lab.md) and refuses to run unless
CYBRX_MODE=development; customer scopes come from the database with the API in Phase 2.

Audit (SBD-50/51/52):
- Every command that changes something writes to the audit log: who ran it (OS user), who authorised it,
  the group, targets, profile, tool versions, the exact command lines (captured from the runners), blocked
  targets (as soon as they are found), the stored result, and reports written or refused.
- One audit log per database: by default `audit.log` next to the database; the database records which file
  it is bound to and refuses any other (R1-03).
- State changes are tied to their audit entries (R1-01/R1-02): a status change is committed only if its
  `status_changed` entry was written (otherwise rolled back); report files are kept only if their
  `report_written` entry was written (otherwise deleted). Both are preceded by an intent entry.

Scan completeness (R1-07/R1-08): a run is "completed" only if both tools ran, exited 0, were not stopped and
their output parsed cleanly. Anything else is stored and audited as "partial" with the reasons, exits 1, and
blocks a customer report until a complete scan exists (report.customer_ready).
"""

from __future__ import annotations

import argparse
import getpass
import logging
import re
import sqlite3
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime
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
from cybrx.scope import check_targets
from cybrx.store import STATUSES, Group, Store

DEFAULT_DB = "scans/cybrx.db"
DEFAULT_REPORTS = "scans/reports"
_PERSON_RE = re.compile(r"[A-Za-z][A-Za-z .'-]{0,99}")      # same rule as the report's authorised_by
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")     # customer and group names in the CLI
_MAX_TARGETS = 256


# --- Tool versions (SBD-50, report appendix) ---------------------------------------------------------------

def tool_versions() -> dict[str, str | None]:
    """Installed tool versions, asked through the runners (CONVENTIONS §7: no subprocess outside them).

    Example: {"nmap": "7.99", "nuclei": "3.11.1", "nuclei_templates": "10.5.3"}; unknown -> None.
    """
    return {"nmap": nmap_runner.tool_version(), **nuclei_runner.tool_versions()}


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


def _safe(text: object, limit: int = 300) -> str:
    """Every message printed by the CLI goes through redaction (R1-11): paths, labels and errors included."""
    return redact_text(text, limit)


def _group(args: argparse.Namespace) -> Group:
    """Customer and group names in the CLI: letters, digits, . _ - (max 64), e.g. "lab", "metasploitable"."""
    for value in (args.customer, args.group):
        if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
            raise ValueError("--customer and --group must be 1-64 letters, digits, '.', '_' or '-'")
    return Group(args.customer, args.group)


def _slug(group: Group) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", f"{group.customer}-{group.name}".lower()).strip("-")
    return slug[:60] or "group"


def _person(value: str) -> str:
    if not isinstance(value, str) or not _PERSON_RE.fullmatch(value) or redact_text(value, 1000) != value:
        raise ValueError("--by must be a name: letters, spaces, . ' - (max 100), e.g. \"Lab Owner\"")
    return value


def _audit_path(args: argparse.Namespace) -> str:
    """The audit log for this database: --audit if given, else audit.log next to the database."""
    return args.audit or str(Path(args.db).parent / "audit.log")


def _existing_db(path: str) -> str:
    if not Path(path).is_file():
        raise ValueError(f"{path}: no such database (run a scan first)")
    return path


def _publish(log: AuditLog, pages: list[tuple[Path, str]], **fields: Any) -> list[Path]:
    """Write report files so that they exist only with their audit entry (R1-02).

    1. `report_export_started` (intent, with the file names) - if this fails, nothing is written;
    2. the files are written (atomically, report.write_report);
    3. `report_written` - if this fails, the files just written are deleted and `report_export_failed`
       is recorded where possible. Example: injected audit failure at step 3 -> no .html left behind.
    """
    names = [str(path) for path, _ in pages]
    log.write("report_export_started", files=names, **fields)
    written: list[Path] = []
    try:
        for path, html in pages:
            written.append(rp.write_report(path, html))
        log.write("report_written", files=names, **fields)
    except BaseException as exc:
        for path in written:
            try:
                path.unlink()
            except OSError:
                pass
        try:
            log.write("report_export_failed", files=names, error=type(exc).__name__, **fields)
        except BaseException:
            pass
        raise
    return written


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


def _completeness(nmap_raw, nuclei_raw, nmap_parsed, nuclei_parsed) -> list[str]:
    """Why a run is not complete (empty list = complete). Example: ["nuclei: exit code 2"]."""
    issues: list[str] = []
    for tool, raw in (("nmap", nmap_raw), ("nuclei", nuclei_raw)):
        if raw is None:
            issues.append(f"{tool}: did not run")
            continue
        if raw.stopped_reason == "no_targets":
            issues.append(f"{tool}: did not run (no targets)")
        elif raw.stopped_reason:
            issues.append(f"{tool}: stopped ({raw.stopped_reason})")
        if raw.returncode not in (0, None):
            issues.append(f"{tool}: exit code {raw.returncode}")
    if nmap_parsed is not None and nmap_parsed.truncated:
        issues.append("nmap: output incomplete")
    if nuclei_parsed is not None:
        for count, what in ((nuclei_parsed.invalid_lines, "unreadable result(s)"),
                            (nuclei_parsed.inconsistent, "inconsistent result(s)"),
                            (nuclei_parsed.out_of_scope, "result(s) about non-target hosts")):
            if count:
                issues.append(f"nuclei: {count} {what} dropped")
        if nuclei_parsed.truncated:
            issues.append("nuclei: output incomplete")
    return issues


def cmd_scan(args: argparse.Namespace, deps: Deps) -> int:
    if config.MODE != "development":
        _warn(deps, "ERROR: the Phase 1 CLI scans the lab only; it runs with CYBRX_MODE=development.")
        return 2
    group = _group(args)
    by = _person(args.by)
    if not 1 <= len(args.targets) <= _MAX_TARGETS:
        raise ValueError(f"give 1-{_MAX_TARGETS} targets")
    if not 1 <= args.hours <= 12:
        raise ValueError("--hours must be 1-12")
    profile = profiles.options(args.depth, args.speed)
    audit_path = _audit_path(args)
    if Path(args.db).exists():                        # refuse a wrong audit log before anything runs
        with Store(args.db) as db:
            db.bind_audit_log(audit_path)
    run_id = str(uuid.uuid4())
    with AuditLog(audit_path, run_id) as log:
        audit_logger = logging.getLogger("cybrx.audit")
        handler = AuditHandler(log)
        saved = (audit_logger.level, audit_logger.propagate)
        audit_logger.addHandler(handler)
        audit_logger.setLevel(logging.INFO)
        audit_logger.propagate = False
        try:
            return _scan(args, deps, log, audit_path, group, by, profile, run_id)
        except BaseException as exc:
            log.write("run_failed", error=type(exc).__name__)
            raise
        finally:
            audit_logger.removeHandler(handler)
            audit_logger.setLevel(saved[0])
            audit_logger.propagate = saved[1]


def _scan(args, deps: Deps, log: AuditLog, audit_path: str, group: Group, by: str, profile: profiles.Profile,
          run_id: str) -> int:
    log.write("run_started", os_user=getpass.getuser(), authorised_by=by, customer=group.customer,
              group=group.name, targets=list(args.targets), depth=profile.depth, speed=profile.speed,
              mode=config.MODE)
    versions = deps.versions()
    log.write("tool_versions", **versions)
    scope = lab_scope(by, hours=args.hours, now=deps.clock())
    log.write("scope", allow=list(scope.allow), deny=list(scope.deny), starts_at=_fmt(scope.starts_at),
              ends_at=_fmt(scope.ends_at), authorised_by=scope.authorised_by,
              authorised_at=_fmt(scope.authorised_at))
    _say(deps, f"{config.BRAND_NAME} scan {run_id[:8]}: {group.customer}/{group.name}, "
               f"{profile.depth} depth, {profile.speed} speed")

    # Scope check up front (the runners check again): blocked targets are audited immediately, so a later
    # tool failure cannot lose them (SBD-52, R1-06).
    allowed, blocked = check_targets(scope, list(args.targets), now=deps.clock())
    addresses, refused = nmap_runner.nmap_targets(allowed)
    seen: set[tuple[str, str]] = set()

    def audit_blocked(decisions) -> None:
        for d in decisions:
            if (d.target, d.reason) in seen:
                continue
            seen.add((d.target, d.reason))
            (event,) = blocked_events([d])
            log.write("target_blocked", **event)
            _warn(deps, f"BLOCKED  {event['target']}: {event['reason']}")

    audit_blocked(list(blocked) + list(refused))
    if not addresses:
        log.write("run_finished", status="nothing_in_scope")
        _warn(deps, "Nothing in scope to scan.")
        return 2

    _warn(deps, "[1/4] nmap: discovering hosts and services ...")
    nmap_raw = deps.nmap_run(scope, list(args.targets), profile.nmap)
    audit_blocked(nmap_raw.blocked)
    nuclei_raw = None
    if nmap_raw.stopped_reason != "no_targets":
        _warn(deps, "[2/4] nuclei: checking for vulnerabilities (this can take a while) ...")
        nuclei_raw = deps.nuclei_run(scope, list(args.targets), profile.nuclei)
        audit_blocked(nuclei_raw.blocked)

    _warn(deps, "[3/4] normalizing and storing results ...")
    nmap_parsed = nmap_runner.parse(nmap_raw) if nmap_raw.stopped_reason != "no_targets" else None
    if nmap_parsed is not None and not versions.get("nmap") and nmap_parsed.nmap_version \
            and re.fullmatch(r"v?[0-9][0-9A-Za-z.+-]{0,29}", nmap_parsed.nmap_version):
        versions["nmap"] = nmap_parsed.nmap_version             # from nmap's own XML, not guessed
    assets, nmap_findings = from_nmap(nmap_parsed, nmap_raw.finished_at) if nmap_parsed else ([], [])
    nuclei_parsed, nuclei_findings = None, []
    if nuclei_raw is not None and nuclei_raw.stopped_reason != "no_targets":
        nuclei_parsed = nuclei_runner.parse(nuclei_raw)
        nuclei_findings = from_nuclei(nuclei_parsed, nuclei_raw.finished_at)
    issues = _completeness(nmap_raw, nuclei_raw, nmap_parsed, nuclei_parsed)
    if issues:
        log.write("scan_incomplete", issues=issues)
    metadata = _metadata(profile, versions, scope)
    raws = [r for r in (nmap_raw, nuclei_raw) if r is not None]
    targets = sorted({t for r in raws for t in r.targets})
    finished = max(r.finished_at for r in raws)
    with Store(args.db) as db:
        db.bind_audit_log(audit_path)
        scan_id = db.start_scan(group, ["nmap", "nuclei"], targets, nmap_raw.started_at, metadata)
        new_hosts = db.save_assets(group, assets, nmap_raw.finished_at)
        saved = db.save_findings(group, nmap_findings + nuclei_findings, scan_id)
        db.finish_scan(group, scan_id, finished, "partial" if issues else None)
        stored, all_assets, all_scans = db.findings(group), db.assets(group), db.scans(group)
    log.write("scan_stored", scan_id=scan_id, new=saved.new, updated=saved.updated, reopened=saved.reopened,
              new_hosts=new_hosts, findings_in_group=len(stored), status="partial" if issues else "completed")

    _warn(deps, "[4/4] writing draft reports ...")
    stamp = finished.strftime("%Y%m%dT%H%M%SZ")
    pages = []
    for layout, name in (("host", "by-host"), ("vuln", "by-vulnerability")):
        html = rp.render_report(stored, layout=layout, mode="draft", assets=all_assets, scans=all_scans,
                                metadata=metadata, group_label=f"{group.customer} / {group.name}")
        pages.append((Path(args.reports_dir) / f"{_slug(group)}-{stamp}-{name}.html", html))
    paths = _publish(log, pages, mode="draft", customer=group.customer, group=group.name)
    log.write("run_finished", status="partial" if issues else "completed")

    _say(deps, f"Hosts up: {len(assets)}; findings stored: {saved.new} new, {saved.updated} updated, "
               f"{saved.reopened} reopened ({len(stored)} in this group)")
    for p in paths:
        _say(deps, f"Draft report: {_safe(p)}")
    unverified = sum(1 for f in stored
                     if f.severity in ("critical", "high") and f.status not in ("verified", "false-positive", "fixed"))
    if unverified:
        _say(deps, f"{unverified} High/Critical finding(s) need verification before a customer report: "
                   f"python -m cybrx findings --group {group.name}")
    if nmap_parsed is not None and nmap_parsed.hosts_down:
        _warn(deps, f"NOTE: {nmap_parsed.hosts_down} target host(s) did not answer.")
    for issue in issues:
        _warn(deps, f"WARNING: {issue} - results are incomplete")
    if issues:
        _warn(deps, "This scan is stored as PARTIAL; a customer report needs a complete scan.")
    return 1 if issues else 0


# --- findings / set-status / report / audit-verify ------------------------------------------------------------

def cmd_findings(args: argparse.Namespace, deps: Deps) -> int:
    group = _group(args)
    with Store(_existing_db(args.db)) as db:
        rows = db.findings(group)
    if not rows:
        _say(deps, "No findings in this group.")
        return 0
    _say(deps, f"{'ID':<12}  {'RISK':<8} {'SEVERITY':<8} {'STATUS':<14} {'LOCATION':<24} TITLE")
    starred = 0
    for f in rows:
        star = f.severity in ("critical", "high") and f.status not in ("verified", "false-positive", "fixed")
        starred += star
        where = f"{f.asset}:{f.port}" if f.port else f.asset
        _say(deps, f"{f.fingerprint[:12]}  {clean(f.risk_rating, 8):<8} {clean(f.severity, 8):<8} "
                   f"{clean(f.status, 14):<14} {clean(where, 24):<24} {redact_text(f.title, 70)}{' *' if star else ''}")
    if starred:
        _say(deps, "* = High/Critical not yet verified. Verify: python -m cybrx set-status --group "
                   f"{group.name} --finding <ID> --status verified --by \"Your Name\"")
    return 0


def cmd_set_status(args: argparse.Namespace, deps: Deps) -> int:
    group = _group(args)
    by = _person(args.by)
    prefix = args.finding.lower()
    if not re.fullmatch(r"[0-9a-f]{8,64}", prefix):
        raise ValueError("--finding must be the ID shown by `findings` (8-64 hex characters)")
    db_path = _existing_db(args.db)
    audit_path = _audit_path(args)
    with Store(db_path) as db:
        db.bind_audit_log(audit_path)
        matches = [f for f in db.findings(group) if f.fingerprint.startswith(prefix)]
        if len(matches) != 1:
            raise ValueError("no finding with that ID in this group" if not matches
                             else "that ID matches several findings; give more characters")
        f = matches[0]
        fields = dict(os_user=getpass.getuser(), by=by, customer=group.customer, group=group.name,
                      fingerprint=f.fingerprint, rule_id=f.rule_id, asset=f.asset, port=f.port,
                      old_status=f.status, new_status=args.status)
        with AuditLog(audit_path, str(uuid.uuid4())) as log:
            # 1. intent (if this fails, nothing changes); 2. change + `status_changed` in one transaction:
            # the change commits only if the entry was written (R1-01); 3. on any failure, record it.
            log.write("status_change_requested", **fields)
            try:
                db.set_status(group, f.fingerprint, args.status,
                              before_commit=lambda: log.write("status_changed", **fields))
            except BaseException as exc:
                try:
                    log.write("status_change_failed", error=type(exc).__name__, **fields)
                except BaseException:
                    pass
                raise
    _say(deps, f"{f.fingerprint[:12]} {redact_text(f.title, 70)}: {f.status} -> {args.status}")
    return 0


def cmd_report(args: argparse.Namespace, deps: Deps) -> int:
    group = _group(args)
    mode = "customer" if args.final else "draft"
    layouts = rp.LAYOUTS if args.layout == "both" else (args.layout,)
    audit_path = _audit_path(args)
    with Store(_existing_db(args.db)) as db:
        db.bind_audit_log(audit_path)
        findings, assets, scans = db.findings(group), db.assets(group), db.scans(group)
        metadata = db.latest_metadata(group)
    with AuditLog(audit_path, str(uuid.uuid4())) as log:
        who = dict(os_user=getpass.getuser(), customer=group.customer, group=group.name, mode=mode)
        problems = rp.customer_ready(scans, metadata) if args.final else []
        try:
            if problems:
                raise rp.ReportRefused(problems)
            pages = [(layout, rp.render_report(findings, layout=layout, mode=mode, assets=assets, scans=scans,
                                               metadata=metadata, group_label=f"{group.customer} / {group.name}",
                                               expanded=args.print_mode))
                     for layout in layouts]                 # all rendered before anything is written
        except rp.ReportRefused as exc:
            log.write("report_refused", problems=exc.problems[:50], **who)
            _warn(deps, f"REFUSED: {_safe(exc, 2000)}")
            _warn(deps, "A customer report needs a complete scan of this group with its recorded scope, and every "
                        "High/Critical finding verified (python -m cybrx set-status ...). Drafts: omit --final.")
            return 3
        stamp = deps.clock().strftime("%Y%m%dT%H%M%SZ")
        kind = "customer" if args.final else "draft"
        out = []
        for layout, html in pages:
            name = "by-host" if layout == "host" else "by-vulnerability"
            out.append((Path(args.reports_dir) / f"{_slug(group)}-{stamp}-{kind}-{name}.html", html))
        paths = _publish(log, out, **who)
    for p in paths:
        _say(deps, f"{'Customer' if args.final else 'Draft'} report: {_safe(p)}")
    return 0


def cmd_audit_verify(args: argparse.Namespace, deps: Deps) -> int:
    path = _audit_path(args)
    if not Path(path).is_file():
        raise ValueError(f"{path}: no audit log yet")
    ok, lines, bad = verify(path)
    if ok:
        _say(deps, f"Audit log intact: {lines} entries, hash chain verified.")
        return 0
    _warn(deps, f"AUDIT LOG BROKEN at line {bad}: an entry was edited, removed or reordered.")
    return 1


# --- argument parsing -----------------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m cybrx", description=f"{config.BRAND_NAME} vulnerability scanner (lab)")
    sub = ap.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--customer", default="lab")
        p.add_argument("--group", required=True)
        p.add_argument("--db", default=DEFAULT_DB)
        p.add_argument("--audit", default=None, help="audit log (default: audit.log next to the database)")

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
    r.add_argument("--final", action="store_true", help="customer report: needs a complete scan and verified findings")
    r.add_argument("--print", dest="print_mode", action="store_true", help="every finding open, for printing/PDF")
    r.add_argument("--reports-dir", default=DEFAULT_REPORTS)
    r.set_defaults(func=cmd_report)

    a = sub.add_parser("audit-verify", help="check the audit log's hash chain")
    a.add_argument("--db", default=DEFAULT_DB)
    a.add_argument("--audit", default=None, help="audit log (default: audit.log next to the database)")
    a.set_defaults(func=cmd_audit_verify)
    return ap


def main(argv: list[str] | None = None, deps: Deps | None = None) -> int:
    deps = deps or Deps()
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(name)s %(message)s", stream=deps.err)
    try:
        return args.func(args, deps)
    except (ValueError, KeyError, OSError, sqlite3.Error) as exc:   # incl. FileNotFoundError (tool missing)
        _warn(deps, f"ERROR: {_safe(exc)}")
        return 2
