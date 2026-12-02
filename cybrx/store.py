"""SQLite storage for scans, assets and findings, de-duplicated by fingerprint (task 1.5).

Rules (CONVENTIONS.md §5 "De-duplication rule", SPEC.md D-07):
- Same fingerprint in the same customer + group = the same finding. A later scan updates it
  (last_seen, evidence, tool metadata); it never inserts a duplicate.
  Example: scan 1 finds Ghostcat on 192.168.56.104:8009 -> 1 new finding;
           scan 2 finds it again -> 0 new, 1 updated, last_seen moves to scan 2's time.
- Human decisions survive re-scans: a finding marked "false-positive" or "accepted-risk" keeps
  that status; a "verified" finding keeps needs_validation = False.
- A "fixed" finding that is seen again is reopened ("open") and counted as reopened.
- Evidence from all scans is merged (same detail + location = one proof, newest time kept),
  capped like the normalizer (50, the rest counted).

Security (SECURITY.md):
- SBD-32: every read and write is filtered by customer AND group; there is no unscoped query.
- SBD-33: row IDs are random UUIDs, never sequential numbers.
- SBD-44: only normalised, redacted Findings are stored (never raw tool output); the database
  file is created owner-only (0600) in an owner-only folder (0700).
- SQL is parameterised only; CHECK constraints reject invalid enum values even if a bug upstream
  produced one.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import stat
import sys
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator

from cybrx import normalize as nz
from cybrx import risk
from cybrx.normalize import Asset, Evidence, Finding, ServiceInfo

SCHEMA_VERSION = 2
LOCK_TIMEOUT_SECONDS = 10.0   # wait this long for another CybrX process holding the database lock
# Version history: 1 = task 1.5; 2 = task 1.7 adds scans.metadata (JSON: profile, tool versions, scope).
STATUSES = ("open", "fixed", "accepted-risk", "false-positive", "verified")
# Statuses a person set on purpose; a re-scan must not undo them.
_KEEP_STATUS = ("accepted-risk", "false-positive", "verified")


def _in(values: Iterable[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)        # constants only, never user input


_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS scans (
    id             TEXT PRIMARY KEY,
    customer       TEXT NOT NULL,
    group_name     TEXT NOT NULL,
    tools          TEXT NOT NULL,              -- JSON list, e.g. ["nmap", "nuclei"]
    targets        TEXT NOT NULL,              -- JSON list of scanned IPs/CIDRs
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    stopped_reason TEXT,
    metadata       TEXT                        -- JSON for the report appendix (task 1.7), may be NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id         TEXT PRIMARY KEY,
    customer   TEXT NOT NULL,
    group_name TEXT NOT NULL,
    type       TEXT NOT NULL CHECK (type IN ('ip', 'hostname', 'url')),
    value      TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    UNIQUE (customer, group_name, type, value)
);

CREATE TABLE IF NOT EXISTS services (
    asset_id   TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    port       INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol   TEXT NOT NULL,
    name       TEXT NOT NULL,
    product    TEXT NOT NULL,
    version    TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (asset_id, port, protocol)
);

CREATE TABLE IF NOT EXISTS findings (
    id               TEXT PRIMARY KEY,
    customer         TEXT NOT NULL,
    group_name       TEXT NOT NULL,
    fingerprint      TEXT NOT NULL CHECK (length(fingerprint) = 64),
    title            TEXT NOT NULL,
    category         TEXT NOT NULL CHECK (category IN ({_in(nz.CATEGORIES)})),
    severity         TEXT NOT NULL CHECK (severity IN ({_in(nz.SEVERITY_ORDER)})),
    cvss             REAL CHECK (cvss IS NULL OR cvss BETWEEN 0 AND 10),
    cve              TEXT NOT NULL,            -- JSON list
    likelihood       TEXT NOT NULL CHECK (likelihood IN ('low', 'medium', 'high')),
    business_impact  TEXT NOT NULL CHECK (business_impact IN ('low', 'medium', 'high')),
    risk_rating      TEXT NOT NULL CHECK (risk_rating IN ('low', 'medium', 'high', 'critical')),
    known_exploited  INTEGER NOT NULL DEFAULT 0,
    epss             REAL,
    asset            TEXT NOT NULL,
    port             INTEGER CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
    protocol         TEXT,
    tool             TEXT NOT NULL,
    rule_id          TEXT NOT NULL,
    description      TEXT NOT NULL,
    evidence         TEXT NOT NULL,            -- JSON list of {{detail, matched_at, tool, observed_at}}
    remediation      TEXT NOT NULL,
    refs             TEXT NOT NULL,            -- JSON list ("references" is an SQL keyword)
    compliance_tags  TEXT NOT NULL DEFAULT '[]',
    status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ({_in(STATUSES)})),
    needs_validation INTEGER NOT NULL,
    first_seen       TEXT NOT NULL,
    last_seen        TEXT NOT NULL,
    last_scan_id     TEXT REFERENCES scans(id),
    UNIQUE (customer, group_name, fingerprint)
);
CREATE INDEX IF NOT EXISTS findings_by_group ON findings (customer, group_name, status);
"""


@dataclass(frozen=True)
class Group:
    """Who the data belongs to (SBD-32). Example: Group("lab", "metasploitable")."""

    customer: str
    name: str

    def __post_init__(self) -> None:
        for value in (self.customer, self.name):
            if not isinstance(value, str) or not value.strip() or len(value) > 100:
                raise ValueError("customer and group must be 1-100 characters")


@dataclass(frozen=True)
class SaveResult:
    """What one save did. Example: SaveResult(new=24, updated=0, reopened=0) on the first scan."""

    new: int = 0
    updated: int = 0
    reopened: int = 0


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return nz._fmt(dt)


def _check_private_file(name: str, dir_fd: int, what: str) -> bool:
    """True if the file exists and is safe (regular, yours, mode 0600); False if absent; else ValueError."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{name}: {what} is not a regular file (symlink?)")
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError(f"{name}: {what} must be owned by you and private; run: chmod 600 {name}")
    return True


def _open_private(path: Path) -> None:
    """Make sure the database file is safe before SQLite opens it (SBD-44, R1-12).

    - the folder path is walked without following symlinks and must not be writable by others
      (report._trusted_dir); a missing folder is created 0700;
    - a missing database is created owner-only (0600); an existing one must be a regular file owned
      by you with no group/other permissions; the same holds for SQLite's side files
      (-journal, -wal, -shm), which SQLite creates with the database's own mode.
    Example: an existing cybrx.db with mode 0644 -> ValueError("... run: chmod 600 cybrx.db").
    """
    from cybrx.report import _trusted_dir      # shared safe-folder walk (task 1.6, R4-01)

    dir_fd = _trusted_dir(path)
    try:
        if not _check_private_file(path.name, dir_fd, "database"):
            fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600,
                         dir_fd=dir_fd)
            os.close(fd)
        for suffix in ("-journal", "-wal", "-shm"):
            _check_private_file(path.name + suffix, dir_fd, "database side file")
    finally:
        os.close(dir_fd)


class Store:
    """The CybrX database. Use as a context manager:

        with Store("scans/cybrx.db") as db:
            scan = db.start_scan(Group("lab", "metasploitable"), ["nmap", "nuclei"], ["192.168.56.104"])
            db.save_findings(group, findings, scan)
    """

    def __init__(self, path: str | Path = ":memory:") -> None:
        if str(path) != ":memory:":
            _open_private(Path(path))
        # timeout: wait up to 10 s for another CybrX process holding the database lock.
        self._db = sqlite3.connect(str(path), isolation_level=None, timeout=LOCK_TIMEOUT_SECONDS)
        self._db.row_factory = sqlite3.Row
        try:
            self._check_schema()
        except BaseException:
            self._db.close()
            raise
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(_SCHEMA)
        self._db.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)",
                         (str(SCHEMA_VERSION),))
        version = self._db.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
        if version == "1":
            self._migrate_1_to_2()
            version = "2"
        if version != str(SCHEMA_VERSION):
            raise ValueError(f"database schema {version} is not supported (expected {SCHEMA_VERSION})")

    def _check_schema(self) -> None:
        """Refuse an unsupported or foreign database BEFORE anything is written to it (R1-13).

        Accepted: an empty file (new database), schema 1 (migrated below) or schema 2.
        """
        tables = {r[0] for r in self._db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not tables:
            return
        if "meta" not in tables:
            raise ValueError("not a CybrX database")
        row = self._db.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        version = row[0] if row else None
        if version not in ("1", str(SCHEMA_VERSION)):
            shown = version if isinstance(version, str) and version.isdigit() and len(version) < 6 else "unknown"
            raise ValueError(f"database schema {shown} is not supported (expected {SCHEMA_VERSION})")

    def bind_audit_log(self, audit_path: str | Path) -> None:
        """Bind this database to one audit log (R1-03). The first audited command records the log's real
        path; every later audited command must use the same file, so an entry cannot be sent elsewhere.

        Example: scans/cybrx.db bound to /home/kali/cybrx/scans/audit.log; `--audit /tmp/other.log`
        -> ValueError.
        """
        real = os.path.realpath(audit_path)
        with self._tx():
            row = self._db.execute("SELECT value FROM meta WHERE key = 'audit_log'").fetchone()
            if row is None:
                self._db.execute("INSERT INTO meta (key, value) VALUES ('audit_log', ?)", (real,))
            elif row[0] != real:
                raise ValueError(f"this database writes its audit log to {row[0]}; use that file (--audit)")

    def audit_log_path(self) -> str | None:
        row = self._db.execute("SELECT value FROM meta WHERE key = 'audit_log'").fetchone()
        return row[0] if row else None

    def _migrate_1_to_2(self) -> None:
        """Add scans.metadata to a task-1.5 database. Existing rows keep NULL (shown as "Not recorded")."""
        with self._tx():
            columns = {r["name"] for r in self._db.execute("PRAGMA table_info(scans)")}
            if "metadata" not in columns:
                self._db.execute("ALTER TABLE scans ADD COLUMN metadata TEXT")
            self._db.execute("UPDATE meta SET value = '2' WHERE key = 'schema_version'")

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._db.close()

    def _tx(self):
        return _Transaction(self._db)

    # --- scans ---------------------------------------------------------------------------------------

    def start_scan(self, group: Group, tools: Iterable[str], targets: Iterable[str],
                   started_at: datetime | None = None, metadata: dict | None = None) -> str:
        """Record a scan and return its UUID.

        metadata: facts for the report appendix (report.ReportMetadata fields), e.g.
        {"depth": "standard", "speed": "normal", "tool_versions": [["nmap", "7.99"]], "scope_allow": [...]}.
        It is validated again whenever a report is built.
        """
        scan_id = str(uuid.uuid4())
        with self._tx():
            self._db.execute(
                "INSERT INTO scans (id, customer, group_name, tools, targets, started_at, metadata) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (scan_id, group.customer, group.name, json.dumps(list(tools)), json.dumps(list(targets)),
                 _iso(started_at or _utcnow()), json.dumps(metadata) if metadata is not None else None))
        return scan_id

    def latest_metadata(self, group: Group) -> dict | str | None:
        """Metadata of the group's most recent finished scan that recorded any, else None.

        Unreadable stored metadata is returned as the string "corrupt", which report.metadata_from()
        rejects as invalid (so a customer report is refused instead of silently missing its appendix).
        """
        row = self._db.execute(
            "SELECT metadata FROM scans WHERE customer = ? AND group_name = ? AND finished_at IS NOT NULL "
            "AND metadata IS NOT NULL ORDER BY finished_at DESC, started_at DESC LIMIT 1",
            (group.customer, group.name)).fetchone()
        if row is None:
            return None
        try:
            data = json.loads(row["metadata"])
        except ValueError:
            return "corrupt"
        return data if isinstance(data, dict) else "corrupt"

    def finish_scan(self, group: Group, scan_id: str, finished_at: datetime | None = None,
                    stopped_reason: str | None = None) -> None:
        with self._tx():
            cur = self._db.execute(
                "UPDATE scans SET finished_at = ?, stopped_reason = ? WHERE id = ? AND customer = ? AND group_name = ?",
                (_iso(finished_at or _utcnow()), stopped_reason, scan_id, group.customer, group.name))
            if cur.rowcount != 1:
                raise KeyError("no such scan in this group")

    def scans(self, group: Group) -> list[dict]:
        rows = self._db.execute(
            "SELECT * FROM scans WHERE customer = ? AND group_name = ? ORDER BY started_at", (group.customer, group.name))
        return [dict(r) for r in rows]

    # --- assets --------------------------------------------------------------------------------------

    def save_assets(self, group: Group, assets: Iterable[Asset], seen_at: datetime | None = None) -> int:
        """Add or refresh hosts and their open services. Returns the number of new hosts."""
        when = _iso(seen_at or _utcnow())
        new = 0
        with self._tx():
            for a in assets:
                row = self._db.execute(
                    "SELECT id FROM assets WHERE customer = ? AND group_name = ? AND type = ? AND value = ?",
                    (group.customer, group.name, a.type, a.value)).fetchone()
                if row is None:
                    asset_id = str(uuid.uuid4())
                    self._db.execute(
                        "INSERT INTO assets (id, customer, group_name, type, value, first_seen, last_seen) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)", (asset_id, group.customer, group.name, a.type, a.value, when, when))
                    new += 1
                else:
                    asset_id = row["id"]
                    self._db.execute("UPDATE assets SET last_seen = max(last_seen, ?), first_seen = min(first_seen, ?) "
                                     "WHERE id = ?", (when, when, asset_id))
                for s in a.services:
                    self._db.execute(
                        "INSERT INTO services (asset_id, port, protocol, name, product, version, first_seen, last_seen) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT (asset_id, port, protocol) DO UPDATE SET name = excluded.name, "
                        "product = excluded.product, version = excluded.version, "
                        "last_seen = max(last_seen, excluded.last_seen)",
                        (asset_id, s.port, s.protocol, s.name, s.product, s.version, when, when))
        return new

    def assets(self, group: Group) -> list[Asset]:
        out = []
        for a in self._db.execute("SELECT * FROM assets WHERE customer = ? AND group_name = ? ORDER BY value",
                                  (group.customer, group.name)):
            services = tuple(
                ServiceInfo(s["port"], s["protocol"], s["name"], s["product"], s["version"])
                for s in self._db.execute("SELECT * FROM services WHERE asset_id = ? ORDER BY port, protocol",
                                          (a["id"],)))
            out.append(Asset(a["type"], a["value"], services))
        return out

    # --- findings ------------------------------------------------------------------------------------

    def save_findings(self, group: Group, findings: Iterable[Finding], scan_id: str | None = None) -> SaveResult:
        """Insert new findings; update the ones already stored (same fingerprint). One transaction."""
        new = updated = reopened = 0
        with self._tx():
            if scan_id is not None and self._db.execute(
                    "SELECT 1 FROM scans WHERE id = ? AND customer = ? AND group_name = ?",
                    (scan_id, group.customer, group.name)).fetchone() is None:
                raise KeyError("no such scan in this group")
            for f in findings:
                row = self._db.execute(
                    "SELECT * FROM findings WHERE customer = ? AND group_name = ? AND fingerprint = ?",
                    (group.customer, group.name, f.fingerprint)).fetchone()
                if row is None:
                    self._insert(group, f, scan_id)
                    new += 1
                else:
                    if row["status"] == "fixed":
                        reopened += 1
                    else:
                        updated += 1
                    self._update(row, f, scan_id)
        return SaveResult(new, updated, reopened)

    def _insert(self, group: Group, f: Finding, scan_id: str | None) -> None:
        self._db.execute(
            "INSERT INTO findings (id, customer, group_name, fingerprint, title, category, severity, cvss, cve, "
            "likelihood, business_impact, risk_rating, known_exploited, epss, asset, port, protocol, tool, rule_id, "
            "description, evidence, remediation, refs, compliance_tags, status, needs_validation, first_seen, "
            "last_seen, last_scan_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
            "'open', ?, ?, ?, ?)",
            (str(uuid.uuid4()), group.customer, group.name, f.fingerprint, f.title, f.category, f.severity, f.cvss,
             json.dumps(list(f.cve)), f.likelihood, f.business_impact, f.risk_rating, int(f.known_exploited), f.epss,
             f.asset, f.port, f.protocol, f.tool, f.rule_id, f.description, _evidence_json(f.evidence),
             f.remediation, json.dumps(list(f.references)), json.dumps(list(f.compliance_tags)),
             int(f.needs_validation), f.first_seen, f.last_seen, scan_id))

    def _update(self, row: sqlite3.Row, f: Finding, scan_id: str | None) -> None:
        """Refresh tool metadata from the latest scan; keep human decisions; merge evidence."""
        status = row["status"]
        if status == "fixed":
            status = "open"                                   # seen again: reopened
        needs_validation = int(f.needs_validation) if status not in ("verified", "false-positive") else 0
        evidence = _merge_evidence(_evidence_from_json(row["evidence"]), f.evidence)
        # business_impact is the customer's setting (kept); risk follows it (CONVENTIONS §6).
        risk_rating = risk.risk_rating(f.likelihood, row["business_impact"])
        self._db.execute(
            "UPDATE findings SET title = ?, category = ?, severity = ?, cvss = ?, cve = ?, likelihood = ?, "
            "risk_rating = ?, description = ?, evidence = ?, remediation = ?, refs = ?, status = ?, "
            "needs_validation = ?, first_seen = min(first_seen, ?), last_seen = max(last_seen, ?), "
            "last_scan_id = coalesce(?, last_scan_id) WHERE id = ?",
            (f.title, f.category, f.severity, f.cvss, json.dumps(list(f.cve)), f.likelihood, risk_rating,
             f.description, _evidence_json(evidence), f.remediation, json.dumps(list(f.references)), status,
             needs_validation, f.first_seen, f.last_seen, scan_id, row["id"]))

    def set_status(self, group: Group, fingerprint: str, status: str,
                   before_commit: Callable[[], None] | None = None) -> None:
        """Record a person's decision, e.g. after validation: set_status(g, fp, "verified").

        Validation state follows the status (SPEC §6):
        - "verified" / "false-positive": re-checked by a person -> needs_validation = 0;
        - leaving "verified" or "false-positive" for any other status -> needs_validation = 1 again
          (example: verified -> open means the earlier check no longer stands);
        - otherwise the flag is kept.
        before_commit runs inside the transaction after the change; if it raises (e.g. the audit entry
        could not be written), the change is rolled back (R1-01).
        """
        if status not in STATUSES:
            raise ValueError("invalid status")
        with self._tx():
            cur = self._db.execute(
                "UPDATE findings SET needs_validation = CASE "
                "WHEN ? IN ('verified', 'false-positive') THEN 0 "
                "WHEN status IN ('verified', 'false-positive') THEN 1 "
                "ELSE needs_validation END, status = ? "
                "WHERE customer = ? AND group_name = ? AND fingerprint = ?",
                (status, status, group.customer, group.name, fingerprint))
            if cur.rowcount != 1:
                raise KeyError("no such finding in this group")
            if before_commit is not None:
                before_commit()

    def findings(self, group: Group, statuses: Iterable[str] | None = None) -> list[Finding]:
        """Stored findings of one group, sorted by risk then severity (CONVENTIONS.md §6)."""
        rows = self._db.execute("SELECT * FROM findings WHERE customer = ? AND group_name = ?",
                                (group.customer, group.name))
        wanted = set(statuses) if statuses is not None else None
        return nz.sort_findings(_finding(r) for r in rows if wanted is None or r["status"] in wanted)


class _Transaction:
    """BEGIN IMMEDIATE ... COMMIT, or ROLLBACK on any error: a save is all or nothing."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self._db = db

    def __enter__(self) -> None:
        self._db.execute("BEGIN IMMEDIATE")

    def __exit__(self, exc_type, *_) -> None:
        self._db.execute("ROLLBACK" if exc_type else "COMMIT")


# --- JSON helpers ----------------------------------------------------------------------------------------

def _evidence_json(evidence: Iterable[Evidence]) -> str:
    return json.dumps([{"detail": e.detail, "matched_at": e.matched_at, "tool": e.tool,
                        "observed_at": e.observed_at} for e in evidence])


def _evidence_from_json(text: str) -> list[Evidence]:
    return [Evidence(e["detail"], e["matched_at"], e["tool"], e["observed_at"]) for e in json.loads(text)]


_CAP_NOTE_RE = re.compile(r"^… (\d+) more distinct proof\(s\) not kept")


def _hidden_count(e: Evidence) -> int | None:
    """N from a "… N more distinct proof(s) not kept" note, else None."""
    m = _CAP_NOTE_RE.match(e.detail)
    return int(m.group(1)) if m else None


def _merge_evidence(old: Iterable[Evidence], new: Iterable[Evidence]) -> tuple[Evidence, ...]:
    """Union of proofs from all scans; same detail + location counts once with its newest time.

    Example: scan 1 "login accepted: postgres / p*****" at 10:00, scan 2 the same at 11:00
    -> one proof observed 11:00. Proofs a scan could not keep (its "… N more" note) stay
    counted: the new note says how many are not stored, never fewer than either scan reported.
    """
    merged: dict[tuple[str, str], Evidence] = {}
    hidden = 0
    latest_note: Evidence | None = None
    for e in list(old) + list(new):
        count = _hidden_count(e)
        if count is not None:
            hidden = max(hidden, count)
            if latest_note is None or e.observed_at > latest_note.observed_at:
                latest_note = e
            continue
        key = (e.detail, e.matched_at)
        if key not in merged or e.observed_at > merged[key].observed_at:
            merged[key] = e
    items = sorted(merged.values(), key=lambda e: e.observed_at)
    limit = nz.MAX_EVIDENCE_ITEMS
    if not hidden and len(items) <= limit:
        return tuple(items)
    kept = items[:limit - 1]
    not_kept = len(items) - len(kept) + hidden
    ref = max(items[limit - 1:] + ([latest_note] if latest_note else []), key=lambda e: e.observed_at)
    note = Evidence(f"… {not_kept} more distinct proof(s) not kept (limit {limit})",
                    ref.matched_at, ref.tool, ref.observed_at)
    return tuple(kept) + (note,)


def _finding(r: sqlite3.Row) -> Finding:
    return Finding(
        title=r["title"], category=r["category"], severity=r["severity"], cvss=r["cvss"],
        cve=tuple(json.loads(r["cve"])), likelihood=r["likelihood"], business_impact=r["business_impact"],
        risk_rating=r["risk_rating"], asset=r["asset"], port=r["port"], protocol=r["protocol"], tool=r["tool"],
        rule_id=r["rule_id"], description=r["description"], evidence=tuple(_evidence_from_json(r["evidence"])),
        remediation=r["remediation"], references=tuple(json.loads(r["refs"])), first_seen=r["first_seen"],
        last_seen=r["last_seen"], fingerprint=r["fingerprint"], needs_validation=bool(r["needs_validation"]),
        known_exploited=bool(r["known_exploited"]), epss=r["epss"],
        compliance_tags=tuple(json.loads(r["compliance_tags"])), status=r["status"],
    )


# --- CLI (lab) -------------------------------------------------------------------------------------------

def import_saved_runs(db: Store, group: Group, paths: Iterable[str]) -> tuple[SaveResult, int]:
    """Normalise saved runs (--save-raw files) and store them as one scan. Returns (result, new hosts)."""
    from cybrx.runners import nmap_runner, nuclei_runner
    from cybrx.runners.common import load_raw

    records = [load_raw(p) for p in paths]
    started = min(datetime.fromisoformat(r["started_at"]) for r in records)
    finished = max(datetime.fromisoformat(r["finished_at"]) for r in records)
    targets = sorted({t for r in records for t in r["targets"]})
    scan_id = db.start_scan(group, sorted({r["tool"] for r in records}), targets, started)
    findings: list[Finding] = []
    new_hosts = 0
    for r in records:
        when = datetime.fromisoformat(r["finished_at"])
        if r["tool"] == "nmap":
            assets, found = nz.from_nmap(nmap_runner.parse(r["output"]), when)
            new_hosts += db.save_assets(group, assets, when)
        else:
            found = nz.from_nuclei(nuclei_runner.parse(r["output"], scanned=r["targets"]), when)
        findings.extend(found)
    result = db.save_findings(group, findings, scan_id)
    db.finish_scan(group, scan_id, finished)
    return result, new_hosts


def main(argv: list[str] | None = None) -> int:
    """Lab: store saved runs in the database.

    python -m cybrx.store --db scans/cybrx.db --customer lab --group metasploitable \\
        scans/nmap-1.json scans/nuclei-1.json
    """
    ap = argparse.ArgumentParser(prog="python -m cybrx.store", description=main.__doc__)
    ap.add_argument("--db", required=True)
    ap.add_argument("--customer", default="lab")
    ap.add_argument("--group", required=True)
    ap.add_argument("files", nargs="+", help="files written by a runner's --save-raw")
    args = ap.parse_args(argv)
    try:
        group = Group(args.customer, args.group)
        with Store(args.db) as db:
            result, new_hosts = import_saved_runs(db, group, args.files)
            stored = db.findings(group)
    except (ValueError, KeyError, sqlite3.Error) as e:
        print(f"ERROR: {nz.clean(e, 300)}", file=sys.stderr)
        return 2
    print(f"scan stored: {result.new} new, {result.updated} updated, {result.reopened} reopened finding(s); "
          f"{new_hosts} new host(s)")
    open_count = sum(1 for f in stored if f.status == "open")
    print(f"{len(stored)} finding(s) in {group.customer}/{group.name} ({open_count} open)")
    for f in stored:
        print(f"  {f.risk_rating.upper():<8} {f.asset}:{f.port or '-':<6} {f.title[:60]:<60} "
              f"first {f.first_seen}  last {f.last_seen}  [{f.status}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
