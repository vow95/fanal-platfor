"""Task 1.7: `python -m cybrx` end to end (scope -> nmap -> nuclei -> normalize -> store -> report),
the audit log, scan profiles and the validation commands.

The real runners and scope guard run; only the nmap/nuclei processes are faked (fixture output).
"""

from __future__ import annotations

import io
import json
import re
import os
import sqlite3
import stat
import subprocess
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cybrx import audit as au
from cybrx import cli, config, profiles
from cybrx.runners import nmap_runner, nuclei_runner
from cybrx.runners.nmap_runner import NmapOptions
from cybrx.store import Group, Store

FIX = Path(__file__).parent / "fixtures"
HOST = "192.168.56.104"
VERSIONS = {"nmap": "7.99", "nuclei": "3.11.1", "nuclei_templates": "10.5.3"}


class FakeProc:
    """Stands in for subprocess.Popen: writes the fixture to the tool's output file and exits 0."""

    def __init__(self, flag: str, body: bytes) -> None:
        self.flag, self.body, self.calls, self.returncode = flag, body, [], None

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        Path(cmd[cmd.index(self.flag) + 1]).write_bytes(self.body)
        return self

    def poll(self):
        self.returncode = 0
        return 0

    def terminate(self):
        self.returncode = -15

    def kill(self):
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode


class Lab:
    """A sandboxed lab: paths under tmp_path, fake tools, a controllable clock."""

    def __init__(self, tmp_path: Path) -> None:
        os.chmod(tmp_path, 0o700)
        self.dir = tmp_path
        self.db = tmp_path / "scans" / "cybrx.db"
        self.audit = tmp_path / "scans" / "audit.log"
        self.reports = tmp_path / "scans" / "reports"
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.nmap = FakeProc("-oX", (FIX / "nmap_metasploitable2.xml").read_bytes())
        self.nuclei = FakeProc("-o", (FIX / "nuclei_metasploitable2.jsonl").read_bytes())
        self.out, self.err = io.StringIO(), io.StringIO()
        self.versions = dict(VERSIONS)

    def clock(self):
        return self.now

    def deps(self, nmap_wrap=None, nuclei_wrap=None) -> cli.Deps:
        def nmap_run(scope, targets, options):
            raw = nmap_runner.run(scope, targets, options, clock=self.clock, sleep=lambda s: None,
                                  popen=self.nmap, poll_seconds=0)
            return nmap_wrap(raw) if nmap_wrap else raw

        def nuclei_run(scope, targets, options):
            raw = nuclei_runner.run(scope, targets, options, clock=self.clock, sleep=lambda s: None,
                                    popen=self.nuclei, poll_seconds=0)
            return nuclei_wrap(raw) if nuclei_wrap else raw
        return cli.Deps(nmap_run=nmap_run, nuclei_run=nuclei_run, versions=lambda: dict(self.versions),
                        clock=self.clock, out=self.out, err=self.err)

    def paths(self) -> list[str]:
        return ["--db", str(self.db), "--audit", str(self.audit)]

    def scan(self, *extra, targets=(HOST,), by="Lab Owner", deps=None) -> int:
        argv = ["scan", "--group", "metasploitable", *self.paths(), "--reports-dir", str(self.reports),
                f"--by={by}", "--targets", *targets, *extra]
        return cli.main(argv, deps or self.deps())

    def run(self, *argv) -> int:
        return cli.main(list(argv), self.deps())

    def events(self) -> list[dict]:
        return [json.loads(line) for line in self.audit.read_text().splitlines()]


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MODE", "development")
    return Lab(tmp_path)


GROUP = Group("lab", "metasploitable")


# --- The Phase 1 gate: one command, end to end; a second scan updates instead of duplicating -----------------

def test_scan_runs_the_whole_pipeline(lab):
    assert lab.scan() == 0
    with Store(lab.db) as db:
        findings, assets, scans = db.findings(GROUP), db.assets(GROUP), db.scans(GROUP)
        meta = db.latest_metadata(GROUP)
    assert len(findings) == 8 and [a.value for a in assets] == [HOST] and len(scans) == 1
    assert scans[0]["finished_at"] and json.loads(scans[0]["tools"]) == ["nmap", "nuclei"]
    assert meta["depth"] == "standard" and meta["tool_versions"] == [["nmap", "7.99"], ["nuclei", "3.11.1"]]
    assert meta["scope_allow"] == ["192.168.56.0/24"] and meta["authorised_by"] == "Lab Owner"
    reports = sorted(lab.reports.iterdir())
    assert len(reports) == 2 and reports[0].name.endswith("-by-host.html") \
        and reports[1].name.endswith("-by-vulnerability.html") and reports[0].name.startswith("lab-metasploitable-")
    for p in reports:
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        html = p.read_text()
        assert "INTERNAL DRAFT" in html and "nmap 7.99, nuclei 3.11.1" in html and "<td>Standard</td>" in html
    out = lab.out.getvalue()
    assert "8 new, 0 updated, 0 reopened" in out and "need verification" in out


def test_second_scan_updates_last_seen_without_duplicates(lab):
    assert lab.scan() == 0
    lab.now += timedelta(hours=1)
    assert lab.scan() == 0
    with Store(lab.db) as db:
        findings, scans = db.findings(GROUP), db.scans(GROUP)
    assert len(findings) == 8 and len(scans) == 2
    assert "0 new, 8 updated, 0 reopened" in lab.out.getvalue()
    moved = [f for f in findings if f.tool == "nmap"]
    assert moved and all(f.last_seen > f.first_seen for f in moved)


def test_scan_writes_the_audit_trail(lab):
    assert lab.scan() == 0
    events = lab.events()
    names = [e["event"] for e in events]
    assert names == ["run_started", "tool_versions", "scope", "scan_started", "scan_finished", "scan_started",
                     "scan_finished", "scan_stored", "report_written", "run_finished"]
    assert len({e["run_id"] for e in events}) == 1
    start = events[0]
    assert start["authorised_by"] == "Lab Owner" and start["os_user"] and start["targets"] == [HOST]
    nmap_cmd = events[3]["command"]
    assert events[3]["tool"] == "nmap" and nmap_cmd[0] == config.NMAP_BINARY and nmap_cmd[-1] == HOST
    assert "-T3" in nmap_cmd and events[5]["tool"] == "nuclei" and "-rl" in events[5]["command"]
    assert events[1]["nmap"] == "7.99" and events[-1]["status"] == "completed"
    assert au.verify(lab.audit) == (True, len(events), None)
    assert stat.S_IMODE(lab.audit.stat().st_mode) == 0o600


# --- Scope: blocked targets are refused and audited (SBD-01, SBD-52) ------------------------------------------

def test_blocked_targets_are_skipped_and_audited(lab):
    assert lab.scan(targets=(HOST, "8.8.8.8", "192.168.56.1", "169.254.169.254")) == 0
    blocked = [e for e in lab.events() if e["event"] == "target_blocked"]
    assert {e["target"] for e in blocked} == {"8.8.8.8", "192.168.56.1", "169.254.169.254"}
    assert all(e["reason"] for e in blocked)
    nmap_cmd = lab.nmap.calls[0]
    assert nmap_cmd[-1] == HOST and "8.8.8.8" not in nmap_cmd
    assert "BLOCKED  8.8.8.8" in lab.err.getvalue()


def test_nothing_in_scope_runs_nothing_and_stores_nothing(lab):
    assert lab.scan(targets=("8.8.8.8",)) == 2
    assert lab.nmap.calls == [] and lab.nuclei.calls == [] and not lab.db.exists()
    events = lab.events()
    assert events[-1]["event"] == "run_finished" and events[-1]["status"] == "nothing_in_scope"
    assert "target_blocked" in [e["event"] for e in events]


def test_production_mode_is_refused(lab, monkeypatch):
    monkeypatch.setattr(config, "MODE", "production")
    assert lab.scan() == 2
    assert lab.nmap.calls == [] and not lab.audit.exists() and "lab only" in lab.err.getvalue()


@pytest.mark.parametrize("by", ["", "123", "x password=hunter2", "A" * 101, "Name<script>", "-rf"])
def test_authoriser_name_is_validated_before_anything_runs(lab, by):
    assert lab.scan(by=by) == 2
    assert lab.nmap.calls == [] and not lab.audit.exists() and "hunter2" not in lab.err.getvalue()


def test_option_looking_targets_are_refused_by_the_parser(lab):
    with pytest.raises(SystemExit):
        lab.scan(targets=(HOST, "-oN/etc/passwd"))
    assert lab.nmap.calls == [] and not lab.audit.exists()


def test_hostile_targets_never_reach_a_tool(lab):
    assert lab.scan(targets=(HOST, "192.168.56.104;id", "http://u:TOPSECRET@192.168.56.104/", "$(id)")) == 0
    for cmd in lab.nmap.calls:
        assert cmd[cmd.index("-oX") + 2:] == [HOST]
    blocked = {e["target"] for e in lab.events() if e["event"] == "target_blocked"}
    assert len(blocked) == 3 and "OPSECRET" not in lab.audit.read_text()


# --- Profiles (SPEC §7a) -------------------------------------------------------------------------------------

@pytest.mark.parametrize("depth, speed, nmap_args, nuclei_args", [
    ("quick", "fast", ["--top-ports", "100", "-T4"], ["-s", "critical,high", "-rl", "150", "-c", "25"]),
    ("standard", "normal", ["-T3"], ["-s", "critical,high,medium,low", "-rl", "50", "-c", "10"]),
    ("thorough", "gentle", ["-p", "1-65535", "-T2"], ["-s", "critical,high,medium,low,info", "-rl", "10", "-c", "2"]),
])
def test_profiles_map_to_fixed_tool_options(lab, depth, speed, nmap_args, nuclei_args):
    assert lab.scan("--depth", depth, "--speed", speed) == 0
    nmap_cmd, nuclei_cmd = lab.nmap.calls[0], lab.nuclei.calls[0]
    for args, cmd in ((nmap_args, nmap_cmd), (nuclei_args, nuclei_cmd)):
        for i in range(0, len(args), 2):
            pair = args[i:i + 2]
            if len(pair) == 1:
                assert pair[0] in cmd
            else:
                assert cmd[cmd.index(pair[0]) + 1] == pair[1], (pair, cmd)
    if depth == "standard":
        assert "--top-ports" not in nmap_cmd and "-p" not in nmap_cmd
    with Store(lab.db) as db:
        meta = db.latest_metadata(GROUP)
    assert (meta["depth"], meta["speed"]) == (depth, speed)


def test_unknown_profile_is_refused():
    with pytest.raises(ValueError):
        profiles.options("insane", "normal")
    with pytest.raises(ValueError):
        profiles.options("quick", "ludicrous")


def test_profile_time_limits_never_exceed_the_config_caps(monkeypatch):
    monkeypatch.setattr(config, "NMAP_MAX_RUNTIME_SECONDS", 600)
    monkeypatch.setattr(config, "NUCLEI_MAX_RUNTIME_SECONDS", 900)
    p = profiles.options("thorough", "fast")
    assert p.nmap.max_runtime_seconds == 600 and p.nuclei.max_runtime_seconds == 900


@pytest.mark.parametrize("kwargs", [{"top_ports": 0}, {"top_ports": 70000}, {"top_ports": True},
                                    {"top_ports": "100"}, {"top_ports": 100, "ports": "22"}])
def test_nmap_top_ports_is_validated(kwargs):
    with pytest.raises(ValueError):
        NmapOptions(**kwargs)


# --- Failures --------------------------------------------------------------------------------------------------

def test_stopped_tool_gives_a_partial_result_with_exit_1(lab):
    deps = lab.deps(nuclei_wrap=lambda raw: replace(raw, stopped_reason="timeout"))
    assert lab.scan(deps=deps) == 1
    assert "nuclei: timeout" in lab.err.getvalue()
    assert lab.events()[-1]["status"] == "partial"
    with Store(lab.db) as db:
        assert db.scans(GROUP)[0]["stopped_reason"] == "timeout"


def test_missing_tool_is_a_clean_error_and_audited(lab):
    def missing(*a, **k):
        raise FileNotFoundError("'nmap' not found: install nmap (task 0.4)")
    deps = lab.deps()
    deps.nmap_run = missing
    assert lab.scan(deps=deps) == 2
    assert "install nmap" in lab.err.getvalue()
    events = lab.events()
    assert events[-1]["event"] == "run_failed" and events[-1]["error"] == "FileNotFoundError"
    assert au.verify(lab.audit)[0]


def test_unknown_tool_versions_are_not_invented(lab):
    lab.versions = {"nmap": None, "nuclei": None, "nuclei_templates": None}
    assert lab.scan() == 0
    with Store(lab.db) as db:
        meta = db.latest_metadata(GROUP)
    assert meta["tool_versions"] == [["nmap", "7.99"]]          # nmap from its own XML; nuclei unknown


def test_tool_versions_are_asked_through_the_runners():
    def fake_run(cmd, **kwargs):
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "Nmap version 7.99 ( https://nmap.org )\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "[INF] Nuclei Engine Version: v3.11.1\n"
                                                       "[INF] Nuclei Templates Version: v10.5.3\n")
    assert nmap_runner.tool_version(fake_run) == "7.99"
    assert nuclei_runner.tool_versions(fake_run) == {"nuclei": "3.11.1", "nuclei_templates": "10.5.3"}

    def broken(cmd, **kwargs):
        if "--version" in cmd:
            raise FileNotFoundError("nmap")
        return subprocess.CompletedProcess(cmd, 0, "Nuclei Engine Version: <script>", "")
    assert nmap_runner.tool_version(broken) is None
    assert nuclei_runner.tool_versions(broken) == {"nuclei": None, "nuclei_templates": None}

    def timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 15)
    assert nmap_runner.tool_version(timeout) is None


def test_no_subprocess_outside_the_runners():
    root = Path(__file__).parent.parent / "cybrx"
    imports = re.compile(r"^\s*(import subprocess|from subprocess import|import os\b.*system)", re.M)
    users = sorted(str(p.relative_to(root)) for p in root.rglob("*.py") if imports.search(p.read_text()))
    assert users == ["runners/common.py", "runners/nmap_runner.py", "runners/nuclei_runner.py"]


# --- Validation workflow: findings, set-status, customer report -------------------------------------------------

def _ids(lab) -> dict[str, str]:
    lab.out.truncate(0), lab.out.seek(0)
    assert lab.run("findings", "--group", "metasploitable", *lab.paths()) == 0
    rows = [line for line in lab.out.getvalue().splitlines() if line[:12].isalnum() and len(line) > 12]
    return {line.split()[0]: line for line in rows if line.split()[0] != "ID"}


def test_findings_lists_ids_and_marks_unverified(lab):
    lab.scan()
    rows = _ids(lab)
    assert len(rows) == 8
    starred = [r for r in rows.values() if r.endswith(" *")]
    assert starred and all(("high" in r or "critical" in r) for r in starred)


def test_customer_report_after_verification(lab):
    lab.scan()
    assert lab.run("report", "--group", "metasploitable", *lab.paths(), "--reports-dir", str(lab.reports),
                   "--final") == 3
    assert "is not verified" in lab.err.getvalue()
    assert not any("customer" in p.name for p in lab.reports.iterdir())
    refused = [e for e in lab.events() if e["event"] == "report_refused"]
    assert refused and all("OPSECRET" not in json.dumps(e) for e in refused)

    for fid, row in _ids(lab).items():
        if row.endswith(" *"):
            assert lab.run("set-status", "--group", "metasploitable", *lab.paths(), "--finding", fid,
                           "--status", "verified", "--by", "Lab Owner") == 0
    changes = [e for e in lab.events() if e["event"] == "status_changed"]
    assert changes and all(e["new_status"] == "verified" and e["by"] == "Lab Owner" for e in changes)

    assert lab.run("report", "--group", "metasploitable", *lab.paths(), "--reports-dir", str(lab.reports),
                   "--final", "--print") == 0
    customer = sorted(p for p in lab.reports.iterdir() if "-customer-" in p.name)
    assert len(customer) == 2
    html = customer[0].read_text()
    assert "Customer report" in html and "DRAFT" not in html and "nmap 7.99, nuclei 3.11.1" in html
    assert "Lab Owner" in html and "192.168.56.0/24" in html and stat.S_IMODE(customer[0].stat().st_mode) == 0o600
    assert au.verify(lab.audit)[0]


@pytest.mark.parametrize("finding, message", [("zz", "8-64 hex"), ("0123456789abcdef", "no finding"),
                                              ("ABCDEF12345", "no finding")])
def test_set_status_needs_a_valid_unique_id(lab, finding, message):
    lab.scan()
    assert lab.run("set-status", "--group", "metasploitable", *lab.paths(), "--finding", finding,
                   "--status", "verified", "--by", "Lab Owner") == 2
    assert message in lab.err.getvalue()


def test_set_status_rejects_unknown_status(lab):
    lab.scan()
    with pytest.raises(SystemExit):
        lab.run("set-status", "--group", "metasploitable", *lab.paths(), "--finding", "0" * 12,
                "--status", "deleted", "--by", "Lab Owner")


@pytest.mark.parametrize("command", [["findings"], ["report"],
                                     ["set-status", "--finding", "0" * 12, "--status", "verified", "--by", "A"]])
def test_commands_never_create_a_missing_database(lab, command):
    assert lab.run(command[0], "--group", "g", *lab.paths(), *command[1:]) == 2
    assert not lab.db.exists() and "no such database" in lab.err.getvalue()


def test_report_from_another_group_is_empty_not_leaked(lab):
    lab.scan()
    assert lab.run("report", "--group", "other", *lab.paths(), "--reports-dir", str(lab.reports)) == 0
    other = [p for p in lab.reports.iterdir() if p.name.startswith("lab-other-")]
    assert other and all("No findings." in p.read_text() for p in other)


# --- Audit log (SBD-50/51) ----------------------------------------------------------------------------------------

def test_audit_verify_detects_edits_and_deletions(lab):
    lab.scan()
    assert lab.run("audit-verify", "--audit", str(lab.audit)) == 0
    assert "hash chain verified" in lab.out.getvalue()
    lines = lab.audit.read_text().splitlines()
    tampered = lines[:]
    tampered[2] = tampered[2].replace("Lab Owner", "Someone Else")
    lab.audit.write_text("\n".join(tampered) + "\n")
    assert lab.run("audit-verify", "--audit", str(lab.audit)) == 1
    assert "BROKEN at line 4" in lab.err.getvalue()
    lab.audit.write_text("\n".join(lines[:3] + lines[4:]) + "\n")            # one entry removed
    assert au.verify(lab.audit)[0] is False


def test_audit_log_appends_across_runs_with_one_chain(lab):
    lab.scan()
    first = len(lab.events())
    lab.now += timedelta(minutes=5)
    lab.scan()
    events = lab.events()
    assert len(events) == 2 * first and len({e["run_id"] for e in events}) == 2
    assert au.verify(lab.audit) == (True, len(events), None)


def test_audit_log_refuses_symlinks_and_shared_files(tmp_path):
    os.chmod(tmp_path, 0o700)
    target = tmp_path / "elsewhere.log"
    target.write_text("")
    (tmp_path / "audit.log").symlink_to(target)
    with pytest.raises(ValueError):
        au.AuditLog(tmp_path / "audit.log")
    shared = tmp_path / "shared.log"
    shared.write_text("")
    os.chmod(shared, 0o644)
    with pytest.raises(ValueError, match="0600"):
        au.AuditLog(shared)


def test_audit_entries_are_sanitized(tmp_path):
    os.chmod(tmp_path, 0o700)
    with au.AuditLog(tmp_path / "a.log", "r1") as log:
        log.write("target_blocked", target="http://u:TOPSECRET@h/?token=TOPSECRET", nested={"k": ["password=TOPSECRET"]})
        with pytest.raises(ValueError):
            log.write("Evil Event")
        handler = au.AuditHandler(log)
        import logging
        handler.emit(logging.LogRecord("cybrx.audit", logging.INFO, "", 0, "not json password=TOPSECRET", None, None))
        handler.emit(logging.LogRecord("cybrx.audit", logging.INFO, "", 0,
                                       json.dumps({"event": "BAD EVENT", "prev": "forged", "x": 1}), None, None))
    text = (tmp_path / "a.log").read_text()
    assert "OPSECRET" not in text and "forged" not in text
    events = [json.loads(line) for line in text.splitlines()]
    assert [e["event"] for e in events] == ["target_blocked", "log", "log"]
    assert au.verify(tmp_path / "a.log")[0]


def test_blocked_events_redact_targets():
    class D:
        target, reason = "x password=TOPSECRET", "outside allow-list"
    assert au.blocked_events([D()]) == [{"target": "x password=T*****", "reason": "outside allow-list"}]


# --- Store schema migration (v1 -> v2) and stored metadata ------------------------------------------------------

V1_SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO meta VALUES ('schema_version', '1');
CREATE TABLE scans (id TEXT PRIMARY KEY, customer TEXT NOT NULL, group_name TEXT NOT NULL, tools TEXT NOT NULL,
    targets TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT, stopped_reason TEXT);
INSERT INTO scans VALUES ('s1', 'lab', 'metasploitable', '["nmap"]', '["192.168.56.104"]',
    '2026-11-28T23:00:00Z', '2026-11-28T23:15:00Z', NULL);
"""


def test_task_1_5_database_is_migrated(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(V1_SCHEMA)
    con.close()
    os.chmod(path, 0o600)
    with Store(path) as db:
        assert db._db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0] == "2"
        assert db.scans(GROUP)[0]["id"] == "s1" and db.latest_metadata(GROUP) is None
    with Store(path) as db:                                       # reopening is fine
        assert len(db.scans(GROUP)) == 1


def test_corrupt_stored_metadata_blocks_a_customer_report(lab):
    lab.scan()
    con = sqlite3.connect(lab.db)
    con.execute("UPDATE scans SET metadata = '{not json'")
    con.commit()
    con.close()
    with Store(lab.db) as db:
        assert db.latest_metadata(GROUP) == "corrupt"
        for f in db.findings(GROUP):
            if f.severity in ("critical", "high"):
                db.set_status(GROUP, f.fingerprint, "verified")
    assert lab.run("report", "--group", "metasploitable", *lab.paths(), "--reports-dir", str(lab.reports),
                   "--final") == 3
    assert "metadata" in lab.err.getvalue()


def test_python_dash_m_entry_point():
    result = subprocess.run([os.sys.executable, "-m", "cybrx", "--help"], capture_output=True, text=True,
                            cwd=Path(__file__).parent.parent, timeout=60)
    assert result.returncode == 0 and "scan" in result.stdout and "audit-verify" in result.stdout


def test_set_status_changes_nothing_when_the_audit_log_cannot_be_written(lab):
    lab.scan()
    fid = next(k for k, v in _ids(lab).items() if v.endswith(" *"))
    os.chmod(lab.audit, 0o644)                                   # audit log refuses to open
    assert lab.run("set-status", "--group", "metasploitable", *lab.paths(), "--finding", fid,
                   "--status", "verified", "--by", "Lab Owner") == 2
    with Store(lab.db) as db:
        assert all(f.status == "open" for f in db.findings(GROUP))


def test_database_errors_are_clean_errors(lab):
    lab.scan()
    lab.db.write_bytes(b"this is not a database")
    assert lab.run("findings", "--group", "metasploitable", *lab.paths()) == 2
    assert "ERROR:" in lab.err.getvalue()
