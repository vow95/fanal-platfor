"""Task 1.7 review round 1 (R1-01 ... R1-16): permanent regression and failure-injection tests.

ChatGPT's own cases are kept unchanged in tests/test_cli_17_independent.py; these add the rest.
Synthetic secrets only ("TOPSECRET"; a mask keeps the first character, so "OPSECRET" is checked).
"""

from __future__ import annotations

import json
import os
import runpy
import sqlite3
import stat
import subprocess
import sys
import threading
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from cybrx import audit as au
from cybrx import cli, config, store
from cybrx.audit import AuditLog
from cybrx.runners.common import bounded_run
from cybrx.store import Group, Store

Lab = runpy.run_path(str(Path(__file__).with_name("test_cli.py")))["Lab"]
GROUP = Group("lab", "metasploitable")
HOST = "192.168.56.104"
LEAK = "OPSECRET"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MODE", "development")
    return Lab(tmp_path)


def events(lab):
    return [json.loads(line) for line in lab.audit.read_text().splitlines()]


def names(lab):
    return [e["event"] for e in events(lab)]


def fail_on(event_name, error=OSError):
    original = AuditLog.write

    def write(self, event, **fields):
        if event == event_name:
            raise error("injected audit write error")
        return original(self, event, **fields)
    return patch.object(AuditLog, "write", write)


def critical_id(lab):
    with Store(lab.db) as db:
        return next(f.fingerprint for f in db.findings(GROUP) if f.severity == "critical")


def status_of(lab, fp):
    with Store(lab.db) as db:
        return next(f.status for f in db.findings(GROUP) if f.fingerprint == fp)


def set_status(lab, fp, status="verified", *extra):
    return lab.run("set-status", "--group", "metasploitable", *lab.paths(), "--finding", fp[:12],
                   "--status", status, "--by", "Lab Owner", *extra)


# --- R1-01: status change and its audit entry --------------------------------------------------------------

def test_status_change_is_preceded_by_intent_and_followed_by_completion(lab):
    lab.scan()
    fp = critical_id(lab)
    assert set_status(lab, fp) == 0
    tail = [e for e in events(lab) if e["event"].startswith("status_change")]
    assert [e["event"] for e in tail] == ["status_change_requested", "status_changed"]
    assert tail[1]["fingerprint"] == fp and tail[1]["new_status"] == "verified" and tail[1]["os_user"]


def test_failed_intent_changes_nothing(lab):
    lab.scan()
    fp = critical_id(lab)
    with fail_on("status_change_requested"):
        assert set_status(lab, fp) == 2
    assert status_of(lab, fp) == "open" and "status_changed" not in names(lab)


def test_failed_completion_rolls_back_and_is_recorded(lab):
    lab.scan()
    fp = critical_id(lab)
    with fail_on("status_changed"):
        assert set_status(lab, fp) == 2
    assert status_of(lab, fp) == "open"
    failed = [e for e in events(lab) if e["event"] == "status_change_failed"]
    assert failed and failed[0]["error"] == "OSError" and au.verify(lab.audit)[0]


def test_failed_store_update_is_recorded(lab):
    lab.scan()
    fp = critical_id(lab)
    with patch.object(Store, "set_status", side_effect=sqlite3.OperationalError("database is locked")):
        assert set_status(lab, fp) == 2
    assert "status_change_failed" in names(lab) and "status_changed" not in names(lab)


# --- R1-02: report files exist only with their audit entry ---------------------------------------------------

def test_scan_drafts_are_removed_if_their_audit_entry_fails(lab):
    with fail_on("report_written"):
        assert lab.scan() == 2
    assert not lab.reports.exists() or not list(lab.reports.glob("*.html"))
    assert "report_export_failed" in names(lab) and names(lab)[-1] == "run_failed"


def test_failed_export_intent_writes_no_file(lab):
    lab.scan()
    dest = lab.dir / "out"
    with fail_on("report_export_started"):
        assert lab.run("report", "--group", "metasploitable", *lab.paths(), "--reports-dir", str(dest)) == 2
    assert not dest.exists() or not list(dest.glob("*.html"))


def test_customer_export_is_audited_with_file_names(lab):
    lab.scan()
    with Store(lab.db) as db:
        for f in db.findings(GROUP):
            if f.severity in ("critical", "high"):
                db.set_status(GROUP, f.fingerprint, "verified")
    assert lab.run("report", "--group", "metasploitable", *lab.paths(), "--reports-dir", str(lab.reports),
                   "--final") == 0
    written = [e for e in events(lab) if e["event"] == "report_written" and e["mode"] == "customer"]
    assert written and all(Path(f).exists() for f in written[0]["files"])


# --- R1-03: one audit log per database ------------------------------------------------------------------------

def test_default_audit_log_sits_next_to_the_database(lab):
    argv = ["scan", "--group", "metasploitable", "--db", str(lab.db), "--reports-dir", str(lab.reports),
            "--by=Lab Owner", "--targets", HOST]
    assert cli.main(argv, lab.deps()) == 0
    assert lab.audit.exists() and au.verify(lab.audit)[0]
    with Store(lab.db) as db:
        assert db.audit_log_path() == os.path.realpath(lab.audit)
    assert lab.run("audit-verify", "--db", str(lab.db)) == 0


@pytest.mark.parametrize("command", ["scan", "set-status", "report"])
def test_another_audit_log_is_refused(lab, command):
    lab.scan()
    other = lab.dir / "scans" / "other.log"
    before = lab.audit.read_text()
    if command == "scan":
        lab.nmap.calls.clear()
        rc = cli.main(["scan", "--group", "metasploitable", "--db", str(lab.db), "--audit", str(other),
                       "--reports-dir", str(lab.reports), "--by=Lab Owner", "--targets", HOST], lab.deps())
        assert lab.nmap.calls == []
    elif command == "set-status":
        rc = lab.run("set-status", "--group", "metasploitable", "--db", str(lab.db), "--audit", str(other),
                     "--finding", critical_id(lab)[:12], "--status", "verified", "--by", "Lab Owner")
        assert status_of(lab, critical_id(lab)) == "open"
    else:
        rc = lab.run("report", "--group", "metasploitable", "--db", str(lab.db), "--audit", str(other),
                     "--reports-dir", str(lab.dir / "elsewhere"))
        assert not (lab.dir / "elsewhere").exists()
    assert rc == 2 and "audit log" in lab.err.getvalue()
    assert not other.exists() and lab.audit.read_text() == before


# --- R1-04 / R1-05: audit entry size and field names ------------------------------------------------------------

def test_oversized_entry_keeps_attribution_and_a_verifiable_summary(tmp_path):
    os.chmod(tmp_path, 0o700)
    big = [f"10.0.{i // 250}.{i % 250}/" + "x" * 450 for i in range(400)]
    with AuditLog(tmp_path / "a.log", "r") as log:
        entry = log.write("run_started", os_user="analyst", authorised_by="Lab Owner", customer="lab",
                          group="demo", targets=big, depth="standard")
    assert entry["targets"]["summarised"] is True and entry["targets"]["count"] == 400
    assert entry["targets"]["sha256"] == __import__("hashlib").sha256(
        json.dumps(big, sort_keys=True, ensure_ascii=True).encode()).hexdigest()
    assert entry["depth"] == "standard" and entry["os_user"] == "analyst" and entry["group"] == "demo"
    assert au.verify(tmp_path / "a.log")[0]


def test_entry_over_the_byte_limit_is_summarised_field_by_field(tmp_path):
    os.chmod(tmp_path, 0o700)
    big = ["10.0.0.1/" + "y" * 480 for _ in range(150)]          # < 200 items, but > 64 KB in total
    with AuditLog(tmp_path / "a.log", "r") as log:
        entry = log.write("run_started", os_user="analyst", authorised_by="Lab Owner", customer="lab",
                          group="demo", targets=big, note="kept")
    assert entry["summarised"] is True and entry["targets"]["count"] == 150 and entry["note"] == "kept"
    assert entry["authorised_by"] == "Lab Owner" and entry["customer"] == "lab"
    assert len((tmp_path / "a.log").read_bytes()) <= au.MAX_LINE_BYTES + 1 and au.verify(tmp_path / "a.log")[0]


def test_nested_and_top_level_keys_are_identifiers(tmp_path):
    os.chmod(tmp_path, 0o700)
    with AuditLog(tmp_path / "a.log", "r") as log:
        e = log.write("example", **{"Bearer TOPSECRET": 1, "ok_name": {"token=TOPSECRET": 2, "fine": 3},
                                    "prev": "forged", "run_id": "forged"})
    text = (tmp_path / "a.log").read_text()
    assert LEAK not in text and "forged" not in text
    assert e["ok_name"] == {"field_0": 2, "fine": 3} and "field_0" in e and e["run_id"] == "r"


# --- R1-06: blocked targets are audited at once ----------------------------------------------------------------

@pytest.mark.parametrize("failing", ["nmap", "nuclei"])
def test_blocked_targets_survive_any_tool_failure(lab, failing):
    deps = lab.deps()

    def boom(*a, **k):
        raise FileNotFoundError(f"'{failing}' not found")
    setattr(deps, f"{failing}_run", boom)
    assert lab.scan(targets=(HOST, "8.8.8.8", "192.168.56.1"), deps=deps) == 2
    blocked = {e["target"] for e in events(lab) if e["event"] == "target_blocked"}
    assert blocked == {"8.8.8.8", "192.168.56.1"} and names(lab)[-1] == "run_failed"
    assert names(lab).index("target_blocked") < names(lab).index("run_failed")


def test_blocked_target_is_audited_once(lab):
    assert lab.scan(targets=(HOST, "8.8.8.8")) == 0
    assert [e["target"] for e in events(lab) if e["event"] == "target_blocked"] == ["8.8.8.8"]


# --- R1-07 / R1-08: completeness -------------------------------------------------------------------------------

@pytest.mark.parametrize("nmap_wrap, nuclei_wrap, issue", [
    (lambda r: replace(r, returncode=1), None, "nmap: exit code 1"),
    (None, lambda r: replace(r, returncode=2), "nuclei: exit code 2"),
    (lambda r: replace(r, stopped_reason="output_limit"), None, "nmap: stopped (output_limit)"),
    (lambda r: replace(r, xml=r.xml[: len(r.xml) // 2]), None, "nmap: output incomplete"),
    (None, lambda r: replace(r, output=r.output + b'{"bad": 1}\n'), "nuclei: 1 unreadable result(s) dropped"),
    (None, lambda r: replace(r, output=r.output[:-30]), "nuclei: output incomplete"),
    (None, lambda r: replace(r, stopped_reason="no_targets", targets=(), output=b""), "nuclei: did not run"),
])
def test_incomplete_runs_are_partial(lab, nmap_wrap, nuclei_wrap, issue):
    assert lab.scan(deps=lab.deps(nmap_wrap=nmap_wrap, nuclei_wrap=nuclei_wrap)) == 1
    with Store(lab.db) as db:
        assert db.scans(GROUP)[-1]["stopped_reason"] == "partial"
    incomplete = next(e for e in events(lab) if e["event"] == "scan_incomplete")
    assert any(i.startswith(issue) for i in incomplete["issues"]), incomplete["issues"]
    assert names(lab)[-1] == "run_finished" and events(lab)[-1]["status"] == "partial"
    assert "PARTIAL" in lab.err.getvalue()


def test_nuclei_skipped_when_nmap_has_no_targets(lab):
    deps = lab.deps(nmap_wrap=lambda r: replace(r, stopped_reason="no_targets", targets=(), xml=b""))
    assert lab.scan(deps=deps) == 1
    assert lab.nuclei.calls == []
    issues = next(e for e in events(lab) if e["event"] == "scan_incomplete")["issues"]
    assert "nmap: did not run (no targets)" in issues and "nuclei: did not run" in issues


def test_clean_run_is_complete(lab):
    assert lab.scan() == 0
    assert "scan_incomplete" not in names(lab) and events(lab)[-1]["status"] == "completed"
    with Store(lab.db) as db:
        assert db.scans(GROUP)[0]["stopped_reason"] is None


# --- R1-09: output limit after exit -----------------------------------------------------------------------------

def test_oversized_stderr_after_fast_exit_is_caught(tmp_path):
    from datetime import datetime, timezone

    from cybrx.lab import lab_scope
    from cybrx.runners import common

    class Instant:
        returncode = 0

        def __call__(self, cmd, **kwargs):
            kwargs["stderr"].write(b"E" * (common.MAX_STDERR_BYTES + 10))
            kwargs["stderr"].flush()
            Path(cmd[-1]).write_bytes(b"ok")
            return self

        def poll(self):
            return 0
    now = datetime.now(timezone.utc)
    result = common.supervise(["fake", str(tmp_path / "out")], output_path=tmp_path / "out",
                              stderr_path=tmp_path / "err", scope=lab_scope("Lab Owner", now=now), started=now,
                              max_runtime_seconds=10, max_output_bytes=1000, clock=lambda: now,
                              sleep=lambda _: None, popen=Instant(), poll_seconds=0)
    assert result.stopped_reason == "output_limit"


# --- R1-10: customer report needs a complete, recorded scan ----------------------------------------------------

def _verify_all(lab):
    with Store(lab.db) as db:
        for f in db.findings(GROUP):
            if f.severity in ("critical", "high"):
                db.set_status(GROUP, f.fingerprint, "verified")


def final(lab):
    return lab.run("report", "--group", "metasploitable", *lab.paths(), "--reports-dir", str(lab.dir / "final"),
                   "--final")


def test_latest_partial_scan_blocks_a_customer_report(lab):
    lab.scan()
    lab.now += timedelta(hours=1)
    lab.scan(deps=lab.deps(nuclei_wrap=lambda r: replace(r, returncode=2)))
    _verify_all(lab)
    assert final(lab) == 3 and "incomplete" in lab.err.getvalue()
    assert not (lab.dir / "final").exists()
    lab.now += timedelta(hours=1)
    assert lab.scan() == 0 and final(lab) == 0                  # a new complete scan unblocks it


def test_scan_without_recorded_scope_blocks_a_customer_report(lab):
    lab.scan()
    con = sqlite3.connect(lab.db)
    con.execute("UPDATE scans SET metadata = NULL")
    con.commit()
    con.close()
    _verify_all(lab)
    assert final(lab) == 3 and "scope not recorded" in lab.err.getvalue()
    refused = [e for e in events(lab) if e["event"] == "report_refused"]
    assert refused and "authorised scope not recorded for this group" in refused[-1]["problems"]


@pytest.mark.parametrize("scans", [[], [{"started_at": "2026-12-01T10:00:00Z", "finished_at": None}]])
def test_customer_ready_needs_a_finished_scan(scans):
    from cybrx import report as rp
    assert rp.customer_ready(scans, None)


# --- R1-11: no secrets in any output ----------------------------------------------------------------------------

@pytest.mark.parametrize("flag, value", [("--group", "x password=TOPSECRET"), ("--customer", "Bearer TOPSECRET"),
                                         ("--group", "key=TOPSECRET"), ("--group", "a/../b")])
def test_unsafe_customer_or_group_names_are_refused_without_echo(lab, flag, value):
    argv = ["findings", "--group", "metasploitable", *lab.paths()]
    argv[argv.index(flag) + 1 if flag in argv else len(argv):] = [] if flag in argv else []
    argv = ["findings", *lab.paths(), "--group", "metasploitable", "--customer", "lab"]
    argv[argv.index(flag) + 1] = value
    assert cli.main(argv, lab.deps()) == 2
    assert LEAK not in lab.err.getvalue() + lab.out.getvalue()


def test_secret_paths_are_redacted_in_errors(lab):
    assert lab.run("report", "--group", "g", "--db", str(lab.dir / "x?token=TOPSECRET.db")) == 2
    assert lab.run("audit-verify", "--audit", str(lab.dir / "password=TOPSECRET.log")) == 2
    assert LEAK not in lab.err.getvalue()


def test_hostile_targets_never_leak_into_audit_logs_or_output(lab, caplog):
    assert lab.scan(targets=(HOST, "http://u:TOPSECRET@192.168.56.104/?token=TOPSECRET", "x;password=TOPSECRET")) == 0
    text = lab.audit.read_text() + lab.out.getvalue() + lab.err.getvalue() + caplog.text
    assert LEAK not in text


# --- R1-12: database file safety --------------------------------------------------------------------------------

@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_shared_database_file_is_refused(tmp_path, mode):
    os.chmod(tmp_path, 0o700)
    with Store(tmp_path / "c.db"):
        pass
    os.chmod(tmp_path / "c.db", mode)
    with pytest.raises(ValueError, match="chmod 600"):
        Store(tmp_path / "c.db")


def test_symlinked_or_side_file_problems_are_refused(tmp_path):
    os.chmod(tmp_path, 0o700)
    with Store(tmp_path / "real.db"):
        pass
    (tmp_path / "link.db").symlink_to(tmp_path / "real.db")
    with pytest.raises(ValueError, match="regular file"):
        Store(tmp_path / "link.db")
    (tmp_path / "real.db-journal").write_bytes(b"")
    os.chmod(tmp_path / "real.db-journal", 0o644)
    with pytest.raises(ValueError, match="side file"):
        Store(tmp_path / "real.db")


def test_database_in_a_shared_folder_is_refused(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o777)
    with pytest.raises(ValueError, match="not writable by others"):
        Store(shared / "c.db")
    assert not (shared / "c.db").exists()


def test_new_database_is_private(tmp_path):
    os.chmod(tmp_path, 0o700)
    with Store(tmp_path / "new" / "c.db") as db:
        db.save_findings(GROUP, [])
    assert stat.S_IMODE((tmp_path / "new" / "c.db").stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "new").stat().st_mode) == 0o700


# --- R1-13: schema checked before anything is written ---------------------------------------------------------------

def test_foreign_sqlite_database_is_refused_unmodified(tmp_path):
    os.chmod(tmp_path, 0o700)
    p = tmp_path / "other.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE notes (x TEXT)")
    con.commit()
    con.close()
    os.chmod(p, 0o600)
    before = p.read_bytes()
    with pytest.raises(ValueError, match="not a CybrX database"):
        Store(p)
    assert p.read_bytes() == before


def test_unsupported_version_message_does_not_echo_stored_text(tmp_path):
    os.chmod(tmp_path, 0o700)
    p = tmp_path / "x.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("INSERT INTO meta VALUES ('schema_version', 'password=TOPSECRET')")
    con.commit()
    con.close()
    os.chmod(p, 0o600)
    with pytest.raises(ValueError) as err:
        Store(p)
    assert "TOPSECRET" not in str(err.value) and "unknown" in str(err.value)


# --- R1-14: lab boundary ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("value, ok", [("8.8.8.0/24", False), ("0.0.0.0/0", False), ("10.0.0.0/8", False),
                                       ("169.254.0.0/24", False), ("127.0.0.0/24", False), ("2001:db8::/64", False),
                                       ("192.168.57.0/24", True), ("10.20.0.0/16", True), ("fd12:3456::/64", True)])
def test_lab_networks_from_the_environment_are_restricted(value, ok):
    env = {**os.environ, "CYBRX_LAB_NETWORKS": value, "CYBRX_LAB_DENY": ""}
    result = subprocess.run([sys.executable, "-c", "import cybrx.config as c; print(c.LAB_NETWORKS)"],
                            capture_output=True, text=True, env=env, cwd=Path(__file__).parent.parent, timeout=60)
    assert (result.returncode == 0) is ok, result.stderr[-300:]


# --- R1-15: version probes are bounded ----------------------------------------------------------------------------

def test_bounded_run_limits_time_and_output():
    assert bounded_run([sys.executable, "-c", "print('Nmap version 7.99')"]).startswith("Nmap version 7.99")
    assert bounded_run([sys.executable, "-c", "import sys; sys.stdout.write('x' * 200000)"], limit=1000) is None
    assert bounded_run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.5) is None
    assert bounded_run(["/nonexistent/tool"]) is None


# --- R1-16 and polish ----------------------------------------------------------------------------------------------

def test_scan_header_uses_the_brand_name(lab, monkeypatch):
    monkeypatch.setattr(config, "BRAND_NAME", "AcmeScan")
    lab.scan()
    assert lab.out.getvalue().startswith("AcmeScan scan ")


def test_findings_hint_only_when_something_needs_verification(lab):
    lab.scan()
    assert lab.run("findings", "--group", "metasploitable", *lab.paths()) == 0
    assert "* = High/Critical" in lab.out.getvalue()
    _verify_all(lab)
    lab.out.truncate(0), lab.out.seek(0)
    assert lab.run("findings", "--group", "metasploitable", *lab.paths()) == 0
    assert "* = High/Critical" not in lab.out.getvalue()


# --- Concurrency and locked / corrupt databases ---------------------------------------------------------------------

def test_concurrent_audit_writers_keep_one_valid_chain(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "a.log"
    AuditLog(path).close()

    def writer(n):
        with AuditLog(path, f"run-{n}") as log:
            for i in range(25):
                log.write("example", i=i)
    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert au.verify(path) == (True, 100, None)


def test_locked_database_is_a_clean_error(lab, monkeypatch):
    lab.scan()
    monkeypatch.setattr(store, "LOCK_TIMEOUT_SECONDS", 0.2)
    holder = sqlite3.connect(lab.db, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        assert set_status(lab, critical_id.__wrapped__(lab) if hasattr(critical_id, "__wrapped__") else "0" * 12) in (2,)
        assert "ERROR:" in lab.err.getvalue() and "Traceback" not in lab.err.getvalue()
    finally:
        holder.execute("ROLLBACK")
        holder.close()


def test_status_change_during_a_lock_is_rolled_back_and_recorded(lab, monkeypatch):
    lab.scan()
    fp = critical_id(lab)
    monkeypatch.setattr(store, "LOCK_TIMEOUT_SECONDS", 0.2)
    original = Store.set_status

    def while_locked(self, *args, **kwargs):
        holder = sqlite3.connect(lab.db, isolation_level=None)
        holder.execute("BEGIN IMMEDIATE")                       # another writer holds the write lock
        try:
            return original(self, *args, **kwargs)
        finally:
            holder.execute("ROLLBACK")
            holder.close()
    with patch.object(Store, "set_status", while_locked):
        assert set_status(lab, fp) == 2
    assert status_of(lab, fp) == "open" and "status_change_failed" in names(lab)
    assert "status_changed" not in names(lab) and "Traceback" not in lab.err.getvalue()


def test_corrupt_database_is_a_clean_error(lab):
    lab.scan()
    lab.db.write_bytes(b"SQLite format 3\x00" + b"\xff" * 200)
    for argv in (["findings"], ["report"]):
        assert lab.run(argv[0], "--group", "metasploitable", *lab.paths()) == 2
    assert "Traceback" not in lab.err.getvalue()
