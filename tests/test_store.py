"""Task 1.5: SQLite store, de-duplication by fingerprint."""

from __future__ import annotations

import dataclasses
import json
import os
import sqlite3
import stat
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cybrx import normalize as nz
from cybrx.normalize import from_nmap, from_nuclei
from cybrx.runners import nmap_runner, nuclei_runner
from cybrx.runners.common import save_raw
from cybrx.runners.nuclei_runner import NucleiResult, NucleiRun
from cybrx.store import Group, SaveResult, Store, import_saved_runs, main

FIX = Path(__file__).parent / "fixtures"
HOST = "192.168.56.104"
T1 = datetime(2026, 11, 28, 22, 0, tzinfo=timezone.utc)
T2 = T1 + timedelta(days=1)
LAB = Group("lab", "metasploitable")
OTHER = Group("other-customer", "metasploitable")


def result(template_id="check-x", *, severity="high", port=21, meta=(), timestamp=None, **kw) -> NucleiResult:
    base = dict(template_id=template_id, name=template_id, severity=severity, type="network", host=HOST,
                port=port, matched_at=f"{HOST}:{port}", cve=(), cwe=(), cvss_score=None, cvss_metrics=None,
                description="d", remediation="r", references=(), tags=(), extracted_results=(),
                matcher_name=None, timestamp=timestamp, meta=tuple(meta))
    base.update(kw)
    return NucleiResult(**base)


def scan(*rows, when=T1):
    return from_nuclei(NucleiRun(tuple(rows), False, 0, 0), when)


def lab_findings(when=T1):
    run = nuclei_runner.parse((FIX / "nuclei_metasploitable2.jsonl").read_bytes(), scanned=[HOST])
    _, nmap_found = from_nmap(nmap_runner.parse((FIX / "nmap_metasploitable2.xml").read_bytes()), when)
    # Fixture timestamps are fixed; move them to `when` so each "scan" has its own time.
    return [dataclasses.replace(f, first_seen=nz._fmt(when), last_seen=nz._fmt(when),
                                evidence=tuple(dataclasses.replace(e, observed_at=nz._fmt(when)) for e in f.evidence))
            for f in from_nuclei(run, when) + nmap_found]


@pytest.fixture
def db():
    with Store() as store:
        yield store


# --- The 1.5 gate: a second scan updates, never duplicates ---------------------------------------------

def test_second_scan_updates_last_seen_without_duplicates(db):
    first = lab_findings(T1)
    s1 = db.start_scan(LAB, ["nmap", "nuclei"], [HOST], T1)
    assert db.save_findings(LAB, first, s1) == SaveResult(new=len(first))
    s2 = db.start_scan(LAB, ["nmap", "nuclei"], [HOST], T2)
    assert db.save_findings(LAB, lab_findings(T2), s2) == SaveResult(updated=len(first))
    stored = db.findings(LAB)
    assert len(stored) == len(first) == len({f.fingerprint for f in stored})
    assert {(f.first_seen, f.last_seen) for f in stored} == {(nz._fmt(T1), nz._fmt(T2))}


def test_findings_round_trip_unchanged(db):
    original = scan(result(meta=(("username", "msfadmin"), ("password", "msfadmin"))), result("other", port=22))
    db.save_findings(LAB, original)
    assert db.findings(LAB) == nz.sort_findings(original)


def test_save_is_one_transaction(db):
    good = scan(result("good"))[0]
    bad = dataclasses.replace(scan(result("bad"))[0], severity="catastrophic")
    with pytest.raises(sqlite3.IntegrityError):
        db.save_findings(LAB, [good, bad])
    assert db.findings(LAB) == []                     # the good one was rolled back too


# --- Evidence across scans ------------------------------------------------------------------------------

def test_evidence_is_merged_across_scans(db):
    db.save_findings(LAB, scan(result(meta=(("username", "a"), ("password", "x"))), when=T1))
    db.save_findings(LAB, scan(result(meta=(("username", "a"), ("password", "x"))),
                               result(meta=(("username", "b"), ("password", "y"))), when=T2))
    (f,) = db.findings(LAB)
    assert [e.detail for e in f.evidence] == ["login accepted: a / x*****", "login accepted: b / y*****"]
    assert all(e.observed_at == nz._fmt(T2) for e in f.evidence)      # newest time kept


def test_evidence_cap_note_is_recomputed_not_stacked(db):
    rows = [result(meta=(("n", str(i)),)) for i in range(60)]
    db.save_findings(LAB, scan(*rows, when=T1))
    db.save_findings(LAB, scan(*rows, result(meta=(("n", "new"),)), when=T2))
    (f,) = db.findings(LAB)
    assert len(f.evidence) == nz.MAX_EVIDENCE_ITEMS
    assert sum("more distinct proof(s)" in e.detail for e in f.evidence) == 1
    assert f.evidence[-1].detail == "… 12 more distinct proof(s) not kept (limit 50)"


# --- Human decisions survive re-scans -------------------------------------------------------------------

@pytest.mark.parametrize("status", ["false-positive", "accepted-risk", "verified"])
def test_person_set_status_survives_a_rescan(db, status):
    (f,) = scan(result())
    db.save_findings(LAB, [f])
    db.set_status(LAB, f.fingerprint, status)
    assert db.save_findings(LAB, scan(result(), when=T2)) == SaveResult(updated=1)
    (stored,) = db.findings(LAB)
    assert stored.status == status
    assert stored.needs_validation is (status == "accepted-risk")   # still unvalidated High


def test_fixed_finding_seen_again_is_reopened(db):
    (f,) = scan(result())
    db.save_findings(LAB, [f])
    db.set_status(LAB, f.fingerprint, "fixed")
    assert db.save_findings(LAB, scan(result(), when=T2)) == SaveResult(reopened=1)
    assert db.findings(LAB)[0].status == "open"


def test_risk_follows_the_customers_business_impact(db):
    (f,) = scan(result(severity="high"))
    db.save_findings(LAB, [f])
    db._db.execute("UPDATE findings SET business_impact = 'high'")      # customer marks the asset critical
    db.save_findings(LAB, scan(result(severity="high"), when=T2))
    (stored,) = db.findings(LAB)
    assert (stored.business_impact, stored.risk_rating) == ("high", "critical")


def test_invalid_status_is_refused(db):
    (f,) = scan(result())
    db.save_findings(LAB, [f])
    with pytest.raises(ValueError):
        db.set_status(LAB, f.fingerprint, "deleted")


def test_filter_by_status(db):
    a, b = scan(result("a"), result("b"))
    db.save_findings(LAB, [a, b])
    db.set_status(LAB, a.fingerprint, "false-positive")
    assert [f.rule_id for f in db.findings(LAB, statuses=["open"])] == ["b"]


# --- Tenant isolation (SBD-32) and IDs (SBD-33) ------------------------------------------------------------

def test_groups_never_see_each_others_findings(db):
    (f,) = scan(result())
    db.save_findings(LAB, [f])
    assert db.save_findings(OTHER, [f]) == SaveResult(new=1)        # same fingerprint, other tenant
    db.set_status(OTHER, f.fingerprint, "false-positive")
    assert db.findings(LAB)[0].status == "open"
    assert len(db.findings(Group("lab", "nope"))) == 0


def test_cross_group_ids_are_refused(db):
    (f,) = scan(result())
    other_scan = db.start_scan(OTHER, ["nuclei"], [HOST])
    with pytest.raises(KeyError):
        db.save_findings(LAB, [f], other_scan)
    with pytest.raises(KeyError):
        db.finish_scan(LAB, other_scan)
    db.save_findings(OTHER, [f])
    with pytest.raises(KeyError):
        db.set_status(LAB, f.fingerprint, "verified")


def test_hostile_group_names_are_plain_data(db):
    hostile = Group("x' OR '1'='1", "y'); DROP TABLE findings;--")
    db.save_findings(hostile, scan(result()))
    db.save_findings(LAB, scan(result("lab-only")))
    assert [f.rule_id for f in db.findings(hostile)] == ["check-x"]
    assert [f.rule_id for f in db.findings(LAB)] == ["lab-only"]


@pytest.mark.parametrize("customer, name", [("", "g"), ("c", "  "), ("c" * 101, "g")])
def test_group_names_are_validated(customer, name):
    with pytest.raises(ValueError):
        Group(customer, name)


def test_row_ids_are_random_uuids(db):
    db.save_findings(LAB, scan(result("a"), result("b")))
    ids = [r[0] for r in db._db.execute("SELECT id FROM findings")]
    scan_id = db.start_scan(LAB, ["nuclei"], [HOST])
    assert all(uuid.UUID(i).version == 4 for i in ids + [scan_id])


# --- Assets -----------------------------------------------------------------------------------------------

def test_assets_are_upserted(db):
    assets, _ = from_nmap(nmap_runner.parse((FIX / "nmap_metasploitable2.xml").read_bytes()), T1)
    assert db.save_assets(LAB, assets, T1) == 1
    assert db.save_assets(LAB, assets, T2) == 0
    (stored,) = db.assets(LAB)
    assert stored.value == HOST and len(stored.services) == len(assets[0].services) == 23
    assert db.assets(OTHER) == []


# --- File safety ------------------------------------------------------------------------------------------

def test_database_file_is_private(tmp_path):
    path = tmp_path / "scans" / "cybrx.db"
    with Store(path) as store:
        store.save_findings(LAB, scan(result()))
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    with Store(path) as store:                                       # reopening keeps the data
        assert len(store.findings(LAB)) == 1


def test_symlinked_database_is_refused(tmp_path):
    real = tmp_path / "real.db"
    Store(real).close()
    link = tmp_path / "link.db"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        Store(link)


def test_unknown_schema_version_is_refused(tmp_path):
    path = tmp_path / "cybrx.db"
    with Store(path) as store:
        store._db.execute("UPDATE meta SET value = '99' WHERE key = 'schema_version'")
    with pytest.raises(ValueError, match="schema 99"):
        Store(path)


# --- CLI: the lab gate on saved runs ------------------------------------------------------------------------

def _saved(folder: Path, tool: str, body: bytes, name: str) -> Path:
    now = datetime.now(timezone.utc)
    cls = nuclei_runner.RawResult if tool == "nuclei" else nmap_runner.RawResult
    return save_raw(folder / name, tool, cls((tool,), (HOST,), (), body, "", 0, now, now, None))


def test_cli_second_import_updates_instead_of_duplicating(tmp_path, capsys):
    scans = tmp_path / "scans"
    m = _saved(scans, "nmap", (FIX / "nmap_metasploitable2.xml").read_bytes(), "nmap-1.json")
    n = _saved(scans, "nuclei", (FIX / "nuclei_metasploitable2.jsonl").read_bytes(), "nuclei-1.json")
    db = str(scans / "cybrx.db")
    assert main(["--db", db, "--group", "metasploitable", str(m), str(n)]) == 0
    first = capsys.readouterr().out
    assert main(["--db", db, "--group", "metasploitable", str(m), str(n)]) == 0
    second = capsys.readouterr().out
    assert "scan stored: 8 new, 0 updated" in first and "1 new host(s)" in first
    assert "scan stored: 0 new, 8 updated" in second and "0 new host(s)" in second
    assert "8 finding(s) in lab/metasploitable" in second
    with Store(db) as store:
        assert len(store.scans(LAB)) == 2


def test_cli_never_prints_secrets(tmp_path, capsys):
    line = {"template-id": "leak", "ip": HOST, "host": HOST, "matched-at": f"http://{HOST}/?token=TOPSECRET",
            "type": "http", "info": {"name": "password=TOPSECRET", "severity": "high"},
            "meta": {"username": "admin", "password": "TOPSECRET"}}
    n = _saved(tmp_path, "nuclei", json.dumps(line).encode() + b"\n", "n.json")
    db = tmp_path / "cybrx.db"
    assert main(["--db", str(db), "--group", "g", str(n)]) == 0
    out, err = capsys.readouterr()
    assert "OPSECRET" not in out + err
    assert b"OPSECRET" not in db.read_bytes()                    # nor in the database file


def test_cli_bad_input_is_a_clean_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    os.chmod(bad, 0o600)
    assert main(["--db", str(tmp_path / "x.db"), "--group", "g", str(bad)]) == 2
    assert "ERROR:" in capsys.readouterr().err


def test_import_records_scan_times(tmp_path):
    n = _saved(tmp_path, "nuclei", (FIX / "nuclei_metasploitable2.jsonl").read_bytes(), "n.json")
    with Store() as store:
        result, hosts = import_saved_runs(store, LAB, [str(n)])
        (s,) = store.scans(LAB)
    assert result.new == 3 and hosts == 0 and s["finished_at"] and json.loads(s["tools"]) == ["nuclei"]
