"""Independent security regressions for CybrX Task 1.7. Offline and synthetic only.

Run: python -m pytest -q tests/test_cli_17_independent.py
Expected-secure assertions currently fail on the supplied Task 1.7 implementation.
"""
import io
import json
import logging
import os
import runpy
import sqlite3
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from cybrx import audit, cli, profiles
from cybrx.audit import AuditLog
from cybrx.lab import lab_scope
from cybrx.runners.common import supervise
from cybrx.store import Group, Store

Lab = runpy.run_path(str(Path(__file__).with_name('test_cli.py')))['Lab']
GROUP = Group('lab', 'metasploitable')
HOST = '192.168.56.104'

@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)

def events(lab):
    return [json.loads(line) for line in lab.audit.read_text().splitlines()]

def test_status_rolls_back_if_audit_append_fails(lab):
    assert lab.scan() == 0
    with Store(lab.db) as db:
        fp = next(f.fingerprint for f in db.findings(GROUP) if f.severity == 'critical')
    original = AuditLog.write
    def fail(self, event, **fields):
        if event == 'status_changed':
            raise OSError('injected audit write error')
        return original(self, event, **fields)
    with patch.object(AuditLog, 'write', fail):
        assert lab.run('set-status', '--group', GROUP.name, *lab.paths(),
                       '--finding', fp[:12], '--status', 'verified', '--by', 'Lab Owner') == 2
    with Store(lab.db) as db:
        assert next(f for f in db.findings(GROUP) if f.fingerprint == fp).status == 'open'

def test_report_is_not_published_without_audit_event(lab):
    assert lab.scan() == 0
    dest = lab.dir / 'new_out'
    original = AuditLog.write
    def fail(self, event, **fields):
        if event == 'report_written':
            raise OSError('injected audit write error')
        return original(self, event, **fields)
    with patch.object(AuditLog, 'write', fail):
        assert lab.run('report', '--group', GROUP.name, *lab.paths(),
                       '--reports-dir', str(dest)) == 2
    assert not list(dest.glob('*.html'))

def test_blocked_targets_are_audited_if_nuclei_fails(lab):
    deps = lab.deps()
    def fail(*_args, **_kwargs):
        raise FileNotFoundError('injected missing nuclei')
    deps.nuclei_run = fail
    assert lab.scan(targets=(HOST, '8.8.8.8'), deps=deps) == 2
    assert any(e['event'] == 'target_blocked' and e['target'] == '8.8.8.8' for e in events(lab))

def test_nonzero_tool_returns_cannot_be_recorded_completed(lab):
    deps = lab.deps(nmap_wrap=lambda raw: replace(raw, returncode=1),
                    nuclei_wrap=lambda raw: replace(raw, returncode=2))
    rc = lab.scan(deps=deps)
    with Store(lab.db) as db:
        scan = db.scans(GROUP)[0]
    assert rc != 0 and scan['stopped_reason']

def test_refused_url_token_not_leaked_to_runner_logger(lab):
    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    logger = logging.getLogger('cybrx.runner')
    old = logger.level
    logger.addHandler(h)
    logger.setLevel(logging.WARNING)
    try:
        assert lab.scan(targets=('http://192.168.56.104/page?token=TOPSECRET',)) == 2
    finally:
        logger.removeHandler(h)
        logger.setLevel(old)
    assert 'TOPSECRET' not in buf.getvalue()

def test_error_path_does_not_leak_secret(lab):
    rc = lab.run('findings', '--group', GROUP.name, '--db', str(lab.dir / 'key=TOPSECRET.db'))
    assert rc == 2
    assert 'TOPSECRET' not in lab.err.getvalue()

def test_unscanned_group_does_not_receive_a_customer_final(lab):
    assert lab.scan() == 0
    dest = lab.dir / 'unscanned_output'
    rc = lab.run('report', '--customer', 'never-scanned', '--group', 'unscanned',
                 *lab.paths(), '--reports-dir', str(dest), '--final')
    assert rc == 3
    assert not list(dest.glob('*.html'))

def test_existing_world_readable_database_is_rejected(tmp_path):
    db = tmp_path / 'test.db'
    db.touch(mode=0o644)
    os.chmod(db, 0o644)
    with pytest.raises(ValueError):
        Store(db)

def test_oversized_output_after_fast_process_exit_is_not_silently_accepted(tmp_path):
    class InstantProcess:
        returncode = 0
        def __call__(self, cmd, **kwargs):
            Path(cmd[-1]).write_bytes(b'X' * 150)
            return self
        def poll(self): return 0
    now = datetime.now(timezone.utc)
    result = supervise(['fake', str(tmp_path / 'output')],
                       output_path=tmp_path / 'output', stderr_path=tmp_path / 'stderr',
                       scope=lab_scope('Lab Owner', now=now), started=now,
                       max_runtime_seconds=10, max_output_bytes=30,
                       clock=lambda: now, sleep=lambda _: None,
                       popen=InstantProcess(), poll_seconds=0)
    assert result.stopped_reason == 'output_limit'

def test_audit_keys_cannot_contain_unredacted_secrets(tmp_path):
    os.chmod(tmp_path, 0o700)
    p = tmp_path / 'audit.log'
    with AuditLog(p, 'r') as log:
        log.write('example', **{'key=TOPSECRET': 'ordinary'})
    assert 'TOPSECRET' not in p.read_text()

def test_unsupported_schema_version_refused_without_mutation(tmp_path):
    p = tmp_path / 'old.db'
    connection = sqlite3.connect(p)
    connection.execute('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
    connection.execute("INSERT INTO meta VALUES ('schema_version', '999')")
    connection.commit()
    connection.close()
    os.chmod(p, 0o600)
    with pytest.raises(ValueError):
        Store(p)
    connection = sqlite3.connect(p)
    names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    connection.close()
    assert names == {'meta'}

def test_profiles_match_spec_and_caps():
    quick = profiles.options('quick', 'fast')
    assert quick.nmap.top_ports == 100 and quick.nuclei.rate_limit == 150
    assert quick.nuclei.concurrency == 25 and quick.nmap.timing == 'T4'

def test_original_audit_chain_verifies(lab):
    assert lab.scan() == 0
    assert audit.verify(lab.audit)[0] is True

def test_nuclei_invalid_results_mark_scan_incomplete(lab):
    deps = lab.deps(nuclei_wrap=lambda raw: replace(raw, output=b'{invalid json}\n'))
    rc = lab.scan(deps=deps)
    with Store(lab.db) as db:
        scan = db.scans(GROUP)[0]
    assert rc != 0 and scan['stopped_reason']

def test_nuclei_no_targets_not_recorded_as_completed(lab):
    deps = lab.deps(nuclei_wrap=lambda raw: replace(raw, stopped_reason='no_targets', targets=(), output=b''))
    rc = lab.scan(deps=deps)
    assert rc != 0
    assert next(e for e in events(lab) if e['event'] == 'run_finished')['status'] != 'completed'

def test_oversized_audit_event_preserves_mandatory_attribution(tmp_path):
    os.chmod(tmp_path, 0o700)
    p = tmp_path / 'audit.log'
    with AuditLog(p, 'r') as log:
        event = log.write('run_started', os_user='analyst', authorised_by='Lab Owner',
                          customer='lab', group='demo',
                          targets=[f'http://192.168.56.104/{i}/' + 'x' * 450 for i in range(200)])
    assert event.get('os_user') == 'analyst' and event.get('authorised_by') == 'Lab Owner'
    assert event.get('group') == 'demo' and 'targets' in event
