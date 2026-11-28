"""Tests for the nuclei runner (SPEC.md task 1.3). No real nuclei or network.

tests/fixtures/nuclei_metasploitable2.jsonl is a hand-written sample in nuclei v3's JSONL
result format (built from the templates' metadata), not a capture of a real run.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cybrx.lab import lab_scope
from cybrx.runners import nuclei_runner as nu
from cybrx.runners.nuclei_runner import EXCLUDED_TAGS, NucleiOptions, build_command, parse, run

FIXTURE = Path(__file__).parent / "fixtures" / "nuclei_metasploitable2.jsonl"
START = datetime(2026, 11, 28, 22, 0, tzinfo=timezone.utc)
DNS = {"metasploitable.lab": ["192.168.56.104"]}


def resolver(name: str) -> list[str]:
    if name not in DNS:
        raise OSError("not found")
    return DNS[name]


class FakeClock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class FakeNuclei:
    """Stands in for subprocess.Popen. mode: 'finish', 'hang' or 'flood'."""

    def __init__(self, mode: str = "finish", output: bytes | None = None) -> None:
        self.mode = mode
        self.output = output if output is not None else FIXTURE.read_bytes()
        self.calls: list[tuple[list[str], dict]] = []
        self.targets_file_content: str | None = None
        self.terminated = False
        self.returncode: int | None = None

    def __call__(self, cmd: list[str], **kwargs: object) -> "FakeNuclei":
        self.calls.append((cmd, kwargs))
        self.targets_file_content = Path(cmd[cmd.index("-l") + 1]).read_text()
        out = Path(cmd[cmd.index("-o") + 1])
        if self.mode == "finish":
            out.write_bytes(self.output)
        elif self.mode == "flood":
            out.write_bytes(b"x" * 5000)
        else:  # hang: one complete result, one cut off mid-line
            first, second = self.output.split(b"\n")[:2]
            out.write_bytes(first + b"\n" + second[:40])
        return self

    def poll(self) -> int | None:
        if self.mode == "finish":
            self.returncode = 0
        return self.returncode

    def terminate(self) -> None:
        self.terminated, self.returncode = True, -15

    def kill(self) -> None:
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int | None:
        return self.returncode


def do_run(targets, fake=None, options=None, hours=4):
    fake = fake or FakeNuclei()
    clock = FakeClock()
    raw = run(lab_scope("Lab owner", hours=hours, now=START), targets, options, resolver=resolver,
              clock=clock, sleep=clock.sleep, popen=fake, poll_seconds=60)
    return raw, fake


# --- Command and options (SBD-10, SBD-12, SBD-14, SBD-61) ------------------------------------

def test_command_has_every_safety_flag(tmp_path):
    cmd = build_command(tmp_path / "t.txt", NucleiOptions(), tmp_path / "o.jsonl")
    for flag in ("-dr", "-ni", "-duc", "-or", "-silent", "-nc", "-j"):
        assert flag in cmd, flag
    assert cmd[cmd.index("-rl") + 1] == "50"
    assert set(cmd[cmd.index("-etags") + 1].split(",")) == set(EXCLUDED_TAGS)
    assert cmd[cmd.index("-s") + 1] == "critical,high,medium,low"      # info off by default
    for never in ("-t", "-templates", "-code", "-headless", "-file", "-fr", "-itags", "-u"):
        assert never not in cmd


def test_template_ids_passed_with_id_flag(tmp_path):
    cmd = build_command(tmp_path / "t.txt", NucleiOptions(template_ids=("CVE-2011-2523",)), tmp_path / "o")
    assert cmd[cmd.index("-id") + 1] == "CVE-2011-2523"


@pytest.mark.parametrize("kwargs", [
    {"severities": ("extreme",)}, {"severities": ()},
    {"template_ids": ("../../etc/passwd",)}, {"template_ids": ("-t",)}, {"template_ids": ("a b",)},
    {"template_ids": ("x;id",)}, {"rate_limit": 0}, {"rate_limit": 500}, {"concurrency": 100},
    {"timeout_seconds": 0}, {"max_runtime_seconds": 0},
])
def test_options_are_validated(kwargs):
    with pytest.raises(ValueError):
        NucleiOptions(**kwargs)


# --- Targets through the scope guard (SBD-01, SBD-03) ------------------------------------------

def test_targets_go_in_a_file_not_on_the_command_line():
    raw, fake = do_run(["192.168.56.104", "http://192.168.56.103:3000"])
    cmd, kwargs = fake.calls[0]
    assert kwargs["shell"] is False
    assert "192.168.56.104" not in cmd
    assert fake.targets_file_content.split() == ["192.168.56.104", "http://192.168.56.103:3000/"]


def test_out_of_scope_targets_never_reach_nuclei():
    raw, fake = do_run(["192.168.56.104", "8.8.8.8", "http://169.254.169.254/", "192.168.56.1"])
    assert fake.targets_file_content.split() == ["192.168.56.104"]
    assert len(raw.blocked) == 3


def test_hostname_replaced_by_checked_ip():
    raw, fake = do_run(["metasploitable.lab"])
    assert fake.targets_file_content.split() == ["192.168.56.104"]


def test_url_query_and_fragment_dropped():
    raw, fake = do_run(["http://192.168.56.103:8080/login.php?token=SECRET#x"])
    assert fake.targets_file_content.split() == ["http://192.168.56.103:8080/login.php"]


def test_url_with_hostname_refused_until_dns_pinning():
    DNS["juice.lab"] = ["192.168.56.103"]
    raw, fake = do_run(["http://juice.lab:3000", "192.168.56.104"])
    assert fake.targets_file_content.split() == ["192.168.56.104"]
    assert any("DNS pinning" in d.reason for d in raw.blocked)


def test_nothing_in_scope_means_nuclei_never_starts():
    raw, fake = do_run(["8.8.8.8"])
    assert raw.stopped_reason == "no_targets" and fake.calls == []


# --- Parsing ------------------------------------------------------------------------------------

def test_parse_fixture():
    result = parse(FIXTURE.read_bytes(), scanned=["192.168.56.104"])
    assert len(result.results) == 3 and not result.truncated and result.out_of_scope == 0
    vsftpd = next(r for r in result.results if r.template_id == "CVE-2011-2523")
    assert vsftpd.severity == "critical" and vsftpd.port == 21 and vsftpd.host == "192.168.56.104"
    assert vsftpd.cve == ("CVE-2011-2523",) and vsftpd.cwe == ("CWE-78",) and vsftpd.cvss_score == 9.8
    php = next(r for r in result.results if r.template_id == "phpinfo-files")
    assert php.port == 80 and php.matched_at == "http://192.168.56.104/phpinfo.php"


def test_results_about_other_hosts_are_dropped(caplog):
    line = json.loads(FIXTURE.read_text().splitlines()[0])
    line.update({"host": "8.8.8.8:21", "ip": "8.8.8.8", "matched-at": "8.8.8.8:21"})
    data = FIXTURE.read_bytes() + (json.dumps(line) + "\n").encode()
    with caplog.at_level(logging.WARNING, logger="cybrx.nuclei"):
        result = parse(data, scanned=["192.168.56.104"])
    assert len(result.results) == 3 and result.out_of_scope == 1
    assert "out_of_scope_result" in caplog.text


def test_cut_off_last_line_and_junk_lines():
    lines = FIXTURE.read_bytes().split(b"\n")
    data = lines[0] + b"\nnot json\n[1,2]\n" + lines[1][:30]
    result = parse(data, scanned=["192.168.56.104"])
    assert result.truncated and len(result.results) == 1 and result.invalid_lines == 2


def test_parse_empty_output():
    result = parse(b"", scanned=["192.168.56.104"])
    assert result.results == () and not result.truncated


# --- Running and limits (SBD-04, SBD-13) -----------------------------------------------------------

def test_run_and_parse_end_to_end():
    raw, _ = do_run(["192.168.56.104"])
    assert raw.stopped_reason is None and raw.returncode == 0
    assert {r.template_id for r in parse(raw).results} == {"CVE-2011-2523", "ftp-anonymous-login", "phpinfo-files"}


def test_stopped_after_time_limit_keeps_complete_results():
    raw, fake = do_run(["192.168.56.104"], FakeNuclei("hang"), NucleiOptions(max_runtime_seconds=600))
    assert raw.stopped_reason == "timeout" and fake.terminated
    result = parse(raw)
    assert result.truncated and len(result.results) == 1


def test_stopped_when_scope_expires():
    raw, fake = do_run(["192.168.56.104"], FakeNuclei("hang"), hours=1)
    assert raw.stopped_reason == "scope_expired" and fake.terminated


def test_stopped_when_output_too_large():
    raw, fake = do_run(["192.168.56.104"], FakeNuclei("flood"), NucleiOptions(max_output_bytes=1000))
    assert raw.stopped_reason == "output_limit" and len(raw.output) <= 1000


def test_temp_files_removed():
    raw, fake = do_run(["192.168.56.104"])
    cmd, _ = fake.calls[0]
    assert not Path(cmd[cmd.index("-o") + 1]).parent.exists()


def test_launch_is_audited(caplog):
    with caplog.at_level(logging.INFO, logger="cybrx.audit"):
        raw, _ = do_run(["192.168.56.104"])
    events = [json.loads(r.message) for r in caplog.records if r.name == "cybrx.audit"]
    started = next(e for e in events if e["event"] == "scan_started")
    assert started["tool"] == "nuclei" and started["command"] == list(raw.command)
    assert started["targets"] == ["192.168.56.104"]


def test_real_subprocess_path_and_cli(tmp_path, monkeypatch, capsys):
    from cybrx import config
    fake = tmp_path / "nuclei"
    fake.write_text(f"#!{sys.executable}\nimport sys, shutil\na = sys.argv[1:]\n"
                    f"shutil.copy({str(FIXTURE)!r}, a[a.index('-o') + 1])\n")
    fake.chmod(0o755)
    monkeypatch.setattr(config, "NUCLEI_BINARY", str(fake))
    assert nu.main(["--by", "Lab owner", "192.168.56.104", "8.8.8.8"]) == 0
    out = capsys.readouterr()
    assert "CRITICAL  CVE-2011-2523" in out.out and "3 finding(s)" in out.out
    assert "BLOCKED  8.8.8.8" in out.err
