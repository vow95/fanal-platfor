"""Shared pieces for every tool runner (CONVENTIONS.md §3).

- select_addresses: turn scope-guard decisions into what a tool may be given
  (only guard-checked IPs, never hostnames);
- supervise: start a tool with no shell and stop it on time limit, output limit or
  scope expiry (SBD-04, SBD-10, SBD-13).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import stat
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

from cybrx import config
from cybrx.sanitize import redact_text
from cybrx.scope import Decision, Scope, parse_target

logger = logging.getLogger("cybrx.runner")
MAX_STDERR_BYTES = 1024 * 1024


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def select_addresses(allowed: Iterable[Decision], accept_urls: bool) -> tuple[list[str], list[Decision]]:
    """Turn allowed decisions into tool inputs. Returns (inputs, refused).

    - IP / CIDR -> as is;
    - hostname -> the IPs the guard resolved, never the name (no DNS between check and scan);
    - URL -> only when accept_urls and the URL's host is an IP literal, rebuilt without
      credentials, query or fragment. URLs with hostnames need DNS pinning (Phase 4, ADR-002);
    - IPv6 -> refused for now (tools need separate IPv6 runs).

    Example: "metasploitable.lab" (guard resolved 192.168.56.104) -> "192.168.56.104";
             "http://192.168.56.103:3000/x?y=1" -> "http://192.168.56.103:3000/x" (if accept_urls).
    """
    inputs: list[str] = []
    refused: list[Decision] = []

    def refuse(d: Decision, reason: str) -> None:
        refused.append(Decision(d.target, False, reason))

    for decision in allowed:
        target = parse_target(decision.target)
        if target.kind == "url":
            if not accept_urls:
                refuse(decision, "URL targets belong to the web module, not this tool")
                continue
            ip = ipaddress.ip_address(target.host) if _is_ip(target.host) else None
            if ip is None:
                refuse(decision, "URL with a hostname needs DNS pinning (Phase 4, ADR-002); use the IP")
                continue
            if ip.version != 4:
                refuse(decision, "IPv6 scanning is not supported yet")
                continue
            parts = urlsplit(decision.target)
            port = f":{parts.port}" if parts.port else ""
            candidates = [f"{parts.scheme.lower()}://{ip}{port}{parts.path or '/'}"]
        elif target.kind == "hostname":
            candidates = list(decision.resolved_ips)
        else:
            candidates = [target.host]
        if not candidates:
            refuse(decision, "no checked address to scan")
            continue
        hosts = [(urlsplit(c).hostname or "") if "://" in c else c for c in candidates]
        if any(ipaddress.ip_network(h, strict=False).version != 4 for h in hosts):
            refuse(decision, "IPv6 scanning is not supported yet")
            continue
        inputs.extend(c for c in candidates if c not in inputs)
    return inputs, refused


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def log_refused(refused: Iterable[Decision]) -> None:
    """Log targets a runner refused. Target text is redacted (SBD-44): "http://h/?token=x" -> "...token=x*****"."""
    for d in refused:
        logger.warning(json.dumps({"event": "target_refused", "target": redact_text(d.target, 200),
                                   "reason": redact_text(d.reason, 200)}))


@dataclass(frozen=True)
class Supervised:
    returncode: int | None
    stopped_reason: str | None   # None, "timeout", "scope_expired" or "output_limit"
    output: bytes
    stderr: str


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _stop(proc: Any) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def supervise(
    cmd: list[str],
    *,
    output_path: Path,
    stderr_path: Path,
    scope: Scope,
    started: datetime,
    max_runtime_seconds: int,
    max_output_bytes: int,
    clock: Callable[[], datetime],
    sleep: Callable[[float], None],
    popen: Callable[..., Any],
    poll_seconds: float,
) -> Supervised:
    """Run cmd (a list, no shell) and stop it if it breaks a limit. Reads output capped."""
    reason: str | None = None
    with open(stderr_path, "wb") as err:
        proc = popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=err, shell=False, close_fds=True)
        try:
            while proc.poll() is None:
                now = clock()
                if (now - started).total_seconds() > max_runtime_seconds:
                    reason = "timeout"
                elif now > scope.ends_at:
                    reason = "scope_expired"
                elif _size(output_path) > max_output_bytes or _size(stderr_path) > MAX_STDERR_BYTES:
                    reason = "output_limit"
                if reason:
                    _stop(proc)
                    break
                sleep(poll_seconds)
        except BaseException:
            _stop(proc)
            raise
    # A tool that exits before the loop saw its file grow is checked here too, so an oversized
    # output is never silently cut and accepted as complete.
    if reason is None and (_size(output_path) > max_output_bytes or _size(stderr_path) > MAX_STDERR_BYTES):
        reason = "output_limit"
    output = b""
    if output_path.exists():
        with open(output_path, "rb") as fh:
            output = fh.read(max_output_bytes)
    stderr = stderr_path.read_bytes()[:10_000].decode("utf-8", "replace") if stderr_path.exists() else ""
    return Supervised(proc.returncode, reason, output, stderr)


VERSION_OUTPUT_LIMIT = 64 * 1024


def bounded_run(cmd: list[str], *, timeout: float = 15, limit: int = VERSION_OUTPUT_LIMIT,
                popen: Callable[..., Any] = subprocess.Popen) -> str | None:
    """Run a short informational command (e.g. `nmap --version`) with a time AND output limit (SBD-13).

    Reads at most `limit` bytes of combined stdout/stderr; a process that runs past `timeout` or prints
    more is killed. Returns the text, or None if it could not run, timed out or printed too much.
    """
    import threading

    try:
        proc = popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                     shell=False, close_fds=True)
    except OSError:
        return None
    timed_out = threading.Event()

    def _expire() -> None:
        timed_out.set()
        proc.kill()

    timer = threading.Timer(timeout, _expire)
    timer.start()
    too_much = False
    try:
        data = proc.stdout.read(limit + 1)
        too_much = len(data) > limit
        if too_much:
            proc.kill()
        proc.wait(timeout=5)
    except (OSError, subprocess.SubprocessError, ValueError):
        proc.kill()
        return None
    finally:
        timer.cancel()
        if proc.stdout:
            proc.stdout.close()
    if too_much or timed_out.is_set():
        return None
    return data.decode("utf-8", "replace")


def _expires_at(record: dict) -> datetime:
    """expires_at from the record, or finished_at + retention for files saved before it existed."""
    if record.get("expires_at"):
        when = datetime.fromisoformat(record["expires_at"])
    else:
        when = datetime.fromisoformat(record["finished_at"]) + timedelta(days=config.RAW_RETENTION_DAYS)
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def save_raw(path: str | Path, tool: str, raw: Any) -> Path:
    """Lab only: save one run's raw output so it can be normalised again later.

    The file can hold sensitive output (working passwords, command output), so (SBD-44/45):
    - a new folder for it is created owner-only (0700);
    - the file is created owner-only (0600), never overwrites an existing file and never
      follows a symlink;
    - it records expires_at (finished_at + RAW_RETENTION_DAYS); after that load_raw refuses
      it and purge_raw deletes it.
    Example: save_raw("scans/nuclei-2026-11-28.json", "nuclei", raw)
    """
    path = Path(path)
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700, parents=True)
    body = getattr(raw, "output", None)
    if body is None:
        body = getattr(raw, "xml", b"")
    record = {
        "tool": tool,
        "command": list(raw.command),
        "targets": list(raw.targets),
        "started_at": raw.started_at.isoformat(),
        "finished_at": raw.finished_at.isoformat(),
        "expires_at": (raw.finished_at + timedelta(days=config.RAW_RETENTION_DAYS)).isoformat(),
        "stopped_reason": raw.stopped_reason,
        "output": body.decode("utf-8", "replace"),
    }
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    return path


def load_raw(path: str | Path, now: datetime | None = None) -> dict:
    """Read a file written by save_raw. Returns its dict with "output" as bytes.

    Refuses (ValueError): symlinks, files other users can read or write (run `chmod 600`),
    files that are not saved CybrX runs, and files past their retention date (SBD-45).
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        raise ValueError(f"{path}: cannot open ({e.strerror})") from None
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path}: not a regular file")
        if st.st_mode & 0o077:
            raise ValueError(f"{path}: readable by other users; run: chmod 600 {path}")
        try:
            record = json.load(fh)
        except ValueError:
            raise ValueError(f"{path}: not a saved CybrX run") from None
    if not isinstance(record, dict) or record.get("tool") not in ("nmap", "nuclei") \
            or not isinstance(record.get("output"), str) or not isinstance(record.get("finished_at"), str):
        raise ValueError(f"{path}: not a saved CybrX run")
    try:
        expires = _expires_at(record)
        datetime.fromisoformat(record["finished_at"])
    except (TypeError, ValueError):
        raise ValueError(f"{path}: invalid dates in saved run") from None
    if (now or utcnow()) > expires:
        raise ValueError(f"{path}: raw output expired on {expires.date()} (SBD-45); "
                         "delete it with: python -m cybrx.runners.common purge <folder>")
    if not isinstance(record.get("targets"), list):
        record["targets"] = []
    record["targets"] = [t for t in record["targets"] if isinstance(t, str)]
    record["output"] = record["output"].encode("utf-8")
    return record


def purge_raw(folder: str | Path, now: datetime | None = None) -> list[Path]:
    """Delete saved runs in folder whose retention date has passed (SBD-45). Returns what was deleted.

    Files that are not saved CybrX runs are left alone. Example: purge_raw("scans")
    """
    now = now or utcnow()
    deleted: list[Path] = []
    for path in sorted(Path(folder).glob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(record, dict) or record.get("tool") not in ("nmap", "nuclei"):
                continue
            if now > _expires_at(record):
                path.unlink()
                deleted.append(path)
        except (OSError, ValueError, TypeError, KeyError):
            continue
    return deleted


def main(argv: list[str] | None = None) -> int:
    """python -m cybrx.runners.common purge scans/   (delete expired raw output, SBD-45)"""
    import argparse

    ap = argparse.ArgumentParser(prog="python -m cybrx.runners.common")
    ap.add_argument("command", choices=["purge"])
    ap.add_argument("folder")
    args = ap.parse_args(argv)
    deleted = purge_raw(args.folder)
    for p in deleted:
        print(f"deleted {p}")
    print(f"{len(deleted)} expired raw file(s) deleted (retention {config.RAW_RETENTION_DAYS} days)")
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
