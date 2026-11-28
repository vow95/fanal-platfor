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
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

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
    for d in refused:
        logger.warning(json.dumps({"event": "target_refused", "target": d.target, "reason": d.reason}))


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
    output = b""
    if output_path.exists():
        with open(output_path, "rb") as fh:
            output = fh.read(max_output_bytes)
    stderr = stderr_path.read_bytes()[:10_000].decode("utf-8", "replace") if stderr_path.exists() else ""
    return Supervised(proc.returncode, reason, output, stderr)


def save_raw(path: str | Path, tool: str, raw: Any) -> Path:
    """Lab only: save one run's raw output so it can be normalised again later.

    The file can hold sensitive output (working passwords, command output), so it is
    created readable by the owner only (0600) and never overwrites an existing file.
    Example: save_raw("scans/nuclei-2026-11-28.json", "nuclei", raw)
    """
    import os

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = getattr(raw, "output", None)
    if body is None:
        body = getattr(raw, "xml", b"")
    record = {
        "tool": tool,
        "command": list(raw.command),
        "targets": list(raw.targets),
        "started_at": raw.started_at.isoformat(),
        "finished_at": raw.finished_at.isoformat(),
        "stopped_reason": raw.stopped_reason,
        "output": body.decode("utf-8", "replace"),
    }
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    return path


def load_raw(path: str | Path) -> dict:
    """Read a file written by save_raw. Returns its dict with "output" as bytes."""
    record = json.loads(Path(path).read_text(encoding="utf-8"))
    if record.get("tool") not in ("nmap", "nuclei"):
        raise ValueError(f"{path}: not a saved CybrX run")
    record["output"] = record["output"].encode("utf-8")
    return record
