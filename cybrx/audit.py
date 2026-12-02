"""Append-only audit log (SECURITY.md SBD-50, SBD-51, SBD-52), task 1.7.

One JSON object per line, e.g.
    {"ts": "2026-12-01T19:05:00Z", "run_id": "…", "event": "scan_started", "tool": "nmap",
     "command": ["nmap", "-n", "-T3", …, "192.168.56.104"], "prev": "9f2c…"}

- SBD-50: every scan records who launched it (OS user) and who authorised it, the group, the targets,
  the exact command lines and the tool versions. The runners' own audit events (logger
  "cybrx.audit") are captured into this file by AuditHandler.
- SBD-51: the application only ever appends: there is no update or delete function. Each line
  carries "prev", the SHA-256 of the previous line, so an edited, removed or reordered line is
  detected by verify(). (A person with file access can still rewrite the whole chain; protecting
  against that needs off-host log shipping, Phase 2.)
- SBD-52: blocked targets are recorded ("target_blocked", with the reason).
- SBD-44: values are sanitized before they are written; no passwords or tokens.
- The file is owner-only (0600) in an owner-only folder; it is never opened through a symlink
  (same descriptor-relative folder walk as the report writer), and appends are locked so two
  runs cannot interleave and break the chain.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from cybrx.report import _trusted_dir
from cybrx.sanitize import clean, redact_text

GENESIS = "0" * 64
MAX_LINE_BYTES = 64 * 1024
_EVENT_CHARS = set("abcdefghijklmnopqrstuvwxyz_")
_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,39}")
# Fields that identify who did what to which group: never dropped or summarised (R1-04).
CORE_FIELDS = ("ts", "run_id", "event", "os_user", "authorised_by", "by", "customer", "group", "scan_id",
               "fingerprint", "status", "mode", "tool", "prev")


def _key(name: Any, index: int) -> str:
    """Audit field names are fixed identifiers. Anything else (e.g. "key=TOPSECRET") becomes "field_<n>"."""
    return name if isinstance(name, str) and _KEY_RE.fullmatch(name) else f"field_{index}"


def _summary(value: Any) -> dict:
    """A bounded stand-in for an oversized value: count, a few items and a hash of the whole (R1-04).

    Example: 200 long target strings -> {"summarised": true, "count": 200, "first": [...3], "sha256": "…"}.
    The hash lets the full list be matched later against the scan record without storing it here.
    """
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=True).encode()
    out: dict = {"summarised": True, "sha256": hashlib.sha256(encoded).hexdigest(), "bytes": len(encoded)}
    if isinstance(value, list):
        out["count"] = len(value)
        out["first"] = [v if not isinstance(v, str) else v[:200] for v in value[:3]]
    return out


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe(value: Any, depth: int = 0) -> Any:
    """Make a value safe to log: strings redacted and capped, containers bounded, other types dropped.

    Example: {"target": "x password=hunter2"} -> {"target": "x password=h*****"}.
    """
    if depth > 4:
        return "[nested too deep]"
    if value is None or isinstance(value, bool) or (isinstance(value, (int, float)) and not isinstance(value, bool)):
        return value
    if isinstance(value, str):
        return redact_text(value, 500)
    if isinstance(value, (list, tuple)):
        items = [_safe(v, depth + 1) for v in value]
        return items if len(items) <= 200 else _summary(items)   # long lists: summarised, never cut silently
    if isinstance(value, dict):
        if len(value) > 50:
            return _summary({_key(k, i): _safe(v, depth + 1) for i, (k, v) in enumerate(value.items())})
        return {_key(k, i): _safe(v, depth + 1) for i, (k, v) in enumerate(value.items())}
    return f"[{type(value).__name__}]"


def _line_hash(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


class AuditLog:
    """The audit log file. Example:

        log = AuditLog("scans/audit.log", run_id="3f1…")
        log.write("run_started", group="lab/metasploitable", targets=["192.168.56.104"])
    """

    def __init__(self, path: str | Path, run_id: str = "") -> None:
        self.path = Path(path)
        self.run_id = clean(run_id, 64)
        dir_fd = _trusted_dir(self.path)
        try:
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            try:
                self._fd = os.open(self.path.name, flags, 0o600, dir_fd=dir_fd)
            except OSError as exc:
                raise ValueError(f"{self.path}: cannot open the audit log ({exc.strerror})") from None
        finally:
            os.close(dir_fd)
        st = os.fstat(self._fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            os.close(self._fd)
            raise ValueError(f"{self.path}: audit log must be a regular file owned by you with mode 0600")

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __enter__(self) -> "AuditLog":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _last_hash(self) -> str:
        """Hash of the last line (read through a separate, non-following descriptor)."""
        size = os.fstat(self._fd).st_size
        if size == 0:
            return GENESIS
        read_fd = os.open(f"/proc/self/fd/{self._fd}", os.O_RDONLY) if Path("/proc/self/fd").exists() \
            else os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            start = max(0, size - MAX_LINE_BYTES - 1)
            os.lseek(read_fd, start, os.SEEK_SET)
            tail = os.read(read_fd, size - start)
        finally:
            os.close(read_fd)
        lines = tail.rstrip(b"\n").split(b"\n")
        return _line_hash(lines[-1]) if lines and lines[-1] else GENESIS

    def write(self, event: str, **fields: Any) -> dict:
        """Append one entry. event is a fixed identifier (letters and "_"), never user input."""
        if not event or not set(event) <= _EVENT_CHARS or len(event) > 40:
            raise ValueError("invalid audit event name")
        fcntl.flock(self._fd, fcntl.LOCK_EX)
        try:
            entry = {"ts": _utc(), "run_id": self.run_id, "event": event}
            for index, (key, value) in enumerate(fields.items()):
                name = _key(key, index)
                if name not in entry and name != "prev":
                    entry[name] = _safe(value)
            entry["prev"] = self._last_hash()
            line = json.dumps(entry, separators=(",", ":"), ensure_ascii=True).encode()
            # Too big: summarise the largest non-core fields one by one; core attribution always stays.
            while len(line) > MAX_LINE_BYTES:
                candidates = sorted((k for k in entry if k not in CORE_FIELDS and k != "summarised" and not
                                     (isinstance(entry[k], dict) and entry[k].get("summarised"))),
                                    key=lambda k: len(json.dumps(entry[k], ensure_ascii=True)), reverse=True)
                if not candidates:
                    raise ValueError("audit entry too large even after summarising")
                entry[candidates[0]] = _summary(entry[candidates[0]])
                entry["summarised"] = True
                line = json.dumps(entry, separators=(",", ":"), ensure_ascii=True).encode()
            os.write(self._fd, line + b"\n")
            os.fsync(self._fd)
            return entry
        finally:
            fcntl.flock(self._fd, fcntl.LOCK_UN)


class AuditHandler(logging.Handler):
    """Copies the runners' JSON audit events (logger "cybrx.audit") into an AuditLog.

    Example: nmap_runner logs {"event": "scan_started", "tool": "nmap", "command": [...]}; the
    handler appends it as event "scan_started" with the run_id of this CLI run.
    """

    def __init__(self, log: AuditLog) -> None:
        super().__init__(level=logging.INFO)
        self.log = log

    def emit(self, record: logging.LogRecord) -> None:
        try:
            data = json.loads(record.getMessage())
        except ValueError:
            data = {"event": "log", "message": record.getMessage()}
        if not isinstance(data, dict):
            data = {"event": "log", "message": str(data)}
        event = data.pop("event", "log")
        if not isinstance(event, str) or not event or not set(event) <= _EVENT_CHARS or len(event) > 40:
            event = "log"
        data.pop("prev", None)
        data.pop("ts", None)
        data.pop("run_id", None)
        self.log.write(event, **data)


def verify(path: str | Path) -> tuple[bool, int, int | None]:
    """Check the hash chain. Returns (ok, lines checked, first bad line number or None).

    Example: an untouched log -> (True, 42, None); line 7 edited -> (False, 8, 8) because line 8's
    "prev" no longer matches.
    """
    prev = GENESIS
    count = 0
    with open(path, "rb") as fh:
        for number, raw in enumerate(fh, 1):
            line = raw.rstrip(b"\n")
            count = number
            try:
                entry = json.loads(line)
            except ValueError:
                return False, number, number
            if not isinstance(entry, dict) or entry.get("prev") != prev:
                return False, number, number
            prev = _line_hash(line)
    return True, count, None


def blocked_events(decisions: Iterable[Any]) -> list[dict]:
    """Audit fields for blocked targets (SBD-52). Target text is redacted and capped."""
    return [{"target": redact_text(getattr(d, "target", ""), 200), "reason": redact_text(getattr(d, "reason", ""), 200)}
            for d in decisions]
