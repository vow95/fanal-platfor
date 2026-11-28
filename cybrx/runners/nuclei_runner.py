"""nuclei runner (SPEC.md task 1.3): run nuclei templates safely on in-scope targets.

Follows the runner rules in CONVENTIONS.md §3 (nmap_runner.py is the reference), plus
nuclei-specific safety:
- nuclei only gets guard-checked IPs (hostnames are replaced; URLs only with an IP host),
  written to a target file, never on the command line (SBD-01, SBD-03, SBD-12);
- redirects disabled (-dr), so a target cannot bounce a request to an out-of-scope host;
- no interactsh (-ni): nuclei sends nothing to outside callback servers (oast.pro etc.),
  so out-of-band templates are skipped;
- no update check during a scan (-duc); templates are updated separately (SBD-61);
- request/response pairs left out of the output (-or), so response bodies with secrets
  are not stored (SBD-44);
- dangerous template tags always excluded (dos, intrusive, fuzz, brute force) and a rate
  limit always on (SBD-14). Code, headless and file templates are never enabled;
- only official templates, chosen by severity or template ID: no template paths (SBD-61);
- every result is re-checked: one reporting a host nuclei was not given is dropped and logged.

Example:
    raw = run(lab_scope("Ahad"), ["192.168.56.104"])
    for f in parse(raw).findings:
        print(f.severity, f.template_id, f.matched_at)   # critical CVE-2011-2523 192.168.56.104:21
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

from cybrx import config
from cybrx.runners.common import log_refused, save_raw, select_addresses, supervise, utcnow
from cybrx.scope import Decision, Resolver, Scope, check_targets, default_resolver

logger = logging.getLogger("cybrx.nuclei")
audit = logging.getLogger("cybrx.audit")

SEVERITIES = ("critical", "high", "medium", "low", "info")
# Always excluded. Enabling any of these needs an engagement that explicitly allows it (SBD-14).
EXCLUDED_TAGS = ("dos", "intrusive", "fuzz", "fuzzing", "brute-force", "bruteforce")
_TEMPLATE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


@dataclass(frozen=True)
class NucleiOptions:
    """The only knobs a caller can turn. No free-form nuclei arguments or template paths.

    severities: which template severities to run. "info" is off by default (mostly
    technology detection: useful for inventory, noisy in a report).
    template_ids: run only these official templates, e.g. ("CVE-2011-2523",).
    """

    severities: tuple[str, ...] = ("critical", "high", "medium", "low")
    template_ids: tuple[str, ...] = ()
    rate_limit: int = 50              # requests per second (nuclei default is 150)
    concurrency: int = 10
    timeout_seconds: int = 10
    max_runtime_seconds: int = config.NUCLEI_MAX_RUNTIME_SECONDS
    max_output_bytes: int = config.NUCLEI_MAX_OUTPUT_BYTES

    def __post_init__(self) -> None:
        object.__setattr__(self, "severities", tuple(self.severities))
        object.__setattr__(self, "template_ids", tuple(self.template_ids))
        if not self.severities or any(s not in SEVERITIES for s in self.severities):
            raise ValueError(f"severities must be from {SEVERITIES}")
        for tid in self.template_ids:
            if not _TEMPLATE_ID_RE.match(tid):
                raise ValueError(f"invalid template id {tid!r}")
        if len(self.template_ids) > 500:
            raise ValueError("too many template ids")
        if not 1 <= self.rate_limit <= 150:
            raise ValueError("rate_limit must be 1-150")
        if not 1 <= self.concurrency <= 25:
            raise ValueError("concurrency must be 1-25")
        if not 1 <= self.timeout_seconds <= 30:
            raise ValueError("timeout_seconds must be 1-30")
        if self.max_runtime_seconds <= 0 or self.max_output_bytes <= 0:
            raise ValueError("limits must be positive")


@dataclass(frozen=True)
class RawResult:
    """What one nuclei launch produced, before parsing. stopped_reason as in nmap_runner."""

    command: tuple[str, ...]
    targets: tuple[str, ...]
    blocked: tuple[Decision, ...]
    output: bytes
    stderr: str
    returncode: int | None
    started_at: datetime
    finished_at: datetime
    stopped_reason: str | None

    @property
    def partial(self) -> bool:
        return self.stopped_reason not in (None, "no_targets")


@dataclass(frozen=True)
class NucleiResult:
    """One nuclei match, as nuclei reported it (normalising to a Finding is task 1.4)."""

    template_id: str
    name: str
    severity: str
    type: str
    host: str              # the IP nuclei matched on
    port: int | None
    matched_at: str        # e.g. "192.168.56.104:21" or "http://192.168.56.104/phpinfo.php"
    cve: tuple[str, ...]
    cwe: tuple[str, ...]
    cvss_score: float | None
    cvss_metrics: str | None
    description: str
    remediation: str
    references: tuple[str, ...]
    tags: tuple[str, ...]
    extracted_results: tuple[str, ...]
    matcher_name: str | None
    timestamp: str | None
    meta: tuple[tuple[str, str], ...] = ()   # template variables nuclei reports, e.g. (("username", "msfadmin"), ...)


@dataclass(frozen=True)
class NucleiRun:
    results: tuple[NucleiResult, ...]
    truncated: bool          # last line cut off (nuclei was stopped mid-write)
    invalid_lines: int       # lines that were not valid nuclei JSON
    out_of_scope: int        # results dropped because their host was not a scanned target


def nuclei_targets(allowed: Iterable[Decision]) -> tuple[list[str], list[Decision]]:
    """Inputs nuclei may get: guard-checked IPs/CIDRs, and URLs whose host is an IP.

    Example: "http://192.168.56.103:3000" -> kept; "https://shop.example.com" -> refused
    until DNS pinning exists (Phase 4, ADR-002).
    """
    return select_addresses(allowed, accept_urls=True)


def build_command(targets_file: Path, options: NucleiOptions, output_path: Path) -> list[str]:
    """Build the nuclei command as a list (never a shell string). Targets come from a file."""
    cmd = [
        config.NUCLEI_BINARY,
        "-l", str(targets_file),
        "-j", "-o", str(output_path),
        "-silent", "-nc",
        "-duc",                    # no update check during a scan
        "-ni",                     # no interactsh / outside callback servers
        "-dr",                     # no redirects
        "-or",                     # no request/response pairs in output
        "-rl", str(options.rate_limit),
        "-c", str(options.concurrency),
        "-timeout", str(options.timeout_seconds),
        "-retries", "1",
        "-etags", ",".join(EXCLUDED_TAGS),
        "-s", ",".join(options.severities),
    ]
    if options.template_ids:
        cmd += ["-id", ",".join(options.template_ids)]
    return cmd


def run(
    scope: Scope,
    targets: Iterable[str],
    options: NucleiOptions | None = None,
    *,
    resolver: Resolver = default_resolver,
    clock: Callable[[], datetime] = utcnow,
    sleep: Callable[[float], None] = time.sleep,
    popen: Callable[..., Any] = subprocess.Popen,
    poll_seconds: float = 1.0,
) -> RawResult:
    """Scope-check the targets, run nuclei on the allowed ones, and return the raw output."""
    options = options or NucleiOptions()
    started = clock()
    allowed, blocked = check_targets(scope, list(targets), now=started, resolver=resolver)
    inputs, refused = nuclei_targets(allowed)
    log_refused(refused)
    blocked_all = tuple(blocked + refused)

    if not inputs:
        return RawResult((), (), blocked_all, b"", "", None, started, clock(), "no_targets")

    if popen is subprocess.Popen and shutil.which(config.NUCLEI_BINARY) is None:
        raise FileNotFoundError(f"{config.NUCLEI_BINARY!r} not found: install nuclei (task 0.4)")

    workdir = Path(tempfile.mkdtemp(prefix="cybrx-nuclei-"))  # private (0700) temp directory
    try:
        targets_file, output_path = workdir / "targets.txt", workdir / "out.jsonl"
        targets_file.write_text("\n".join(inputs) + "\n")
        cmd = build_command(targets_file, options, output_path)
        audit.info(json.dumps({
            "event": "scan_started", "tool": "nuclei", "command": cmd, "targets": inputs,
            "authorised_by": scope.authorised_by, "started_at": started.isoformat(),
        }))
        result = supervise(cmd, output_path=output_path, stderr_path=workdir / "stderr.txt",
                           scope=scope, started=started,
                           max_runtime_seconds=options.max_runtime_seconds,
                           max_output_bytes=options.max_output_bytes,
                           clock=clock, sleep=sleep, popen=popen, poll_seconds=poll_seconds)
        finished = clock()
        audit.info(json.dumps({
            "event": "scan_finished", "tool": "nuclei", "returncode": result.returncode,
            "stopped_reason": result.stopped_reason, "finished_at": finished.isoformat(),
        }))
        return RawResult(tuple(cmd), tuple(inputs), blocked_all, result.output, result.stderr,
                         result.returncode, started, finished, result.stopped_reason)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _scanned_networks(targets: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for t in targets:
        host = urlsplit(t).hostname if "://" in t else t
        nets.append(ipaddress.ip_network(host or "", strict=False))
    return nets


def _result_host(item: dict) -> str | None:
    """The IP a result is about: nuclei's "ip" field, else the host part of "host"/"matched-at"."""
    for key in ("ip", "host", "matched-at"):
        value = item.get(key)
        if not isinstance(value, str) or not value:
            continue
        host = urlsplit(value).hostname if "://" in value else value.rsplit(":", 1)[0] if value.count(":") == 1 else value
        if host:
            return host.strip("[]")
    return None


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(v.strip() for v in value.split(",") if v.strip())
    return tuple(str(v) for v in value)


def _port(item: dict) -> int | None:
    """The port the match happened on.

    An explicit port in "matched-at" wins: nuclei's own "port" field can hold the target's
    default port instead (real example: Ghostcat matched at 192.168.56.104:8009, "port": "80").
    """
    matched = item.get("matched-at") or ""
    try:
        if "://" in matched:
            if urlsplit(matched).port:
                return urlsplit(matched).port
        elif matched.count(":") == 1:
            return int(matched.rsplit(":", 1)[1])
    except ValueError:
        pass
    port = item.get("port")
    if port not in (None, ""):
        try:
            return int(port)
        except (TypeError, ValueError):
            pass
    for value in (matched, item.get("host") or ""):
        if "://" in value:
            try:
                parts = urlsplit(value)
                return parts.port or {"http": 80, "https": 443}.get(parts.scheme)
            except ValueError:
                pass
    return None


def parse(raw: RawResult | bytes, scanned: Iterable[str] | None = None) -> NucleiRun:
    """Parse nuclei JSONL. Drops results about hosts that were not scanned targets.

    scanned: the inputs nuclei was given (taken from raw.targets when raw is a RawResult).
    """
    data = raw.output if isinstance(raw, RawResult) else raw
    targets = raw.targets if isinstance(raw, RawResult) else tuple(scanned or ())
    networks = _scanned_networks(targets)
    lines = data.split(b"\n")
    truncated = bool(lines) and lines[-1].strip() != b""   # nuclei ends every result with \n
    results: list[NucleiResult] = []
    invalid = out_of_scope = 0
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        if truncated and i == len(lines) - 1:
            break
        try:
            item = json.loads(line)
            if not isinstance(item, dict) or "template-id" not in item:
                raise ValueError("not a nuclei result")
        except ValueError:
            invalid += 1
            continue
        host = _result_host(item)
        try:
            ip = ipaddress.ip_address(host or "")
            in_scope = any(ip.version == n.version and ip in n for n in networks)
        except ValueError:
            in_scope = False
        if not in_scope:
            out_of_scope += 1
            logger.warning(json.dumps({"event": "out_of_scope_result", "template": item.get("template-id"),
                                       "host": str(host)[:200]}))
            continue
        info = item.get("info") or {}
        cls = info.get("classification") or {}
        score = cls.get("cvss-score")
        results.append(NucleiResult(
            template_id=str(item["template-id"]),
            name=str(info.get("name", "")),
            severity=str(info.get("severity", "unknown")).lower(),
            type=str(item.get("type", "")),
            host=str(ip),
            port=_port(item),
            matched_at=str(item.get("matched-at", "")),
            cve=tuple(c.upper() for c in _as_tuple(cls.get("cve-id"))),
            cwe=tuple(c.upper() for c in _as_tuple(cls.get("cwe-id"))),
            cvss_score=float(score) if isinstance(score, (int, float)) else None,
            cvss_metrics=cls.get("cvss-metrics"),
            description=str(info.get("description", "")).strip(),
            remediation=str(info.get("remediation", "")).strip(),
            references=_as_tuple(info.get("reference")),
            tags=_as_tuple(info.get("tags")),
            extracted_results=_as_tuple(item.get("extracted-results")),
            matcher_name=item.get("matcher-name"),
            meta=_meta(item),
            timestamp=item.get("timestamp"),
        ))
    return NucleiRun(tuple(results), truncated, invalid, out_of_scope)


def _meta(item: dict) -> tuple[tuple[str, str], ...]:
    """Key/value details nuclei attaches to a match (e.g. the login a credential check used).

    Raw values are kept here; the normalizer masks secrets before anything is stored or shown.
    """
    pairs: list[tuple[str, str]] = []
    for key in ("meta", "metadata"):
        value = item.get(key)
        if isinstance(value, dict):
            pairs.extend((str(k), str(v)) for k, v in value.items() if isinstance(v, (str, int, float)))
    for key in ("username", "user", "password", "pass"):
        if isinstance(item.get(key), (str, int)):
            pairs.append((key, str(item[key])))
    return tuple(pairs[:20])


_SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def main(argv: list[str] | None = None) -> int:
    """Lab CLI: python -m cybrx.runners.nuclei_runner --by "Ahad" 192.168.56.104"""
    ap = argparse.ArgumentParser(prog="python -m cybrx.runners.nuclei_runner",
                                 description="Run nuclei on lab targets through the scope guard.")
    ap.add_argument("targets", nargs="+", help="IPs, CIDRs, hostnames, or URLs with an IP host")
    ap.add_argument("--by", required=True, help="who authorised this lab scan (SBD-05)")
    ap.add_argument("--severity", default="critical,high,medium,low",
                    help="comma-separated, from: " + ",".join(SEVERITIES))
    ap.add_argument("--ids", help="only these official template IDs, e.g. CVE-2011-2523")
    ap.add_argument("--save-raw", metavar="PATH",
                    help="lab only: also save the raw output (owner-only file) for the normalizer")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s", stream=sys.stderr)
    from cybrx.lab import lab_scope

    options = NucleiOptions(severities=tuple(s.strip() for s in args.severity.split(",") if s.strip()),
                            template_ids=tuple(i.strip() for i in (args.ids or "").split(",") if i.strip()))
    raw = run(lab_scope(args.by), args.targets, options)
    for d in raw.blocked:
        print(f"BLOCKED  {d.target}: {d.reason}", file=sys.stderr)
    if args.save_raw and raw.stopped_reason != "no_targets":
        print(f"Raw output saved to {save_raw(args.save_raw, "nuclei", raw)}", file=sys.stderr)
    if raw.stopped_reason == "no_targets":
        print("Nothing in scope to scan.", file=sys.stderr)
        return 2
    result = parse(raw)
    for f in sorted(result.results, key=lambda r: (_SEVERITY_ORDER.get(r.severity, 9), r.matched_at)):
        cve = f" [{', '.join(f.cve)}]" if f.cve else ""
        print(f"{f.severity.upper():<9} {f.template_id:<32} {f.matched_at}  {f.name}{cve}")
    print(f"\n{len(result.results)} finding(s) on {len(raw.targets)} target(s)")
    if result.out_of_scope:
        print(f"WARNING: {result.out_of_scope} result(s) about non-target hosts were dropped", file=sys.stderr)
    if raw.stopped_reason:
        print(f"WARNING: nuclei was stopped ({raw.stopped_reason}); results may be incomplete", file=sys.stderr)
        return 1
    if raw.returncode not in (0, None):
        print(f"WARNING: nuclei exited with code {raw.returncode}: {raw.stderr[:500]}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
