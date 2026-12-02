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
import math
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
from cybrx.sanitize import redact_text, sanitize_url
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
    invalid_lines: int       # lines that were not valid nuclei JSON / had invalid fields
    out_of_scope: int        # results dropped because their host was not a scanned target
    inconsistent: int = 0    # results dropped because ip / host / matched-at disagree


def nuclei_targets(allowed: Iterable[Decision]) -> tuple[list[str], list[Decision]]:
    """Inputs nuclei may get: guard-checked IPs/CIDRs, and URLs whose host is an IP.

    Example: "http://192.168.56.103:3000" -> kept; "https://shop.example.com" -> refused
    until DNS pinning exists (Phase 4, ADR-002).
    """
    return select_addresses(allowed, accept_urls=True)


_VERSION_RE = re.compile(r"v?[0-9][0-9A-Za-z.+-]{0,29}")


def tool_versions(run: Callable[..., Any] = subprocess.run) -> dict[str, str | None]:
    """Installed nuclei engine and templates versions, e.g. {"nuclei": "3.11.1", "nuclei_templates": "10.5.3"};
    None where unknown (never guessed). Runs `nuclei -version -duc` (no update check)."""
    found: dict[str, str | None] = {"nuclei": None, "nuclei_templates": None}
    try:
        out = run([config.NUCLEI_BINARY, "-version", "-duc"], capture_output=True, text=True, timeout=15, check=False)
        text = f"{out.stdout or ''}\n{out.stderr or ''}"
    except (OSError, subprocess.SubprocessError):
        return found
    for key, pattern in (("nuclei", r"Nuclei Engine Version:\s*(\S+)"),
                         ("nuclei_templates", r"Nuclei Templates Version:\s*(\S+)")):
        m = re.search(pattern, text)
        found[key] = m.group(1).lstrip("v") if m and _VERSION_RE.fullmatch(m.group(1)) else None
    return found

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


# Upper bounds on scanner-controlled values kept from one result (the normalizer caps further).
MAX_FIELD_CHARS = 4000
MAX_LIST_ITEMS = 50


def _scanned_networks(targets: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for t in targets:
        try:
            host = urlsplit(t).hostname if "://" in t else t
            nets.append(ipaddress.ip_network(host or "", strict=False))
        except (TypeError, ValueError):
            logger.warning(json.dumps({"event": "unparsable_scanned_target"}))
    return nets


def _text(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """A scanner value as text: strings and numbers only (not bool/dict/list), capped."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    return str(value)[:limit]


def _obj(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def valid_port(value: Any) -> int | None:
    """1-65535 as int, from an int or a string of digits; anything else -> None.

    Examples: 21 -> 21; "8009" -> 8009; 0, 99999, "21a", True -> None.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        value = value.strip()
        if not value.isdigit():
            return None
    if not isinstance(value, (int, str)):
        return None
    port = int(value)
    return port if 1 <= port <= 65535 else None


def _split_host_port(value: str) -> tuple[str, str | None]:
    """ "10.0.0.1:21" -> ("10.0.0.1", "21"); "[fe80::1]:21" -> ("fe80::1", "21"); "10.0.0.1" -> (.., None)."""
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        return host, rest[1:] if rest.startswith(":") else None
    if value.count(":") == 1:
        host, port = value.split(":", 1)
        return host, port
    return value, None


def _destination(value: str) -> tuple[str, int | None, int | None]:
    """(host, explicit port, scheme default port) of a URL or host[:port].

    Examples: "https://10.0.0.1/a" -> ("10.0.0.1", None, 443); "10.0.0.1:21" -> ("10.0.0.1", 21, None).
    Raises ValueError for an unparsable value or an explicit port outside 1-65535.
    """
    if "://" in value:
        parts = urlsplit(value)
        port_text = parts.netloc.rpartition("@")[2]
        _, explicit = _split_host_port(port_text)
        port = None
        if explicit not in (None, ""):
            port = valid_port(explicit)
            if port is None:
                raise ValueError("invalid port")
        return parts.hostname or "", port, {"http": 80, "https": 443}.get(parts.scheme.lower())
    host, explicit = _split_host_port(value.strip().split("/", 1)[0])
    if explicit is None:
        return host, None, None
    port = valid_port(explicit)
    if port is None:
        raise ValueError("invalid port")
    return host, port, None


def _port(item: dict) -> int | None:
    """The port the match happened on, from the most reliable source first:

    1. an explicit port in "matched-at" ("192.168.56.104:8009", "http://h:8080/x");
    2. the URL scheme of "matched-at" ("https://h/x" -> 443, "http://h/x" -> 80);
    3. nuclei's own "port" field (it can hold the target's default port instead: real example,
       Ghostcat matched at 192.168.56.104:8009 with "port": "80", so it only comes third);
    4. an explicit port or scheme in "host".
    Raises ValueError when "matched-at" holds an invalid port (e.g. :99999).
    """
    matched = _text(item.get("matched-at"))
    if matched:
        _, explicit, default = _destination(matched)
        if explicit or default:
            return explicit or default
    port = valid_port(item.get("port")) if item.get("port") not in (None, "") else None
    if port:
        return port
    host = _text(item.get("host"))
    if host:
        try:
            _, explicit, default = _destination(host)
            return explicit or default
        except ValueError:
            return None
    return None


class _Inconsistent(ValueError):
    """The result's ip / host / matched-at do not name one IP address."""


def _result_host(item: dict) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """The one IP a result is about. "ip", "host" and "matched-at" must all agree.

    Example: ip 192.168.56.104 with matched-at http://192.168.56.105/x -> _Inconsistent
    (the match must not be attributed to .104). A hostname in any field cannot be checked
    against the scope (only IPs are scanned, ADR-002) -> _Inconsistent.
    """
    found: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for key in ("ip", "host", "matched-at"):
        value = _text(item.get(key))
        if not value:
            continue
        host, _, _ = _destination(value)
        try:
            found.add(ipaddress.ip_address(host.strip("[]")))
        except ValueError:
            raise _Inconsistent(f"{key} is not an IP address") from None
    if not found:
        raise ValueError("no host")
    if len(found) > 1:
        raise _Inconsistent("ip/host/matched-at name different hosts")
    return found.pop()


def _as_tuple(value: Any, limit: int = 500) -> tuple[str, ...]:
    """A list (or comma-separated string) of short strings; other types and items are dropped."""
    if isinstance(value, str):
        items = value.split(",")
    elif isinstance(value, (list, tuple)):
        items = [v for v in value if isinstance(v, (str, int, float)) and not isinstance(v, bool)]
    else:
        return ()
    out = tuple(str(v).strip()[:limit] for v in items if str(v).strip())
    return out[:MAX_LIST_ITEMS]


def valid_cvss(value: Any) -> float | None:
    """A CVSS base score 0.0-10.0, else None. Examples: 9.8 -> 9.8; "7.5" -> 7.5; NaN, 11, -1, True -> None."""
    if isinstance(value, bool):
        return None
    try:
        score = float(value) if isinstance(value, (int, float, str)) else None
    except ValueError:
        return None
    if score is None or not math.isfinite(score) or not 0.0 <= score <= 10.0:
        return None
    return score


def _to_result(item: dict, networks: list) -> NucleiResult:
    """One validated NucleiResult, or ValueError / _Inconsistent / _OutOfScope."""
    template_id = item.get("template-id")
    if not isinstance(template_id, str) or not _TEMPLATE_ID_RE.match(template_id):
        raise ValueError("bad template-id")
    ip = _result_host(item)
    if not any(ip.version == n.version and ip in n for n in networks):
        raise _OutOfScope(str(ip))
    info = _obj(item.get("info"))
    cls = _obj(info.get("classification"))
    return NucleiResult(
        template_id=template_id,
        name=_text(info.get("name"), 500),
        severity=_text(info.get("severity"), 20).strip().lower() or "unknown",
        type=_text(item.get("type"), 30).strip().lower(),
        host=str(ip),
        port=_port(item),
        matched_at=_text(item.get("matched-at"), 2000),
        cve=tuple(c.upper() for c in _as_tuple(cls.get("cve-id"), 30)),
        cwe=tuple(c.upper() for c in _as_tuple(cls.get("cwe-id"), 30)),
        cvss_score=valid_cvss(cls.get("cvss-score")),
        cvss_metrics=_text(cls.get("cvss-metrics"), 200) or None,
        description=_text(info.get("description")).strip(),
        remediation=_text(info.get("remediation")).strip(),
        references=_as_tuple(info.get("reference"), 2000),
        tags=_as_tuple(info.get("tags"), 64),
        extracted_results=_as_tuple(item.get("extracted-results"), 2000),
        matcher_name=_text(item.get("matcher-name"), 200) or None,
        meta=_meta(item),
        timestamp=_text(item.get("timestamp"), 64) or None,
    )


class _OutOfScope(ValueError):
    """The result is about a host nuclei was not given."""


def parse(raw: RawResult | bytes, scanned: Iterable[str] | None = None) -> NucleiRun:
    """Parse nuclei JSONL. One bad record never stops the batch; it is counted and skipped.

    - invalid_lines: not JSON, not a nuclei result, or fields of the wrong type/range;
    - out_of_scope: the result's host was not a scanned target (dropped and logged);
    - inconsistent: ip / host / matched-at disagree, so the match cannot be attributed safely.
    scanned: the inputs nuclei was given (taken from raw.targets when raw is a RawResult).
    """
    data = raw.output if isinstance(raw, RawResult) else raw
    targets = raw.targets if isinstance(raw, RawResult) else tuple(scanned or ())
    networks = _scanned_networks(targets)
    lines = data.split(b"\n")
    truncated = bool(lines) and lines[-1].strip() != b""   # nuclei ends every result with \n
    results: list[NucleiResult] = []
    invalid = out_of_scope = inconsistent = 0
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        if truncated and i == len(lines) - 1:
            break
        try:
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError("not a nuclei result")
            results.append(_to_result(item, networks))
        except _OutOfScope as e:
            out_of_scope += 1
            logger.warning(json.dumps({"event": "out_of_scope_result", "host": str(e)[:64]}))
        except _Inconsistent as e:
            inconsistent += 1
            logger.warning(json.dumps({"event": "inconsistent_result", "reason": str(e)[:100]}))
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError):
            invalid += 1
    return NucleiRun(tuple(results), truncated, invalid, out_of_scope, inconsistent)


def _meta(item: dict) -> tuple[tuple[str, str], ...]:
    """Key/value details nuclei attaches to a match (e.g. the login a credential check used).

    Raw values are kept here (bounded); the normalizer masks or withholds them before anything
    is stored or shown.
    """
    pairs: list[tuple[str, str]] = []
    for key in ("meta", "metadata"):
        value = item.get(key)
        if isinstance(value, dict):
            pairs.extend((str(k)[:64], _text(v, 1000)) for k, v in value.items()
                         if isinstance(v, (str, int, float)) and not isinstance(v, bool))
    for key in ("username", "user", "password", "pass"):
        if isinstance(item.get(key), (str, int)) and not isinstance(item.get(key), bool):
            pairs.append((key, _text(item[key], 1000)))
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
        cve = f" [{', '.join(redact_text(c, 30) for c in f.cve)}]" if f.cve else ""
        print(f"{redact_text(f.severity, 10).upper():<9} {f.template_id:<32} {sanitize_url(f.matched_at)}  "
              f"{redact_text(f.name, 200)}{cve}")
    print(f"\n{len(result.results)} finding(s) on {len(raw.targets)} target(s)")
    if result.out_of_scope:
        print(f"WARNING: {result.out_of_scope} result(s) about non-target hosts were dropped", file=sys.stderr)
    if result.inconsistent or result.invalid_lines:
        print(f"WARNING: {result.inconsistent} inconsistent and {result.invalid_lines} invalid result(s) "
              "were dropped", file=sys.stderr)
    if raw.stopped_reason:
        print(f"WARNING: nuclei was stopped ({raw.stopped_reason}); results may be incomplete", file=sys.stderr)
        return 1
    if raw.returncode not in (0, None):
        print(f"WARNING: nuclei exited with code {raw.returncode}: {redact_text(raw.stderr, 500)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
