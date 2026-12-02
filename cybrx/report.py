"""HTML vulnerability report in two layouts (task 1.6, SPEC.md §7, D-13).

- Layout "host": every scanned host, then every finding on it, in risk order. Hosts with no
  reportable findings are listed and labelled as such.
  Example: 192.168.56.104 -> FND-001 VSFTPD backdoor (High risk), FND-002 ...
- Layout "vuln": each vulnerability (tool + check) once; expand it to see every affected
  host/port. Details that differ between hosts (CVEs, description, fix, references) are shown
  under each host; details identical everywhere are shown once.
  Example: "SSH Weak Algorithms Supported" -> 10.0.0.5:22, 10.0.0.9:22.
Both layouts show the same findings with the same IDs (FND-001 ...), numbered in risk order
(risk, then severity, then host and port: CONVENTIONS.md §6).

Structure (SPEC.md §7): executive summary -> findings -> appendix (scope, scan configuration,
tool versions, scans, glossary).

Two modes:
- "draft" (default, internal): always marked INTERNAL DRAFT; may contain unvalidated
  High/Critical findings (SPEC.md §6) and re-redacted records, both counted in the banner.
- "customer": always complete (every open, verified and accepted-risk finding; no status filter).
  Refused (ReportRefused) while any High/Critical finding is not in status "verified" (SPEC §6;
  needs_validation alone is not trusted, accepted-risk is not a verification), or while any finding,
  asset, scan record, metadata value or label fails the report's checks. Nothing is written when refused.

Security:
- Report boundary (SBD-44): every Finding, Asset, scan record and metadata value is checked again
  with the normalizer's own sanitizer (cybrx/sanitize.py, same "m*****" password format) before it
  is rendered; secrets that slipped into the database are redacted (draft) or block the report
  (customer). Text is length-capped.
- Every value is HTML-escaped. One self-contained file: no scripts, no external fonts, images or
  styles, and a Content-Security-Policy plus no-referrer policy that forbid loading anything.
- Links only for valid http/https URLs without credentials, secret query values or control
  characters, max 500 characters, with rel="noopener noreferrer". Anything else is plain text.
- Files are written atomically (temporary file + rename) in an owner-only directory that is
  not a symlink and not writable by others; an existing file is replaced, never truncated in
  place, so hard links and symlinks cannot redirect the write. Mode 0600.
- Serving reports to customers (HTTP security headers, signed expiring links, SBD-43) belongs to
  the portal (Phase 3); see docs/reviews/1.6-review-response.md.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import stat
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit

from cybrx import config, risk
from cybrx import normalize as nz
from cybrx.normalize import Asset, Evidence, Finding, ServiceInfo
from cybrx.runners.nuclei_runner import _TEMPLATE_ID_RE
from cybrx.sanitize import clean, is_secret_key, redact_text, sanitize_url

LAYOUTS = ("host", "vuln")
MODES = ("draft", "customer")
REPORTED_STATUSES = ("open", "verified", "accepted-risk")
ALL_STATUSES = REPORTED_STATUSES + ("fixed", "false-positive")
KNOWN_TOOLS = ("nmap", "nuclei")            # scanners CybrX runs today (SPEC §4, Phase 1)
TRANSPORTS = ("tcp", "udp", "sctp", "ip")
_RISK_ORDER = ("critical", "high", "medium", "low")
_SEVERITY_ORDER = nz.SEVERITY_ORDER
_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
_NOT_RECORDED = "Not recorded (supplied by task 1.7)"
MAX_LINK_CHARS = 500
_BIG = 1_000_000            # "no cap" when checking whether redaction changes a value
_TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")

_GLOSSARY = (
    ("Severity", "How serious the weakness is technically (from CVSS or the scanning tool)."),
    ("Risk", "What the weakness means for you: likelihood × business impact (risk matrix). "
             "Example: a High-severity flaw on an unimportant test server can be Medium risk."),
    ("Needs validation", "A High or Critical result that has not yet been re-checked by a person. "
                         "It may be a false positive."),
    ("Proof", "One observation that shows the finding, e.g. a default login that worked. Passwords are "
              "shown only as their first character followed by *****."),
    ("CVE", "Common Vulnerabilities and Exposures: the public ID of a known vulnerability."),
)


class ReportRefused(ValueError):
    """A customer report cannot be produced. `problems` names the findings and fields, never values."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("customer report refused: " + "; ".join(problems[:20])
                         + (f"; … {len(problems) - 20} more" if len(problems) > 20 else ""))
        self.problems = problems


def e(value: object) -> str:
    """HTML-escape anything: e('<b>') -> '&lt;b&gt;'."""
    return escape("" if value is None else str(value), quote=True)


# --- Report boundary (SBD-44) -----------------------------------------------------------------------------

def _check(text: object, fn, problems: list[str], where: str) -> str:
    """Run a sanitizer; record `where` (never the value) if it changed anything.

    The normalizer's own length cap ends a text with "…"; that marker is set aside so a
    correctly capped value is not reported as changed.
    """
    if not isinstance(text, str):
        problems.append(where)                       # wrong type: dropped, never str()-converted
        return ""
    core = text[:-1] if text.endswith("…") else text
    out = fn(core)
    if out != core:
        problems.append(where)
    return out + ("…" if core != text and out == core else "")


def _tool(value: object, problems: list[str], where: str) -> str:
    """Only known scanner names pass (allow-list); anything else is "unknown" and a problem.

    Example: "nuclei" -> "nuclei"; "key=TOPSECRET" -> "unknown".
    """
    if isinstance(value, str) and value in KNOWN_TOOLS:
        return value
    problems.append(where)
    return "unknown"


def _cap(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "…"


_LEVELS = ("low", "medium", "high")


def _ip_text(value: Any) -> str | None:
    """An IP address given as TEXT, normalised; anything else -> None.

    ipaddress.ip_address() also accepts ints, bools and packed bytes (1234 -> "0.0.4.210", True -> "0.0.0.1"),
    so the type is checked first. Examples: "192.168.56.104" -> same; "fe80::1" -> same; 1234, True, b"..." -> None.
    """
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _seq(value: Any, limit: int, problems: list[str], where: str) -> list:
    """A tuple/list of at most `limit` items. None or any other type -> [] and a problem."""
    if not isinstance(value, (tuple, list)):
        problems.append(where)
        return []
    if len(value) > limit:
        problems.append(f"{where} count")
        return list(value[:limit])
    return list(value)


def parse_utc(value: Any) -> datetime | None:
    """A real UTC time in the documented form "YYYY-MM-DDTHH:MM:SSZ", else None.

    Examples: "2028-02-29T12:00:00Z" -> datetime; "2026-02-29T12:00:00Z" (not a leap year),
    "2026-99-99T99:99:99Z", "2026-11-29 12:00:00", 1234 -> None.
    """
    if not isinstance(value, str) or not _TIME_RE.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _time(value: Any, problems: list[str], where: str) -> str:
    if parse_utc(value) is not None:
        return value
    problems.append(where)
    return "unknown time"


def _safe_finding(f: Finding) -> tuple[Finding, list[str]]:
    """The finding re-checked field by field, plus the names of fields that failed (never values).

    - text: the normalizer's own sanitizer ("password=TOPSECRET" -> "password=T*****", problem "evidence");
    - enums, ports, CVSS, CVEs, times, tool names, protocol: strict allow-lists / formats;
    - collections (cve, evidence, references): must be tuples/lists of the right members, bounded;
    - risk_rating must equal risk.risk_rating(likelihood, business_impact) (CONVENTIONS §6);
    - a verified or false-positive finding must not still say needs_validation (SPEC §6).
    A failed field is replaced by a safe value (draft) — the caller refuses a customer report.
    """
    p: list[str] = []
    one = lambda t: redact_text(t, _BIG)                                      # noqa: E731
    multi = lambda t: redact_text(t, _BIG, multiline=True)                    # noqa: E731
    url = lambda t: sanitize_url(t, _BIG)                                     # noqa: E731
    asset = _ip_text(f.asset)
    if asset is None:
        asset, _ = "[invalid asset]", p.append("asset")
    rule_id = f.rule_id if isinstance(f.rule_id, str) and _TEMPLATE_ID_RE.match(f.rule_id) else None
    if rule_id is None:
        rule_id, _ = "invalid-rule-id", p.append("rule_id")
    severity = f.severity if f.severity in _SEVERITY_ORDER else None
    if severity is None:
        severity, _ = "high", p.append("severity")             # fail safe: unknown is treated as High
    category = f.category if f.category in nz.CATEGORIES else None
    if category is None:
        category, _ = "other", p.append("category")
    if f.status not in ALL_STATUSES:
        p.append("status")
    likelihood = f.likelihood if f.likelihood in _LEVELS else None
    impact = f.business_impact if f.business_impact in _LEVELS else None
    if likelihood is None:
        p.append("likelihood")
    if impact is None:
        p.append("business_impact")
    if likelihood and impact:
        risk_rating = risk.risk_rating(likelihood, impact)
        if f.risk_rating != risk_rating:
            p.append("risk_rating")                            # stored value disagrees with the matrix
    else:
        risk_rating = f.risk_rating if f.risk_rating in _RISK_ORDER else "high"
        if f.risk_rating not in _RISK_ORDER:
            p.append("risk_rating")
    if not isinstance(f.needs_validation, bool):
        p.append("needs_validation")
    needs_validation = f.needs_validation if isinstance(f.needs_validation, bool) else True
    if needs_validation and f.status in ("verified", "false-positive"):
        p.append("verification state")                         # contradictory: verified but needs validation
    port = f.port if isinstance(f.port, int) and not isinstance(f.port, bool) and 1 <= f.port <= 65535 else None
    if f.port is not None and port is None:
        p.append("port")
    protocol = f.protocol if f.protocol in ("tcp", "udp", "sctp") else None
    if f.protocol is not None and protocol is None:
        p.append("protocol")
    cvss = f.cvss if isinstance(f.cvss, (int, float)) and not isinstance(f.cvss, bool) and 0 <= f.cvss <= 10 else None
    if f.cvss is not None and cvss is None:
        p.append("cvss")
    cves = []
    for c in _seq(f.cve, nz.MAX_CVES, p, "cve"):
        if isinstance(c, str) and nz._CVE_RE.fullmatch(c):
            cves.append(c)
        else:
            p.append("cve")
    evidence = []
    for ev in _seq(f.evidence, nz.MAX_EVIDENCE_ITEMS, p, "evidence"):
        if not isinstance(ev, Evidence):
            p.append("evidence")
            continue
        evidence.append(Evidence(
            _cap(_check(ev.detail, one, p, "evidence"), nz.MAX_DETAIL_CHARS),
            _cap(_check(ev.matched_at, url, p, "evidence location"), nz.MAX_DETAIL_CHARS),
            _tool(ev.tool, p, "evidence tool"), _time(ev.observed_at, p, "evidence time")))
    if not evidence:
        p.append("evidence missing")                           # every finding needs at least one proof
    refs = [_cap(_check(r, url, p, "reference"), nz.MAX_REFERENCE_CHARS)
            for r in _seq(f.references, nz.MAX_REFERENCES, p, "references")]
    safe = replace(
        f, asset=asset, rule_id=rule_id, severity=severity, category=category, likelihood=likelihood or "high",
        business_impact=impact or "high", risk_rating=risk_rating, needs_validation=needs_validation,
        port=port, protocol=protocol, cvss=cvss, cve=tuple(cves),
        title=_cap(_check(f.title, one, p, "title"), nz.MAX_TITLE_CHARS),
        description=_cap(_check(f.description, multi, p, "description"), nz.MAX_DESCRIPTION_CHARS),
        remediation=_cap(_check(f.remediation, multi, p, "remediation"), nz.MAX_REMEDIATION_CHARS),
        tool=_tool(f.tool, p, "tool"),
        evidence=tuple(evidence), references=tuple(r for r in refs if r),
        first_seen=_time(f.first_seen, p, "first_seen"), last_seen=_time(f.last_seen, p, "last_seen"),
    )
    first, last = parse_utc(f.first_seen), parse_utc(f.last_seen)
    if first and last and first > last:
        p.append("first_seen after last_seen")
    return safe, sorted(set(p))


def _safe_text(value: object, limit: int = 200) -> str:
    return redact_text(value, limit)


def _safe_asset(a: Asset, problems: list[str]) -> Asset | None:
    """A scanned host for the report. Services with an unknown transport are dropped (never shown);
    names/products/versions are re-checked with the sanitizer. Problems name fields, never values."""
    value = _ip_text(a.value)
    if value is None:
        problems.append("asset address")                 # left out: no address is ever invented
        return None
    services = []
    if not isinstance(a.services, (tuple, list)):
        problems.append(f"{value} services")
    for s in _records(a.services if isinstance(a.services, (tuple, list)) else None, ServiceInfo, problems,
                      f"{value} service record"):
        if not (isinstance(s.port, int) and not isinstance(s.port, bool) and 1 <= s.port <= 65535) \
                or s.protocol not in TRANSPORTS:
            problems.append(f"{value} service")
            continue
        services.append(ServiceInfo(
            s.port, s.protocol,
            _cap(_check(s.name, lambda t: redact_text(t, _BIG), problems, f"{value} service name"), 64),
            _cap(_check(s.product, lambda t: redact_text(t, _BIG), problems, f"{value} service product"), 100),
            _cap(_check(s.version, lambda t: redact_text(t, _BIG), problems, f"{value} service version"), 64)))
    return Asset("ip", value, tuple(services))


def _json_list(value: Any) -> list[str]:
    try:
        items = json.loads(value) if isinstance(value, str) else (value or [])
    except ValueError:
        return []
    return [_safe_text(i, 100) for i in items if isinstance(i, (str, int))] if isinstance(items, list) else []


def _scan_list(value: Any, problems: list[str], where: str) -> list[str]:
    """A JSON list (or list) of strings. Absent (None) -> []. Supplied but malformed -> [] and a problem.

    Examples: '["nmap"]' -> ["nmap"]; None -> []; "not json", '{"a": 1}', '[1]' -> [] + problem.
    """
    if value is None:
        return []
    items = value
    if isinstance(value, str):
        try:
            items = json.loads(value)
        except ValueError:
            problems.append(where)
            return []
    if not isinstance(items, list) or len(items) > _MAX_META_ITEMS or not all(isinstance(i, str) for i in items):
        problems.append(where)
        return []
    return items


def _safe_scan(s: dict, problems: list[str]) -> dict:
    """A scan record for the appendix: times validated, tools allow-listed, targets must be IPs/CIDRs."""
    def t(key):
        v = s.get(key)
        if v is not None and parse_utc(v) is None:
            problems.append(f"scan {key}")
            return None
        return v
    tools = [_tool(tool, problems, "scan tool") for tool in _scan_list(s.get("tools"), problems, "scan tools")]
    targets = []
    for target in _scan_list(s.get("targets"), problems, "scan targets"):
        try:
            targets.append(str(ipaddress.ip_network(target, strict=False)).removesuffix("/32").removesuffix("/128"))
        except ValueError:
            problems.append("scan target")
    reason = s.get("stopped_reason")
    if reason is not None and not (isinstance(reason, str) and re.fullmatch(r"[a-z_ -]{1,40}", reason)):
        problems.append("scan stopped_reason")
        reason = "unknown"
    started, finished = t("started_at"), t("finished_at")
    if started and finished and parse_utc(started) > parse_utc(finished):
        problems.append("scan started_at after finished_at")
    return {"started_at": started, "finished_at": finished, "tools": tools, "targets": targets,
            "stopped_reason": reason}


def _records(value: Any, kind: type, problems: list[str], where: str) -> list:
    """Items of an iterable that are of `kind`; anything else (or a non-iterable) is counted as a problem."""
    if value is None:
        return []
    try:
        items = list(value)
    except TypeError:
        problems.append(where)
        return []
    good = [i for i in items if isinstance(i, kind)]
    if len(good) != len(items):
        problems.append(f"{len(items) - len(good)} malformed {where}(s)")
    return good


# --- Metadata for the appendix (task 1.7 supplies it) -----------------------------------------------------

DEPTHS = ("quick", "standard", "thorough")
SPEEDS = ("gentle", "normal", "fast")


@dataclass(frozen=True)
class ReportMetadata:
    """Scan facts for the appendix that the database does not hold yet. Task 1.7 must supply:

    tool_versions   (("nmap", "7.99"), ("nuclei", "3.11.1"))
    depth, speed    SPEC §7a profile, e.g. "standard", "normal"
    scope_allow     authorised allow-list, e.g. ("192.168.56.0/24",)
    scope_deny      authorised deny-list, e.g. ("192.168.56.1",)
    scope_starts_at, scope_ends_at, authorised_at   UTC "2026-11-29T12:00:00Z"
    authorised_by   who signed the authorisation, e.g. "A. Owner"
    Every field is optional; a missing one is shown as "Not recorded".
    """

    tool_versions: tuple[tuple[str, str], ...] = ()
    depth: str | None = None
    speed: str | None = None
    scope_allow: tuple[str, ...] = ()
    scope_deny: tuple[str, ...] = ()
    scope_starts_at: str | None = None
    scope_ends_at: str | None = None
    authorised_by: str | None = None
    authorised_at: str | None = None
    invalid: tuple[str, ...] = field(default=())     # names of fields that were given but rejected


_META_FIELDS = tuple(k for k in ReportMetadata.__dataclass_fields__ if k != "invalid")
_MAX_META_ITEMS = 100


def _items(value: Any, bad: list[str], name: str) -> list:
    """A list/tuple of at most 100 items; None -> []; anything else (str, int, dict...) is invalid."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or len(value) > _MAX_META_ITEMS:
        bad.append(name)
        return []
    return list(value)


def metadata_from(data: Any) -> ReportMetadata:
    """Validate metadata (a dict, e.g. from JSON, or a ReportMetadata). Never raises.

    Invalid values are dropped and only their field NAME is recorded in `invalid` (a known field
    name, or "metadata" for an unusable whole); values never reach the report.
    Example: {"depth": "insane", "scope_allow": 42} -> depth None, scope_allow (), invalid ("depth", "scope_allow").
    """
    earlier: set[str] = set()
    if isinstance(data, ReportMetadata):             # re-check every field of an object too
        given = data.invalid if isinstance(data.invalid, tuple) else ("metadata",)
        earlier = {n for n in given if n in _META_FIELDS}
        if any(n not in _META_FIELDS for n in given):
            earlier.add("metadata")                  # an unknown diagnostic is never shown, only flagged
        data = {k: getattr(data, k) for k in _META_FIELDS}
    if data is None:
        return ReportMetadata()
    if not isinstance(data, dict):
        return ReportMetadata(invalid=("metadata",))
    bad: list[str] = []
    out: dict[str, Any] = {}

    versions = []
    for item in _items(data.get("tool_versions"), bad, "tool_versions"):
        ok = isinstance(item, (list, tuple)) and len(item) == 2 and all(isinstance(x, str) for x in item)
        if ok and item[0] in KNOWN_TOOLS and re.fullmatch(r"v?[0-9][0-9A-Za-z.+-]{0,29}", item[1]):
            versions.append((item[0], item[1]))
        else:
            bad.append("tool_versions")
    out["tool_versions"] = tuple(versions)
    for key, allowed in (("depth", DEPTHS), ("speed", SPEEDS)):
        v = data.get(key)
        if v is not None:
            if isinstance(v, str) and v in allowed:
                out[key] = v
            else:
                bad.append(key)
    for key in ("scope_allow", "scope_deny"):
        nets = []
        for v in _items(data.get(key), bad, key):
            try:
                if not isinstance(v, str):
                    raise ValueError
                nets.append(str(ipaddress.ip_network(v, strict=False)))
            except ValueError:
                bad.append(key)
        out[key] = tuple(nets)
    for key in ("scope_starts_at", "scope_ends_at", "authorised_at"):
        v = data.get(key)
        if v is not None:
            if parse_utc(v) is not None:
                out[key] = v
            else:
                bad.append(key)
    if "scope_starts_at" in out and "scope_ends_at" in out and \
            parse_utc(out["scope_starts_at"]) > parse_utc(out["scope_ends_at"]):
        bad.append("scope_ends_at")                          # window ends before it starts
        del out["scope_ends_at"]
    v = data.get("authorised_by")
    if v is not None:
        if isinstance(v, str) and re.fullmatch(r"[A-Za-z][A-Za-z .'-]{0,99}", v) and redact_text(v, _BIG) == v:
            out["authorised_by"] = v
        else:
            bad.append("authorised_by")
    return ReportMetadata(**out, invalid=tuple(sorted(set(bad) | earlier)))


# --- Numbering ------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ReportFinding:
    """A finding with its place in the report. Example: ReportFinding(1, finding).id == "FND-001"."""

    seq: int
    finding: Finding

    @property
    def id(self) -> str:
        return f"FND-{self.seq:03d}"


def _ip_key(value: str) -> tuple:
    try:
        ip = ipaddress.ip_address(value)
        return (ip.version, int(ip))
    except ValueError:
        return (9, 0)


def _order_key(f: Finding) -> tuple:
    """Risk, then severity (CONVENTIONS.md §6), then host (numeric), port, protocol, check."""
    return (_RISK_ORDER.index(f.risk_rating) if f.risk_rating in _RISK_ORDER else 9,
            _SEVERITY_ORDER.index(f.severity) if f.severity in _SEVERITY_ORDER else 9,
            _ip_key(f.asset), f.asset, f.port or 0, f.protocol or "", f.rule_id)


def number_findings(findings: Iterable[Finding], include_statuses: Iterable[str] = REPORTED_STATUSES
                    ) -> list[ReportFinding]:
    """Keep reportable findings, sort them and number them 1, 2, 3 ... (shown as FND-001 ...)."""
    wanted = set(include_statuses)
    if not wanted <= set(ALL_STATUSES):
        raise ValueError("unknown status in include_statuses")
    kept = sorted((f for f in findings if f.status in wanted), key=_order_key)
    return [ReportFinding(i, f) for i, f in enumerate(kept, 1)]


# --- Pieces ---------------------------------------------------------------------------------------------

def _badge(kind: str, value: str) -> str:
    return f'<span class="badge {e(kind)}-{e(value)}">{e(str(value).replace("-", " ").title())}</span>'


def _location(f: Finding) -> str:
    port = f":{f.port}" if f.port else ""
    proto = f"/{f.protocol}" if f.protocol else ""
    return f"{f.asset}{port}{proto}"


def safe_link_url(url: str) -> str | None:
    """The URL if it may be a clickable link, else None (it is then shown as plain text).

    Allowed: http/https, a host name, a valid port, no user:password@, no secret-looking query
    parameter, no control characters or spaces, at most 500 characters.
    Examples: "https://nvd.nist.gov/vuln/detail/CVE-2011-2523" -> link;
    "https://u:p@h/x", "https://h/?token=a*****", "javascript:alert(1)" -> None.
    """
    if not isinstance(url, str) or len(url) > MAX_LINK_CHARS or re.search(r"[\x00-\x20\x7f-\x9f\\\\]", url):
        return None
    try:
        parts = urlsplit(url)
        parts.port                                                      # raises ValueError if invalid
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        return None
    if any(is_secret_key(k) for k, _ in parse_qsl(parts.query, keep_blank_values=True)):
        return None
    return url


def _link(url: str) -> str:
    target = safe_link_url(url)
    if target is None:
        return f'<span class="ref">{e(url)}</span>'
    return f'<a href="{e(target)}" rel="noopener noreferrer">{e(target)}</a>'


def _proofs(f: Finding) -> str:
    rows = "".join(
        f"<tr><td>{e(ev.detail)}</td><td><code>{e(ev.matched_at)}</code></td><td>{e(ev.tool)}</td>"
        f"<td>{e(ev.observed_at)}</td></tr>" for ev in f.evidence)
    return (f'<table class="proofs"><thead><tr><th>Proof ({len(f.evidence)})</th><th>Where</th><th>Tool</th>'
            f"<th>Seen</th></tr></thead><tbody>{rows}</tbody></table>")


def _ratings(f: Finding) -> str:
    cvss = f" · CVSS {f.cvss:.1f}" if f.cvss is not None else ""
    flags = []
    if f.needs_validation:
        flags.append('<span class="flag">Needs validation</span>')
    if f.status != "open":
        flags.append(f'<span class="flag status">{e(f.status.replace("-", " ").title())}</span>')
    return (f'{_badge("risk", f.risk_rating)} risk · {_badge("sev", f.severity)} severity{e(cvss)} '
            + " ".join(flags))


def _refs(refs: tuple[str, ...], expanded: bool) -> str:
    if not refs:
        return ""
    items = "".join(f"<li>{_link(r)}</li>" for r in refs)
    if expanded:                                       # print: no collapsed sections at all
        return f'<div class="refs"><strong>References ({len(refs)})</strong><ul>{items}</ul></div>'
    return f'<details class="refs"><summary>References ({len(refs)})</summary><ul>{items}</ul></details>'


def _details_parts(f: Finding, expanded: bool, *, cve=True, description=True, remediation=True, refs=True) -> str:
    out = []
    if cve and f.cve:
        out.append(f"<p><strong>CVE:</strong> {e(', '.join(f.cve))}</p>")
    if description and f.description:
        out.append(f'<p class="desc">{e(f.description)}</p>')
    if remediation and f.remediation:
        out.append(f'<p><strong>How to fix:</strong> <span class="desc">{e(f.remediation)}</span></p>')
    if refs:
        out.append(_refs(f.references, expanded))
    return "".join(out)


def _finding_block(rf: ReportFinding, expanded: bool) -> str:
    f = rf.finding
    body = (_details_parts(f, expanded, remediation=False, refs=False) + _proofs(f)
            + _details_parts(f, expanded, cve=False, description=False)
            + f'<p class="meta">Category: {e(f.category)} · Check: <code>{e(f.rule_id)}</code> ({e(f.tool)}) · '
              f"First seen {e(f.first_seen)} · Last seen {e(f.last_seen)}</p>")
    return (f'<details class="finding risk-{e(f.risk_rating)}" id="{e(rf.id)}"{" open" if expanded else ""}>'
            f'<summary><span class="fid">{e(rf.id)}</span> <span class="title">{e(f.title)}</span> '
            f'<span class="where">{e(_location(f))}</span><br><span class="ratings">{_ratings(f)}</span></summary>'
            f'<div class="body">{body}</div></details>')


# --- Layouts ------------------------------------------------------------------------------------------

def _by_host(numbered: list[ReportFinding], assets: list[Asset], expanded: bool) -> str:
    hosts: dict[str, list[ReportFinding]] = {}
    for rf in numbered:
        hosts.setdefault(rf.finding.asset, []).append(rf)
    services = {a.value: a.services for a in assets}
    with_findings = sorted(hosts, key=lambda h: min(rf.seq for rf in hosts[h]))
    clean_hosts = sorted((h for h in services if h not in hosts), key=lambda h: (_ip_key(h), h))
    out = []
    for host in with_findings + clean_hosts:
        items = hosts.get(host, [])
        svc = services.get(host, ())
        svc_line = (f'<p class="meta">{len(svc)} open port(s): '
                    + e(", ".join(f"{s.port}/{s.protocol} {s.name}".strip() for s in svc)) + "</p>") if svc else ""
        if items:
            head = f"<p>{len(items)} finding(s): {_count_badges(_counts(rf.finding for rf in items))}</p>"
        else:
            head = '<p class="clean">No reportable findings on this host in this report.</p>'
        out.append(f'<section class="host"><h3>{e(host)}</h3>{head}{svc_line}'
                   f'{"".join(_finding_block(rf, expanded) for rf in items)}</section>')
    return "".join(out) or "<p>No findings.</p>"


def _group_title(titles: list[str]) -> str:
    """One heading for findings of the same check whose titles differ per port.

    Example: "Legacy remote shell service exposed (exec)", "(login)", "(shell)"
    -> "Legacy remote shell service exposed".
    """
    unique = sorted(set(titles))
    if len(unique) == 1:
        return unique[0]
    prefix = os.path.commonprefix(unique)
    if " " in prefix and not prefix.endswith(" "):
        prefix = prefix[:prefix.rfind(" ")]                  # never cut a word in half
    return prefix.rstrip(" -(:·")


def _by_vulnerability(numbered: list[ReportFinding], expanded: bool) -> str:
    vulns: dict[tuple[str, str], list[ReportFinding]] = {}
    for rf in numbered:
        vulns.setdefault((rf.finding.tool, rf.finding.rule_id), []).append(rf)
    # Same order as the IDs (numeric): a vulnerability sits where its riskiest finding sits.
    order = sorted(vulns, key=lambda k: min(rf.seq for rf in vulns[k]))
    out = []
    for key in order:
        items = vulns[key]
        fs = [rf.finding for rf in items]
        worst = fs[0]                                        # items are in seq order
        same = {name: len({getattr(f, name) for f in fs}) == 1
                for name in ("cve", "description", "remediation", "references", "title")}
        heading = _group_title([f.title for f in fs]) or worst.rule_id
        shared = _details_parts(worst, expanded, cve=same["cve"], description=same["description"],
                                remediation=same["remediation"], refs=same["references"])
        instances = []
        for rf in items:
            f = rf.finding
            title = "" if same["title"] else f'<p class="ititle">{e(f.title)}</p>'
            specific = _details_parts(f, expanded, cve=not same["cve"], description=not same["description"],
                                      remediation=not same["remediation"], refs=not same["references"])
            instances.append(
                f'<div class="instance" id="{e(rf.id)}"><h4><span class="fid">{e(rf.id)}</span> '
                f'{e(_location(f))} <span class="ratings">{_ratings(f)}</span></h4>{title}{specific}{_proofs(f)}'
                f'<p class="meta">First seen {e(f.first_seen)} · Last seen {e(f.last_seen)}</p></div>')
        hosts = len({f.asset for f in fs})
        out.append(
            f'<details class="finding risk-{e(worst.risk_rating)}"{" open" if expanded else ""}>'
            f'<summary><span class="title">{e(heading)}</span> '
            f'<span class="where">{len(items)} location(s) on {hosts} host(s)</span><br>'
            f'<span class="ratings">{_badge("risk", worst.risk_rating)} highest risk · '
            f'{_badge("sev", worst.severity)} severity · <code>{e(worst.rule_id)}</code> ({e(worst.tool)})'
            f'</span></summary>'
            f'<div class="body">{shared}<h4 class="sub">Affected locations</h4>{"".join(instances)}</div></details>')
    return "".join(out) or "<p>No findings.</p>"


# --- Summary and appendix -------------------------------------------------------------------------------

def _counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {r: 0 for r in _RISK_ORDER}
    for f in findings:
        if f.risk_rating in counts:
            counts[f.risk_rating] += 1
    return counts


def _count_badges(counts: dict[str, int]) -> str:
    return " ".join(f'{_badge("risk", r)} {n}' for r, n in counts.items() if n)


def _summary(numbered: list[ReportFinding], scans: list[dict], assets: list[Asset], meta: ReportMetadata) -> str:
    findings = [rf.finding for rf in numbered]
    counts = _counts(findings)
    affected = {f.asset for f in findings}
    scanned = {a.value for a in assets} | affected
    tiles = "".join(f'<div class="tile risk-{r}"><div class="n">{n}</div><div>{r.title()}</div></div>'
                    for r, n in counts.items())
    top = "".join(
        f"<li><a href=\"#{e(rf.id)}\">{e(rf.id)}</a> <strong>{e(rf.finding.title)}</strong> on "
        f"{e(_location(rf.finding))}: {e(rf.finding.risk_rating)} risk.</li>" for rf in numbered[:3])
    fixes: list[str] = []
    for f in findings:
        if f.remediation and f.remediation not in fixes and f.risk_rating in ("critical", "high"):
            fixes.append(f.remediation)
        if len(fixes) == 5:
            break
    recs = "".join(f'<li class="desc">{e(x)}</li>' for x in fixes)
    targets = sorted({t for s in scans for t in s["targets"]})
    allow = ", ".join(meta.scope_allow) or _NOT_RECORDED
    starts = [s["started_at"] for s in scans if s["started_at"]]
    ends = [s["finished_at"] or s["started_at"] for s in scans if s["finished_at"] or s["started_at"]]
    period = (f"<p><strong>Scan period:</strong> {e(min(starts))} to {e(max(ends))} ({len(scans)} scan(s))</p>"
              if starts and ends else "")
    return (f'<section><h2>Executive summary</h2>'
            f'<p><strong>Authorised scope:</strong> {e(allow)}</p>'
            f'<p><strong>Scanned targets:</strong> {e(", ".join(targets) or "not recorded")}</p>{period}'
            f"<p>{len(findings)} finding(s) on {len(affected)} of {len(scanned)} host(s) scanned, by risk:</p>"
            f'<div class="tiles">{tiles}</div>'
            + (f"<h3>Top risks</h3><ol>{top}</ol>" if top else "")
            + (f"<h3>Key recommendations</h3><ul>{recs}</ul>" if recs else "")
            + "</section>")


def _kv(rows: list[tuple[str, str]]) -> str:
    return "<table class=\"kv\"><tbody>" + "".join(
        f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in rows) + "</tbody></table>"


def _appendix(scans: list[dict], meta: ReportMetadata, layout: str, mode: str) -> str:
    scope = _kv([
        ("Allow-list", ", ".join(meta.scope_allow) or _NOT_RECORDED),
        ("Deny-list", ", ".join(meta.scope_deny) or _NOT_RECORDED),
        ("Valid from", meta.scope_starts_at or _NOT_RECORDED),
        ("Valid until", meta.scope_ends_at or _NOT_RECORDED),
        ("Authorised by", meta.authorised_by or _NOT_RECORDED),
        ("Authorised at", meta.authorised_at or _NOT_RECORDED),
    ])
    config_rows = _kv([
        ("Scan depth", meta.depth.title() if meta.depth else _NOT_RECORDED),
        ("Scan speed", meta.speed.title() if meta.speed else _NOT_RECORDED),
        ("Tool versions", ", ".join(f"{t} {v}" for t, v in meta.tool_versions) or _NOT_RECORDED),
        ("Report", f"{'by host' if layout == 'host' else 'by vulnerability'}, "
                   f"{'customer report' if mode == 'customer' else 'internal draft'}; includes "
                   + ", ".join(s.replace("-", " ") for s in REPORTED_STATUSES)
                   + " findings (false positives and fixed findings are left out)"),
    ])
    invalid = (f'<p class="meta">Metadata given but rejected as invalid: {e(", ".join(meta.invalid))}.</p>'
               if meta.invalid else "")
    rows = "".join(
        f"<tr><td>{e(s['started_at'] or 'unknown')}</td><td>{e(s['finished_at'] or '-')}</td>"
        f"<td>{e(', '.join(s['tools']))}</td><td>{e(', '.join(s['targets']))}</td>"
        f"<td>{e(s['stopped_reason'] or 'completed')}</td></tr>" for s in scans)
    scans_table = (f"<table><thead><tr><th>Started</th><th>Finished</th><th>Tools</th><th>Targets</th><th>Result</th>"
                   f"</tr></thead><tbody>{rows}</tbody></table>") if rows else "<p>No scan records.</p>"
    glossary = "".join(f"<dt>{e(t)}</dt><dd>{e(d)}</dd>" for t, d in _GLOSSARY)
    return (f"<section><h2>Appendix</h2><h3>Scope as authorised</h3>{scope}"
            f"<h3>Scan configuration</h3>{config_rows}{invalid}<h3>Scans</h3>{scans_table}"
            f"<h3>Glossary</h3><dl>{glossary}</dl></section>")


_STYLE = """
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1f2328;max-width:1100px;margin:0 auto;padding:24px}
h1{font-size:26px;margin:0}h2{border-bottom:2px solid #d0d7de;padding-bottom:4px;margin-top:32px}
h3{margin:20px 0 8px}h4{margin:12px 0 6px;font-size:14px}.sub{margin-top:16px}
.meta{color:#57606a;font-size:12px}code{font:12px ui-monospace,Menlo,Consolas,monospace;background:#f6f8fa;padding:1px 4px;border-radius:4px}
.draft{background:#fff8c5;border:1px solid #d4a72c;padding:10px 14px;border-radius:6px;margin:16px 0}
.tiles{display:flex;gap:12px;margin:8px 0 16px}.tile{flex:1;border-radius:8px;padding:10px 14px;color:#fff}
.tile .n{font-size:28px;font-weight:700}
.risk-critical.tile,.badge.risk-critical,.badge.sev-critical{background:#7a1f1f}
.risk-high.tile,.badge.risk-high,.badge.sev-high{background:#c4314b}
.risk-medium.tile,.badge.risk-medium,.badge.sev-medium{background:#b7791f}
.risk-low.tile,.badge.risk-low,.badge.sev-low{background:#2f6f9f}
.badge.sev-info{background:#6e7781}
.badge{color:#fff;border-radius:10px;padding:1px 8px;font-size:12px;font-weight:600;white-space:nowrap}
.flag{border:1px solid #d4a72c;background:#fff8c5;border-radius:10px;padding:0 6px;font-size:12px}
.flag.status{border-color:#8c959f;background:#f6f8fa}
details.finding{border:1px solid #d0d7de;border-left:6px solid #8c959f;border-radius:6px;margin:8px 0;background:#fff}
details.finding.risk-critical{border-left-color:#7a1f1f}details.finding.risk-high{border-left-color:#c4314b}
details.finding.risk-medium{border-left-color:#b7791f}details.finding.risk-low{border-left-color:#2f6f9f}
details.finding>summary{cursor:pointer;padding:8px 12px;list-style-position:outside}
.fid{font-weight:700;color:#57606a}.title{font-weight:600}.where{color:#57606a;margin-left:6px}
.ratings{font-size:12px}.body{padding:0 14px 12px}.desc{white-space:pre-line}.ititle{font-weight:600;margin:4px 0}
table{border-collapse:collapse;width:100%;margin:6px 0;font-size:13px}
th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f6f8fa}table.kv th{width:180px}.instance{border-top:1px dashed #d0d7de;padding-top:4px}
section.host{margin-bottom:24px}.clean{color:#1a7f37}dt{font-weight:600}dd{margin:0 0 8px 0}.ref{word-break:break-all}
@media print{body{padding:0;max-width:none}details>summary{list-style:none}details.finding{break-inside:avoid-page}
.tile{color:#000;border:1px solid #000}}
"""


def render_report(findings: Iterable[Finding], *, layout: str = "host", mode: str = "draft",
                  assets: Iterable[Asset] = (), scans: Iterable[dict] = (),
                  metadata: dict | ReportMetadata | None = None, group_label: str = "",
                  generated_at: datetime | None = None, expanded: bool = False,
                  include_statuses: Iterable[str] = REPORTED_STATUSES) -> str:
    """The full HTML report.

    mode="customer" raises ReportRefused (nothing rendered) while any High/Critical finding is not
    "verified", or any value fails the report's checks; the layout does not matter.
    expanded=True is the print/PDF mode: every finding, proof, fix and reference is open, with no
    collapsible element left, so nothing depends on clicking.
    """
    if layout not in LAYOUTS:
        raise ValueError(f"layout must be one of {LAYOUTS}")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    wanted = tuple(include_statuses)
    if not set(wanted) <= set(ALL_STATUSES):
        raise ValueError("unknown status in include_statuses")
    if mode == "customer" and set(wanted) != set(REPORTED_STATUSES):
        # A customer report is always complete: open, verified and accepted-risk findings, no filtering.
        raise ValueError("a customer report always includes every open, verified and accepted-risk finding")

    problems: list[str] = []
    unknown_status = 0
    checked: list[tuple[Finding, list[str]]] = []
    for f in _records(findings, Finding, problems, "finding record"):
        if f.status not in ALL_STATUSES:
            unknown_status += 1
            continue
        if f.status in wanted:
            checked.append(_safe_finding(f))
    if unknown_status:
        problems.append(f"{unknown_status} finding(s) with an unknown status")
    # Number AFTER checking, so order and IDs follow the corrected risk (risk first, CONVENTIONS §6).
    checked.sort(key=lambda item: _order_key(item[0]))
    numbered: list[ReportFinding] = []
    for seq, (safe, issues) in enumerate(checked, 1):
        rf = ReportFinding(seq, safe)
        numbered.append(rf)
        problems.extend(f"{rf.id} {i}" for i in issues)
    # SPEC §6: a High/Critical finding reaches a customer only after a person verified it. The status is
    # what counts; needs_validation alone is not trusted (it can disagree with the status).
    unverified = [rf for rf in numbered
                  if rf.finding.severity in ("critical", "high") and rf.finding.status != "verified"]
    safe_assets = [a for a in (_safe_asset(a, problems) for a in _records(assets, Asset, problems, "asset record"))
                   if a is not None]
    safe_scans = [_safe_scan(s, problems) for s in _records(scans, dict, problems, "scan record")]
    meta = metadata_from(metadata)
    if meta.invalid:
        problems.append("metadata " + ", ".join(meta.invalid))
    label = _cap(_check(group_label, lambda t: redact_text(t, _BIG), problems, "group label"), 200)
    if mode == "customer":
        refusal = [f"{rf.id} {rf.finding.severity} finding is not verified (status {rf.finding.status})"
                   for rf in unverified] + problems
        if refusal:
            raise ReportRefused(refusal)
    when = nz._fmt(generated_at or datetime.now(timezone.utc))

    banner = ""
    if mode == "draft":
        notes = []
        if unverified:
            notes.append(f"{len(unverified)} High/Critical finding(s) are not yet verified (SPEC §6)")
        if problems:
            notes.append(f"{len(problems)} stored value(s) failed the sanitizing check and were redacted "
                         f"or left out here")
        banner = ('<div class="draft"><strong>INTERNAL DRAFT — not for customer delivery.</strong> '
                  + e("; ".join(notes) + "." if notes else "Produce the customer report with --final.") + "</div>")

    body = (_by_host(numbered, safe_assets, expanded) if layout == "host"
            else _by_vulnerability(numbered, expanded))
    view = "by host" if layout == "host" else "by vulnerability"
    title = f"{config.BRAND_NAME} Vulnerability Report"
    kind = "Customer report" if mode == "customer" else "Internal draft"
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
        '<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{e(title)}{' — ' + e(label) if label else ''}</title><style>{_STYLE}</style></head><body>"
        f"<header><h1>{e(title)}</h1><p class=\"meta\">{e(label)} · {e(kind)} · Findings {e(view)} · "
        f"Generated {e(when)}</p></header>{banner}{_summary(numbered, safe_scans, safe_assets, meta)}"
        f"<section><h2>Findings ({e(view)})</h2>{body}</section>{_appendix(safe_scans, meta, layout, mode)}"
        "</body></html>\n"
    )


def customer_ready(scans: Iterable[dict], metadata: Any) -> list[str]:
    """Why this group cannot get a customer report yet (empty list = ready). Task 1.7, R1-10.

    A customer report presents a completed assessment, so it needs:
    - at least one scan record, and the LATEST scan finished with no stopped reason (a partial or
      failed run is not a completed assessment);
    - recorded scan metadata with the authorised scope (allow-list, who authorised it, when) and the
      scan profile.
    Example: a group that was never scanned -> ["no completed scan for this group"].
    """
    scans = [s for s in scans if isinstance(s, dict)]
    problems: list[str] = []
    if not scans:
        return ["no completed scan for this group"]
    latest = max(scans, key=lambda s: (str(s.get("started_at") or ""), str(s.get("finished_at") or "")))
    if not latest.get("finished_at"):
        problems.append("the latest scan did not finish")
    elif latest.get("stopped_reason"):
        problems.append("the latest scan was incomplete (partial results)")
    meta = metadata_from(metadata)
    if meta.invalid:
        problems.append("scan metadata invalid: " + ", ".join(meta.invalid))
    if not meta.scope_allow or not meta.authorised_by or not meta.authorised_at:
        problems.append("authorised scope not recorded for this group")
    if not meta.depth or not meta.speed:
        problems.append("scan profile not recorded for this group")
    return problems


# --- Writing --------------------------------------------------------------------------------------------

def _no_symlink(directory: Path) -> None:
    if os.path.realpath(directory) != os.path.normpath(directory):
        raise ValueError(f"{directory}: the output folder path contains a symlink")


def _trusted_dir(path: Path) -> int:
    """Open the output directory without following any symlink and return its descriptor.

    Refused first: ".." in the path. A pre-check (_no_symlink) gives a clear message for the common
    case. The real protection is the walk that follows: every component, from "/", is opened with
    O_NOFOLLOW | O_DIRECTORY relative to its already-opened parent (dir_fd), and a missing component
    is created (0700) relative to that same verified parent. A component swapped for a symlink at
    any moment makes the open fail (ELOOP/ENOTDIR), so the write can never be redirected.
    The final folder must be owned by the current user and not writable by group/others.
    Example: out = "scans/link/new/r.html" where "link" is a symlink -> refused, "new" never created.
    """
    if ".." in path.parts:
        raise ValueError(f"{path}: '..' is not allowed in the output path")
    directory = Path(os.path.normpath(path.parent.absolute()))
    existing = directory
    while not existing.exists() and not existing.is_symlink():
        existing = existing.parent
    _no_symlink(existing)
    if not existing.is_dir():
        raise ValueError(f"{existing}: not a folder")
    _no_symlink(directory if directory.exists() else existing)

    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(directory.anchor or "/", flags)
    try:
        for part in directory.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=fd)
                child = os.open(part, flags, dir_fd=fd)
            except OSError:
                raise ValueError(f"{directory}: the output folder path contains a symlink or a non-folder") from None
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise ValueError(f"{directory}: output folder must be yours and not writable by others, because it holds "
                         f"scan data; run: chmod 700 {directory}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def write_report(path: str | Path, html: str) -> Path:
    """Write a report atomically, owner-only (0600).

    The text goes to a new temporary file in the same trusted folder, is flushed to disk, and is then
    renamed over the target. An existing report is replaced, never truncated in place, so a hard link
    or symlink at the target cannot redirect the write. On any failure the temporary file is removed
    and an existing report is left untouched.
    """
    path = Path(path)
    dir_fd = _trusted_dir(path)
    name = path.name
    tmp = f".{name}.{secrets.token_hex(8)}.tmp"
    try:
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"{path}: target exists and is not a regular file")
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(html)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            raise
    finally:
        os.close(dir_fd)
    return path


def main(argv: list[str] | None = None) -> int:
    """Lab: build a report from the findings database.

    python -m cybrx.report --db scans/cybrx.db --group metasploitable --layout host --out scans/reports/host.html
    Internal draft by default; --final produces the customer report (refused while findings need validation).
    """
    from cybrx.store import Group, Store

    ap = argparse.ArgumentParser(prog="python -m cybrx.report", description=main.__doc__)
    ap.add_argument("--db", required=True)
    ap.add_argument("--customer", default="lab")
    ap.add_argument("--group", required=True)
    ap.add_argument("--layout", choices=LAYOUTS, default="host")
    ap.add_argument("--final", action="store_true",
                    help="not here: customer reports are built with `python -m cybrx report --final` (audited)")
    ap.add_argument("--print", dest="expanded", action="store_true",
                    help="print/PDF mode: every finding, proof and reference open")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    if args.final:
        # Customer exports must be audited (SBD-50, task 1.7 R1-02/R1-10): only the audited CLI makes them.
        print("REFUSED: customer reports are built with `python -m cybrx report --final`, which checks the scan "
              "history and records the export in the audit log. This command builds internal drafts only.",
              file=sys.stderr)
        return 3
    try:
        if not Path(args.db).is_file():
            raise ValueError(f"{args.db}: no such database")
        group = Group(args.customer, args.group)
        with Store(args.db) as db:
            findings = db.findings(group)
            html = render_report(findings, layout=args.layout, mode="customer" if args.final else "draft",
                                 assets=db.assets(group), scans=db.scans(group),
                                 group_label=f"{group.customer} / {group.name}", expanded=args.expanded)
        path = write_report(args.out, html)
    except ReportRefused as exc:
        print(f"REFUSED: {clean(exc, 2000)}", file=sys.stderr)
        print("Validate these findings (status 'verified' or 'false-positive') or build an internal draft "
              "without --final.", file=sys.stderr)
        return 3
    except (ValueError, KeyError, OSError) as exc:
        print(f"ERROR: {clean(exc, 300)}", file=sys.stderr)
        return 2
    count = len(number_findings(findings))
    print(f"report written: {path} ({count} finding(s), layout {args.layout}, "
          f"{'customer report' if args.final else 'internal draft'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
