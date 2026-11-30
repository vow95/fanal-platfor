"""Normalizer (SPEC.md task 1.4): turn tool output into Findings (CONVENTIONS.md §5).

Nothing downstream (store, report) reads raw tool output, only these Findings.

- One finding per host + port + check (fingerprint); every repeated match becomes an
  evidence item under it (D-13). Example: 8 x ftp-weak-credentials on 192.168.56.104:21
  -> 1 finding with 8 proofs.
- Sanitizing boundary (SBD-44): every Finding, Evidence and Asset is built through _make,
  _evidence and _asset, which pass every scanner-controlled string through cybrx.sanitize.
  Short values (usernames, extracted values) are allow-listed or withheld; free text is
  redacted and capped; passwords are shown as their first character and a fixed "*****"
  ("msfadmin" -> "m*****", length hidden); command output is replaced by a summary.
- High/Critical findings, and findings whose severity had to be inferred, start with
  needs_validation = True (SPEC.md §6, step 4).
- nmap output gives the asset inventory, plus findings for a few services that are risky
  just by being open (a root bind shell, telnet, r-services) that nuclei does not flag.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import re
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Iterable

from cybrx import risk
from cybrx.runners.nmap_runner import NmapRun
from cybrx.runners.nuclei_runner import _TEMPLATE_ID_RE, NucleiResult, NucleiRun
from cybrx.sanitize import (MAX_DETAIL_CHARS, PASSWORD_KEYS, clean, is_secret_key, mask, redact_text,
                            safe_username, safe_value, sanitize_url)

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("injection", "authentication", "authorization", "misconfiguration",
              "exposure", "vulnerable-component", "other")
MAX_EVIDENCE_ITEMS = 50
# Caps on scanner-controlled text kept in a Finding.
MAX_TITLE_CHARS = 200
MAX_DESCRIPTION_CHARS = 2000
MAX_REMEDIATION_CHARS = 1000
MAX_REFERENCE_CHARS = 500
MAX_REFERENCES = 20
MAX_CVES = 20
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# Checks whose proof lands on a different port than the vulnerable service, only when the
# evidence matches exactly: (trigger port, port the proof appears on, note).
# CVE-2011-2523: the template triggers the backdoor through FTP on port 21; the backdoor opens a
# root shell on the fixed port 6200, which is where nuclei reports the match. A match reported
# on any other port keeps that port (no invented attribution).
PORT_OVERRIDES = {"CVE-2011-2523": (21, 6200, "backdoor shell reachable on port 6200")}

# Checks that run commands on the target (ADR-003 exploit-style list, plus tags): their output is
# never shown, only a fixed summary.
COMMAND_EXECUTION_IDS = frozenset({"CVE-2011-2523", "CVE-2004-2687", "CVE-2012-1823", "CVE-2020-1938"})
_COMMAND_EXECUTION_TAGS = frozenset({"rce", "cmdi", "backdoor", "code-execution", "lfi", "file-read"})

# nuclei protocol type -> transport. Unknown types get no protocol rather than a guess.
_PROTOCOL_BY_TYPE = {"http": "tcp", "network": "tcp", "tcp": "tcp", "ssl": "tcp", "javascript": "tcp",
                     "websocket": "tcp", "whois": "tcp", "dns": "udp"}


@dataclass(frozen=True)
class Evidence:
    """One proof of a finding, already redacted. Example:
    Evidence("login accepted: msfadmin / m*****", "192.168.56.104:21", "nuclei", "2026-11-28T22:40:11Z")
    """

    detail: str
    matched_at: str
    tool: str
    observed_at: str


@dataclass(frozen=True)
class Finding:
    """CONVENTIONS.md §5. `id` (FND-001…) is given when a report is built."""

    title: str
    category: str
    severity: str
    cvss: float | None
    cve: tuple[str, ...]
    likelihood: str
    business_impact: str
    risk_rating: str
    asset: str
    port: int | None
    protocol: str | None
    tool: str
    rule_id: str
    description: str
    evidence: tuple[Evidence, ...]
    remediation: str
    references: tuple[str, ...]
    first_seen: str
    last_seen: str
    fingerprint: str
    needs_validation: bool
    known_exploited: bool = False
    epss: float | None = None
    compliance_tags: tuple[str, ...] = ()
    status: str = "open"
    id: str = ""


@dataclass(frozen=True)
class ServiceInfo:
    port: int
    protocol: str
    name: str
    product: str
    version: str


@dataclass(frozen=True)
class Asset:
    """A scanned host and its open services (the inventory). Example:
    Asset("ip", "192.168.56.104", (ServiceInfo(21, "tcp", "ftp", "vsftpd", "2.3.4"), ...))
    """

    type: str
    value: str
    services: tuple[ServiceInfo, ...] = field(default=())


_PROTOCOLS = ("tcp", "udp", "sctp")
# Transports nmap reports for a port (<port protocol="...">). Example: "tcp" ok; "key=XYZ" dropped.
NMAP_PROTOCOLS = ("tcp", "udp", "sctp", "ip")


def _proto(protocol: str | None) -> str | None:
    return protocol if protocol in _PROTOCOLS else None


def fingerprint(asset: str, protocol: str | None, port: int | None, rule_id: str) -> str:
    """sha256(asset|protocol|port|rule_id) (CONVENTIONS.md §5, ADR-004); unknown protocol -> "".

    Example: 192.168.56.104 tcp/53 and udp/53 with the same check -> two different fingerprints.
    """
    return hashlib.sha256(f"{asset}|{_proto(protocol) or ''}|{port}|{rule_id}".encode()).hexdigest()


# --- Proof text (SBD-44) ------------------------------------------------------------------------
# mask, redact_text, safe_value, ... live in cybrx.sanitize and are re-exported here for callers.

_USER_KEYS = ("username", "usernames", "user", "users", "login")
# Variables nuclei fills in for every request: not evidence, only noise in a report.
_NOISE_KEYS = {"fqdn", "host", "hostname", "port", "ip", "baseurl", "rooturl", "scheme", "input",
               "dn", "rdn", "tld", "sd", "url", "domain", "interactsh-url"}
_VERSION_RE = re.compile(r"^v?\d+(\.\d+){1,3}[a-z0-9.-]{0,20}$", re.I)
_KEY_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,40}")
_MATCHER_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def _is_command_execution(result: NucleiResult) -> bool:
    return result.template_id in COMMAND_EXECUTION_IDS or bool(
        {t.lower() for t in result.tags} & _COMMAND_EXECUTION_TAGS)


def _login_part(meta: dict[str, str]) -> str | None:
    """ "login accepted: <user> / <masked password>" from a credential check's meta, or None.

    Password absent -> "(password not reported)"; present but empty -> "(empty password)".
    A username that is not plain text is withheld, never printed.
    """
    user_key = next((k for k in meta if k.lower() in _USER_KEYS), None)
    pw_key = next((k for k in meta if k.lower() in PASSWORD_KEYS), None)
    if user_key is None and pw_key is None:
        return None
    if user_key is None:
        user = "(password only)"
    else:
        user = safe_username(meta[user_key]) or "(username withheld)"
    if pw_key is None:
        shown = "(password not reported)"
    elif meta[pw_key] == "":
        shown = "(empty password)"
    else:
        shown = mask(meta[pw_key])
    return f"login accepted: {user} / {shown}"


def _extracted_part(result: NucleiResult) -> str | None:
    extracted = [e.strip() for e in result.extracted_results if e.strip()]
    if not extracted:
        return None
    if all(_VERSION_RE.match(e) for e in extracted):
        return f"version detected: {', '.join(extracted)} (version match, not an active test)"
    if _is_command_execution(result):
        summary = redact_text("\n".join(extracted))
        if summary.startswith("[command output removed"):
            return summary
        return f"[command output not stored: {len(extracted)} value(s)]"
    shown = [v for v in (safe_value(e) for e in extracted) if v is not None]
    withheld = len(extracted) - len(shown)
    if not shown:
        return f"extracted: [{withheld} value(s) withheld]"
    return "extracted: " + ", ".join(shown) + (f" (+{withheld} withheld)" if withheld else "")


def _evidence_detail(result: NucleiResult, extra: str | None = None) -> str:
    """One readable, redacted line of proof.

    Examples: "login accepted: postgres / p*****; database: template1";
    "version detected: 2.3.4 (version match, not an active test)";
    "confirmed by check CVE-2004-2687".
    """
    parts: list[str] = []
    meta = {k: v for k, v in result.meta if k.lower() not in _NOISE_KEYS}
    login = _login_part(meta)
    if login:
        parts.append(login)
    for k, v in meta.items():
        if k.lower() in _USER_KEYS or k.lower() in PASSWORD_KEYS or not _KEY_NAME_RE.fullmatch(k):
            continue
        if is_secret_key(k):
            parts.append(f"{k}: {mask(v)}")
        else:
            parts.append(f"{k}: {safe_value(v) or '[withheld]'}")
    extracted = _extracted_part(result)
    if extracted:
        parts.append(extracted)
    if result.matcher_name and _MATCHER_RE.fullmatch(result.matcher_name):
        parts.append(f"matcher: {result.matcher_name}")
    if extra:
        parts.append(extra)
    detail = "; ".join(parts) or f"confirmed by check {result.template_id}"
    return redact_text(detail, MAX_DETAIL_CHARS)


# --- Classification ------------------------------------------------------------------------------

def category_for(result: NucleiResult) -> str:
    """Pick a CONVENTIONS category from the template's tags, ID and CWE.

    Examples: ftp-weak-credentials -> authentication; phpinfo-files -> exposure;
    ssh-weak-algo-supported -> misconfiguration; CVE-2020-1938 -> vulnerable-component.
    """
    tags = {t.lower() for t in result.tags}
    tid = result.template_id.lower()
    cwe = set(result.cwe)
    if tags & {"default-login", "weak-credentials", "auth-bypass"} or any(
            w in tid for w in ("default-login", "weak-credentials", "empty-password", "anonymous-login")):
        return "authentication"
    if tags & {"sqli", "xss", "injection", "ssti", "cmdi", "lfi", "rfi"} or cwe & {"CWE-89", "CWE-79"}:
        return "injection"
    if tags & {"idor", "authorization"}:
        return "authorization"
    if result.cve:
        return "vulnerable-component"
    if tags & {"exposure", "exposures", "disclosure", "phpinfo", "metrics", "config"} or "exposure" in tid:
        return "exposure"
    if tags & {"misconfig", "misconfiguration", "listing", "ssh", "ssl", "tls"} or tid.startswith(("ssh-", "ssl-", "tls-")):
        return "misconfiguration"
    return "other"


def _remediation(category: str, result_cve: tuple[str, ...], given: str) -> str:
    if given:
        return given
    if result_cve:
        return f"Apply the vendor's security update for {', '.join(result_cve)} or upgrade to a supported version."
    return {
        "authentication": "Change default or weak credentials, and restrict the service to trusted networks.",
        "exposure": "Remove or restrict access to the exposed page or file.",
        "misconfiguration": "Harden the service configuration (disable weak algorithms, listings or legacy features).",
    }.get(category, "Review the finding and its references, then fix or restrict the affected service.")


def _parse_utc(ts: object) -> datetime | None:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        parsed = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None


def _fmt(dt: datetime) -> str:
    """UTC, second precision, fixed width: "2026-11-28T22:40:11Z" (so text order = time order)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc(ts: object, fallback: datetime) -> str:
    """A tool timestamp as UTC text; missing, invalid or zone-less -> fallback (the scan's end)."""
    return _fmt(_parse_utc(ts) or fallback)


def _evidence(detail: str, matched_at: str, tool: str, observed_at: str) -> Evidence:
    """The only way Evidence is built: detail redacted, destination sanitized (SBD-44)."""
    return Evidence(redact_text(detail, MAX_DETAIL_CHARS), sanitize_url(matched_at, MAX_DETAIL_CHARS),
                    clean(tool, 20), observed_at)


def _cap_evidence(evidence: list[Evidence]) -> tuple[Evidence, ...]:
    """At most MAX_EVIDENCE_ITEMS; extra proofs are counted in a last item, never silently lost.

    Example: 60 distinct proofs -> 49 proofs + "… 11 more distinct proof(s) not kept (limit 50)".
    """
    if len(evidence) <= MAX_EVIDENCE_ITEMS:
        return tuple(evidence)
    kept = evidence[:MAX_EVIDENCE_ITEMS - 1]
    rest = evidence[MAX_EVIDENCE_ITEMS - 1:]
    last = max(rest, key=lambda e: e.observed_at)
    note = Evidence(f"… {len(rest)} more distinct proof(s) not kept (limit {MAX_EVIDENCE_ITEMS})",
                    last.matched_at, last.tool, last.observed_at)
    return tuple(kept) + (note,)


def _references(refs: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    for r in refs:
        cleaned = sanitize_url(r, MAX_REFERENCE_CHARS)
        if cleaned and cleaned not in out:
            out.append(cleaned)
        if len(out) == MAX_REFERENCES:
            break
    return tuple(out)


def _make(*, title: str, category: str, severity: str, cvss: float | None, cve: Iterable[str],
          asset: str, port: int | None, protocol: str | None, tool: str, rule_id: str,
          description: str, evidence: list[Evidence], remediation: str, references: Iterable[str],
          uncertain_severity: bool = False) -> Finding:
    """The only way a Finding is built: every scanner-controlled field sanitized and bounded."""
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"invalid severity {severity!r}")
    if category not in CATEGORIES:
        raise ValueError(f"invalid category {category!r}")
    if not _TEMPLATE_ID_RE.match(rule_id):
        raise ValueError("invalid rule_id")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("invalid port")
    if not evidence:
        raise ValueError("a finding needs at least one proof")
    asset = str(ipaddress.ip_address(asset))
    likelihood = risk.default_likelihood(severity)
    impact = risk.DEFAULT_BUSINESS_IMPACT
    times = sorted(_parse_utc(e.observed_at.replace("Z", "+00:00")) or datetime.min.replace(tzinfo=timezone.utc)
                   for e in evidence)
    cves = sorted({c for c in cve if _CVE_RE.fullmatch(c)})[:MAX_CVES]
    return Finding(
        title=redact_text(title, MAX_TITLE_CHARS) or rule_id, category=category, severity=severity,
        cvss=cvss, cve=tuple(cves),
        likelihood=likelihood, business_impact=impact, risk_rating=risk.risk_rating(likelihood, impact),
        asset=asset, port=port, protocol=_proto(protocol),
        tool=clean(tool, 20), rule_id=rule_id,
        description=redact_text(description, MAX_DESCRIPTION_CHARS, multiline=True),
        evidence=_cap_evidence(evidence),
        remediation=redact_text(remediation, MAX_REMEDIATION_CHARS, multiline=True),
        references=_references(references),
        first_seen=_fmt(times[0]), last_seen=_fmt(times[-1]),
        fingerprint=fingerprint(asset, protocol, port, rule_id),
        needs_validation=severity in ("critical", "high") or uncertain_severity,
    )


# --- nuclei --------------------------------------------------------------------------------------

# FTP's built-in anonymous accounts accept any password, so a "weak credential" login with one of
# these names is really anonymous access. Example: ftp-weak-credentials "ftp / 123456" becomes a
# proof on the FTP Anonymous Login finding, not a separate High "credential weakness".
FTP_ANONYMOUS_USERS = frozenset({"ftp", "anonymous"})
_FTP_ANON_NOTE = "anonymous account (accepts any password)"


def _fold_ftp_anonymous(r: NucleiResult) -> tuple[NucleiResult, str | None]:
    """Re-file an anonymous ftp-weak-credentials login under ftp-anonymous-login."""
    if r.template_id != "ftp-weak-credentials":
        return r, None
    user = next((v for k, v in r.meta if k.lower() in _USER_KEYS), "")
    if user.strip().lower() not in FTP_ANONYMOUS_USERS:
        return r, None
    return replace(
        r, template_id="ftp-anonymous-login", name="FTP Anonymous Login", severity="medium",
        cvss_score=None, cvss_metrics=None, cve=(), cwe=(), remediation="",
        description="The FTP server allows anonymous login, so anyone can connect without an account.",
    ), _FTP_ANON_NOTE


def _service_port(r: NucleiResult) -> tuple[int | None, str | None]:
    """The port of the affected service, plus a note when the proof was seen elsewhere.

    Example: CVE-2011-2523 matched on 6200 -> (21, "backdoor shell reachable on port 6200");
    matched on 2121 -> (2121, None): no override without matching evidence.
    """
    override = PORT_OVERRIDES.get(r.template_id)
    if override and r.port == override[1]:
        return override[0], override[2]
    return r.port, None


def _cvss_severity(score: float | None) -> str | None:
    if score is None:
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else \
        "low" if score > 0 else "info"


def _severity(r: NucleiResult) -> tuple[str, bool]:
    """(severity, uncertain). The tool's severity when valid; otherwise from CVSS; otherwise "high".

    Never silently "info": with -s critical,high,medium,low nuclei only reports those levels, so
    anything else is anomalous and fails safe (high + needs_validation, CONVENTIONS §5).
    Examples: "critical" -> ("critical", False); "bogus" + CVSS 9.8 -> ("critical", True);
    "bogus", no CVSS -> ("high", True).
    """
    if r.severity in SEVERITY_ORDER:
        return r.severity, False
    return _cvss_severity(r.cvss_score) or "high", True


def _representative(results: list[NucleiResult]) -> NucleiResult:
    """The result whose metadata describes the finding: highest severity, then highest CVSS,
    then name/description order (deterministic). A Critical finding never keeps a Low result's
    title, CVSS or description."""
    return min(results, key=lambda r: (SEVERITY_ORDER.index(_severity(r)[0]),
                                       -(r.cvss_score if r.cvss_score is not None else -1.0),
                                       r.name, r.description, r.matched_at))


def _protocol(r: NucleiResult, port: int | None) -> str | None:
    if port is None:
        return None
    if r.matched_at.lower().startswith("udp://"):
        return "udp"
    return _PROTOCOL_BY_TYPE.get(r.type)


def from_nuclei(run: NucleiRun, observed_at: datetime | None = None) -> list[Finding]:
    """Group nuclei results into findings: one per host + port + template, many proofs.

    Merge policy for one group: title, description, CVSS, remediation and category come from the
    representative result (_representative); CVEs and references are the union of all results;
    every distinct proof is kept (up to MAX_EVIDENCE_ITEMS, the rest counted).
    """
    fallback = observed_at or datetime.now(timezone.utc)
    groups: dict[str, list[tuple[NucleiResult, int | None, str | None]]] = {}
    for r in run.results:
        if not _TEMPLATE_ID_RE.match(r.template_id):
            continue
        r, note = _fold_ftp_anonymous(r)
        port, port_note = _service_port(r)
        key = fingerprint(r.host, _protocol(r, port), port, r.template_id)
        groups.setdefault(key, []).append((r, port, port_note or note))

    findings: list[Finding] = []
    for items in groups.values():
        results = [i[0] for i in items]
        rep = _representative(results)
        port = items[0][1]
        severity, uncertain = _severity(rep)
        description = rep.description
        if uncertain:
            description = (f"[Severity not reported by nuclei; rated {severity} until validated.] "
                           + description).strip()
        evidence: list[Evidence] = []
        seen: set[tuple[str, str]] = set()
        for r, _, note in items:
            item = _evidence(_evidence_detail(r, note), r.matched_at, "nuclei", _utc(r.timestamp, fallback))
            if (item.detail, item.matched_at) not in seen:
                seen.add((item.detail, item.matched_at))
                evidence.append(item)
        evidence.sort(key=lambda e: e.observed_at)
        category = category_for(rep)
        cves = tuple(dict.fromkeys(c for r in [rep] + results for c in r.cve))
        refs = tuple(dict.fromkeys(x for r in [rep] + results for x in r.references))
        findings.append(_make(
            title=rep.name or rep.template_id, category=category, severity=severity,
            cvss=rep.cvss_score, cve=cves, asset=rep.host, port=port,
            protocol=_protocol(rep, port), tool="nuclei", rule_id=rep.template_id,
            description=description, evidence=evidence,
            remediation=_remediation(category, rep.cve, rep.remediation), references=refs,
            uncertain_severity=uncertain,
        ))
    return sort_findings(findings)


# --- nmap ----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class _ServiceRule:
    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str


_BIND_SHELL = _ServiceRule(
    "cybrx-open-bind-shell", "Open command shell on port {port}", "critical", "exposure",
    "A service on this port gives a command shell to anyone who connects, without logging in.",
    "Stop the process listening on this port, investigate how it got there, and rebuild the host if compromised.")
_TELNET = _ServiceRule(
    "cybrx-telnet-exposed", "Telnet service exposed", "medium", "misconfiguration",
    "Telnet sends logins and data unencrypted, so anyone on the network path can read them.",
    "Disable Telnet and use SSH instead.")
_R_SERVICES = _ServiceRule(
    "cybrx-r-services-exposed", "Legacy remote shell service exposed ({name})", "high", "misconfiguration",
    "rexec, rlogin and rsh send credentials unencrypted and can trust hosts by address alone.",
    "Disable rexec/rlogin/rsh and use SSH instead.")


def _rule_for(service) -> _ServiceRule | None:
    """Which service rule applies. The bind-shell rule needs nmap's own positive identification
    (service name "bindshell" from a probe match), never a word in the product text: a product
    banner saying "root shell" is not proof (H8). Example: 1524/tcp name=bindshell method=probed -> rule."""
    name = service.name.lower()
    if name == "bindshell" and getattr(service, "method", "") != "table":
        return _BIND_SHELL
    if name == "telnet":
        return _TELNET
    if name in ("exec", "login", "shell") and service.port in (512, 513, 514):
        return _R_SERVICES
    return None


def _asset_service(s) -> ServiceInfo:
    return ServiceInfo(s.port, s.protocol, redact_text(s.name, 64), redact_text(s.product, 100),
                       redact_text(s.version, 64))


def from_nmap(run: NmapRun, observed_at: datetime | None = None) -> tuple[list[Asset], list[Finding]]:
    """Asset inventory from nmap, plus findings for services that are risky just by being open.

    Example: 1524/tcp "bindshell — Metasploitable root shell" -> critical "Open command shell on port 1524".
    A host listed twice, or a port listed twice, gives one asset / one finding (merged proofs).
    """
    when = _utc(None, observed_at or datetime.now(timezone.utc))
    services_by_host: dict[str, dict[tuple[int, str], object]] = {}
    for host in run.hosts:
        try:
            address = str(ipaddress.ip_address(host.address))
        except ValueError:
            continue
        bucket = services_by_host.setdefault(address, {})
        for s in host.open_services:
            if s.protocol in NMAP_PROTOCOLS:                # anything else is not a transport: dropped
                bucket.setdefault((s.port, s.protocol), s)

    assets: list[Asset] = []
    groups: dict[str, tuple[_ServiceRule, str, object, list[Evidence]]] = {}
    for address, services in services_by_host.items():
        assets.append(Asset("ip", address, tuple(_asset_service(s) for s in services.values())))
        for s in services.values():
            rule = _rule_for(s)
            if rule is None:
                continue
            banner = " ".join(x for x in (s.name, s.product, s.version) if x)
            proof = _evidence(f"service detected: {redact_text(banner, 200)}", f"{address}:{s.port}", "nmap", when)
            key = fingerprint(address, s.protocol, s.port, rule.rule_id)
            if key in groups:
                if proof not in groups[key][3]:
                    groups[key][3].append(proof)
            else:
                groups[key] = (rule, address, s, [proof])
    findings = [
        _make(title=rule.title.format(port=s.port, name=redact_text(s.name, 30)), category=rule.category,
              severity=rule.severity, cvss=None, cve=(), asset=address, port=s.port,
              protocol=s.protocol, tool="nmap", rule_id=rule.rule_id, description=rule.description,
              evidence=proofs, remediation=rule.remediation, references=())
        for rule, address, s, proofs in groups.values()
    ]
    return assets, sort_findings(findings)


# --- Helpers ---------------------------------------------------------------------------------------

_RISK_ORDER = ("critical", "high", "medium", "low")


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Risk first, then severity, then host and port (CONVENTIONS.md §6)."""
    def key(f: Finding):
        return (_RISK_ORDER.index(f.risk_rating) if f.risk_rating in _RISK_ORDER else 9,
                SEVERITY_ORDER.index(f.severity) if f.severity in SEVERITY_ORDER else 9,
                f.asset, f.port or 0, f.rule_id)
    return sorted(findings, key=key)


def main(argv: list[str] | None = None) -> int:
    """Lab CLI: normalise files saved with --save-raw.

    python -m cybrx.normalize scans/nmap.json scans/nuclei.json
    """
    from cybrx.runners import nmap_runner, nuclei_runner
    from cybrx.runners.common import load_raw

    ap = argparse.ArgumentParser(prog="python -m cybrx.normalize",
                                 description="Turn saved nmap/nuclei runs into findings.")
    ap.add_argument("files", nargs="+", help="files written by a runner's --save-raw")
    args = ap.parse_args(argv)

    findings: list[Finding] = []
    raw_lines = 0
    status = 0
    for path in args.files:
        try:
            record = load_raw(path)
            when = datetime.fromisoformat(record["finished_at"])
            if record["tool"] == "nmap":
                assets, found = from_nmap(nmap_runner.parse(record["output"]), when)
                print(f"{path}: nmap, {len(assets)} host(s), {sum(len(a.services) for a in assets)} open port(s)")
            else:
                parsed = nuclei_runner.parse(record["output"], scanned=record["targets"])
                raw_lines += len(parsed.results)
                found = from_nuclei(parsed, when)
                print(f"{path}: nuclei, {len(parsed.results)} result line(s)")
                dropped = parsed.invalid_lines + parsed.inconsistent + parsed.out_of_scope
                if dropped:
                    print(f"WARNING: {path}: dropped {parsed.invalid_lines} invalid, {parsed.inconsistent} "
                          f"inconsistent and {parsed.out_of_scope} out-of-scope result(s)", file=sys.stderr)
        except ValueError as e:
            # Messages are built by load_raw / the parsers and never contain file content.
            print(f"ERROR: {clean(e, 300)}", file=sys.stderr)
            status = 2
            continue
        findings.extend(found)

    findings = sort_findings(findings)
    print()
    for f in findings:
        where = f"{f.asset}:{f.port}" if f.port else f.asset
        flag = "  [needs validation]" if f.needs_validation else ""
        print(f"RISK {f.risk_rating.upper():<8} SEV {f.severity.upper():<8} {where:<22} {f.title}{flag}")
        for e in f.evidence[:3]:
            print(f"        proof: {e.detail}")
        if len(f.evidence) > 3:
            print(f"        … and {len(f.evidence) - 3} more proof(s)")
    print(f"\n{len(findings)} finding(s)" + (f" from {raw_lines} nuclei result line(s)" if raw_lines else ""))
    return status


if __name__ == "__main__":
    sys.exit(main())
