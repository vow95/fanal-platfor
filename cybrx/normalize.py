"""Normalizer (SPEC.md task 1.4): turn tool output into Findings (CONVENTIONS.md §5).

Nothing downstream (store, report) reads raw tool output, only these Findings.

- One finding per host + port + check (fingerprint); every repeated match becomes an
  evidence item under it (D-13). Example: 8 x ftp-weak-credentials on 192.168.56.104:21
  -> 1 finding with 8 proofs.
- Evidence is redacted before it exists (SBD-44): passwords reduced to their first character
  and a fixed "*****" ("msfadmin" -> "m*****", length hidden), /etc/passwd-style command
  output replaced by a summary, long values cut.
- High/Critical findings start with needs_validation = True (SPEC.md §6, step 4).
- nmap output gives the asset inventory, plus findings for a few services that are risky
  just by being open (a root bind shell, telnet, r-services) that nuclei does not flag.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Iterable

from cybrx import risk
from cybrx.runners.nmap_runner import NmapRun
from cybrx.runners.nuclei_runner import NucleiResult, NucleiRun

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("injection", "authentication", "authorization", "misconfiguration",
              "exposure", "vulnerable-component", "other")
MAX_EVIDENCE_ITEMS = 50
MAX_DETAIL_CHARS = 300

# Checks whose proof lands on a different port than the vulnerable service.
# CVE-2011-2523: the trigger goes to FTP (21); the backdoor then opens a root shell on 6200,
# which is where nuclei reports the match. The finding belongs to the FTP service.
PORT_OVERRIDES = {"CVE-2011-2523": (21, "backdoor shell reachable on port {port}")}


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


def fingerprint(asset: str, port: int | None, rule_id: str) -> str:
    """sha256(asset + "|" + str(port) + "|" + rule_id) (CONVENTIONS.md §5)."""
    return hashlib.sha256(f"{asset}|{port}|{rule_id}".encode()).hexdigest()


# --- Redaction (SBD-44) ------------------------------------------------------------------------

_SECRET_KEY_RE = re.compile(r"pass|pwd|secret|token|key|cred|auth", re.I)
_PASSWD_LINE_RE = re.compile(r"^[A-Za-z0-9_.-]+:[^:\n]*:\d+:\d+:[^:\n]*:[^:\n]*:[^:\n]*$", re.M)
_INLINE_SECRET_RE = re.compile(r"(?i)\b(password|passwd|pwd|pass|token|secret|api[_-]?key)\s*[=:]\s*([^\s&;,]+)")


def mask(value: str) -> str:
    """Keep only the first character, then a fixed 5 stars, so the length is hidden too.

    Example: "msfadmin" -> "m*****", "123456" -> "1*****", "ab" -> "a*****", "" -> "".
    (Showing the last character and the length gave weak passwords away: "1****6" is 123456.)
    """
    value = str(value)
    return value[:1] + "*****" if value else ""


def redact_text(text: str) -> str:
    """Remove command output and secrets from a tool string.

    Example: "root:x:0:0:root:/root:/bin/bash" -> "[command output removed: 1 passwd-style line]";
             "password=hunter2" -> "password=h*****2".
    """
    n = len(_PASSWD_LINE_RE.findall(text))
    if n:
        return f"[command output removed: {n} passwd-style line{'s' if n != 1 else ''}]"
    text = _INLINE_SECRET_RE.sub(lambda m: f"{m.group(1)}={mask(m.group(2))}", text)
    return text if len(text) <= MAX_DETAIL_CHARS else text[:MAX_DETAIL_CHARS] + "…"


_USER_KEYS = ("username", "usernames", "user", "users", "login")
# Variables nuclei fills in for every request: not evidence, only noise in a report.
_NOISE_KEYS = {"fqdn", "host", "hostname", "port", "ip", "baseurl", "rooturl", "scheme", "input",
               "dn", "rdn", "tld", "sd", "url", "domain", "interactsh-url"}
_VERSION_RE = re.compile(r"^v?\d+(\.\d+){1,3}[a-z0-9.-]*$", re.I)


def _evidence_detail(result: NucleiResult, extra: str | None = None) -> str:
    """One readable, redacted line of proof.

    Examples: "login accepted: postgres / p*****; database: template1";
    "version detected: 2.3.4 (version match, not an active test)";
    "confirmed by check CVE-2004-2687".
    """
    parts: list[str] = []
    meta = {k: v for k, v in result.meta if k.lower() not in _NOISE_KEYS}
    user = next((meta[k] for k in meta if k.lower() in _USER_KEYS), None)
    password = next((meta[k] for k in meta if _SECRET_KEY_RE.search(k)), None)
    if user is not None or password is not None:
        shown_pw = mask(password) if password else "(empty password)"
        parts.append(f"login accepted: {user if user is not None else '(password only)'} / {shown_pw}")
    for k, v in meta.items():
        if k.lower() in _USER_KEYS or _SECRET_KEY_RE.search(k):
            continue
        parts.append(f"{k}: {redact_text(v)}")
    extracted = [e for e in result.extracted_results if e.strip()]
    if extracted:
        joined = "\n".join(extracted)
        if _PASSWD_LINE_RE.search(joined):
            parts.append(redact_text(joined))
        elif all(_VERSION_RE.match(e.strip()) for e in extracted):
            parts.append(f"version detected: {', '.join(e.strip() for e in extracted)} "
                         "(version match, not an active test)")
        else:
            parts.append("extracted: " + redact_text(", ".join(extracted)))
    if result.matcher_name:
        parts.append(f"matcher: {result.matcher_name}")
    if extra:
        parts.append(extra)
    detail = "; ".join(parts) or f"confirmed by check {result.template_id}"
    return detail if len(detail) <= MAX_DETAIL_CHARS else detail[:MAX_DETAIL_CHARS] + "…"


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


def _utc(ts: str | None, fallback: datetime) -> str:
    if ts:
        try:
            parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if parsed.tzinfo is not None:
                return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass
    return fallback.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _make(*, title: str, category: str, severity: str, cvss: float | None, cve: tuple[str, ...],
          asset: str, port: int | None, protocol: str | None, tool: str, rule_id: str,
          description: str, evidence: list[Evidence], remediation: str, references: tuple[str, ...]) -> Finding:
    likelihood = risk.default_likelihood(severity)
    impact = risk.DEFAULT_BUSINESS_IMPACT
    times = sorted(e.observed_at for e in evidence)
    return Finding(
        title=title, category=category, severity=severity, cvss=cvss, cve=cve,
        likelihood=likelihood, business_impact=impact, risk_rating=risk.risk_rating(likelihood, impact),
        asset=asset, port=port, protocol=protocol, tool=tool, rule_id=rule_id,
        description=description, evidence=tuple(evidence[:MAX_EVIDENCE_ITEMS]),
        remediation=remediation, references=references,
        first_seen=times[0], last_seen=times[-1],
        fingerprint=fingerprint(asset, port, rule_id),
        needs_validation=severity in ("critical", "high"),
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


def from_nuclei(run: NucleiRun, observed_at: datetime | None = None) -> list[Finding]:
    """Group nuclei results into findings: one per host + port + template, many proofs."""
    fallback = observed_at or datetime.now(timezone.utc)
    groups: dict[str, list[tuple[NucleiResult, int | None, str | None]]] = {}
    for r in run.results:
        r, note = _fold_ftp_anonymous(r)
        port = r.port
        if r.template_id in PORT_OVERRIDES and r.port != PORT_OVERRIDES[r.template_id][0]:
            port, template = PORT_OVERRIDES[r.template_id]
            note = template.format(port=r.port)
        groups.setdefault(fingerprint(r.host, port, r.template_id), []).append((r, port, note))

    findings: list[Finding] = []
    for items in groups.values():
        first, port, _ = items[0]
        severity = min((i[0].severity if i[0].severity in SEVERITY_ORDER else "info" for i in items),
                       key=SEVERITY_ORDER.index)
        evidence: list[Evidence] = []
        seen: set[tuple[str, str]] = set()
        for r, _, note in items:
            item = Evidence(_evidence_detail(r, note), r.matched_at, "nuclei", _utc(r.timestamp, fallback))
            if (item.detail, item.matched_at) not in seen:
                seen.add((item.detail, item.matched_at))
                evidence.append(item)
        category = category_for(first)
        findings.append(_make(
            title=first.name or first.template_id, category=category, severity=severity,
            cvss=first.cvss_score, cve=first.cve, asset=first.host, port=port,
            protocol="tcp" if port is not None else None, tool="nuclei", rule_id=first.template_id,
            description=first.description, evidence=evidence,
            remediation=_remediation(category, first.cve, first.remediation), references=first.references,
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
    name, product = service.name.lower(), service.product.lower()
    if name == "bindshell" or "root shell" in product:
        return _BIND_SHELL
    if name == "telnet":
        return _TELNET
    if name in ("exec", "login", "shell") and service.port in (512, 513, 514):
        return _R_SERVICES
    return None


def from_nmap(run: NmapRun, observed_at: datetime | None = None) -> tuple[list[Asset], list[Finding]]:
    """Asset inventory from nmap, plus findings for services that are risky just by being open.

    Example: 1524/tcp "bindshell — Metasploitable root shell" -> critical "Open command shell on port 1524".
    """
    when = _utc(None, observed_at or datetime.now(timezone.utc))
    assets: list[Asset] = []
    findings: list[Finding] = []
    for host in run.hosts:
        services = tuple(ServiceInfo(s.port, s.protocol, s.name, s.product, s.version) for s in host.open_services)
        assets.append(Asset("ip", host.address, services))
        for s in host.open_services:
            rule = _rule_for(s)
            if rule is None:
                continue
            banner = " ".join(x for x in (s.name, s.product, s.version) if x)
            findings.append(_make(
                title=rule.title.format(port=s.port, name=s.name), category=rule.category,
                severity=rule.severity, cvss=None, cve=(), asset=host.address, port=s.port,
                protocol=s.protocol, tool="nmap", rule_id=rule.rule_id, description=rule.description,
                evidence=[Evidence(f"service detected: {redact_text(banner)}", f"{host.address}:{s.port}", "nmap", when)],
                remediation=rule.remediation, references=(),
            ))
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
    for path in args.files:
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
    return 0


if __name__ == "__main__":
    sys.exit(main())
