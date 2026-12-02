"""Customer-selectable scan profiles (SPEC.md §7a, D-11): depth x speed -> fixed runner options.

Customers (and the CLI) pick a preset; they never pass tool flags. Every preset maps to options the
runners already validate, and server-side caps from config always win.

| Depth     | nmap ports   | nuclei severities          | time limit per tool |
| quick     | top 100      | critical, high             | 30 min              |
| standard  | top 1000     | critical, high, medium, low| 1 h                 |
| thorough  | all 65,535   | + info                     | 2 h (config maximum)|

| Speed   | nmap | nuclei rate limit / concurrency |
| gentle  | T2   | 10 req/s, 2                     |
| normal  | T3   | 50 req/s, 10                    |
| fast    | T4   | 150 req/s, 25 (hard maximum)    |

Example: options("quick", "fast") -> nmap top 100 ports at T4; nuclei critical+high at 150 req/s.
Default-login checks run in every profile; brute-force and exploit-style checks are in none (ADR-003).
"""

from __future__ import annotations

from dataclasses import dataclass

from cybrx import config
from cybrx.runners.nmap_runner import NmapOptions
from cybrx.runners.nuclei_runner import NucleiOptions

DEPTHS = ("quick", "standard", "thorough")
SPEEDS = ("gentle", "normal", "fast")
DEFAULT_DEPTH = "standard"
DEFAULT_SPEED = "normal"

_DEPTH = {
    "quick":    {"top_ports": 100,  "ports": None,      "severities": ("critical", "high"),                  "seconds": 1800},
    "standard": {"top_ports": None, "ports": None,      "severities": ("critical", "high", "medium", "low"),  "seconds": 3600},
    "thorough": {"top_ports": None, "ports": "1-65535", "severities": ("critical", "high", "medium", "low", "info"),
                 "seconds": 7200},
}
_SPEED = {
    "gentle": {"timing": "T2", "rate_limit": 10,  "concurrency": 2},
    "normal": {"timing": "T3", "rate_limit": 50,  "concurrency": 10},
    "fast":   {"timing": "T4", "rate_limit": 150, "concurrency": 25},
}


@dataclass(frozen=True)
class Profile:
    """The runner options for one depth + speed choice."""

    depth: str
    speed: str
    nmap: NmapOptions
    nuclei: NucleiOptions


def options(depth: str = DEFAULT_DEPTH, speed: str = DEFAULT_SPEED) -> Profile:
    """Map a preset to runner options; anything that is not a preset is refused (ValueError)."""
    if depth not in DEPTHS:
        raise ValueError(f"depth must be one of {DEPTHS}")
    if speed not in SPEEDS:
        raise ValueError(f"speed must be one of {SPEEDS}")
    d, s = _DEPTH[depth], _SPEED[speed]
    nmap = NmapOptions(ports=d["ports"], top_ports=d["top_ports"], timing=s["timing"],
                       max_runtime_seconds=min(d["seconds"], config.NMAP_MAX_RUNTIME_SECONDS))
    nuclei = NucleiOptions(severities=d["severities"], rate_limit=s["rate_limit"], concurrency=s["concurrency"],
                           max_runtime_seconds=min(d["seconds"], config.NUCLEI_MAX_RUNTIME_SECONDS))
    return Profile(depth, speed, nmap, nuclei)
