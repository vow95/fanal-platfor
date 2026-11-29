# ADR-004: Should the fingerprint include the protocol?

**Status:** Accepted, 2026-11-29 (raised by the independent review of task 1.4, item H6; approved by the project owner before task 1.5).

## Context
CONVENTIONS.md §5 fixes `fingerprint = sha256(asset + "|" + str(port) + "|" + rule_id)`. The protocol
(`tcp` / `udp`) is not part of it. Task 1.4 now records the protocol correctly on each Finding (from nmap,
or from the nuclei result type: `http`/`network`/`javascript` → `tcp`, `dns` → `udp`, unknown → none).

*Example of the conflict:* one host runs DNS on 53/tcp and 53/udp, and the same check flags both.
Both findings get the same fingerprint, so from task 1.5 on the store would treat them as one finding.

## Options
1. **Keep the formula** (today). Simple and stable. TCP and UDP findings for the same port + check merge.
   Rare in practice: nuclei and our nmap rules are TCP-only in Phase 1.
2. **Add the protocol:** `sha256(asset|protocol|port|rule_id)`. Correct for mixed TCP/UDP. Every
   fingerprint changes, so it must be decided **before task 1.5 stores anything**.

## Decision
Option 2: `fingerprint = sha256(asset + "|" + protocol + "|" + str(port) + "|" + rule_id)`, with an empty
protocol when it is unknown. Implemented in task 1.4 (`normalize.fingerprint`) before task 1.5 stores anything,
so no migration is needed. *Example:* telnet flagged on 23/tcp and 23/udp → two findings, two fingerprints.
