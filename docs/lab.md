# Lab environment

The only place CybrX may scan during development (SECURITY.md, SBD-07).

## Network

| Item | Value |
|---|---|
| Hypervisor | VirtualBox |
| Lab network | Host-only, `192.168.56.0/24`, no route to the internet |
| Host machine (VirtualBox adapter) | `192.168.56.1` — **excluded from scans** |
| VirtualBox DHCP server | `192.168.56.100` — **excluded from scans** |

## Machines

| Machine | IP | Role | Notes |
|---|---|---|---|
| Kali | `192.168.56.103` | Scanner + Docker host | Adapter 1 NAT (updates), Adapter 2 host-only. `net.ipv4.ip_forward = 0` |
| Metasploitable 2 | `192.168.56.104` | Network target | Host-only only. Login `msfadmin` / `msfadmin` (lab only) |
| OWASP Juice Shop | `192.168.56.103:3000` | Web target (Docker on Kali) | `bkimminich/juice-shop`, bound to the host-only IP |
| DVWA | `192.168.56.103:8080` | Web target (Docker on Kali) | `vulnerables/web-dvwa`; run `/setup.php` once; login `admin` / `password` (lab only) |

Web targets are bound to the host-only IP, not `localhost`, because the scope guard always blocks loopback (SBD-02).

## Lab scope (used by tests and `cybrx scan`)

```
allow: 192.168.56.0/24
deny:  192.168.56.1, 192.168.56.100
```

## Baseline (Phase 0 gate, 2026-11-16)

`nmap -sV 192.168.56.104` (nmap 7.99) found 23 open TCP ports, including:
21 vsftpd 2.3.4 · 22 OpenSSH 4.7p1 · 23 telnetd · 80 Apache 2.2.8 · 139/445 Samba 3.x–4.x ·
1524 bindshell · 3306 MySQL 5.0.51a · 5432 PostgreSQL 8.3 · 5900 VNC · 6667 UnrealIRCd · 8180 Tomcat.
Phase 1 scans should find at least these.

## Snapshots

Take a snapshot of Kali and Metasploitable after Phase 0 passes (e.g. `clean-lab-2026-11-16`) and restore it if a scan breaks a target.

## Run mode

`CYBRX_MODE=development` is the default: the scope guard blocks everything outside `CYBRX_LAB_NETWORKS`
(default `192.168.56.0/24`), whatever a scope allows (SBD-07). Never set `CYBRX_MODE=production` on the lab Kali.

## Raw scan files (`--save-raw`)

`scans/*.json` hold **working passwords and command output**. They are created owner-only (folder 0700,
files 0600), never pushed (`.gitignore`), and kept `CYBRX_RAW_RETENTION_DAYS` days (default 30, SBD-45).
After that the normaliser refuses them. Delete expired files with:
```
python -m cybrx.runners.common purge scans/
```
Never paste or upload these files to an AI assistant or a chat.

## Findings database (task 1.5)

Store saved runs in the lab database (`scans/cybrx.db`, owner-only, never pushed):
```
python -m cybrx.store --db scans/cybrx.db --group metasploitable scans/nmap-1.json scans/nuclei-1.json
```
Run it again after a new scan: existing findings are **updated** (`last_seen` moves on), never duplicated.
*Example:* first import "24 new, 0 updated"; after a re-scan "0 new, 24 updated" (plus any genuinely new findings).

## Report (task 1.6)

Build the HTML report from the database, in either layout. Reports go into an owner-only folder (`chmod 700`)
that is not a symlink; files are written atomically and owner-only:
```
python -m cybrx.report --db scans/cybrx.db --group metasploitable --layout host --out scans/reports/host.html
python -m cybrx.report --db scans/cybrx.db --group metasploitable --layout vuln --out scans/reports/vuln.html
```
- Default: **internal draft**, always marked "INTERNAL DRAFT — not for customer delivery".
- `--final`: the **customer report**, always complete (no status filter). Refused (exit code 3, nothing written)
  while any High/Critical finding is not in status `verified` (accepted-risk is not a verification), or any stored
  value fails the report's checks. Validate first: status `verified` or `false-positive` (`Store.set_status`;
  a CLI for it comes with task 1.7). Moving a finding out of `verified` makes it need validation again.
- `--print`: every finding, proof and reference open, for printing / PDF.


## One command (task 1.7)

```
python -m cybrx scan --group metasploitable --targets 192.168.56.104 --by "Lab Owner"
```
Runs scope check → nmap → nuclei → normalize → store (`scans/cybrx.db`) → two draft reports (`scans/reports/`),
and writes every step to the audit log (`scans/audit.log`). Options: `--depth quick|standard|thorough`,
`--speed gentle|normal|fast` (SPEC §7a), `--hours` (lab authorisation, default 4). Exit code 0 = done,
1 = a tool was stopped (partial results), 2 = error or nothing in scope.

Then validate and build the customer report:
```
python -m cybrx findings --group metasploitable                  # IDs; * = High/Critical not verified
python -m cybrx set-status --group metasploitable --finding <ID> --status verified --by "Lab Owner"
python -m cybrx report --group metasploitable --final            # refused (exit 3) until all * are verified
python -m cybrx audit-verify                                     # checks the audit log hash chain
```
`--by` is a person's name (letters, spaces, `. ' -`). A task-1.5 database is upgraded automatically (schema 2).

Rules worth knowing (task 1.7 review):
- **One audit log per database:** `audit.log` next to the database (e.g. `scans/audit.log`). The database
  records it; another `--audit` file is refused.
- **Private files:** the `scans` folder must be `chmod 700` and the database `chmod 600`; CybrX refuses shared ones.
- **Partial scans:** if a tool exits with an error, is stopped, skipped, or its output is cut or unreadable, the
  scan is stored as `partial` (exit code 1, reasons in the audit log). A customer report needs the latest scan to
  be complete, with its scope and profile recorded.
- **Customer reports** are built only by `python -m cybrx report --final` (audited). `python -m cybrx.report`
  builds drafts.
- **Lab networks:** `CYBRX_LAB_NETWORKS` may only list private ranges (10/8, 172.16/12, 192.168/16, fc00::/7)
  no larger than a /16, outside the always-deny list; anything else stops CybrX at start. A private range can
  still be a real company network, so keep the lab VMs on a host-only network with no route out: that
  network setting, not CybrX, is the independent control.
