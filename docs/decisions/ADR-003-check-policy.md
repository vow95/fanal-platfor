# ADR-003: Which checks run by default

**Status:** Accepted, 2026-11-28 (after the first full nuclei scan of the lab, task 1.3)

## Context
The first full nuclei scan of Metasploitable 2 (31 results) showed three kinds of check that behave very
differently on a customer's real systems:

| Kind | Examples from the scan | What it does to the target |
|---|---|---|
| Default passwords | `ftp-weak-credentials`, `postgres-default-logins`, `vnc-default-login` (tag `default-login`) | Tries a short list of known vendor defaults. A few failed logins. |
| Deep credential guessing | templates tagged `brute-force` / `bruteforce` | Tries long wordlists. Can lock out real user accounts. |
| Exploit-style | `CVE-2011-2523` (opened a root shell on port 6200), `CVE-2004-2687` (ran a command), `CVE-2012-1823` (sent PHP code), `CVE-2020-1938` (read a file) | Proves the flaw by using it. |

None of the exploit-style templates is tagged `intrusive`, so tag filters alone do not separate them.

## Decision
1. **Default-password checks are always on**, in every scan profile (SPEC §7a).
2. **Deep credential guessing is opt-in.** The `brute-force` / `bruteforce` tags stay excluded unless the customer
   enables "deep credential testing" for the engagement; the opt-in is recorded with the authorisation.
3. **Exploit-style checks are opt-in.** They are excluded unless the customer enables "exploit verification" for
   the engagement; the opt-in is recorded with the authorisation. Because tags do not identify them, CybrX keeps
   its own reviewed list of exploit-style template IDs (to be built in Phase 2, starting with the four above).
   Until that list exists, Phase 1 only scans the lab.
4. `dos`, `intrusive` and `fuzz` stay excluded with no opt-in in this project.

## Consequences
- Findings from default-password checks contain working credentials: evidence must mask passwords
  (CONVENTIONS.md, `evidence`; SBD-44). *Example:* `msfadmin / m*****`.
- Exploit output (e.g. `/etc/passwd` lines from the vsftpd check) is never stored verbatim; evidence records a
  fixed summary instead: "[command output removed: 1 passwd-style line]" or "[command output not stored: 2 value(s)]".
  This applies to the four IDs above and to any template tagged `rce`, `cmdi`, `backdoor`, `code-execution`,
  `lfi` or `file-read`. Version matches are still shown ("version detected: 3.0.20").
- The vsftpd proof is moved from port 6200 to the FTP service on 21 only when nuclei reports it on 6200 (the
  backdoor's fixed port); a match on any other port keeps that port.
- Exploit-style results can depend on the target's state: the vsftpd check found the backdoor once and missed it
  eight minutes later (port 6200 likely still held by the first shell). High/Critical findings therefore keep
  `needs_validation` until re-checked.
- FTP's built-in anonymous accounts (`ftp`, `anonymous`) accept any password, so an `ftp-weak-credentials` login
  with one of them is anonymous access, not a weak password. The normalizer files it as a proof on
  `ftp-anonymous-login` (Medium) instead of a High credential finding. *Example:* the first lab run had four
  "ftp / <any password>" logins; they now appear under FTP Anonymous Login. Real logins (`msfadmin / m*****`)
  stay in their own High finding.
- Customers may see failed-login entries in their logs from default-password checks; the report appendix says so.
