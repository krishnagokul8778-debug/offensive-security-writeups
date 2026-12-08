# Linux Intermediate — Privilege Escalation & Forensics Write-ups

Hands-on Linux challenges from the **CICSA** course labs (Part 1: Threats and Vulnerability Management), one tier up from the [Linux Fundamentals](../linux-fundamentals/) series. These focus on **local privilege escalation** and **host/artifact forensics** — the attacker and incident-response skills a SOC analyst needs to recognise and investigate.

> Flags are redacted (`CTF{REDACTED}`) in both the text and the screenshots, and any encoded form of a flag (base64/hex tokens) is redacted too. These write-ups document the method, not the answers.

**Status:** 🔄 in progress, updated as I complete more levels.

## Progress

| # | Level | Technique | MITRE | Status | Write-up |
|---|---|---|---|---|---|
| 26 | Scheduled Task PrivEsc | World-writable script run by root's **cron** | T1053.003 | ✅ Solved | [link](linux-intermediate-level-26-scheduled-task-privesc.md) |
| 27 | SUID GTFOBins PrivEsc | Misconfigured **SUID** binary (root `vi` wrapper) | T1548.001 | ✅ Solved | [link](linux-intermediate-level-27-suid-gtfobins-privesc.md) |
| 28 | Restricted Sudo Execution | **Sudo** NOPASSWD script + argument injection | T1548.003 | ✅ Solved | [link](linux-intermediate-level-28-restricted-sudo-execution.md) |
| 29 | Git Forensics & Reflog | Recover a purged commit via **reflog** / dangling objects | T1552.001 | ✅ Solved | [link](linux-intermediate-level-29-git-forensics-reflog.md) |
| 30 | Crash Dump & Swap Analysis | Recover a secret from a **Vim crash swap** file | T1552.001 | ✅ Solved | [link](linux-intermediate-level-30-crash-dump-swap-analysis.md) |
| 31 | Advanced Bash Automation | **Bash loop** computing algorithm-derived archive passwords at scale | T1059.004 · T1552.001 | ✅ Solved | [link](linux-intermediate-level-31-bash-automation.md) |
| 33 | SUID Subshell & PATH Hijack | **PATH hijack** of a SUID tool's bare-name helper call | T1574.007 · T1548.001 | ✅ Solved | [link](linux-intermediate-level-33-suid-subshell-path-hijack.md) |
| 34 | Microservice REST API Handshake | **API abuse** — client-set role header + leaked payload (OWASP API2/API5) | T1190 · T1528 | ✅ Solved | [link](linux-intermediate-level-34-microservice-rest-api-handshake.md) |
| 35 | Wildcard Expansion Flag Abuse | **`tar` wildcard injection** via crafted filenames in a root cron job | T1053.003 · T1059.004 | ✅ Solved | [link](linux-intermediate-level-35-wildcard-expansion-tar-injection.md) |
| 36 | Horizontal PrivEsc & Credential Hunting | Decode a leaked **base64 DB connection string**, pivot user with `su` | T1552.001 · T1140 · T1078 | ✅ Solved | [link](linux-intermediate-level-36-horizontal-privesc-credential-hunting.md) |

**Totals:** 10 solved · 10 attempted

> ➡️ The next tier — **Hard** (memory forensics and beyond) — is in [**Linux Hard**](../linux-hard/).

Each write-up includes a **Trail** diagram: the path from the starting clue to the flag, including wrong turns, plus a blue-team detection/mitigation section.

## Skills covered
- **Privilege escalation enumeration:** cron (`/etc/cron*`), SUID (`find / -perm -4000`), sudo rights (`sudo -l`), world-writable files.
- **Exploitation primitives:** writable-script injection, GTFOBins (SUID/sudo binary abuse), unquoted-variable argument injection.
- **Git forensics:** `git reflog`, `git fsck --dangling`, recovering commits erased by `git reset --hard`.
- **Host/artifact forensics:** Vim swap (`.swp`) recovery, `strings` on crash dumps, recognising and decoding base64/hex tokens.
- **Shell automation:** Bash `for` loops, variables and command substitution (`$(…)`), `md5sum`/`cut` for derived passwords, scripted `unzip -P` extraction at scale, `grep -rn` triage.
- **Execution-flow hijacking:** `$PATH` interception against a SUID binary that calls helpers by bare name (`strings` to find the call, plant a fake earlier in `$PATH`).
- **API / web-service exploitation:** probing an internal REST API with `curl` (methods, headers, JSON body), multi-step token handshakes, and OWASP API-Top-10 flaws — broken authentication and client-controlled authorization (role-as-header).
- **Wildcard / argument injection:** abusing shell `*` expansion so attacker-named files become `tar` options (`--checkpoint-action=exec=…`) in a root cron job (GTFOBins).
- **Credential hunting & lateral movement:** finding secrets in hidden config/`.env` files, decoding base64 connection strings, and pivoting between users with `su` (horizontal privesc).

## Why this matters for SOC work
These are the exact weaknesses a SOC analyst triages: a cron/SUID/sudo misconfiguration that lets a user become root, a credential committed to git and "deleted," or a secret left behind in a crash dump. Each write-up pairs the offensive method with the **detection and mitigation** a defender would apply — baselining SUID files, auditing sudoers, file-integrity monitoring on cron directories, secret-scanning in CI, and rotating any credential that leaks. Knowing how the attack works is what lets you write the detection for it.
