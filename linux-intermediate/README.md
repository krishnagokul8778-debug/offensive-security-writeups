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

**Totals:** 6 solved · 6 attempted

Each write-up includes a **Trail** diagram: the path from the starting clue to the flag, including wrong turns, plus a blue-team detection/mitigation section.

## Skills covered
- **Privilege escalation enumeration:** cron (`/etc/cron*`), SUID (`find / -perm -4000`), sudo rights (`sudo -l`), world-writable files.
- **Exploitation primitives:** writable-script injection, GTFOBins (SUID/sudo binary abuse), unquoted-variable argument injection.
- **Git forensics:** `git reflog`, `git fsck --dangling`, recovering commits erased by `git reset --hard`.
- **Host/artifact forensics:** Vim swap (`.swp`) recovery, `strings` on crash dumps, recognising and decoding base64/hex tokens.
- **Shell automation:** Bash `for` loops, variables and command substitution (`$(…)`), `md5sum`/`cut` for derived passwords, scripted `unzip -P` extraction at scale, `grep -rn` triage.

## Why this matters for SOC work
These are the exact weaknesses a SOC analyst triages: a cron/SUID/sudo misconfiguration that lets a user become root, a credential committed to git and "deleted," or a secret left behind in a crash dump. Each write-up pairs the offensive method with the **detection and mitigation** a defender would apply — baselining SUID files, auditing sudoers, file-integrity monitoring on cron directories, secret-scanning in CI, and rotating any credential that leaks. Knowing how the attack works is what lets you write the detection for it.
