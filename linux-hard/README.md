# Linux Hard — Memory Forensics & Advanced Exploitation Write-ups

Hands-on **Hard-tier** Linux challenges from the **CICSA** course labs (Part 1: Threats and Vulnerability Management), the step up from the [Linux Intermediate](../linux-intermediate/) series. These go deeper — live memory forensics, advanced process/state analysis, and multi-stage exploitation — the kind of work a senior analyst or incident responder does.

> Flags are redacted (`CTF{REDACTED}`) in both the text and the screenshots, and any recovered secret (passwords, tokens, encoded blobs) is redacted too. These write-ups document the method, not the answers.

**Status:** 🔄 in progress, updated as I complete more levels.

## Progress

| # | Level | Technique | MITRE | Status | Write-up |
|---|---|---|---|---|---|
| 37 | Volatile Memory Forensics | Dump a daemon's **heap** via `/proc/$PID/mem` to recover a token held only in RAM | T1003.007 · T1140 | ✅ Solved | [link](linux-hard-level-37-volatile-memory-forensics.md) |

**Totals:** 1 solved · 1 attempted

Each write-up includes a **Trail** diagram (clue → flag, including wrong turns) and a blue-team detection/mitigation section. Multi-stage labs are documented as a **phased walkthrough**.

## Skills covered
- **Volatile memory forensics:** enumerating processes (`ps`), mapping a process's memory with `/proc/$PID/maps`, dumping the `[heap]` region from `/proc/$PID/mem`, and carving secrets out of a RAM dump (`strings`).
- **Live-process credential recovery:** recognising that on-disk anti-forensics (wiped args, deleted files) doesn't protect a secret that must exist decoded in RAM at runtime.

## Why this matters for SOC work
Volatile-memory acquisition and analysis is core incident-response tradecraft — on a real host you capture RAM (LiME, AVML, `/proc/kcore`) and carve artifacts with Volatility. These labs are a hands-on version: they show both how an attacker pulls a secret out of a running process and how a defender would detect it (ptrace/`/proc/<pid>/mem` access monitoring, `kernel.yama.ptrace_scope` hardening, running sensitive services under isolated accounts).
