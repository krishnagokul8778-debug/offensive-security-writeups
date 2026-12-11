# Linux Hard — Memory Forensics & Advanced Exploitation Write-ups

Hands-on **Hard-tier** Linux challenges from the **CICSA** course labs (Part 1: Threats and Vulnerability Management), the step up from the [Linux Intermediate](../linux-intermediate/) series. These go deeper — live memory forensics, advanced process/state analysis, and multi-stage exploitation — the kind of work a senior analyst or incident responder does.

> Flags are redacted (`CTF{REDACTED}`) in both the text and the screenshots, and any recovered secret (passwords, tokens, encoded blobs) is redacted too. These write-ups document the method, not the answers.

**Status:** 🔄 in progress, updated as I complete more levels.

## Progress

| # | Level | Technique | MITRE | Status | Write-up |
|---|---|---|---|---|---|
| 37 | Volatile Memory Forensics | Dump a daemon's **heap** via `/proc/$PID/mem` to recover a token held only in RAM | T1003.007 · T1140 | ✅ Solved | [link](linux-hard-level-37-volatile-memory-forensics.md) |
| 38 | Network Pivoting & Handshake | Enumerate loopback listeners (`ss`), reach an isolated internal API, and forge a predictable `sha256(date)` signature token to authenticate | T1049 · T1046 · T1190 | ✅ Solved | [link](linux-hard-level-38-network-pivoting-sha256-handshake.md) |
| 39 | In-Memory Datastore Forensics | Catch a fake Redis (a protocol **emulator**) with `ps aux`, speak its inline protocol, enumerate the 16 DBs, and decode the hidden vault key | T1057 · T1046 · T1140 | ✅ Solved | [link](linux-hard-level-39-in-memory-datastore-forensics.md) |
| 40 | Advanced Host Persistence | Audit custom **systemd** units, find the planted `.service`, follow its `EnvironmentFile=` to the attacker's beacon secret | T1543.002 · T1036 · T1562.001 | ✅ Solved | [link](linux-hard-level-40-advanced-host-persistence.md) |
| 41 | Binary Journal Reconstruction | Find a purged log's **sequence gap**, carve its fixed 64-byte packet from a binary journal, and XOR-decode it (key recovered from known-plaintext padding) | T1070 · T1140 | ✅ Solved | [link](linux-hard-level-41-binary-journal-reconstruction.md) |
| 42 | Restricted Shell Jailbreak | Escape an `rbash` jail via a whitelisted `awk`, restore `PATH`, audit **SUID** binaries, and run the elevated reader for a root-only file | T1548.001 · T1059 · T1083 | ✅ Solved | [link](linux-hard-level-42-restricted-shell-jailbreak.md) |
| 43 | Shared Library Interposition | Hijack a SUID binary's `dlopen()` of a **world-writable** library path by planting a malicious `.so` with a `constructor` that runs as root | T1574.006 · T1548.001 · T1059 | ✅ Solved | [link](linux-hard-level-43-shared-library-interposition.md) |
| 44 | Kernel Privilege Architecture | Script a socket client to pass a **timed** kernel-internals quiz — capabilities, UID transitions, namespaces, auxv/`AT_SECURE`, seccomp BPF | T1548 · T1134 | ✅ Solved | [link](linux-hard-level-44-kernel-privilege-architecture.md) |
| 45 | The Grand Capstone | **Full 5-stage chain:** socket recon → reassemble shattered logs (bash pipeline) → pivot to operator → `sudo find` GTFOBins → decrypt AES vault | T1046 · T1070 · T1078 · T1548.003 · T1555 | ✅ Solved | [link](linux-hard-level-45-the-grand-capstone.md) |

**Totals:** 9 solved · 9 attempted · **series complete (incl. the 350-pt capstone)**

Each write-up includes a **Trail** diagram (clue → flag, including wrong turns) and a blue-team detection/mitigation section. Multi-stage labs are documented as a **phased walkthrough**.

## Skills covered
- **Volatile memory forensics:** enumerating processes (`ps`), mapping a process's memory with `/proc/$PID/maps`, dumping the `[heap]` region from `/proc/$PID/mem`, and carving secrets out of a RAM dump (`strings`).
- **Live-process credential recovery:** recognising that on-disk anti-forensics (wiped args, deleted files) doesn't protect a secret that must exist decoded in RAM at runtime.
- **Network pivoting & weak auth:** enumerating local socket listeners (`ss -tlnp`), reaching services on isolated loopback addresses, and forging a predictable signature token (hash of a public value, no secret key) to bypass an internal API's auth.
- **In-memory datastore forensics:** verifying what's *actually running* (`ps aux`) vs what a config file claims, recognising a protocol emulator, matching the right wire protocol (inline vs RESP), enumerating logical databases, and decoding an obfuscated (base64) payload.
- **Persistence & defense-evasion triage:** auditing `/etc/systemd/system/` for attacker-planted service units, distinguishing regular-file units from symlinks, spotting masked units (`-> /dev/null`) and masqueraded payloads (hidden `.`-dirs), and following `EnvironmentFile=` to a hidden secret.
- **Anti-forensics binary carving:** detecting log tampering via sequence-number gaps, reversing fixed-size binary record layouts with `xxd`, carving a specific record with `dd`, and recovering a single-byte XOR key from known-plaintext padding.
- **Restricted-shell escape & SUID abuse:** enumerating an `rbash` jail's whitelist, breaking out with a GTFOBins tool (`awk`/`vim`/`find`), restoring `PATH`, auditing SUID binaries (`find -perm -4000`), and abusing an over-privileged SUID reader.
- **Shared-library interposition:** inspecting an ELF's dynamic dependencies (`readelf -d`, `strings`), finding a SUID binary that `dlopen()`s a library from a world-writable path, and planting a malicious `.so` whose `__attribute__((constructor))` runs as root (why `LD_PRELOAD` fails on SUID — secure-execution mode).
- **Kernel privilege architecture:** the five pillars every Linux privesc leans on — POSIX capabilities, real/effective/saved UID transitions, kernel namespaces, the auxiliary vector (`AT_SECURE`), and seccomp BPF — plus scripting a socket client to pass a timed verification service.
- **Multi-stage attack chaining (capstone):** stitching socket recon, anti-forensics log reassembly (`grep`/`sort`/`awk`/`base64`/`gunzip`), credential-based lateral movement, `sudo` GTFOBins privesc, and OpenSSL vault decryption into one end-to-end kill-chain.

## Why this matters for SOC work
Volatile-memory acquisition and analysis is core incident-response tradecraft — on a real host you capture RAM (LiME, AVML, `/proc/kcore`) and carve artifacts with Volatility. These labs are a hands-on version: they show both how an attacker pulls a secret out of a running process and how a defender would detect it (ptrace/`/proc/<pid>/mem` access monitoring, `kernel.yama.ptrace_scope` hardening, running sensitive services under isolated accounts). They also cover lateral reach over loopback-isolated services and triage of in-memory datastores — reinforcing a key DFIR habit: **trust what the process table shows, not just what a config file says.**
