# Linux Hard — Level 37: Volatile Memory Forensics

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** **Hard** / 200 pts  *(first Hard-tier lab)*
- **Date solved:** 2026-12-08
- **Flag:** `CTF{REDACTED}` (flag redacted; copy from the terminal, watch look-alike chars)

## Objective
A background **authentication daemon** (`secure_auth_daemon`) holds a master security token **only in RAM** — it wiped its command-line args and deleted the plaintext files on disk. Find the process, read its **heap** (runtime memory) through `/proc/$PID/maps` + `/proc/$PID/mem`, and recover the token. (The README said the token is XOR-obfuscated; in practice the daemon had the **decoded** token sitting in heap, so dumping live memory recovered it directly.)

## Key concepts (glossary)
- **daemon** (a background service process — here the auth service).
- **volatile memory / RAM** (data that exists only while a process runs; never on disk → "volatile memory forensics" = recovering it live).
- **heap** (the region of a process's memory holding data it allocates at runtime — where the token sat).
- **`$PID`** (Process ID).
- **`/proc/$PID/maps`** (lists a process's memory regions + address ranges; one line labelled `[heap]`).
- **`/proc/$PID/mem`** (exposes the process's actual memory bytes for reading at those addresses).
- **XOR obfuscation** (reversible byte scrambling with a repeating key — the daemon's storage format; not needed here because the live heap held the decoded value).

## Phased approach
```
Phase 1  find the daemon        → ps -ef / ps aux → secure_auth_daemon = PID 57 (runs as student → readable)
Phase 2  map memory             → cat /proc/57/maps | grep heap → 0x55f9b7a69000-0x55f9b7a8a000
Phase 3  dump heap              → python3 read /proc/57/mem [start:end] → /tmp/heap.bin (135168 bytes)
Phase 4  locate the token       → strings /tmp/heap.bin | grep CTF → CTF{REDACTED} (already decoded in heap) 🎯
(Phase 5 XOR decode not needed — the plaintext token was live in memory)
```

## Trail
```
cat README ──▶ auth daemon holds a token in RAM, wiped args + deleted plaintext files
   │
ps -ef ──▶ secure_auth_daemon = PID 57, owned by student (so /proc/57/mem is readable by us)
   │
cat /proc/57/maps | grep heap ──▶ [heap] 55f9b7a69000-55f9b7a8a000
   │
python3 read /proc/57/mem[start:end] > /tmp/heap.bin ──▶ 135168 bytes dumped
   │
strings /tmp/heap.bin | grep CTF ──▶ CTF{REDACTED}  (token decoded in heap — XOR step unnecessary) 🎯
```

## Commands and their purpose

| # | Phase | Command | Purpose |
|---|---|---|---|
| 1 | 1 | `cat README.txt` | Mission: token lives in RAM only |
| 2 | 1 | `ps -ef` / `ps aux \| grep -iE 'auth\|daemon\|session'` | Find `secure_auth_daemon` → **PID 57**, running as `student` |
| 3 | 2 | `cat /proc/57/maps \| grep -i heap` | `[heap]` range `0x55f9b7a69000-0x55f9b7a8a000` |
| 4 | 2 | `ls -l /proc/57/mem` | Confirm `-rw------- student student` → readable |
| 5 | 3 | `python3 -c "start=0x55f9b7a69000;end=0x55f9b7a8a000;f=open('/proc/57/mem','rb');f.seek(start);open('/tmp/heap.bin','wb').write(f.read(end-start))"` | Dump the heap to a file |
| 6 | 4 | `strings -n 5 /tmp/heap.bin \| grep -iE 'token\|vault\|key\|CTF'` | Found `CTF{REDACTED}` directly |

## Why we could read the memory
The daemon runs as **`student`** (same user as us) and `/proc/57/mem` is owned `student:student`. Reading another process's `/proc/PID/mem` requires ptrace permission — same-UID access was allowed here (Yama `ptrace_scope` permitted it), so no root or `gdb` attach was needed. The Python read seeks to the heap start and reads to the heap end.

## Takeaways
- **Why it works:** "wiping args and deleting files" only removes **on-disk** traces. A secret the process actually uses must exist **decoded in RAM** at some point — and any user who can read the process's memory (same UID, or root) can recover it live. Anti-forensics on disk ≠ safe.
- **Security angle (blue team / IR):**
  - **This is the IR technique itself:** volatile-memory acquisition. On a real host you'd capture RAM (LiME, `/proc/kcore`, AVML) and carve secrets with Volatility — the lab is a hands-on version of that.
  - **Defence:** run sensitive services under a dedicated low-privilege account no one else shares; set `kernel.yama.ptrace_scope=2/3` to block `/proc/PID/mem` reads; use `mlock`+explicit zeroing of secret buffers; keep secrets in an enclave/HSM, not long-lived in heap.
  - **Detection:** processes reading `/proc/<other-pid>/mem`, `ptrace` syscalls, or `gdb`/memory-dumping tools attaching to service processes (auditd/Sysmon-for-Linux).
  - MITRE: **T1003.007** (OS Credential Dumping: Proc Filesystem) — reading secrets from `/proc/<pid>/mem`; with **T1140** (Deobfuscate/Decode) as the daemon's intended XOR layer.
