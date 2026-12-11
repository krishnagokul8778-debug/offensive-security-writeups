# Linux Hard â€” Level 44: Kernel Privilege Architecture

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** **Hard** / 200 pts
- **Date solved:** 2026-12-11
- **Flag:** `CTF{REDACTED}` (flag redacted; copy from the terminal — contains a 1/l and o/0 look-alike pair)

## Objective
A "kernel security verification daemon" listens on `127.0.0.1:51515` and asks **five typed-answer questions** on kernel privilege internals, with a **12-second timeout per question**. Answer all five correctly in one unbroken session and it prints the master flag. The challenge is knowledge + speed: a human can't reliably type exact answers inside 12 s across five questions, so the clean solve is a **socket client that auto-answers**.

## Key concepts (glossary)
- **POSIX capabilities** (root's powers split into ~40 separate bits, so a process can hold one privilege without full root; e.g. `CAP_DAC_OVERRIDE` = bypass file read/write/execute permission checks â€” "DAC" is **Discretionary Access Control**, the owner/group/other permission bits).
- **UID transitions** (a process has three user IDs: **real** = who launched it, **effective** = what the kernel checks for permissions, **saved** = a stash to drop and restore privilege). On a **SUID** binary the kernel sets the **effective UID** to the file owner, which is how a SUID-root program runs as root.
- **kernel namespaces** (isolation primitives â€” each wraps one global resource so a container sees its own copy; the **network namespace** isolates network devices, routing tables and firewall rules; also PID, mount, UTS, IPC, user, cgroup = 7 total).
- **auxiliary vector (auxv)** (a key/value array the kernel hands a new program at exec, readable at `/proc/self/auxv`; the **`AT_SECURE`** flag tells glibc to enter **secure-execution mode** â€” ignore `LD_PRELOAD`/`LD_LIBRARY_PATH` â€” when a binary is SUID/SGID or carries capabilities).
- **seccomp BPF** (**SECure COMPuting** â€” a syscall firewall; **`SECCOMP_MODE_STRICT`** allows only `read`/`write`/`exit`/`sigreturn`, while **`SECCOMP_MODE_FILTER`** runs an attached **BPF** (Berkeley Packet Filter) program to allow/deny arbitrary syscalls â€” "arbitrary system calls filtered exclusively by a BPF program").

## The five answers

| Q | Question (paraphrased) | Answer |
|---|---|---|
| 1 | Capability to bypass file r/w/x permission checks | `CAP_DAC_OVERRIDE` |
| 2 | UID field that changes to match the file owner on SUID exec | `effective UID` |
| 3 | Namespace isolating network devices / routing / firewall rules | `network namespace` |
| 4 | Auxv flag that activates Secure Execution Mode (ignores `LD_PRELOAD`) | `AT_SECURE` |
| 5 | Seccomp mode allowing arbitrary syscalls filtered by a BPF program | `SECCOMP_MODE_FILTER` |

## Phased approach
```
Phase 1  recon   â†’ nc/python to 127.0.0.1:51515 â†’ observe: banner, "Qn: ...?" then "Choice:" prompt (TYPED answer, no multiple-choice options)
Phase 2  client  â†’ python socket client: read until "Choice:", match the latest "Qn:" line against a keywordâ†’answer bank, send answer+newline
Phase 3  tune    â†’ run; on "### UNKNOWN QUESTION" or "INCORRECT", add/fix that answer and re-run (client restarts the quiz each run, beating the timeout)
Phase 4  capture â†’ all 5 pass â†’ "CONGRATULATIONS! ALL CHECKS PASSED." â†’ MASTER FLAG ðŸŽ¯
```

## Trail
```
connect 127.0.0.1:51515 â”€â”€â–¶ banner + "12-second security timeout per question"
   â”‚
Q1 "bypass file r/w/x checks?"        â”€â”€â–¶ CAP_DAC_OVERRIDE      â”€â”€â–¶ passed
Q2 "UID field matches file owner?"    â”€â”€â–¶ effective UID         â”€â”€â–¶ passed
Q3 "namespace: net devices/routing?"  â”€â”€â–¶ network namespace     â”€â”€â–¶ passed
Q4 "auxv flag â†’ Secure Execution?"    â”€â”€â–¶ AT_SECURE             â”€â”€â–¶ passed
Q5 "seccomp mode: arbitrary via BPF?" â”€â”€â–¶ SECCOMP_MODE_FILTER   â”€â”€â–¶ passed
   â”‚
"ALL CHECKS PASSED" â”€â”€â–¶ MASTER FLAG: CTF{REDACTED} ðŸŽ¯
```

## The solver (socket auto-responder)
A small Python client connects, streams the socket, remembers the most recent `Qn:` line, and when it sees the `Choice:` prompt it looks the question up in a substring keywordâ†’answer bank and sends the answer with a trailing newline. Core logic:

```python
import socket, re, time
PAIRS = [
    ("read/write/execute", "CAP_DAC_OVERRIDE"),
    ("match the file owner", "effective UID"),
    ("network device", "network namespace"),  # routing tables / firewall rules
    ("secure execution",  "AT_SECURE"),        # ignores LD_PRELOAD
    ("filtered exclusively", "SECCOMP_MODE_FILTER"),  # BPF program
    # ... plus many anticipated phrasings per topic
]
s = socket.create_connection(("127.0.0.1", 51515)); s.settimeout(11)
buf, lastq = "", ""
while True:
    c = s.recv(4096).decode("utf-8", "replace")
    if not c: break
    print(c, end=""); buf += c
    if "CTF{" in buf: break
    for line in buf.splitlines():
        if re.match(r"\s*Q\d+\s*[:.]", line): lastq = line
    if "Choice:" in buf and lastq:
        a = next((v for k, v in PAIRS if k in lastq.lower()), None)
        if a is None: print("UNKNOWN:", lastq); break
        time.sleep(0.2); s.sendall((a + "\n").encode())
        buf, lastq = "", ""
```

Delivered to the lab box as a gzip+base64 one-liner (paste-safe, no heredoc):
`printf '%s' '<b64>' | base64 -d | gunzip > /tmp/resp.py && python3 /tmp/resp.py`

## Mistakes / traps avoided
- **Read the wrong line as the question:** first version printed the `Choice:` prompt as the question. Fix: answer on seeing `Choice:`, but match against the most recent line matching `^\s*Q\d+\s*[:.]`.
- **Giant base64 blob corrupted on paste:** an early 7 KB single-line base64 picked up look-alike Unicode substitutions when rendered on long lines and would fail to decode. Fix: keep the script compact, **gzip-compress** it (blob ~1.5â€“2.4 KB), and verify round-trip + all-ASCII locally before delivering.
- **Keyword ordering bug (Q5):** a broad `("seccomp", "BPF")` entry matched before the specific one, so Q5 answered `BPF` â†’ **INCORRECT**. Fix: put specific phrasings (`"filtered exclusively"`, `"which seccomp mode"`) **above** the catch-all, so `SECCOMP_MODE_FILTER` wins.
- **Timeout:** 12 s per question is generous for a program; just run it the moment the lab shell is up. The client restarts the whole quiz each run, so iterating on an unknown answer is cheap.
- **Look-alikes:** the `1` after `Ek` is a one, the `o` in `WPo3` is a lowercase o â€” copy from the terminal, don't retype.

## Takeaways
- **Why this is here:** it drills the five pillars of Linux privilege separation that every other Linux-Hard level exploits â€” capabilities (which bit to request), UID transitions (how SUID escalates), namespaces (how containers isolate), auxv/`AT_SECURE` (why `LD_PRELOAD` fails on SUID â€” see Level 43), and seccomp (how syscalls get sandboxed).
- **Security angle (blue/defensive):**
  - **Capabilities** â€” audit file capabilities with `getcap -r /`; a stray `CAP_DAC_OVERRIDE`/`CAP_SETUID` on a binary is as dangerous as SUID-root.
  - **UID hygiene** â€” services should `setresuid` to drop privilege permanently (clear the saved UID) so a later bug can't restore root.
  - **AT_SECURE** â€” it's the kernel mitigation that neutralises the `LD_PRELOAD` injection class on SUID binaries; don't defeat it with custom loaders.
  - **seccomp** â€” a `SECCOMP_MODE_FILTER` BPF profile is the primary syscall-reduction control for containers/sandboxes (Docker's default profile blocks ~44 syscalls).
  - MITRE context: knowledge underpinning **T1548** (Abuse Elevation Control Mechanism â€” Setuid/Setgid), **T1134** (Access Token / UID manipulation), and container-escape techniques leaning on namespace and capability misconfiguration.
