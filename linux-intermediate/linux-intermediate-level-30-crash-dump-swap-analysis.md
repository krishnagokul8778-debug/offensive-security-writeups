# Linux Intermediate — Level 30: Crash Dump & Swap Analysis

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Medium / 150 pts
- **Date solved:** 2026-12-03
- **Flag:** `CTF{REDACTED}` (output of `base64 -d`, so exact)
  - **Note:** these lab tokens are **per-instance** — they regenerate when the lab is restarted. An earlier instance decoded to `CTF{REDACTED}`; after a restart the accepted flag was the value above. The *method* is identical; only the token bytes change.

## Objective
A system engineer's SSH session was killed mid-edit of a confidential recovery document in `/var/backups`; the changes were never saved to disk. Locate the **editor crash-recovery artifact** (a Vim swap file), extract its unsaved buffer, and decode the embedded bearer/authentication token.

## Key concept: Vim swap files as forensic artifacts
- While editing, Vim stores the working buffer in a **swap file** named `.<filename>.swp` — a **leading dot** makes it hidden, so `ls -a` is needed to see it.
- On a clean exit the swap is deleted; after a **crash/abrupt disconnect** it survives, holding text **that was never written to the real file**.
- Read it with `strings` (quick text extraction) or recover it properly with `vim -r`.
- Here the recovered buffer held a **base64-encoded** token. Recognisable because it's only `A–Za–z0–9` and **starts `Q1RG`, which base64-decodes to `CTF`**.
- Security relevance: swap files, `.save`/`~` backups, core dumps and crash dumps **leak secrets that only ever lived in memory/unsaved buffers** (MITRE **T1552.001: Credentials in Files**).

## Trail
```
cat README.txt (in ~) ──▶ recover unsaved buffer, extract the bearer token
   │
cd /var/backups ; ls -a ──▶ .secret_credentials.txt.swp  ◀ Vim crash swap (hidden, root-owned, world-readable)
   │
strings .secret_credentials.txt.swp ──▶ "b0VIM 8.2 … AUTH_TOKEN=Q1RGe2dS…"  (base64, Q1RG = CTF)
   │
echo '<base64-token-REDACTED>' | base64 -d ──▶ CTF{REDACTED} 🎯
```

## Commands and their purpose

| Command | Purpose |
|---|---|
| `cat README.txt` | Read the task (README was in `~`, not in `/var/backups`) |
| `cd /var/backups` | Move to where the crash happened |
| `ls -la /var/backups` | `-a` reveals the hidden `.secret_credentials.txt.swp` swap file |
| `strings .secret_credentials.txt.swp` | Pull readable text from the swap buffer → the `AUTH_TOKEN=` base64 blob |
| `echo '<base64-token-REDACTED>' \| base64 -d` | Decode the token (only the value, not the `AUTH_TOKEN=` prefix) → flag |

## Walkthrough
1. The home README described an SSH session killed during an unsaved edit; task = find the editor crash file, unpack it, extract the bearer token.
2. `/var/backups` looked empty with a plain `ls`; `ls -a` exposed the hidden swap `.secret_credentials.txt.swp` (root:root, world-readable, 1789 bytes).
3. `strings` on the swap printed the `b0VIM 8.2` header and the recovery-document buffer, including `AUTH_TOKEN=<base64-token-REDACTED>`.
4. The token was base64 (`Q1RG` → `CTF`), so `base64 -d` decoded it to the flag.

### Evidence
![ls -a reveals .secret_credentials.txt.swp; strings shows AUTH_TOKEN base64](screenshots/linux-intermediate-level-30-swap.png)
![base64 -d of the token → flag](screenshots/linux-intermediate-level-30-flag.png)

## Takeaways
- **Always `ls -a`** in forensics — editor swap/backup files are hidden by the leading dot and are prime evidence.
- `strings` is the fastest way to read a binary swap/dump; `vim -r <file>` recovers the buffer in the editor if you need structure.
- Recognise encodings on sight: base64 starting `Q1RG` = a `CTF{` flag; hex is only `0-9a-f` (`xxd -r -p`).
- Security angle (blue team): the real leak is that a **secret sat in an unsaved buffer and persisted in a world-readable swap file** after a crash. Mitigations: set `set noswapfile`/`set directory` to a protected path for sensitive edits, restrict `/var/backups` permissions, clean up `.swp`/core dumps, disable core dumps for credential-handling processes (`ulimit -c 0`), and — as always for a leaked token — **rotate it**. Detection: alert on creation of `.swp`/`core`/`*~` files in sensitive directories and on `strings`/`base64` run against them.
