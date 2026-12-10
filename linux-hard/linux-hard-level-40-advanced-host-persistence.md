# Linux Hard — Level 40: Advanced Host Persistence

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** **Hard** / 200 pts
- **Date solved:** 2026-12-10
- **Flag:** `CTF{REDACTED}` (flag redacted; copy from the terminal, watch look-alike chars)

## Objective
An attacker planted a malicious **systemd service** for persistence. Audit the custom unit files in `/etc/systemd/system/`, identify the planted service, follow its `EnvironmentFile=` to the auxiliary config, and recover the attacker's beacon secret (the flag).

## Key concepts (glossary)
- **systemd** (the init system / master service manager on modern Linux — starts and supervises background services at boot; a prime **persistence** location).
- **persistence** (an attacker foothold that survives reboots/logouts).
- **unit file** (`.service`) (a text config telling systemd how to run a service — which command, user, environment; attacker-planted ones live in `/etc/systemd/system/`).
- **`ExecStart=`** (the command systemd runs — here the beacon payload).
- **`EnvironmentFile=`** (points to a separate `KEY=value` file loaded at service start — where this lab hid the secret, under `/etc/default/`).
- **masquerading** (hiding a payload with an innocent name/location — here a hidden dir `.daemon_cache` inside a legit library path).
- **masked unit** (a unit symlinked to `/dev/null` to disable it — `sudo.service -> /dev/null` was a decoy/anti-defense marker, not the target).

## Phased approach
```
Phase 1  recon    → ls -la /etc/systemd/system/ → audit_telemetry.service is the only regular file (267B, root, freshly dropped)
Phase 2  inspect  → cat the unit → EnvironmentFile=/etc/default/audit_telemetry ; ExecStart=.../.daemon_cache/telemetry_worker
Phase 3  read     → cat /etc/default/audit_telemetry → C2_SECRET_BEACON_KEY=CTF{REDACTED} (plaintext) + C2_ENDPOINT=198.51.100.19
Phase 4  (none)   → flag was plaintext, no decode needed 🎯
```

## Trail
```
ls -la /etc/systemd/system/ ──▶ audit_telemetry.service  (regular file -rw-r--r--, 267B, Dec 10 16:45 = lab start)
   │   (all other entries were normal symlinks to /lib/systemd/system/...)
   │   (sudo.service -> /dev/null = a MASKED unit = decoy/anti-defense ✗ not the target)
   ▼
cat /etc/systemd/system/audit_telemetry.service
   │   EnvironmentFile=/etc/default/audit_telemetry      ← secret location
   │   ExecStart=/usr/lib/x86_64-linux-gnu/.daemon_cache/telemetry_worker   ← hidden beacon binary (masquerading)
   ▼
cat /etc/default/audit_telemetry
   │   C2_SECRET_BEACON_KEY=CTF{REDACTED}   🎯
   │   C2_ENDPOINT=198.51.100.19   (beacon call-home IP; 198.51.100.0/24 = TEST-NET-3 doc range)
```

## Commands and their purpose

| # | Phase | Command | Purpose |
|---|---|---|---|
| 1 | 1 | `cat README.txt; ls -la` | Mission + home dir baseline |
| 2 | 1 | `ls -la /etc/systemd/system/` | List custom units; spot the odd one — `audit_telemetry.service` is the only **regular file** (rest are symlinks) and freshly timestamped |
| 3 | 2 | `cat /etc/systemd/system/audit_telemetry.service` | Read the unit → `EnvironmentFile=` path + `ExecStart=` (hidden `.daemon_cache` payload) |
| 4 | 3 | `cat /etc/default/audit_telemetry` | Read the env file → `C2_SECRET_BEACON_KEY=CTF{REDACTED}` (the flag, plaintext) |

> Note: `systemctl cat audit_telemetry.service` fails here with *"System has not been booted with systemd as init system (PID 1)"* — the lab is a **container**, so the systemd D-Bus isn't running. Reading the unit file directly with `cat` is the correct approach and needs no privileges.

## Mistakes / traps avoided
- **Bracketed-paste artifact:** a paste produced `^[[200~cat ... ~` → `bash: $'\E[200~cat': command not found`. Harmless — just re-type the command cleanly.
- **Chasing the decoy:** `sudo.service -> /dev/null` is an eye-catching **masked unit** (and a real attacker technique), but the beacon was the regular-file unit, not the symlink. Distinguish regular files (`-rw-`) from symlinks (`lrwx`) when triaging.
- **Over-thinking the payload:** `ExecStart` pointed at a hidden binary, but the *secret* was in the `EnvironmentFile`, not the binary — follow the unit's own pointers rather than reversing the payload.
- **Look-alike flag:** two capital `O` + one `0` sitting close together; mixed `U/u` and `V/v`. A manual re-type is error-prone — copy from the terminal.

## Takeaways
- **Why it works:** systemd auto-starts units in `/etc/systemd/system/` at boot and restarts them (`Restart=always`), giving the attacker durable **persistence** with call-home (`C2_ENDPOINT`). Splitting the secret into an `EnvironmentFile` and hiding the binary in a dotted dir are **defense-evasion** (masquerading) touches.
- **Security angle (blue/DFIR):**
  - **Prevention/Detection:** baseline and monitor `/etc/systemd/system/` (and `~/.config/systemd/user/`) for new or modified `.service` units; alert on `ExecStart` paths in hidden dirs or world-writable locations, `EnvironmentFile` pointing outside `/etc`, and newly-masked units (`-> /dev/null`). File-integrity monitoring (AIDE/auditd watch rules) catches the drop; `systemctl list-unit-files`/`systemd-analyze` for live triage.
  - **Response:** correlate the `C2_ENDPOINT` with egress logs/firewall; the hidden `.daemon_cache/telemetry_worker` binary is the beacon to isolate and reverse.
  - MITRE: **T1543.002** (Create or Modify System Process: systemd service) for persistence; **T1036** (Masquerading — innocuous name + hidden path); **T1562.001** (Impair Defenses — the `/dev/null`-masked `sudo.service`); **T1071 / T1008** (beacon C2 channel via `C2_ENDPOINT`).
