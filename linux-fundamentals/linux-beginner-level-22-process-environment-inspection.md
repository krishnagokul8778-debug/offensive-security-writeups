# Linux Beginner — Level 22: Process Environment Inspection

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-12-01
- **Flag (`VAULT_SECRET_KEY`):** `CTF{REDACTED}`

## Objective
A background worker `vault_sync_worker` is running. Its command line does not show the flag in `ps aux`; the secret is in its process environment at `/proc/<PID>/environ`. Retrieve the `VAULT_SECRET_KEY` value.

## Key concepts
- **Process / PID:** every running program has a numeric Process ID.
- **Environment variables:** `NAME=value` settings passed to a process at start-up, often used for secrets (API keys, passwords).
- **`/proc/<PID>/`:** a virtual filesystem exposing live process info: `cmdline`, `environ`, `status`.
- `environ` entries are **NUL-separated** (`\0`), so `cat` shows them run together; `tr '\0' '\n'` or `strings` splits them onto lines.

## Commands and their purpose

| Command | Purpose |
|---|---|
| `ps aux \| grep vault_sync_worker` | Find the process; column 2 = PID, column 1 = owner |
| `pgrep -f vault_sync_worker` | Print only the PID |
| `cat /proc/30/environ` | Raw environment (variables glued together) |
| `cat /proc/30/environ \| tr '\0' '\n' \| grep VAULT_SECRET_KEY` | One variable per line, filtered to the key |
| `strings /proc/30/environ` | Alternative way to split on NULs |

## Trail
```
ps aux | grep vault_sync_worker ──▶ student, PID 30, /usr/local/bin/vault_sync_worker
pgrep -f vault_sync_worker ──▶ 30
  └─ /proc/30/environ (NUL-separated variables)
       └─ tr '\0' '\n' | grep VAULT_SECRET_KEY ──▶ CTF{…} 🎯
```

## Walkthrough
1. `cat README.txt`: the flag isn't in `ps aux`; look in `/proc/<PID>/environ` for `VAULT_SECRET_KEY`.
2. `ps aux | grep vault_sync_worker` → `student 30 … /bin/bash /usr/local/bin/vault_sync_worker` (the second line, PID 83, was the grep itself).
3. `pgrep -f vault_sync_worker` → `30`.
4. `cat /proc/30/environ` showed the variables run together: `VAULT_ZONE=us-east-cluster-primary`, `VAULT_SECRET_KEY=CTF{...}`, `SHELL=/bin/bash`, `PWD=/home/student`, … `_=/usr/bin/nohup` (started via `nohup`, so it survives logout).

### Evidence
![ps aux and pgrep find PID 30; /proc/30/environ contains VAULT_SECRET_KEY](screenshots/linux-beginner-level-22-flag.png)

## Takeaways
- The process ran as `student`, so `student` could read its `environ`. Other users' processes (or root's) would give "Permission denied".
- `ps aux | grep X` always shows the grep itself too; `pgrep` avoids that.
- Security angle: secrets in environment variables are readable by anyone with the same UID (or root) via `/proc/<PID>/environ`. Attackers harvest them after compromise (MITRE T1552 Unsecured Credentials; also container/cloud env vars like `AWS_SECRET_ACCESS_KEY`). In IR, `ps auxf`, `/proc/<PID>/cmdline`, `/proc/<PID>/exe` and `environ` reveal what a suspicious process really is and how it was launched.
