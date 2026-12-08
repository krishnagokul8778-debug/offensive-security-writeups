# Linux Intermediate — Level 36: Horizontal PrivEsc & Credential Hunting

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Medium / 150 pts
- **Date solved:** 2026-12-08
- **Flag:** `CTF{REDACTED}` (flag redacted; copy from the terminal, watch look-alike chars)

## Objective
Logged in as **`student`**, hunt the filesystem for leaked service credentials hidden in internal infrastructure config, decode an encoded database connection string to recover the **`developer`** account's password, **pivot** (horizontal privesc) into `developer` with `su`, and read their project flag.

## Key concepts (glossary)
- **Horizontal privesc** (move sideways to another user at the same level — `student` → `developer`, vs *vertical* = up to root).
- **Credential hunting** (searching the filesystem for secrets left in config files, `.env` files, connection strings).
- **`.env` file** (environment file — stores an app's config values and secrets).
- **DSN** (Data Source Name — a database connection string that embeds the login, e.g. `user:pass@host:port`).
- **base64** (a reversible encoding; the `_B64` suffix and trailing `=` are giveaways — not encryption, reversed with `base64 -d`).
- **`su - developer`** (switch user — start a login shell as `developer` using the recovered password).

## Trail
```
cat README.txt ──▶ "hunt internal config stores / deployment envs for leaked service creds, pivot to developer"
   │
ls -la /opt ──▶ hidden dir  .internal_infra  (dot prefix = hidden)
   │
cat /opt/.internal_infra/service_connection.env ──▶ DATABASE_DSN_B64=<base64 blob>
   │
base64 -d ──▶ developer:<password-REDACTED>@core-db.internal.local:5432
   │   (wrong turn: typo `ech`/`echo`, bracketed-paste artifact `[200~` broke the first attempts)
   │
su - developer  (password = text between `developer:` and `@`) ──▶ now uid=1001(developer)
   │
cat ~/dev_flag.txt ──▶ CTF{REDACTED} 🎯
```

## Commands and their purpose

| # | Command | Purpose |
|---|---|---|
| 1 | `cat README.txt` | Confirms the mission: hunt config stores, pivot to developer |
| 2 | `ls -la /home` | Confirm `developer` exists; their flag is in `/home/developer` (unreadable as student) |
| 3 | `ls -la /opt` | Reveals the hidden dir **`.internal_infra`** |
| 4 | `ls -la /opt/.internal_infra` | Lists `service_connection.env` |
| 5 | `cat /opt/.internal_infra/service_connection.env` | Shows `DATABASE_DSN_B64=<base64>` |
| 6 | `grep DATABASE_DSN_B64 /opt/.internal_infra/service_connection.env \| cut -d= -f2- \| base64 -d; echo` | Decode the DSN → `developer:<password>@host:port` |
| 7 | `su - developer` | Pivot into developer (enter the recovered password; input is invisible) |
| 8 | `id; ls -la ~` | Confirm `uid=1001(developer)`; find `dev_flag.txt` |
| 9 | `cat ~/dev_flag.txt` | Read the flag |

## The leaked file
```
# /opt/.internal_infra/service_connection.env
# Microservice internal database connection string
DATABASE_DSN_B64=<base64>          # decodes to developer:<password>@core-db.internal.local:5432
SERVICE_NAME=gateway-router
ENVIRONMENT=staging
```
Decoded DSN → the segment between `developer:` and `@` is the developer account's password, reused for the Linux login.

## Mistakes made (and lessons)
- **Typo `ech` instead of `echo`**, and a **bracketed-paste artifact** (`[200~id`, `~~`) broke the first couple of commands. Re-type the line cleanly; the `; echo` at the end of the decode is just to add a newline.
- `cat .internal_infra` failed — it's a **directory** and needs the **full path** (`/opt/.internal_infra`). You `ls` a directory, you don't `cat` it.
- When `su` asks for a password, **nothing shows as you type** — that's normal, not a frozen terminal.

## Takeaways
- **Why it works:** a database password was stored in a world-readable config file and only **base64-encoded** (obfuscation, not encryption), and that same password was **reused** for the developer's OS login — so a readable config file became a user takeover.
- **Security angle (blue team):**
  - **Prevention:** never store credentials in plaintext/encoded config on disk; use a secrets manager (Vault, SSM) and tight file permissions (`chmod 600`, owner-only). Don't reuse DB passwords for OS logins. base64 is **not** a security control.
  - **Detection:** reads of credential/`.env` files by non-owner users; `su`/login to a service account from an interactive user; access to hidden infra directories (`/opt/.internal_infra`). FIM + auditd on config stores; alert on `su` success to `developer`/service accounts.
  - MITRE: **T1552.001** (Unsecured Credentials: Credentials In Files) → **T1140** (Deobfuscate/Decode Files or Information) → **T1078** (Valid Accounts) for the pivot.
