# Linux Beginner — Level 23: Scheduled Cron Jobs

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-12-01
- **Flag:** `CTF{REDACTED}`

## Objective
A cron task runs every minute as root. Inspect `/etc/cron*` or `/var/spool/cron`, read the script it triggers, find where it places an encoded snapshot, and decode it to get the flag.

## Key concepts
- **cron:** the Linux scheduler. Jobs live in `/etc/crontab`, `/etc/cron.d/` (one file per job), `/etc/cron.{hourly,daily,weekly,monthly}/` and per-user `/var/spool/cron/crontabs/`.
- **Cron line:** `min hour day-of-month month day-of-week [user] command`; `* * * * *` = every minute.
- **`.d` directories:** drop-in config folders (`cron.d`, `sudoers.d`, `sshd_config.d`).
- **Base64:** reversible text encoding (not encryption). Base64 of `CTF{` begins with `Q1RG`; `=` is padding. Decode with `base64 -d`.

## Commands and their purpose

| Command | Purpose |
|---|---|
| `ls -la /etc/cron*` | List every cron file and folder at once |
| `cat /etc/cron.d/audit_sync` | Read the job: schedule, user, script |
| `cat /usr/local/bin/sync_audit_report.sh` | Read what root runs every minute |
| `ls -la /var/log/audit_snapshots/` | Confirm the snapshot exists and is world-readable |
| `cat …/snapshot_latest.b64` | View the encoded data |
| `base64 -d …/snapshot_latest.b64` | Decode to the flag |

## Trail
```
/etc/cron.d/audit_sync  (only file dated today)
  └─ "* * * * * root /usr/local/bin/sync_audit_report.sh"   (every minute, as root)
       └─ copies /root/.secret_vault/master.b64 ──▶ /var/log/audit_snapshots/snapshot_latest.b64
            └─ chmod 644 (world-readable: the leak)
                 └─ base64 -d ──▶ CTF{…} 🎯
```

## Walkthrough
1. **404 on first open:** the lab URL returned nginx `404 Not Found`. VPN was up and DNS resolved to the platform ingress `172.31.31.148`, so the ingress had no backend for that host. Fixed by relaunching the lab and using the new link.
2. `ls -la /etc/cron*`: system files dated 2021–2022, plus **`/etc/cron.d/audit_sync`** dated **Dec 1 14:03** (lab start). The recent timestamp made it the odd one out.
3. `cat /etc/cron.d/audit_sync` → `* * * * * root /usr/local/bin/sync_audit_report.sh`.
4. `cat /usr/local/bin/sync_audit_report.sh`:
   ```bash
   #!/bin/bash
   TARGET_DIR="/var/log/audit_snapshots"
   mkdir -p "$TARGET_DIR"
   cat /root/.secret_vault/master.b64 > "$TARGET_DIR/snapshot_latest.b64"
   chmod 644 "$TARGET_DIR/snapshot_latest.b64"
   ```
   Every minute root copies a secret from `/root/` (inaccessible) into `/var/log/audit_snapshots/` and makes it **world-readable (644)**.
5. `ls -la /var/log/audit_snapshots/` → `-rw-r--r-- root root 45 … 15:02 snapshot_latest.b64` (refreshed each minute).
6. `cat` showed base64 starting `Q1RG…` and ending `==`; `base64 -d` printed the flag.

### Evidence
![ls -la /etc/cron*: audit_sync is the only recent file in cron.d](screenshots/linux-beginner-level-23-cron-dirs.png)
![cron line → script → world-readable snapshot → base64 -d → flag](screenshots/linux-beginner-level-23-flag.png)

## Mistakes made (and lessons)
- Used `ls -la` on the cron file instead of `cat`: `ls` lists, `cat` reads.
- Typed placeholders/examples literally (`cat /path/from/step1`, `/usr/local/bin/audit_sync.sh`). Always substitute the real value from the previous output; use Tab completion.
- Expected the schedule to appear in `/etc/crontab`, but the job was a separate drop-in file in `/etc/cron.d/`.

## Takeaways
- Investigation flow: **find the job → read the script → follow its output**.
- Spot additions by timestamp: system files share install dates; planted files are recent.
- Security angle:
  - **Data exposure:** a root job copying a secret to a world-readable location defeats `/root` protections.
  - **Persistence:** attackers add cron jobs for re-execution (MITRE **T1053.003**).
  - **Privilege escalation:** a root cron job running a user-writable script = root code execution.
  - Defenders audit `/etc/cron*` and `/var/spool/cron`, monitor them with FIM (Wazuh), and review `CRON` entries in syslog.
