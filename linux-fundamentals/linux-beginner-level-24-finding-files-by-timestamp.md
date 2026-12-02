# Linux Beginner — Level 24: Finding Files by Timestamp

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-12-01
- **Flag:** `CTF{REDACTED}`

## Objective
`/var/log/system_snapshots/` holds over 1,000 archived report logs, all created weeks ago except one created in the last 15 minutes. Use `find -mmin`/`-mtime` to isolate it and read the flag.

## Key concepts
- **mtime:** a file's last-modified time (the date column in `ls -l`).
- `find -mmin N` (minutes) / `find -mtime N` (24-hour days). `-N` = less than (recent), `+N` = more than (older), no sign = exactly.
- `ls -lt`: sort by modification time, **newest first**.

## Commands and their purpose

| Command | Purpose |
|---|---|
| `ls /var/log/system_snapshots \| wc -l` | Count entries (801) |
| `find /var/log/system_snapshots -type f -mmin -15` | Files modified in the last 15 minutes |
| `ls -lt /var/log/system_snapshots \| head -5` | Newest files first |
| `cat /var/log/system_snapshots/<file>` | Read the flag (folder + filename = full path) |

## Trail
```
/var/log/system_snapshots (801 entries)
  ├─ find -type f -mmin -15 ──▶ (empty: the 15-min window had passed)
  └─ ls -lt | head ──▶ top: Dec 1 16:56, 31 bytes ◀ odd one out
                        rest: Nov 1 16:56, 44 bytes (back-dated decoys)
       └─ cat /var/log/system_snapshots/report_a7e38a4b36e39a51.log ──▶ CTF{…} 🎯
```

## Walkthrough
1. `cat README.txt`: one file was created in the last 15 minutes; use `find … -type f -mmin -15`.
2. `ls … | wc -l` → 801 entries.
3. `ls -lt /var/log/system_snapshots | head -5`:
   ```
   -rwxr-xr-x 1 root root 31 Dec  1 16:56 report_a7e38a4b36e39a51.log   ← today, 31 bytes
   -rwxr-xr-x 1 root root 44 Nov  1 16:56 report_0b5cc299a3f9d81a.log   ← decoys: Nov 1, 44 bytes
   ```
   Decoys were back-dated to **Nov 1 at the same clock time (16:56)**; only the month (and size) differed.
4. `find /var/log/system_snapshots -type f -mmin -15` returned **nothing**: by then more than 15 minutes had passed since the lab booted (16:56), so the file had aged out of the window.
5. `cat /var/log/system_snapshots/report_a7e38a4b36e39a51.log` → flag.

### Evidence
![README; ls -lt shows the single Dec 1 file among Nov 1 decoys; find -mmin -15 empty; cat prints the flag](screenshots/linux-beginner-level-24-flag.png)

## Mistakes made (and lessons)
- `find /var/log/system_snapshots | head -5` without `-mmin` just lists files in directory order and doesn't filter by time.
- Time-relative searches depend on **when** you run them: `-mmin -15` failed after the window passed. Widen it (`-mmin -60`) or use `ls -lt` / absolute bounds (`find -newermt "2026-12-01 16:50"`).
- Read the **whole** timestamp (month + day + time), not just the clock time.

## Takeaways
- Two independent methods (find vs. ls -lt) protect against one failing.
- Size is a second signal: the planted file was 31 bytes vs. 44 for every decoy.
- Security angle: "what changed around the incident time?" is core DFIR timeline analysis (`find / -mmin -30 -type f 2>/dev/null`, `find /etc -mtime -1`). Attackers can **timestomp** (MITRE T1070.006), as the back-dated decoys mimic, so analysts corroborate with logs, inode change time (`ctime`, `stat`) and file size/hash.
