# Linux Beginner — Level 19: Delimited Column Extraction

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-11-29
- **Key (rec_6432, column 6):** `REDACTED`
- **Flag:** `CTF{REDACTED}`

## Objective
`records.csv` holds 10,000 colon-delimited user records. Find the record where **column 2 = `SEC_AUDIT_PROBE`** and **column 4 = `ACTIVE_AUTHORIZED`**, and extract the secret key from **column 6**.

## Record layout
```
rec_1 : GUEST_DEV : 101 : PENDING : sys_cluster : a51d8305086e7dbf270780ec : 0
 f1        f2       f3      f4         f5                 f6                f7
record    type      ID    status     group              key               flag
```

## New commands

| Command | Purpose |
|---|---|
| `cut -d ':' -f 6` | `-d` delimiter, `-f` field number (also `-f 1,6`, `-f 2-4`) |
| `awk -F ':' '{print $6}'` | `-F` field separator, `$6` = 6th field |
| `awk -F ':' '$2=="X" && $4=="Y" {print $6}'` | Print column 6 only where both conditions match |
| `wc -l` | Count lines (10,000) |

## Trail
```
records.csv (10,000 rows, 7 colon-separated fields)
  ├─ grep "CTF{" ──▶ nothing (key stored raw)
  ├─ README: column 2 = SEC_AUDIT_PROBE AND column 4 = ACTIVE_AUTHORIZED
  └─ grep SEC_AUDIT_PROBE | grep ACTIVE_AUTHORIZED ──▶ rec_6432
       └─ cut -d ':' -f 6 ──▶ key ──▶ CTF{key} 🎯
  (cut -f N ✗ placeholder · cut -f ✗ missing number)
```

## Walkthrough
1. `cat README.txt`: conditions on columns 2 and 4; key in column 6; wrap as `CTF{key}`.
2. `head -5 records.csv`: confirmed 7 colon-separated fields; column 6 is a hex key on every row.
3. `grep "CTF{" records.csv` found nothing, because the key is stored raw.
4. `grep "SEC_AUDIT_PROBE" records.csv` returned a single row: `rec_6432:SEC_AUDIT_PROBE:106432:ACTIVE_AUTHORIZED:sys_cluster:<key>:0`.
5. `grep "SEC_AUDIT_PROBE" records.csv | grep "ACTIVE_AUTHORIZED" | cut -d ':' -f 6` printed the key.

### Evidence
![README conditions; grep finds rec_6432; cut -f 6 prints the key](screenshots/linux-beginner-level-19-flag.png)

## Mistakes made (and lessons)
- Typed the placeholder literally: `cut -f N` gave "invalid field value 'N'" and `awk '{print $N}'` printed nothing. Replace placeholders with the real number (`6`).
- `cut -d ':' -f` with no number gave "option requires an argument -- 'f'". The follow-on "grep: write error: Broken pipe" just means cut exited early.
- `grep "CTF{"` fails when the flag is stored raw; read the README for the format.

## Takeaways
- Chained `grep | grep` = AND filter; `awk` can test exact column values, which is more precise than grep (which matches anywhere on the line).
- SOC angle: SIEM CSV exports, `/etc/passwd`, firewall and proxy logs are all delimited. Extracting one column (users, source IPs) and filtering on others is daily triage, e.g. `cut -d ':' -f 1,7 /etc/passwd | grep bash` lists accounts with login shells.
