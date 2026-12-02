# Linux Beginner — Level 18: Specific Line Extraction

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-11-29
- **Token (line 38,421):** `REDACTED`
- **Flag:** `CTF{REDACTED}`

## Objective
`dictionary.txt` contains 50,000 numbered entries of random alphanumeric tokens. The secret token is on exactly line 38,421. Extract that line using `sed`, `awk`, or `head`/`tail`.

## New commands

| Command | How it works |
|---|---|
| `sed -n '38421p' file` | `-n` suppresses default output; `38421p` prints only that line |
| `awk 'NR==38421' file` | `NR` = current line number; prints the line where it equals 38421 |
| `head -n 38421 file \| tail -n 1` | First 38,421 lines, then keep only the last one |

## Trail
```
dictionary.txt (50,000 lines)
  ├─ sed -n '38421p' ──────────────┐
  ├─ awk 'NR==38421' ──────────────┼──▶ same token ×3 ✅
  └─ head -n 38421 | tail -n 1 ────┘
        └─ README: wrap as CTF{token} ──▶ CTF{…} 🎯
```

## Walkthrough
1. `ls -la`: `dictionary.txt` = 2,099,984 bytes (~2 MB).
2. `cat README.txt`: extract line 38,421 with sed/awk/head+tail, then *"Wrap the recovered token in CTF{<token>} to submit."*
3. `wc -l dictionary.txt` → `50000`.
4. All three methods printed the same line:
   - `sed -n '38421p' dictionary.txt` → `REDACTED`
   - `awk 'NR==38421' dictionary.txt` → same
   - `head -n 38421 dictionary.txt | tail -n 1` → same
5. Wrapped as `CTF{...}` for submission.

### Evidence
![README; wc -l 50000; sed, awk and head|tail all print the same token](screenshots/linux-beginner-level-18-flag.png)

## Takeaways
- Use `grep` when you know **what** you're looking for, and `sed -n 'Np'` / `awk 'NR==N'` when you know **where** it is.
- Ranges: `sed -n '100,120p'` / `awk 'NR>=100 && NR<=120'`, e.g. to see context around a log event.
- Three independent methods agreeing is a good habit for verifying evidence.
- SOC angle: jump to the exact line an alert or error references in a huge log. `awk` is also the go-to tool for extracting columns (`awk '{print $1}' access.log` → client IPs).
