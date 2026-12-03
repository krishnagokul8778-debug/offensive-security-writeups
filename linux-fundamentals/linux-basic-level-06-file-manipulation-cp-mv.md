# Linux Basic — Level 06: File Manipulation (cp / mv)

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 50 pts
- **Date solved:** 2026-12-03
- **Flag:** `CTF{REDACTED}` (read from the screenshot; `uclx` has a lowercase L, `XON14` has a capital O then 1 then 4 — copy from the terminal when submitting)

> **Note:** On the first attempt (2026-11-27) this lab was misconfigured — `/tmp/incoming_vault` was `drwx------ root root`, unreadable even with sudo, so it was reported. A later instance shipped a **fixed and reworded** task (the "dropzone / token.raw" version below), which solved cleanly.

## Objective
The README asks you to **copy or move `token.raw`** (in your home folder) **into `/tmp/dropzone/`**. A background "vault" process watches that folder; once your file lands there it **releases `my_flag.txt` into your home directory** to read.

## Key concept: cp vs mv, and `~`
| Command | Effect |
|---|---|
| `cp SOURCE DEST` | **Copies** — original stays, duplicate at DEST |
| `mv SOURCE DEST` | **Moves** — original removed, now only at DEST |
`~` is a shortcut for your home directory. `/tmp/dropzone/` was `drwxrwxrwx` (world-writable, mode 777), so `student` could write into it — that's what made the fixed version solvable.

## Trail
```
cat README.txt ──▶ "move token.raw into /tmp/dropzone/, vault releases my_flag.txt"
   │
ls -la /tmp/dropzone/ ──▶ drwxrwxrwx root root  ◀ world-writable, student can drop files ✅
   │
cp ~/token.raw /tmp/dropzone/   ──▶ deliver the token
   │  (vault process consumes it instantly — dropzone shows total 0 right after)
   │
ls -la ~  ──▶ my_flag.txt (31 bytes) has appeared
   │
cat ~/my_flag.txt ──▶ CTF{REDACTED} 🎯
```

## Commands and their purpose

| Command | Purpose |
|---|---|
| `cat README.txt` | Read the task: deliver `token.raw` to `/tmp/dropzone/` |
| `cp ~/token.raw /tmp/dropzone/` | Copy the token into the folder the vault watches |
| `ls -la /tmp/dropzone/` | Confirm delivery (often already `total 0` — the vault consumed it immediately) |
| `ls -la ~` | Check that `my_flag.txt` (31 bytes) has appeared in home |
| `cat ~/my_flag.txt` | Read the released flag |

## Walkthrough
1. `cat README.txt` described the "automated vault": move `token.raw` into `/tmp/dropzone/` and the flag file would be released.
2. `/tmp/dropzone/` was `drwxrwxrwx`, so `cp ~/token.raw /tmp/dropzone/` succeeded.
3. The dropzone listed `total 0` straight after — the watcher process had already picked up and removed the token.
4. `ls -la ~` showed a new `my_flag.txt` (31 bytes), and `cat ~/my_flag.txt` printed the flag.

### Evidence
![README dropzone task; /tmp/dropzone is drwxrwxrwx](screenshots/linux-basic-level-06-script.png)
![cp token.raw to dropzone, my_flag.txt appears in home, cat → flag](screenshots/linux-basic-level-06-flag.png)

## Original misconfiguration (first attempt — diagnosed & reported)
On the first attempt (2026-11-27) this lab shipped a different task — *copy `/tmp/incoming_vault/flag_storage.bin` into home* — but the source directory was locked, so it couldn't be solved:

| Command | Result |
|---|---|
| `ls -la /tmp/incoming_vault/` | `Permission denied` |
| `cp /tmp/incoming_vault/flag_storage.bin ~/` | `cannot stat ... Permission denied` |
| `ls -ld /tmp/incoming_vault` | `drwx------. 2 root root ... /tmp/incoming_vault` |
| `sudo -l` | prompted for a password (none available) |

The vault directory was owned by **root** with mode **700**, so user `student` could neither list (`r`) nor traverse (`x`) it, and without sudo no `cp`/`mv` could reach the file. For a cp/mv exercise the directory should be at least `drwxr-xr-x` (755). Restarting produced a fresh instance with the **same** result, confirming the fault was in the lab image, not the environment — so it was reported with evidence. A later instance shipped the fixed "dropzone" task documented above, which solved cleanly.

![cp: cannot stat /tmp/incoming_vault/flag_storage.bin: Permission denied](screenshots/linux-basic-level-06-cp-denied.png)
![ls -ld shows drwx------ root root on the vault directory](screenshots/linux-basic-level-06-vault-perms.png)

> **Troubleshooting takeaway:** gather facts (owner, mode, `sudo -l`) before assuming you did something wrong. `ls -ld <dir>` shows a directory's own permissions; `r`=list, `x`=traverse. Sometimes the lab really is broken, and that's worth documenting and reporting rather than forcing.

## Takeaways
- `cp` keeps the original, `mv` relocates it; `~` always points at your home.
- **Directory permissions** gate file access: `w`+`x` on a folder let you create files in it. The first (broken) instance failed precisely because the source folder was `drwx------ root root` (no `r`/`x` for you).
- Watched "dropzone" folders are a real pattern — file-upload intake, CI pickup dirs, mail queues. A **world-writable** one (777) is a security smell: anyone can plant files a privileged process then acts on (cf. the cron/script injection in L26). Blue team: dropzones should be writable only by the intended user/group, and the processor should validate what it ingests.
- Troubleshooting lesson from the broken instance: gather facts (`ls -ld`, owner, mode, `sudo -l`) before assuming you did something wrong — sometimes the lab really is misconfigured, and that's worth reporting with evidence.
