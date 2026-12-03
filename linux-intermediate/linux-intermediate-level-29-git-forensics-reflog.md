# Linux Intermediate — Level 29: Git Forensics & Reflog

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Medium / 150 pts
- **Date solved:** 2026-12-03
- **Flag:** `CTF{REDACTED}` (read from the screenshot; starts with a **capital O** (not 0), has two `1`s in `FZm11b`, ends with a **capital L** — copy from the terminal when submitting)

## Objective
A developer committed a production API secret into the git repo at `/opt/internal-service`, then ran `git reset --hard` to scrub it from history. It no longer appears in `git log`. Use **git forensics — the reflog and dangling objects — to recover the abandoned commit and read the secret.**

## Key concept: Git doesn't delete, it dereferences
- `git log` shows only commits **reachable from the current branch**. A hard reset moves the branch pointer back, so the reset-away commit becomes **unreachable** — gone from `git log`, but **not deleted**.
- `git reflog` is a local journal of **every position HEAD has held**, including the abandoned commit's hash. It survives the reset.
- Even without the reflog, the commit's objects sit in `.git/objects` as **dangling/unreachable** until `git gc` prunes them — `git fsck --no-reflog --dangling` finds them.
- Real-world relevance: **secrets committed to source control** are a top leak vector (MITRE **T1552.001: Credentials in Files**). A hard reset does **not** remove a leaked secret — the only real fix is to rotate the credential and rewrite+force-push (or use `git filter-repo` / BFG).

## Trail
```
cd /opt/internal-service ──▶ cat README.txt (recover the purged master API secret)
   │
git log --oneline ──▶ only 2 commits (99efd18, aa7ab79); secret commit GONE
   │
git reflog ──▶
   99efd18 HEAD@{0}: commit: Deploy clean configuration template
   aa7ab79 HEAD@{1}: reset: moving to HEAD~1                           ◀ the hard reset
   0d83f58 HEAD@{2}: commit: Add configuration profile and staging credentials  ◀ dropped commit
   aa7ab79 HEAD@{3}: commit (initial): Initial service commit
   │
git show 0d83f58 ──▶ diff adds config.json with "master_api_secret": "CTF{REDACTED}" ──▶ 🎯
```

## Commands and their purpose

| Command | Purpose |
|---|---|
| `cd /opt/internal-service` | Enter the repo (git commands act on the repo in the current directory) |
| `cat README.txt` | Read the task (note: README lived in `~`, not in the repo) |
| `git log --oneline` | Current history — the secret commit is **not** here (the reset "worked" on the surface) |
| `git reflog` | **Key step** — lists every HEAD move incl. the reset and the abandoned commit `0d83f58` |
| `git show 0d83f58` | Show the dropped commit's diff → the added `config.json` contains the flag |

## How we identified the right hash
Every reflog line begins with a **commit hash** (7-char fingerprint). The target is picked by context, not the hash itself:
- The line `aa7ab79 HEAD@{1}: reset: moving to HEAD~1` marks where history was rewound.
- The commit **immediately abandoned by that reset** is `0d83f58`, and its message literally says *"Add configuration profile and staging **credentials**."*
- Reading top-to-bottom = newest-to-oldest: the developer committed `0d83f58`, then reset past it, orphaning it. Nothing points to it anymore, so `git log` hides it — but we reach it directly by its hash.

## Walkthrough
1. README (in home) described a leaked production key scrubbed from a local repo.
2. `cd /opt/internal-service`; `git log --oneline` showed a clean 2-commit history — no secret.
3. `git reflog` exposed the abandoned commit `0d83f58` sitting just past a `reset: moving to HEAD~1`.
4. `git show 0d83f58` printed its diff: a new `config.json` with `"master_api_secret": "CTF{REDACTED}"` and `"environment": "production"`.

### Evidence
![git log clean, git reflog reveals 0d83f58 past the reset](screenshots/linux-intermediate-level-29-reflog.png)
![git show 0d83f58 → config.json with master_api_secret flag](screenshots/linux-intermediate-level-29-flag.png)

## Mistakes made (and lessons)
- Typed `git show <hash>` literally → `syntax error near unexpected token 'newline'` (bash reads `<` as input redirection).
- Then `git show hash` → `fatal: ambiguous argument 'hash'` (no such revision). **Angle brackets are placeholders — substitute the real hash** (`git show 0d83f58`).

## Takeaways
- Recovery order for "deleted" git data: `git reflog` first; if cleared, `git fsck --no-reflog --dangling` then `git show`/`git cat-file -p` each dangling commit/blob.
- A `git reset --hard` **hides** a commit, it doesn't destroy it — the data lingers until garbage collection.
- Security angle (blue team): a committed secret is compromised the moment it's pushed; **rotate the credential**, don't just delete the commit. Prevent with pre-commit secret scanning (gitleaks, trufflehog), `.gitignore` for config, and CI secret-scanning. For IR, the reflog/fsck technique is exactly how you confirm whether a leaked key ever existed in a repo and recover it for rotation.
