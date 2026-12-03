# Linux Fundamentals — CTF Lab Write-ups

Hands-on Linux command-line challenges from the **CICSA** course labs (Part 1: Threats and Vulnerability Management). Each write-up covers the objective, the commands used and why, what went wrong along the way, and the security/SOC relevance of the skill.

> Flags are redacted (`CTF{REDACTED}`) in both the text and the screenshots. These write-ups document the method, not the answers.

**Status:** 🔄 in progress, updated as I complete more levels.

> ➡️ The next tier — privilege escalation and forensics — is in [**Linux Intermediate**](../linux-intermediate/).

## Progress

| # | Level | Skill | Status | Write-up |
|---|---|---|---|---|
| 01 | Directory Traversal | `cd`, `ls`, `cat`, paths | ✅ Solved | [link](linux-basic-level-01-directory-traversal.md) |
| 02 | Hidden Files | dotfiles, `ls -a` | ✅ Solved | [link](linux-basic-level-02-hidden-files.md) |
| 03 | View Large File Contents | `head`, `tail`, `less`, `grep` | ✅ Solved | [link](linux-basic-level-03-view-large-file-contents.md) |
| 04 | File Permissions | `chmod`, rwx bits | ✅ Solved | [link](linux-basic-level-04-file-permissions-chmod.md) |
| 05 | Basic Grep Search | `grep`, `grep -o` on 10 MB noise | ✅ Solved | [link](linux-basic-level-05-basic-grep-search.md) |
| 06 | File Manipulation | `cp`, `mv`, directory permissions | ✅ Solved (1st instance misconfigured — diagnosed & reported; solved on a fixed one) | [link](linux-basic-level-06-file-manipulation-cp-mv.md) |
| 07 | Symlink Following | `readlink`, `readlink -f` | ✅ Solved | [link](linux-basic-level-07-symlink-following.md) |
| 08 | Man Page Explorer | `man`, pager search | ✅ Solved | [link](linux-basic-level-08-man-page-explorer.md) |
| 09 | Tricky Filenames (Dashes) | `./-file`, `--` | ✅ Solved | [link](linux-basic-level-09-tricky-filenames-dashes.md) |
| 10 | Find in Large Directory Tree | `find -name`, `-exec` | ✅ Solved | [link](linux-basic-level-10-find-in-large-directory-tree.md) |
| 11 | I/O Redirection | stdout/stderr, `2>/dev/null` | ✅ Solved | [link](linux-beginner-level-11-io-redirection.md) |
| 12 | Unique Line Detection | `sort \| uniq -u`, stack counting | ✅ Solved | [link](linux-beginner-level-12-unique-line-detection.md) |
| 13 | Strings in Binary Blobs | `strings`, `file` | ✅ Solved | [link](linux-beginner-level-13-strings-in-binary-blobs.md) |
| 14 | Character Stream Translation | `tr`, ROT13 + digit substitution | ✅ Solved | [link](linux-beginner-level-14-character-stream-translation.md) |
| 15 | Hexdump Reversion | `xxd -r`, `xxd -r -p`, double encoding | ✅ Solved | [link](linux-beginner-level-15-hexdump-reversion.md) |
| 16 | Multi-layer Decompression | `file`, `xzcat`, `bzcat`, `zcat`, `tar` | ✅ Solved | [link](linux-beginner-level-16-multi-layer-decompression.md) |
| 17 | File Diffing | `wc -l`, `cmp`, `diff` (FIM) | ✅ Solved | [link](linux-beginner-level-17-file-diffing.md) |
| 18 | Specific Line Extraction | `sed -n 'Np'`, `awk 'NR==N'`, `head \| tail` | ✅ Solved | [link](linux-beginner-level-18-specific-line-extraction.md) |
| 19 | Delimited Column Extraction | `cut -d -f`, `awk -F`, multi-condition filters | ✅ Solved | [link](linux-beginner-level-19-delimited-column-extraction.md) |
| 20 | SSH Key Authentication | `chmod 600`, `ssh -i`, octal permissions | ✅ Solved | [link](linux-beginner-level-20-ssh-key-authentication.md) |
| 21 | Local Port Discovery | `ss -tlnp`, `netstat`, `nc` | ✅ Solved | [link](linux-beginner-level-21-local-port-discovery.md) |
| 22 | Process Environment Inspection | `ps aux`, `pgrep`, `/proc/<PID>/environ` | ✅ Solved | [link](linux-beginner-level-22-process-environment-inspection.md) |
| 23 | Scheduled Cron Jobs | `/etc/cron.d`, script review, `base64 -d` | ✅ Solved | [link](linux-beginner-level-23-scheduled-cron-jobs.md) |
| 24 | Finding Files by Timestamp | `find -mmin/-mtime`, `ls -lt`, timestomp decoys | ✅ Solved | [link](linux-beginner-level-24-finding-files-by-timestamp.md) |
| 25 | Shell History Forensics | `~/.bash_history`, `openssl enc -d`, `tar` | ✅ Solved | [link](linux-beginner-level-25-shell-history-forensics.md) |

**Totals:** 25 solved · 25 attempted

| Section | Levels | Status |
|---|---|---|
| Linux Basic | 01–10 | ✅ Complete (10/10 solved) |
| Linux Beginner | 11–25 | ✅ Complete (15/15 solved) |
| [Linux Intermediate](../linux-intermediate/) | 26–30 | ✅ 5/5 solved (privesc + forensics) |

Each write-up includes a **Trail** diagram: the path from the starting clue to the flag, including wrong turns.

## Skills covered so far
- Navigating and searching the filesystem (`cd`, `ls -la`, `find`, `readlink`)
- Reading and filtering data (`cat`, `head`, `tail`, `less`, `grep`, `strings`, `sort`, `uniq`)
- Decoding and unpacking (`tr`, `xxd`, `zcat`/`bzcat`/`xzcat`, `tar`)
- Comparing files and spotting tampering (`wc`, `cmp`, `diff`)
- Extracting lines and columns from structured data (`sed`, `awk`, `cut`)
- Key-based SSH authentication and private-key hygiene (`ssh -i`, `chmod 600`)
- Host triage for incident response: listening ports (`ss`), processes and their environment (`ps`, `/proc`), cron persistence, timestamp timelines (`find -mmin`)
- Shell history forensics and decrypting attacker artifacts (`.bash_history`, `openssl enc -d`, `tar`)
- Linux permissions for files and directories (`chmod`, `ls -ld`, ownership)
- Shell mechanics: pipes, stdout/stderr redirection, option parsing (`--`)
- Troubleshooting: diagnosing a broken lab (root-owned `700` directory) with evidence

## Why this matters for SOC work
Log triage (`grep`, `sort | uniq -c`), malware triage (`strings`, `file`, unpacking nested archives, decoding obfuscated strings), file integrity checks (`diff`), privilege-escalation awareness (permissions, symlinks, wildcard injection) and quiet scripting (`2>/dev/null`) are everyday analyst skills. These labs are the foundation.
