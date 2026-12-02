# Linux Beginner — Level 20: SSH Key Authentication

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-11-29
- **Flag:** `CTF{REDACTED}`

## Objective
An SSH private key `id_rsa_user12` was left in the home directory with permissions `0777`. Fix its permissions with `chmod` and use `ssh` to log in to localhost as `user12` to read the flag.

## Key concepts
- **Key-based SSH:** the private key (kept secret by the client) matches a public key in the target user's `~/.ssh/authorized_keys`. Whoever holds the private key can log in as that user.
- **SSH's permission check:** OpenSSH refuses a private key that other users can read ("UNPROTECTED PRIVATE KEY FILE"). It needs `600` (`rw-------`) or `400`.
- **Octal permissions:** r=4, w=2, x=1, summed per owner/group/others. `777` = `rwxrwxrwx`, `600` = `rw-------`.

## Commands and their purpose

| Command | Purpose |
|---|---|
| `chmod 600 id_rsa_user12` | Owner read/write only, so SSH will accept the key |
| `ls -la` | Confirm `-rw-------` |
| `ssh -i id_rsa_user12 user12@localhost` | `-i` = identity (key) file; log in as user12 on this machine |
| `yes` at the fingerprint prompt | Trust the host key on first connection (saved to `~/.ssh/known_hosts`) |
| `whoami` | Confirm the session is now `user12` |
| `cat flag.txt` | Read the flag in user12's home |
| `exit` | Close the SSH session and return to `student` |

## Trail
```
id_rsa_user12 (-rwxrwxrwx, 777: SSH rejects it)
  └─ chmod 600 ──▶ -rw-------
       └─ ssh -i id_rsa_user12 user12@localhost ──▶ yes (trust host key)
            └─ whoami = user12 ──▶ ls -la ──▶ flag.txt (-r-------- user12 only)
                 └─ cat flag.txt ──▶ CTF{…} 🎯 ──▶ exit
  (ssh -i id _rsa_user12 ✗ stray space split the filename)
```

## Walkthrough
1. `chmod 600 id_rsa_user12` → `ls -la` showed `-rw-------. student student 476 … id_rsa_user12`.
2. The first SSH attempt had a stray space (`ssh -i id _rsa_user12 …`), so SSH read the key as `id` ("Identity file id not accessible") and the host as `_rsa_user12` ("Could not resolve hostname").
3. `ssh -i id_rsa_user12 user12@localhost` → accepted the ED25519 host fingerprint with `yes` → landed in Ubuntu 22.04.5 as `user12`.
4. `whoami` → `user12`. `ls -la` showed `.ssh/`, `.cache/` and `flag.txt` (`-r--------`, readable only by user12).
5. `cat flag.txt` printed the flag; `exit` returned to `student` ("Connection to localhost closed").

### Evidence
![Stray space splits the key name: identity "id" and hostname "_rsa_user12"](screenshots/linux-beginner-level-20-space-typo.png)
![SSH login as user12, whoami, flag.txt, exit](screenshots/linux-beginner-level-20-flag.png)

## Mistakes made (and lessons)
- **Extra space inside a filename** split one argument into two. Use Tab completion for filenames.

## Takeaways
- SSH enforces private-key secrecy: fix with `chmod 600` (or `400`).
- `flag.txt` was mode `400` owned by user12, so `student` could only read it by authenticating as user12. Permissions enforce account boundaries.
- Security angle: private keys left with weak permissions are a classic lateral-movement opportunity (`find / -name "id_rsa*" 2>/dev/null`). Defenders monitor `/var/log/auth.log` for `Accepted publickey for <user>` and alert on unusual source/user pairs. Key permissions are also a standard audit finding.
