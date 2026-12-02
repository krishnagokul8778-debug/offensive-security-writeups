# Linux Beginner — Level 25: Shell History Forensics

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-12-02
- **Flag:** `CTF{REDACTED}`

## Objective
An engineer was compromised and exited their session. Inspect `~/.bash_history`, find how `/tmp/archive.enc` was encrypted with OpenSSL, decrypt it into a tar archive with the same passphrase, and extract the flag.

## Key concepts
- **`~/.bash_history`:** commands saved from previous bash sessions (`history -w` writes them).
- **Encoding vs encryption:** base64/hex/ROT13 need no key; AES via `openssl enc` needs the passphrase.
- **`openssl enc` decryption:** repeat the same cipher and KDF options plus `-d`. Omitting `-pbkdf2` → "bad decrypt".
- **tar:** `-c` create, `-t` list, `-x` extract, `-v` verbose, `-f` archive file. Plain `.tar` is **not compressed**, so file contents sit in it as raw bytes.

## The engineer's history (evidence)
```
uptime
cat /etc/os-release
cd /tmp
tar -cf flag_archive.tar secret_flag.txt
openssl enc -aes-256-cbc -salt -pbkdf2 -in /tmp/flag_archive.tar -out /tmp/archive.enc -k "k9#Vault_Deploy_Key_883"
rm -f /tmp/flag_archive.tar /tmp/secret_flag.txt
history -w
exit
```
Pattern: recon → stage in `/tmp` → archive → encrypt → delete originals → leave. The passphrase was typed on the command line and saved in history.

## Commands and their purpose

| Command | Purpose |
|---|---|
| `cat ~/.bash_history` | Reconstruct what was done, and recover the passphrase |
| `ls -la /tmp/archive.enc` | Confirm the encrypted artifact (10,272 bytes, root-owned, world-readable) |
| `openssl enc -d -aes-256-cbc -pbkdf2 -in /tmp/archive.enc -out ~/flag_archive.tar -k '…'` | Decrypt into home (silent = success) |
| `file ~/flag_archive.tar` | Verify → `POSIX tar archive (GNU)` |
| `tar -tvf ~/flag_archive.tar` | List contents before extracting → `secret_flag.txt` (31 bytes) |
| `tar -xvf flag_archive.tar && cat secret_flag.txt` | Extract and read cleanly |

## Trail
```
~/.bash_history ──▶ revealed: tar ──▶ openssl encrypt (password in cleartext!) ──▶ rm originals
      │
/tmp/archive.enc ──▶ openssl enc -d -aes-256-cbc -pbkdf2 … -k 'k9#Vault_Deploy_Key_883'
      │
flag_archive.tar ──▶ file: POSIX tar ✅ ──▶ tar -tvf: secret_flag.txt (31 bytes)
      │
tar -xvf ──▶ cat secret_flag.txt ──▶ CTF{…} 🎯
  (reverse order of the attacker: encrypt→decrypt, tar -c→tar -x)
```

## Walkthrough
1. `cat README.txt`: decrypt `/tmp/archive.enc` with the OpenSSL passphrase, then extract the tar.
2. `cat .bash_history` revealed the full sequence and the passphrase `k9#Vault_Deploy_Key_883`.
3. Decrypted with the identical options (`-aes-256-cbc -pbkdf2`) plus `-d`, writing to `~` (always writable); the passphrase was single-quoted because of `#`.
4. `file` confirmed a tar; `tar -tvf` showed `secret_flag.txt` (root/root, 31 bytes).
5. `cat flag_archive.tar` printed the tar header (`secret_flag.txt…ustar rootroot`) followed by the flag. Because tar doesn't compress, the content is visible raw.

### Evidence
![bash_history shows tar → openssl encrypt with passphrase → rm](screenshots/linux-beginner-level-25-history.png)
![decrypt, file, tar -tvf, flag in tar](screenshots/linux-beginner-level-25-flag.png)

## Takeaways
- Undo the attacker's steps in **reverse order**: decrypt → unpack → read.
- List archives before extracting (`tar -t`) to avoid path-traversal overwrites.
- `cat` on a tar works for plain text but includes header junk; extract properly for a clean copy.
- Security angle:
  - **Credentials in bash history** (MITRE T1552.003): passphrases on the command line get saved. Use prompts (`-pass stdin`/interactive) instead.
  - The **staging + archive + encrypt + delete** sequence is classic exfiltration prep (T1074 Data Staged, T1560 Archive Collected Data, T1070.004 File Deletion).
  - Attackers often clear history (T1070.003); here they ran `history -w`, which preserved the evidence.
