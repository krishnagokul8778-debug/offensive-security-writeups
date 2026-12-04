# Linux Intermediate — Level 31: Advanced Bash Automation

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Medium / 150 pts
- **Date solved:** 2026-12-04
- **Flag:** `CTF{REDACTED}` (flag redacted; copy from the terminal, watch look-alike chars)

## Objective
`~/vault_bundles/` holds **500 password-protected zip archives** spread across 5 shard folders. Each archive's password is **derived from its node number** via MD5. Only **one** archive holds the real production secret. Write a **Bash loop** to compute every password, extract all 500, and recover the flag.

## Key concepts
- **Bash `for` loop:** `for item in list; do … done` runs the body once per item — here, once per zip, so 500 archives are processed automatically instead of by hand.
- **Variables + command substitution:** `pass=$(cmd)` runs `cmd` and stores its **output** in `pass`.
- **`md5sum` + `echo -n`:** `echo -n "0347" | md5sum` hashes the node ID. **`-n` is essential** — without it a trailing newline is hashed and the password is wrong.
- **`cut -c1-6`:** keeps the first 6 characters (the policy's "passcode" = first 6 hex of the MD5).
- **`unzip -P`:** supplies the password non-interactively; `-d` sets the output dir; `-o` overwrites without prompting.

## The locking rule (from SECURITY_POLICY.txt)
```
Node ID Format : 4-digit zero-padded number (e.g., 0042)
Dynamic Passcode: First 6 hexadecimal characters of MD5(Node_ID)
```
So the password for `node_0347.zip` = first 6 chars of `md5("0347")`.

## Trail
```
cat README.txt ──▶ points to vault_bundles/SECURITY_POLICY.txt for the locking rule
   │
cat SECURITY_POLICY.txt ──▶ Node_ID = 4-digit padded; password = first 6 hex of MD5(Node_ID)
   │
ls -R ~/vault_bundles/ ──▶ 5 shards, files named node_0001.zip … node_0500.zip
   │
test ONE by hand: echo -n "0001" | md5sum | cut -c1-6 ──▶ 25bbdc
   └─ unzip -P 25bbdc node_0001.zip ──▶ inflating: secret.key ✅ (scheme confirmed)
   │
for loop over all 500: n=ID → pass=md5(n)[:6] → unzip -P into ~/loot/<n>/
   │
grep -rn "CTF{REDACTED} 🎯
   (499 decoys, 1 real master secret)
```

## Commands and their purpose

| Command | Purpose |
|---|---|
| `cat README.txt` | Points to the policy document for the locking rule |
| `cat ~/vault_bundles/SECURITY_POLICY.txt` | The rule: Node_ID = 4-digit padded; password = first 6 hex of MD5(Node_ID) |
| `ls -R ~/vault_bundles/` | 5 shards; filenames `node_0001.zip … node_0500.zip` |
| `echo -n "0001" \| md5sum \| cut -c1-6` | Compute one password by hand (→ `25bbdc`) to test |
| `unzip -P 25bbdc …/node_0001.zip` | Confirm the computed password opens an archive (→ `secret.key`) |
| `mkdir -p ~/loot` | Destination for extracted files |
| *(the loop)* | Compute each password and extract all 500 into per-node folders |
| `grep -rn "CTF{" ~/loot` | Find the one archive whose contents hold the flag |

## The loop
```bash
for zip in ~/vault_bundles/*/*.zip
do
    n=$(basename "$zip" .zip | sed 's/node_//')   # node_0347.zip -> 0347 (the Node_ID)
    pass=$(echo -n "$n" | md5sum | cut -c1-6)     # first 6 hex chars of MD5(Node_ID)
    unzip -o -P "$pass" "$zip" -d ~/loot/"$n" >/dev/null 2>&1   # extract into ~/loot/0347/
done
```
**Per-node subfolder (`-d ~/loot/"$n"`)** matters: every archive contains a file named `secret.key`, so a flat output dir would make them overwrite each other and the real one could be lost. Separate folders keep all 500 intact for the final `grep`.

### Evidence
![SECURITY_POLICY.txt rule + node_*.zip filenames](screenshots/linux-intermediate-level-31-policy.png)
![loop + grep -rn CTF{ → node 0347 PRODUCTION_MASTER_SECRET](screenshots/linux-intermediate-level-31-flag.png)

## Mistakes made (and lessons)
- Typed the placeholder literally: `unzip -P <25bbdc> …` → `No such file or directory`. In Bash `<` and `>` are redirection; **never type the `< >` brackets** — substitute the value (`unzip -P 25bbdc …`).
- A bracketed-paste artifact (`^[[200~…`) and a stray `~` broke the first `cut` — re-typing the line cleanly fixed it.
- Ran `grep ~/loot` **before** the loop → empty result (nothing extracted yet). Order matters: extract first, then search.

## Takeaways
- Automation is the whole point: a 3-line loop does what 500 manual steps never could — the core of real IR/forensics tooling and attacker scripting alike.
- Deterministic, algorithm-derived passwords are **not secrets** — if the derivation rule leaks, every password is computable. MD5 for key derivation is weak (fast, no salt).
- Security angle (blue team): this mirrors **offline brute-force / known-algorithm cracking**. Defenders use real KDFs (argon2/bcrypt/PBKDF2 with salt), never a short hash prefix of a predictable ID. Detection: mass archive extraction, bursts of `unzip`/`md5sum` activity, or many file reads across a directory tree in seconds.
