# Linux Beginner — Level 14: Character Stream Translation

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-11-28
- **Flag:** `CTF{REDACTED}`

## Objective
`ciphertext.txt` contains an intercepted stream encoded with a Caesar/ROT13 cipher. Use `tr` to translate it and decode the flag.

## Key concepts
- **ROT13:** each letter shifts 13 places (A↔N, B↔O … M↔Z). The alphabet has 26 letters, so applying ROT13 twice returns the original, and the same command encodes and decodes. `CTF` ↔ `PGS`.
- **`tr 'SET1' 'SET2'`:** replaces each character in SET1 with the character at the same position in SET2. Non-letters (digits, `{}`, `-`) pass through unchanged.

```bash
tr 'A-Za-z' 'N-ZA-Mn-za-m'
#   A-Z → N…Z,A…M      a-z → n…z,a…m
```

## Trail
```
ciphertext.txt ──▶ PGS{…}   (PGS = ROT13 of CTF)
  ├─ tr 'A-Za-z' 'N-ZA-Mn-za-m' ──▶ CTF{…} ──▶ submitted ✗ rejected
  ├─ cat README.txt ──▶ digits are ALSO swapped (0↔9, 1↔8 …)
  └─ tr 'A-Za-z0-9' 'N-ZA-Mn-za-m9876543210' ──▶ CTF{…} ✅ accepted 🎯
```

## Walkthrough
1. `ls -la` showed `README.txt` and `ciphertext.txt` (105 bytes).
2. `cat ciphertext.txt` showed:
   ```
   --- INTERCEPTED ENCRYPTED STREAM ---
   PGS{REDACTED}
   ```
   The `PGS{` prefix is `CTF{` in ROT13, which confirms the cipher.
3. `cat ciphertext.txt | tr 'A-Za-z' 'N-ZA-Mn-za-m'` gave `CTF{REDACTED}`, which the platform **rejected**. (The header line decoded into nonsense, `VAGREPRCGRQ…`, because it was plain text to begin with, which shows ROT13 is symmetric.)
4. `cat README.txt` revealed the full substitution table: letters ROT13, **and digits swapped** `0↔9, 1↔8, 2↔7, 3↔6, 4↔5`.
5. Corrected command, with digits added to both sets:
   ```bash
   cat ciphertext.txt | tr 'A-Za-z0-9' 'N-ZA-Mn-za-m9876543210'
   ```
   The digits `5, 2, 8` became `4, 7, 1`, giving the accepted flag.

### Lesson: read the README first
The overview only said "Caesar/ROT13". The README had the full cipher spec. Skipping it cost a wrong submission.

### Evidence
![cat shows PGS{...}; tr ROT13 decodes to CTF{...}](screenshots/linux-beginner-level-14-flag.png)

## Takeaways
- Recognising `PGS{` as ROT13 of `CTF{` is a quick known-plaintext check.
- `tr` also does case conversion (`tr 'a-z' 'A-Z'`), deletion (`tr -d '\r'`) and squeezing repeats (`tr -s ' '`).
- Security angle: ROT13 is obfuscation, not encryption. Malware uses it to hide strings, and Windows stores UserAssist registry values (program execution history) in ROT13, a classic DFIR artifact.
