# Linux Beginner — Level 15: Hexdump Reversion

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-11-29
- **Flag:** `CTF{REDACTED}`

## Objective
`hexdump.txt` contains a formatted hex dump of a raw byte sequence. Use `xxd` to reverse it back into binary/text and extract the flag.

## Key concepts
- Every byte can be written as two hex digits: `C`=`43`, `T`=`54`, `F`=`46`, `{`=`7b`, so `CTF{` = `4354467b`.
- `xxd` output format: `offset: hex bytes  text-preview`.
- `xxd -r` reverses a **formatted** dump (with offsets). `xxd -r -p` reverses **plain** hex (just digits).

## Trail
```
hexdump.txt (formatted xxd dump with offsets)
  └─ xxd -r ──▶ plain hex text 4354467b… (= "CTF{" still encoded)
       └─ xxd -r -p ──▶ CTF{…} 🎯
  one-liner: xxd -r hexdump.txt | xxd -r -p
```

## Walkthrough
1. `cat README.txt`: *"Reconstruct the original plaintext / binary using 'xxd -r' (or 'xxd -r -p')"*.
2. `cat hexdump.txt` showed a formatted xxd dump. The text-preview column read `4354467b… (REDACTED)…`, i.e. the dumped bytes were themselves hex characters.
3. `xxd -r hexdump.txt` produced **plain hex**: `4354467b… (REDACTED)` + `0a`. Starting with `4354467b` (= `CTF{`) showed a second layer of encoding.
4. `xxd -r hexdump.txt | xxd -r -p` decoded both layers and printed the flag.

```
flag → hex text → formatted xxd dump (hexdump.txt)
        ↑ xxd -r -p    ↑ xxd -r
```

### Evidence
![README hint; formatted dump; xxd -r gives plain hex; xxd -r | xxd -r -p gives the flag](screenshots/linux-beginner-level-15-flag.png)

## Takeaways
- If decoding output still looks encoded, look for a known signature (`4354467b` = `CTF{`) and peel the next layer.
- Pipes chain decoders: `layer1 | layer2`.
- Security angle: malware and phishing payloads often stack encodings (hex → base64 → gzip) to evade filters. Analysts peel them layer by layer (CyberChef "magic" does the same idea). Reading hex is also essential for packet captures and file signatures (`89 50 4E 47` = PNG, `4D 5A` = Windows EXE).
