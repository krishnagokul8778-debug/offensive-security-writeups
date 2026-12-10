# Linux Hard — Level 41: Binary Journal Reconstruction

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** **Hard** / 200 pts
- **Date solved:** 2026-12-10
- **Flag:** `CTF{REDACTED}` (flag redacted; copy from the terminal, watch look-alike chars)

## Objective
An attacker purged one transaction from a text audit log (`/var/log/secure_transactions.log`) but a parallel raw **binary journal** (`/var/log/journal_raw.bin`) kept every record. Find the missing sequence number (the gap), carve that record's fixed-size 64-byte packet out of the binary, reverse the packet structure, and decode the obfuscated transaction token.

## Key concepts (glossary)
- **parallel binary journal** (a second, raw-bytes copy of the audit stream — fixed-size records; attackers often scrub the human-readable log but miss the binary one).
- **sequence number** (a monotonic per-record counter; a **gap** = a purged record).
- **fixed-size record / packet** (every entry is exactly 64 bytes, so record *N* is at byte offset `(N-1) × 64`).
- **carving** (extracting a precise byte slice: `dd bs=64 skip=N count=1`).
- **`xxd`** (hex + ASCII dump — used to reverse the packet layout).
- **single-byte XOR obfuscation** (each payload byte flipped against one key byte; reversible by XOR-ing again).
- **known-plaintext key recovery** (the fixed padding is *known* to be `0x00`; the obfuscated packet pads with `0xdc`, so `0x00 XOR key = 0xdc` ⟹ **key = 0xdc** — no guessing needed).

## Phased approach
```
Phase 1  recon      → README; log is TX_0001..TX_0600 but wc -l = 599 (one purged); bin = 38400B / 64 = 600 packets
Phase 2  find gap   → awk sequence walk → MISSING TX_0377
Phase 3  structure  → xxd packet 0: deadbeef magic | 4B seq (BE) | 4B tag | ASCII payload | 00 padding
                      → dd bs=64 skip=376 → seq 0x179=377 ✓ but payload scrambled, padding = 0xdc (not 00)
Phase 4  decode     → padding reveals XOR key 0xdc → XOR payload[12:] with 0xdc → CTF{REDACTED} 🎯
```

## Trail
```
cat secure_transactions.log ; wc -l ──▶ TX_0001–TX_0600, only 599 lines = 1 purged
   │
awk gap-finder ──▶ MISSING TX_0377
   │
38400 / 64 = 600 packets ; TX_0377 = index 376 ──▶ offset 376*64 = 24064 (0x5E00)
   │
xxd journal_raw.bin | head ──▶ layout per 64B: deadbeef | seq(4,BE) | tag(4) | ASCII payload | 00 pad
   │
dd bs=64 skip=376 count=1 | xxd ──▶ seq 0000 0179 = 377 ✓ ; payload 9f88 9aa7... ; padding = dc (not 00!)
   │   (strings = nothing → payload is XOR-obfuscated)
   ▼
padding 0xdc = 0x00 XOR key  ⟹  key = 0xdc  (known-plaintext)
   │
dd ... | python3 XOR 0xdc on payload[12:] ──▶ CTF{REDACTED} 🎯
```

## Commands and their purpose

| # | Phase | Command | Purpose |
|---|---|---|---|
| 1 | 1 | `cat README*; ls -la /var/log/secure_transactions.log /var/log/journal_raw.bin` | Mission + sizes (bin 38400B ÷ 64 = 600 packets) |
| 2 | 1 | `head -20 /var/log/secure_transactions.log; tail -5 ...; wc -l ...` | Format `TX_NNNN:`; range 1–600 but only 599 lines = 1 missing |
| 3 | 2 | `cut -d: -f1 ... \| sed 's/TX_//' \| awk 'NR>1 && $1+0!=prev+1{...print missing...} {prev=$1+0}'` | Walk the sequence, print the gap → **TX_0377** |
| 4 | 3 | `xxd /var/log/journal_raw.bin \| head -8` | Reverse the packet layout from packet 0/1 (magic, seq, tag, ASCII payload, `00` pad) |
| 5 | 3 | `dd if=/var/log/journal_raw.bin bs=64 skip=376 count=1 2>/dev/null \| xxd` | Carve packet 376 → seq `0x179`=377 ✓; payload scrambled; padding `0xdc` |
| 6 | 4 | `dd ... skip=376 count=1 \| python3 -c "import sys; d=sys.stdin.buffer.read()[12:]; print(bytes(b^0xdc for b in d).split(b'\x00')[0].decode())"` | XOR payload with `0xdc`, trim at first null → the token |

### How the XOR key was recovered
Normal packets pad the unused tail with `0x00`. The carved `TX_0377` packet pads with `0xdc` instead. Because the padding is *known* to be zeros, the observed padding byte **is** the key: `0x00 XOR key = 0xdc` ⟹ `key = 0xdc`. Verify on the first payload bytes: `0x9f^0xdc=0x43 'C'`, `0x88^0xdc=0x54 'T'`, `0x9a^0xdc=0x46 'F'`, `0xa7^0xdc=0x7b '{'`.

## Mistakes / traps avoided
- **`strings` returned nothing:** the payload is XOR-obfuscated, so no printable text — don't conclude the packet is empty; hexdump it and look at the padding.
- **Off-by-one offset:** confirmed packet 0 = `TX_0001` via `xxd` before trusting `skip=376` (so index = N−1). The carved packet's `seq` field (`0x179`=377) is the validation that we hit the right record.
- **Big-endian sequence:** `0000 0179` is big-endian = 377 (not little-endian) — matched the expected TX number, confirming the field.
- **Look-alikes:** `61l` (digit 1 vs lowercase L adjacent); copy from the terminal.

## Takeaways
- **Why it works:** the attacker scrubbed only the text log, not the parallel binary journal — a cross-source inconsistency. The obfuscation was weak (single-byte XOR) and self-defeating: fixed padding leaked the key.
- **Security angle (blue/DFIR):**
  - **Prevention/Detection:** keep tamper-resistant secondary audit streams (append-only/WORM, remote SIEM, `auditd` with immutable `-e 2`), and alert on **sequence-number gaps** in any monotonic log — a missing index is a strong tampering signal. Integrity-hash each record so edits/removals are detectable.
  - **Forensics:** reconstruct purged events from the untouched binary/journal; reverse fixed-size records with `xxd`/`dd`; recover trivial XOR keys from known-plaintext regions (padding, headers, constants).
  - MITRE: **T1070** (Indicator Removal — deleting the transaction / log manipulation), **T1070.002** (Clear/modify logs); recovery leverages **T1140** (Deobfuscate/Decode Information) and fixed-record carving.
