# Linux Beginner — Level 16: Multi-layer Decompression

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-11-29
- **Flag:** `CTF{REDACTED}`

## Objective
`compressed.bin` was repeatedly compressed with different algorithms (gzip, bzip2, tar, xz). Identify each layer with `file` and decompress until the flag is recovered.

## Key concepts
`file` identifies type from content (magic bytes), not from the name. Match the tool to the type:

| `file` output | Tool used |
|---|---|
| XZ compressed data | `xzcat in > out` |
| bzip2 compressed data | `bzcat in > out` |
| gzip compressed data | `zcat in > out` |
| POSIX tar archive | `tar xvf in` |
| ASCII text | `cat` |

The `*cat` tools write to stdout and ignore file extensions; `>` saves each layer to a numbered file.

## Trail
```
compressed.bin ─xzcat─▶ layer1 ─bzcat─▶ layer2 ─zcat─▶ layer3 ─tar xvf─▶ flag.txt
     (XZ)              (bzip2)          (gzip,          (tar)           (text)
                                         was stage1.tar)                  └─ cat ──▶ CTF{…} 🎯
  (zcat / bzcat on the XZ layer ✗ → empty layer1: match the tool to `file` output)
```

## Walkthrough

| Step | Command | `file` result of output |
|---|---|---|
| 0 | `file compressed.bin` | XZ compressed data, CRC64 |
| 1 | `xzcat compressed.bin > layer1` | bzip2, block size 900k |
| 2 | `bzcat layer1 > layer2` | gzip, was "stage1.tar" |
| 3 | `zcat layer2 > layer3` | POSIX tar archive (GNU) |
| 4 | `tar xvf layer3` | extracted `flag.txt` |
| 5 | `cat flag.txt` | flag |

Chain: `XZ → bzip2 → gzip → tar → flag.txt`

### Evidence
![Each layer identified with file and decompressed; tar extracts flag.txt](screenshots/linux-beginner-level-16-flag.png)

## Mistakes made (and lessons)
- Ran `zcat` (gzip) and then `bzcat` on `compressed.bin` even though `file` said **XZ**. Both failed ("not in gzip format", "not a bzip2 file") and left an **empty** `layer1`. Lesson: read the `file` output and pick the matching tool; never reuse the previous example blindly.
- `file` metadata can leak hints: the gzip header still contained the original name `stage1.tar`.

## Takeaways
- Loop: `file` → matching decompressor → `file` on the output → repeat until text.
- Security angle: attackers nest archives to bypass email/AV scanners that only inspect one level. Analysts identify each layer by magic bytes (`1f 8b` gzip, `42 5a 68` bzip2, `fd 37 7a 58 5a` xz) rather than trusting extensions.
