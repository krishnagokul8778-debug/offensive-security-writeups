# Linux Beginner — Level 17: File Diffing

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-11-29
- **Flag:** `CTF{REDACTED}`

## Objective
Two 1,500-line server configuration dumps, `original_config.dump` and `modified_config.dump`, differ by a single line changed by an attacker. Use `diff` or `cmp` to find it.

## Commands and their purpose

| Command | Question it answers |
|---|---|
| `wc -l a b` | How big are the files? (and whether lines were added/removed) |
| `cmp a b` | Do they differ, and where does the first difference start? |
| `diff a b` | What exactly changed? (`<` = first file, `>` = second file) |

## Trail
```
original_config.dump  vs  modified_config.dump
  ├─ wc -l ──▶ 1500 / 1500 (same count → a line was changed)
  ├─ cmp ────▶ first difference: char 39178, line 842
  └─ diff ───▶ 842c842
               < sys_setting_param_842 = 0x32196_STATE_VERIFIED
               > CTF{…} 🎯 (the attacker's change)
```

## Walkthrough
1. `ls -la`: `original_config.dump` 70,651 bytes vs `modified_config.dump` 70,635 bytes.
2. `cat README.txt`: the secret parameter (flag) was modified in `modified_config.dump`.
3. `wc -l`: 1500 lines each. The same count means a line was **changed**, not added or deleted.
4. `cmp original_config.dump modified_config.dump` → `differ: char 39178, line 842`.
5. `diff original_config.dump modified_config.dump`:
   ```
   842c842
   < sys_setting_param_842 = 0x32196_STATE_VERIFIED
   ---
   > CTF{...}
   ```
   Line 842 was changed (`c`). The attacker replaced the parameter with the flag.

### Evidence
![wc -l 1500 each; cmp → line 842; diff shows the original vs modified line](screenshots/linux-beginner-level-17-flag.png)

## Takeaways
- Workflow: **size up** (`wc -l`) → **locate** (`cmp`) → **inspect** (`diff`).
- `diff` codes: `c` changed, `a` added, `d` deleted. Use `diff -u` for the unified format used in patches and git.
- `cmp` works on binary files too; `diff` is best for text.
- Security angle: this is **file integrity monitoring (FIM)**. Wazuh/Tripwire/AIDE compare files against a known-good baseline (usually by hash) and alert on changes. `diff` then shows precisely what an attacker altered (e.g. an added SSH key, a changed sudoers line, a modified web config), which is key evidence for an incident report.
