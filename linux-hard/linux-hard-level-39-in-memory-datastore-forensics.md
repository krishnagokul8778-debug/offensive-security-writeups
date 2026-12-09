# Linux Hard — Level 39: In-Memory Datastore Forensics

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** **Hard** / 200 pts
- **Date solved:** 2026-12-09
- **Flag:** `CTF{REDACTED}` (flag redacted; copy from the terminal, watch look-alike chars)

## Objective
A Redis-like in-memory datastore listens on `127.0.0.1:6379`. Authenticate, enumerate the 16 logical databases, locate the vault key hidden in one of them, retrieve it, and base64-decode the payload to recover the flag.

## Key concepts (glossary)
- **in-memory datastore** (a database that keeps data in RAM, e.g. Redis — fast key/value store; 16 logical DBs numbered 0–15, switched with `SELECT`).
- **`requirepass`** (Redis config directive setting the password clients must send via the `AUTH` command before any other command works).
- **RESP protocol** (REdis Serialization Protocol — the length-prefixed binary framing real Redis / `redis-cli` uses: `*2\r\n$4\r\nAUTH\r\n$<len>\r\n<pw>\r\n`).
- **inline protocol** (Redis's simpler fallback — plain text lines: `AUTH <pw>\r\n`. A minimal server may support *only* this, not RESP).
- **protocol emulator** (a program that mimics another server's wire language — here a Python script, `hard_redis.py`, pretending to be Redis).
- **`ps aux`** (lists every running process with its full command line — the ground truth of what's actually running, vs what a config file *claims*).

## Phased approach
```
Phase 1  recon             → cat README; config has requirepass <redis-requirepass-REDACTED>; redis-cli NOT installed
Phase 2  talk to it (RESP) → python RESP sweep → AUTH returns -NOAUTH (impossible for real Redis!) = contradiction
Phase 2.5 diagnose         → ps aux → python3 /usr/local/bin/hard_redis.py = FAKE Redis (emulator)
                             → inline AUTH over nc → +OK (emulator speaks inline, not RESP)
Phase 3  enumerate (inline)→ read source: GET gated on target_db==7 & key cluster:vault:session
                             → inline sweep → DB 7 holds cluster:vault:session (others = health:ping decoys)
Phase 4  open the vault     → SELECT 7 → GET cluster:vault:session → {"cipher":"B64_STREAM","payload":...}
                             → base64 -d → CTF{REDACTED} 🎯
```

## Trail
```
cat README ──▶ in-memory datastore on 127.0.0.1:6379; find the vault across the 16 DBs
   │
grep requirepass /etc/redis/redis.conf ──▶ <redis-requirepass-REDACTED>   (but redis-cli missing)
   │
python RESP sweep (renum.py) ──▶ AUTH: -NOAUTH Authentication required.   ← AUTH itself can't return NOAUTH!
   │
ps aux | grep redis ──▶ root  python3 /usr/local/bin/hard_redis.py   (not real Redis — an emulator)
   │
{ printf 'AUTH <pw>\r\n'; sleep 2; } | nc 127.0.0.1 6379 ──▶ +OK   (inline works; RESP didn't)
   │
cat /usr/local/bin/hard_redis.py ──▶ GET returns vault only when selected_db==target_db(7) & key=="cluster:vault:session"
   │
inline sweep ──▶ DB 7 = cluster:vault:session ; DB 0–6,8–15 = health:ping (decoys)
   │
AUTH → SELECT 7 → GET cluster:vault:session ──▶ {"status":"ARCHIVED","cipher":"B64_STREAM","payload":"<base64-payload-REDACTED>"}
   │
printf '%s' '<base64-payload-REDACTED>' | base64 -d ──▶ CTF{REDACTED} 🎯
```

## Commands and their purpose

| # | Phase | Command | Purpose |
|---|---|---|---|
| 1 | 1 | `cat README*` | Mission: datastore on `127.0.0.1:6379`, find the vault among 16 DBs |
| 2 | 1 | `grep -iE 'requirepass\|bind\|port' /etc/redis/redis.conf` | Password `<redis-requirepass-REDACTED>`; bound to loopback :6379 |
| 3 | 2 | `which redis-cli` (missing) → python RESP sweep | RESP `AUTH` returns `-NOAUTH` → contradiction (real Redis never does this) |
| 4 | 2.5 | `ps aux \| grep -i '[r]edis'` | **The key check** — reveals `python3 /usr/local/bin/hard_redis.py`, a fake Redis |
| 5 | 2.5 | `{ printf 'AUTH <pw>\r\n'; sleep 2; } \| timeout 5 nc 127.0.0.1 6379` | Inline AUTH → `+OK`; the emulator speaks inline, not RESP |
| 6 | 3 | `cat /usr/local/bin/hard_redis.py` | Source: `GET` returns vault only when `selected_db==target_db(7)` and key `cluster:vault:session` |
| 7 | 3 | inline sweep (SELECT 0–15 + KEYS *) | DB 7 holds `cluster:vault:session`; the rest are `health:ping` decoys |
| 8 | 4 | inline `AUTH` → `SELECT 7` → `GET cluster:vault:session` | Vault JSON: `{"cipher":"B64_STREAM","payload":"<base64-payload-REDACTED>"}` |
| 9 | 4 | `printf '%s' '<base64-payload-REDACTED>' \| base64 -d` | Decode payload → flag |

### The inline enumeration script (`/tmp/enum2.py`)
```python
import socket, time
PW='<redis-requirepass-REDACTED>'
def send(s, line, w=0.3):
    s.sendall((line+'\r\n').encode()); time.sleep(w)
    try: return s.recv(65536).decode(errors='replace')
    except: return ''
s=socket.create_connection(('127.0.0.1',6379)); s.settimeout(3)
print('AUTH ->', send(s,'AUTH '+PW).strip())
for db in range(16):
    k=send(s,'SELECT '+str(db))+' | '+send(s,'KEYS *')
    print('DB',db,'->',' '.join(k.split()))
s.close()
```

## Mistakes / traps avoided
- **Trusting the config file over reality:** `/etc/redis/redis.conf` was real and the password was correct, but the *running* service wasn't standard Redis. `ps aux` is the ground truth — always confirm what's actually executing.
- **Wrong wire protocol:** `redis-cli` (and our first python script) use **RESP**; the emulator only parses the **inline** protocol. Same password, different framing → `+OK` vs `-NOAUTH`. The `-NOAUTH`-on-`AUTH` response was the impossible-for-real-Redis tell.
- **`nc` closing early:** OpenBSD `nc` exits on stdin EOF, so a piped command often shows only the first response. Keep stdin open (`; sleep 2`) or drive the socket from python so you read every reply.
- **Decoy keys:** 15 of 16 DBs held `health:ping` to waste time; only DB 7 mattered. Reading the source pinned `target_db` exactly instead of guessing.

## Takeaways
- **Why it works:** the "database" is really an application exposing data behind a thin auth wrapper. Once you can speak its protocol and read its logic, the gating (`target_db==7`, specific key name) is just obscurity — the payload is reversible base64, not encryption (`"cipher":"B64_STREAM"` is encoding, not a secret-keyed cipher).
- **Security angle (blue/DFIR):**
  - **Prevention:** never store secrets in a datastore as base64 (it's encoding, trivially reversed) — encrypt with a server-held key. Bind admin datastores to loopback *and* require real auth; don't rely on a custom emulator's quirks for security.
  - **Detection:** local processes connecting to `127.0.0.1:6379`; `AUTH` attempts and bulk `KEYS *` / `SELECT` sweeps across all 16 DBs (enumeration signature); scripted clients (python sockets, `nc`) talking to the datastore port instead of the sanctioned app.
  - MITRE: **T1057** (Process Discovery — `ps aux`) + **T1046** (Network Service Discovery — socket/port) → **T1555** (Credentials from Password Stores / secret retrieval) + **T1005** (Data from Local System). Decoding the payload maps to **T1140** (Deobfuscate/Decode Information).
