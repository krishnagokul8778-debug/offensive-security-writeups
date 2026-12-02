# Linux Beginner — Level 21: Local Port Discovery

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** Easy / 100 pts
- **Date solved:** 2026-12-01
- **Flag:** `CTF{REDACTED}`

## Objective
An internal daemon listens locally on one TCP port between 30000 and 30050. Discover the port with `ss`/`netstat` (or `nc`), connect to it, and retrieve the flag.

## Key concepts
- **Port:** a numbered endpoint a service listens on (22 SSH, 80 HTTP…). A service waiting for connections is in state **LISTEN**.
- **`127.0.0.1` vs `0.0.0.0`:** `127.0.0.1` = loopback only (reachable from this machine); `0.0.0.0` = all interfaces (reachable from the network).
- **`ss -tlnp` / `netstat -tlnp`:** t = TCP, l = listening, n = numeric ports, p = owning process (needs root for other users' processes).
- **`nc`:** connect (`nc HOST PORT`) or scan (`nc -zv HOST 30000-30050`).

## Commands and their purpose

| Command | Purpose |
|---|---|
| `cat README.txt` | Rules: discover with `netstat -tuln`/`ss -tuln`/`lsof -iTCP -sTCP:LISTEN`, connect with `nc` or `curl` |
| `ss -tlnp` | List listening TCP sockets |
| `netstat -tlnp` | Same with the older tool |
| `nc 127.0.0.1 30037` | Connect to the daemon and receive the flag |
| `curl http://127.0.0.1:30037` | Alternative if the service speaks HTTP |
| `nc -zv 127.0.0.1 30000-30050 2>&1 \| grep -i succeeded` | Scan the range without ss (attacker-style) |

## Trail
```
ss -tlnp / netstat -tlnp
  ├─ 0.0.0.0:80 ────────▶ web terminal (ignore)
  └─ 127.0.0.1:30037 ───▶ hidden daemon (loopback only)
       └─ nc 127.0.0.1 30037 ──▶ AUTHENTICATED_SECURE_PAYLOAD: CTF{…} 🎯
  (nc 127.0.0.1:30037 ✗ nc needs host SPACE port)
```

## Walkthrough
1. `ss -tlnp` showed two listeners:
   - `0.0.0.0:80`: the browser-terminal web service
   - `127.0.0.1:30037`: the hidden daemon (in range, loopback only)
2. `netstat -tlnp` confirmed the same. The PID/Program column was empty (`-`) with *"you should be root"*, because `-p` can't see other users' processes as `student`.
3. `nc 127.0.0.1 30037` → `AUTHENTICATED_SECURE_PAYLOAD: CTF{...}`.

### Evidence
![ss/netstat show 127.0.0.1:30037; nc syntax errors](screenshots/linux-beginner-level-21-nc-syntax.png)
![nc 127.0.0.1 30037 returns the flag](screenshots/linux-beginner-level-21-flag.png)

## Mistakes made (and lessons)
- `nc 127.0.0.1:30037` gave *"missing port number"*, and `nc 127.0.0.1: 30037` gave *"Name or service not known"*.
- **`nc` takes host and port as two separate arguments** (`nc 127.0.0.1 30037`). The `host:port` colon form is for URLs (`curl http://127.0.0.1:30037`, browsers).

## Takeaways
- `ss -tlnp` is a first-response command on a suspect Linux host: an unknown process on an odd high port can be a backdoor or bind shell.
- Loopback-only services aren't reachable remotely, but anyone with a local foothold can reach them. This is why attackers enumerate local ports after getting a shell (a pivot/privesc vector).
- MITRE ATT&CK: T1046 Network Service Discovery; T1571 Non-Standard Port. Defenders baseline listening ports and alert on new ones (e.g. Wazuh `netstat` command monitoring / osquery `listening_ports`).
