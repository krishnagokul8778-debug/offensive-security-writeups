# Linux Hard — Level 38: Network Pivoting & Handshake

- **Platform:** RedTeamXperience (CICSA V4.INE LITE course)
- **Module:** Part 1: Threats and Vulnerability Management
- **Difficulty / Points:** **Hard** / 200 pts
- **Date solved:** 2026-12-08
- **Flag:** `CTF{REDACTED}` (flag redacted; copy from the terminal, watch look-alike chars)

## Objective
An internal "Internal Gateway Auth Service" listens on the isolated loopback address `127.0.0.2:8443`. Enumerate local socket listeners, query the API, compute the required **dynamic SHA-256 date-signature token** (`sha256(YYYY-MM-DD)`), and send it in the `X-Signature-Token` header to authenticate and retrieve the admin flag.

## Key concepts (glossary)
- **loopback address** (any `127.x.x.x` IP = "this machine"; `127.0.0.2` is a separate loopback address from the usual `127.0.0.1`).
- **`:8443`** (a port; despite being the common HTTPS-alt port, this service actually spoke **plain HTTP** — `https://` returned nothing, `http://` worked).
- **`ss`** (socket statistics — `ss -tlnp` lists listening TCP sockets: `-t` tcp, `-l` listening, `-n` numeric, `-p` process).
- **SHA-256** (a one-way cryptographic hash; `sha256sum` computes it. The token is `sha256` of today's date → changes daily = "dynamic date signature").
- **`printf '%s'` vs `echo`** (`printf '%s'` prints with **no trailing newline**; a plain `echo` adds `\n` and produces the WRONG hash).

## Phased approach
```
Phase 1  enumerate listeners   → ss -tlnp → 127.0.0.2:8443 LISTEN; curl root → auth_endpoint /internal/auth (HTTP, not HTTPS)
Phase 2  query auth endpoint    → curl /internal/auth → "Must be sha256(YYYY-MM-DD)" in header X-Signature-Token
Phase 3  compute the token      → printf '%s' "$(date +%Y-%m-%d)" | sha256sum | cut -d' ' -f1
Phase 4  authenticate           → curl ... -H "X-Signature-Token: <hash>" → {"status":"AUTHORIZED","flag":...} 🎯
```

## Trail
```
cat README ──▶ isolated internal service; enumerate, pivot if needed, satisfy auth protocol
   │
ss -tlnp ──▶ 127.0.0.2:8443 LISTEN  (plus 22, 80)
   │
curl -sk https://127.0.0.2:8443/ ──▶ (nothing — not HTTPS)
curl -s  http://127.0.0.2:8443/  ──▶ {"service":"Internal Gateway Auth Service","auth_endpoint":"/internal/auth"}
   │
curl -s http://127.0.0.2:8443/internal/auth ──▶ {"error":"Invalid X-Signature-Token header. Must be sha256(YYYY-MM-DD)"}
   │
TOKEN = printf '%s' "$(date +%Y-%m-%d)" | sha256sum | cut -d' ' -f1
   │   (trap: plain `echo` adds a newline → wrong hash; use printf '%s')
   │   (note: README hinted at pivoting to another user, but auth worked as student — no pivot needed)
   │
curl -s .../internal/auth -H "X-Signature-Token: $TOKEN" ──▶ {"status":"AUTHORIZED","flag":"CTF{REDACTED}"} 🎯
```

## Commands and their purpose

| # | Phase | Command | Purpose |
|---|---|---|---|
| 1 | 1 | `cat README.txt` | Mission: reach the isolated internal service, satisfy its auth |
| 2 | 1 | `ss -tlnp` | Find the listener → `127.0.0.2:8443` |
| 3 | 1 | `curl -s http://127.0.0.2:8443/` | Root response → `auth_endpoint: /internal/auth` (HTTP, not HTTPS) |
| 4 | 2 | `curl -s http://127.0.0.2:8443/internal/auth` | Reveals the rule: header `X-Signature-Token` = `sha256(YYYY-MM-DD)` |
| 5 | 3 | `date +%Y-%m-%d` | Today's date in the required format (box clock = server clock) |
| 6 | 3 | `TOKEN=$(printf '%s' "$(date +%Y-%m-%d)" \| sha256sum \| cut -d' ' -f1); echo "$TOKEN"` | Compute the token (no trailing newline) |
| 7 | 4 | `curl -s http://127.0.0.2:8443/internal/auth -H "X-Signature-Token: $TOKEN"` | Authenticate → flag |

## Mistakes / traps avoided
- **HTTPS vs HTTP:** `:8443` looks like HTTPS, but this service was plain HTTP. When `https://` returns nothing, try `http://`.
- **Trailing newline:** hashing with `echo "date"` instead of `printf '%s'` adds `\n` and gives a completely different SHA-256 — the auth would fail. Same family as the Level 31 `md5sum`/`echo -n` trap.
- **Over-reading the README:** it hinted at pivoting to another user to reach the segment, but the service answered `student` directly — don't add steps the target doesn't actually require; test first.

## Takeaways
- **Why it works:** the "signature" is `sha256` of a **public, predictable value** (today's date) with **no secret key**. Any local user who knows the formula can forge a valid token — it's authentication theatre (obscurity, not a shared secret).
- **Security angle (blue/AppSec):**
  - **Prevention:** a real signature must include a **server-side secret** (HMAC-SHA256 with a key) and a nonce/short expiry, not just a hashed date. Bind internal admin services to real auth (mTLS, signed JWTs) and don't rely on loopback isolation alone — any local foothold reaches `127.0.0.0/8`.
  - **Detection:** local processes connecting to admin ports on `127.0.0.x`; repeated 4xx auth errors from an endpoint followed by a 200 (token-guessing → success); unexpected `curl`/scripted clients hitting internal APIs.
  - MITRE: **T1049** (System Network Connections Discovery — `ss`) + **T1046** (Network Service Discovery) → **T1190** (Exploit Public-Facing Application — forging the predictable signature to bypass auth).
