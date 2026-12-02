# Threat model

Centinela is a security tool that reads data written by the people it watches. This document lists what it protects, who might attack it, where the trust boundaries are, the STRIDE threats at each, how the code mitigates them, and what remains. Operator guidance is in [`SECURITY.md`](SECURITY.md); the design is in [`ARCHITECTURE.md`](ARCHITECTURE.md) §12.

## Assets

| Asset | Why it matters |
| --- | --- |
| Events and alerts | Log lines name users, hosts and IP addresses (confidentiality); alerts and their triage drive incident response (integrity). |
| Detection | Rule files, rule enable/disable flags and correlation state decide what gets noticed. Disabling a rule silences detection. |
| Admin credentials and sessions | Whoever holds them can read everything, close alerts and disable rules. |
| Ingest tokens | Whoever holds one can write events, including fake ones that hide or invent attacks. |
| Audit log | The record of who did what in the dashboard. |
| Availability | An attacker who can stop ingestion or detection works unseen. |

## Attackers

| Attacker | Capability |
| --- | --- |
| **A1 — the logged adversary** (main threat) | Controls the content of log lines: SSH user names, HTTP paths, user agents, query strings, Sysmon command lines. Never talks to Centinela directly. |
| A2 — network attacker | Reaches the dashboard or the ingest endpoint over the network; guesses passwords and tokens, floods endpoints. |
| A3 — malicious website | Visited by the analyst while signed in; tries cross-site requests (CSRF) and framing (clickjacking). |
| A4 — compromised log shipper | Holds a valid ingest token. |
| A5 — insider with database or host access | Out of scope for the application's controls (see residual risks). |

## Data flow and trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted["Untrusted: log sources and the Internet"]
    LOG["Logged systems (A1 writes content)"]
    SHIP["Log shipper / curl (ingest token)"]
    SYS["Syslog senders: firewalls, servers"]
    WEB["Other websites (A3)"]
  end
  subgraph Browser["Analyst's browser"]
    UI["Dashboard (React, CSP)"]
  end
  subgraph Edge["Reverse proxy (nginx)"]
    NG["Static files + /api proxy"]
  end
  subgraph Collector["Syslog collector (S16, its own process)"]
    COL["TLS / TCP / UDP listeners, disk spool"]
  end
  subgraph Server["Centinela server (Node.js)"]
    ING["POST /api/ingest (bearer token, rate limit)"]
    AUTH["/api/auth/* (argon2id, lockout, rate limit)"]
    GUARD["Session guard + CSRF check"]
    API["REST API and SSE"]
    PIPE["Parsers → detection → alert sink"]
  end
  subgraph Data["PostgreSQL"]
    DB[("events, alerts, sessions, tokens, audit_log")]
  end
  REPO["Repository: rules/, data/ (trusted)"]

  LOG -->|log lines| SHIP
  LOG -->|log lines| SYS
  SHIP -->|"TB1: HTTPS + bearer token"| NG
  SYS -->|"TB6: syslog, TLS or plain"| COL
  COL -->|"TB1: HTTPS + the collector's token"| NG
  UI -->|"TB2: HTTPS + session cookie + X-CSRF-Token"| NG
  WEB -.->|"cross-site requests (blocked)"| NG
  NG -->|"TB5: proxied /api"| ING
  NG --> AUTH
  NG --> GUARD
  GUARD --> API
  ING --> PIPE
  API -->|upload| PIPE
  PIPE -->|"TB3: parameterized SQL"| DB
  API --> DB
  AUTH --> DB
  REPO -->|"TB4: rules loaded at start-up"| PIPE
```

| Boundary | Crossing | Control |
| --- | --- | --- |
| TB1 | Log sources → `POST /api/ingest` | Bearer token (`INGEST_TOKEN`, constant-time; or a stored token, SHA-256 lookup), per-IP rate limit, 5 MB body, query validated before the body is read |
| TB2 | Browser → API | Session cookie (`__Host-`, `HttpOnly`, `Secure`, `SameSite=Strict`; unprefixed and without `Secure` only for plain-HTTP development on localhost), CSRF double-submit on state-changing requests, `401` for every route except health, ingest and sign-in |
| TB3 | Server → PostgreSQL | Parameterized queries only; values as parameters or arrays (`unnest`, `jsonb_to_recordset`), never concatenated |
| TB4 | Repository → server | Rules load only from `rules/` (no symbolic links, files ≤ 1 MB); no API writes rule files |
| TB5 | Proxy → server | `TRUST_PROXY` decides whether `X-Forwarded-For` is believed |
| TB6 | Syslog senders → collector (S16) | Each listener's allowed networks, checked before a byte is read (for TLS, before the handshake); TLS with optional client certificates; plain TCP and UDP only where configured, never UDP from every address; message size, rate per address, connection, frame and idle limits; only syslog with a priority is forwarded, in an envelope that records the transport and the sender's address |

## STRIDE

| Threat | Example | Mitigation | Tested in |
| --- | --- | --- | --- |
| **S**poofing the analyst | A2 guesses the admin password | argon2id (64 MiB, 3 passes); per-IP lockout after 5 failures for 15 min; 30 requests/min on `/api/auth/*`; at most 4 parallel password checks; production refuses missing, weak or development credentials | `test/auth/login.test.ts`, `lockout.test.ts`, `startup.test.ts`, `config.test.ts` |
| Spoofing via a stolen session | Session cookie read by script or another site | `HttpOnly`, `Secure`, `__Host-` (no subdomain can set or overwrite it), `SameSite=Strict`; the unprefixed development cookies are never read over HTTPS or in production; the database stores only an HMAC of the token; idle and absolute expiry; new token on every sign-in | `login.test.ts`, `cookies.test.ts`, `sessions.test.ts` |
| Spoofing a log source | A2 sends events without a token | Bearer token, constant-time comparison of the environment token, 256-bit stored tokens, revocation; an address that sent 30 requests without a valid token in a minute is refused until the minute ends, whatever token it then sends | `test/auth/tokens.test.ts`, `test/ingest/router.test.ts`, `test/ingest/ingest-v2.test.ts` |
| Spoofing a syslog sender | A2 sends syslog to the collector, or forges a UDP datagram from a sender's address | Allowed networks per listener; TLS, with client certificates (`mtls`) where senders can present them; UDP never open to every address; every event records `syslog.transport` and `syslog.peer`; the collector's token scoped to its senders' hosts | `packages/collector/test/collector.test.ts`; residual: UDP and plain TCP from inside an allowed network, and a sender naming another sender's host |
| **T**ampering through CSRF | A3 makes the browser close alerts or disable rules | Double-submit token bound to the session, `SameSite=Strict`, JSON-only bodies | `test/auth/csrf.test.ts`, `protected-routes.test.ts` |
| Tampering with detection | Disabling rules, editing rules | Rule flags only through the authenticated API (audited); rule files only from the repository | `protected-routes.test.ts`, `audit.test.ts` |
| Tampering with evidence | A4 injects fake events | Tokens are revocable, labeled and show their last use; a token can be scoped to source types and hosts, checked on the request and on the host each parsed event names (S11); every event records the stream, and so the token, that delivered it | `test/ingest/ingest-v2.test.ts`, `test/ingest/scope.test.ts`; residual: a token holder writes anything within its scope |
| **R**epudiation | "I did not close that alert" | Audit log with actor, time, IP and details for sign-ins, triage, rule and token changes and uploads; triage and token rows commit with the change | `audit.test.ts` |
| **I**nformation disclosure | Alerts cached by a proxy or browser; errors leaking internals; secrets in logs | `Cache-Control: no-store` on every API answer; problem+json without internal messages; pino redacts `Authorization`, `Cookie`, `X-CSRF-Token` and `Set-Cookie`; configuration errors name variables, never values; token secrets shown once and stored hashed | `test/security/headers.test.ts`, `test/routes/errors.test.ts`, `config.test.ts` |
| Information disclosure through the browser | Injected markup sending data elsewhere | CSP `connect-src 'self'`, `img-src 'self'`, `form-action 'self'`; `Referrer-Policy: no-referrer` | `packages/web/test/csp.test.ts` |
| Clickjacking | A3 frames the dashboard | `frame-ancestors 'none'` and `X-Frame-Options: DENY` on HTML and API | `csp.test.ts`, `headers.test.ts` |
| Denial of service against the collector | Floods, slow or endless frames, lying lengths, connection storms, a server that is down for days | Message size, messages per second per address, connections per listener and per address, a deadline for each frame and the TLS handshake, idle timeout, a bounded spool that drops the oldest and counts it; framing that never holds more than one message per connection | `packages/collector/test/framing.test.ts`, `collector.test.ts`, `spool.test.ts` |
| **D**enial of service | Floods, huge bodies, pathological lines, many live streams | Body limits (5 MB ingest once decoded, so a gzip body that inflates past it is refused after 5 MB of output; 100 kB JSON, 4 kB sign-in), rate limits per token and per address, at most `INGEST_MAX_PENDING` ingest requests in progress and `INGEST_MAX_PENDING_PER_TOKEN` per token (`503` or `429` with `Retry-After` before the body is read), 1,000-line batches, 65,536-character read cap and 8,192-character fields, linear-time regexes, entity caps, at most 50 SSE clients with slow-client eviction, bounded lockout table, at most 100,000 events waiting to be evaluated and 1,000 delivery streams per token | S1, S2, S4 tests; `lockout.test.ts`; `test/pipeline/live-pipeline.test.ts` |
| Denial of service against the analyst | A2 triggers the lockout from the analyst's IP | Lockout is per IP, not per account, and temporary | Residual (below) |
| **E**levation of privilege | Reaching admin functions without a session; executing content | One role; every route behind the guard by default, including routes added later; log content is never executed, evaluated or passed to a shell | `protected-routes.test.ts` |

## Attacker-controlled log content

A1 cannot sign in, but every string they put in a log line is stored, matched, shown to the analyst and, for failed sign-ins, written to the audit log.

| Attack | Mitigation | Tested in |
| --- | --- | --- |
| **XSS**: `<script>`, `<img onerror>` in a user agent or user name | React renders text, never HTML; `dangerouslySetInnerHTML` is banned by ESLint (and a test proves the rule fires); raw lines are shown in `<pre>` as text; the CSP allows no inline script, no `eval` and no foreign origin, so even injected markup would not run or exfiltrate. zod runs `jitless` in the browser so the policy needs no `'unsafe-eval'`. | `packages/web/test/hostile.test.tsx`, `lint-ban.test.ts`, `auth.test.tsx` (audit log), `csp.test.ts` |
| **SQL injection**: `' OR 1=1--` in a path or user name | Parameterized queries only; batches through `unnest` arrays; full-text search terms quoted as tsquery literals; session and token lookups by hash; malformed session tokens never reach the database | S1 ingest tests, S4 route tests, `sessions.test.ts` |
| **ReDoS**: lines built to make a regex backtrack | Rule regexes run on RE2 (linear time) against values cut to 8,192 characters; parser regexes are anchored without nested quantifiers; no regex is ever built from log content | S1 parser tests, S2 modifier tests |
| **Log injection**: CR/LF to forge lines or SSE messages, NUL bytes, fake ` from <ip>` suffixes | NDJSON values are flattened to one line; SSE `data` is `JSON.stringify` output, so a line break cannot start a new SSE field; NUL and lone surrogates are replaced before parsing; sshd patterns take the last ` from <ip> port <n>`; the server's own logs are JSON (pino), so a newline inside a value stays inside the value; attempted user names in the audit log are cut at 256 characters and rendered as text | S1 parser tests, S4 `stream.test.ts`, `audit.test.ts` |
| **Resource exhaustion** through content | Very long lines, millions of distinct IPs or user names | Read and field caps, 100 entities and 100 events per alert, correlation group and window caps (S2-06) | S1, S2, S4 tests |

## Residual risks

- **A token holder writes anything within its scope.** A compromised shipper (A4) can insert fake events, for the sources and hosts its token names, and flood ingestion within its own rate limit. Scope each token to the host it runs on (S11) and revoke it when the host is compromised. An unscoped token and `INGEST_TOKEN` can still write for any source and host. A token that sends its bodies slowly holds at most `INGEST_MAX_PENDING_PER_TOKEN` (4) of the 16 places among the ingest requests in progress, for up to five minutes each, so it slows the other shippers without stopping them; several compromised tokens together could still take every place ([decisions/S11.md](decisions/S11.md), S11-09).
- **Timestamps chosen by the sender.** Event time is taken from the log line, so a token holder (A4), or a host with a wrong clock, chooses it. It can no longer blind correlation, which one event dated far ahead did until S12 ([decisions/S10.md](decisions/S10.md) S10-04): detection runs on the earlier of the event's time and the moment Centinela received it, an event dated more than a day ahead is rejected, and both cases are regression tests (`test/pipeline/future-timestamps.test.ts`). What remains: a sender can date its events in the past. They are evaluated when they arrive and counted as late, an alert shows the times the sender wrote, and a correlation ignores a match more than 60 seconds older than the newest match of its group, so backdated events about a group that already has newer matches are stored but not correlated ([ARCHITECTURE.md](ARCHITECTURE.md) §6 and §6.2).
- **Text past the first 8,192 characters of a field is not matched.** A1 controls command lines and PowerShell script blocks, and can put what a rule looks for after that point: the rule does not see it. Long script blocks are common, so three SigmaHQ regression samples already miss this way ([decisions/S13.md](decisions/S13.md), S13-08). The cut bounds storage and matching work (§ denial of service above); reading more of the fields that carry code is open for a later session.
- **Syslog without TLS.** Anyone who can send to an allowed network can forge a UDP datagram from any sender's address there, and anyone on the path can read or change plain TCP. The collector cannot tell: it marks the transport (`syslog.transport`: `udp`, `tcp`, `tls` or `mtls`) and the address it saw, and only `mtls` authenticates the sender. Plain TCP and UDP are off unless configured ([decisions/S16.md](decisions/S16.md)).
- **The collector delivers at least once.** A crash after the server stored a batch and before the collector recorded it, or a disk that refuses the record (S16-R04), sends that batch again after a restart, so its events are stored twice; alerts are deduplicated, events are not. Past `spool.max_bytes` the oldest waiting messages are dropped, and messages over an address's rate are dropped as they arrive; both are counted in the collector's log, not in Centinela.
- **A syslog sender names the host of its events.** The host of a syslog or FortiGate event is the one its header or `devname` names; a sender's `host` in the collector's configuration names only the request. All senders share the collector's token, so the token's host scope cannot keep them apart: any sender, or anyone who can forge a datagram from an allowed network, writes events for every host the token allows, another sender's included. `mtls` proves a certificate signed by the client CA, not which sender holds it. The event keeps the address it came from (`syslog.peer`), and its stream names the sender ([decisions/S16-review.md](decisions/S16-review.md), S16-R08, open).
- **A batch the server cannot store holds back its sender.** The collector sends a batch again after any `5xx` without end, so a line that makes the server fail its request stops every later message of that sender until the spool fills and drops the segment it is in. The one such line found, a user name too long for its index, is cut since S16-R01; another could come with a bug ([decisions/S16-review.md](decisions/S16-review.md), S16-R09, open).
- **Lockout as a nuisance.** Anyone who can send requests from the analyst's IP (shared NAT, or every client behind a proxy when `TRUST_PROXY` is not set) can lock sign-in for 15 minutes. Lockout and rate-limit state is in memory: a restart clears it, and several server processes would not share it (one process is a design assumption, D-003).
- **Distributed guessing.** Many source IPs each get 5 attempts per 15 minutes. argon2id cost and a strong password (12+ characters enforced by `npm run hash-password`) are the remaining defense; there is no account-wide lockout, to avoid locking the only admin out.
- **Single account, no second factor.** No per-analyst identities or roles; the audit log shows the shared admin name and the client IP.
- **Audit log integrity.** Rows are append-only for the application, not against a database administrator (A5). Rule enable/disable and upload audit rows are written right after the change, not in its transaction; a crash between the two loses the row.
- **Live streams and idle timeout.** An open alert stream ends at sign-out and at the session's absolute expiry, not when the session goes idle.
- **Plain HTTP.** Locally the cookies travel over HTTP on `localhost`, and outside production they are unprefixed and not `Secure` there, so Safari can sign in: any other service on the same machine (every port of `localhost` shares cookies) could read the CSRF cookie or plant a session cookie. A planted session is replaced at sign-in, and the CSRF token is useless without the session it is bound to and the API's same-origin requirement. Production must terminate TLS (and send HSTS) in front of nginx; the bundled nginx listens on HTTP only.
- **Development defaults.** `docker compose` and `npm run dev` use the published development password. Production refuses it, but a development stack exposed to a network is open to anyone who reads this repository; Compose binds every port to `127.0.0.1` for that reason.
- **Dependencies.** `npm run audit` flags known advisories but is not yet part of CI. Recharts and React ship code paths that use `innerHTML`; Centinela never reaches them with log content, and the CSP would block scripts injected through them.

## Out of scope

Host hardening, PostgreSQL access control and backups, TLS configuration, log transport integrity before the shipper (an attacker with root on a logged host can rewrite its logs), and attacks on SigmaHQ rule content (vendored, reviewed when updated).
