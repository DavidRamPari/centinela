# Threat model

Centinela is a security tool that reads data written by the people it watches. This document lists what it protects, who might attack it, where the trust boundaries are, the STRIDE threats at each, how the code mitigates them, and what remains. Operator guidance is in [`SECURITY.md`](SECURITY.md); the design is in [`ARCHITECTURE.md`](ARCHITECTURE.md) §12.

## Assets

| Asset | Why it matters |
| --- | --- |
| Events and alerts | Log lines name users, hosts and IP addresses (confidentiality); alerts and their triage drive incident response (integrity). |
| Detection | Rule files, rule enable/disable flags and correlation state decide what gets noticed. Disabling a rule silences detection. |
| Admin credentials and sessions | Whoever holds them can read everything, close alerts and disable rules. |
| Ingest tokens | Whoever holds one can write events, including fake ones that hide or invent attacks. |
| Connector credentials and `CONNECTOR_SECRET_KEY` (S17) | A connector's client secret reads its organization's whole Microsoft 365 audit log; the key opens every stored secret. |
| Audit log | The record of who did what in the dashboard. |
| Availability | An attacker who can stop ingestion or detection works unseen. |

## Attackers

| Attacker | Capability |
| --- | --- |
| **A1 — the logged adversary** (main threat) | Controls the content of log lines: SSH user names, HTTP paths, user agents, query strings, Sysmon command lines, and in Microsoft 365 records the names of inbox rules, the values typed into cmdlets and the user agents of sign-ins. Never talks to Centinela directly. |
| A2 — network attacker | Reaches the dashboard or the ingest endpoint over the network; guesses passwords and tokens, floods endpoints. |
| A3 — malicious website | Visited by the analyst while signed in; tries cross-site requests (CSRF) and framing (clickjacking). |
| A4 — compromised log shipper | Holds a valid ingest token. |
| A5 — insider with database or host access | Out of scope for the application's controls (see residual risks). |
| A6 — someone between Centinela and Microsoft, or answering in its name (S17) | Can only see or change what TLS lets through; can answer with anything if a name or certificate check fails, which is why every answer is treated like a log line. |

## Data flow and trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted["Untrusted: log sources and the Internet"]
    LOG["Logged systems (A1 writes content)"]
    SHIP["Log shipper / curl (ingest token)"]
    SYS["Syslog senders: firewalls, servers"]
    M365["Microsoft 365: login.microsoftonline.com, manage.office.com"]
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
    CONN["Connectors (S17): scheduler, sealed credentials"]
  end
  subgraph Data["PostgreSQL"]
    DB[("events, alerts, sessions, tokens, audit_log, connectors")]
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
  CONN -->|"TB8: outbound HTTPS, the organization's application"| M365
  CONN -->|records| PIPE
  CONN -->|"TB3: position with the events"| DB
```

| Boundary | Crossing | Control |
| --- | --- | --- |
| TB1 | Log sources → `POST /api/ingest` | Bearer token (`INGEST_TOKEN`, constant-time; or a stored token, SHA-256 lookup), per-IP rate limit, 5 MB body, query validated before the body is read |
| TB2 | Browser → API | Session cookie (`__Host-`, `HttpOnly`, `Secure`, `SameSite=Strict`; unprefixed and without `Secure` only for plain-HTTP development on localhost), CSRF double-submit on state-changing requests, `401` for every route except health, ingest and sign-in |
| TB3 | Server → PostgreSQL | Parameterized queries only; values as parameters or arrays (`unnest`, `jsonb_to_recordset`), never concatenated |
| TB4 | Repository → server | Rules load only from `rules/` (no symbolic links, files ≤ 1 MB); no API writes rule files |
| TB5 | Proxy → server | `TRUST_PROXY` decides whether `X-Forwarded-For` is believed |
| TB6 | Syslog senders → collector (S16) | Each listener's allowed networks, checked before a byte is read (for TLS, before the handshake); TLS with optional client certificates, each tied to its sender by the names it carries; plain TCP and UDP only where configured, never UDP from every address; message size, rate per address, connection, frame and idle limits; only syslog with a priority is forwarded, in an envelope that records the transport, the sender's address and the hosts that sender may name, which the server enforces |
| TB7 | Server → host (S14) | The Fluent Bit configuration leaves Centinela once, in the answer that adds a host, carrying that host's scoped token; it sends over HTTPS, verifying the server's certificate and that it was issued for the server's name, and the host name and server address in it are checked against allowlists and written as quoted YAML strings |
| TB8 | Server → Microsoft 365 (S17) | Outbound HTTPS only, to `login.microsoftonline.com` and `manage.office.com` with certificate checks; the client secret only in the token request, the token only to URLs inside the tenant's feed; every answer checked with zod, with a deadline, a size limit and a page limit; errors carry Centinela's words and checked codes, never Microsoft's text |

## STRIDE

| Threat | Example | Mitigation | Tested in |
| --- | --- | --- | --- |
| **S**poofing the analyst | A2 guesses the admin password | argon2id (64 MiB, 3 passes); per-IP lockout after 5 failures for 15 min; 30 requests/min on `/api/auth/*`; at most 4 parallel password checks; production refuses missing, weak or development credentials | `test/auth/login.test.ts`, `lockout.test.ts`, `startup.test.ts`, `config.test.ts` |
| Spoofing via a stolen session | Session cookie read by script or another site | `HttpOnly`, `Secure`, `__Host-` (no subdomain can set or overwrite it), `SameSite=Strict`; the unprefixed development cookies are never read over HTTPS or in production; the database stores only an HMAC of the token; idle and absolute expiry; new token on every sign-in | `login.test.ts`, `cookies.test.ts`, `sessions.test.ts` |
| Spoofing a log source | A2 sends events without a token | Bearer token, constant-time comparison of the environment token, 256-bit stored tokens, revocation; an address that sent 30 requests without a valid token in a minute is refused until the minute ends, whatever token it then sends | `test/auth/tokens.test.ts`, `test/ingest/router.test.ts`, `test/ingest/ingest-v2.test.ts` |
| Spoofing a syslog sender | A2 sends syslog to the collector, or forges a UDP datagram from a sender's address; a sender writes events under another sender's host | Allowed networks per listener; TLS, with client certificates (`mtls`) where senders can present them, accepted only when the certificate carries one of its sender's names; a sender tied to a certificate is refused over every other transport; UDP never open to every address; each sender may only name the hosts its configuration lists, enforced by the server's parsers from the collector's envelope (`host not allowed for this sender`); every event records `syslog.transport` and `syslog.peer`; the collector's token scoped to its senders' hosts | `packages/collector/test/collector.test.ts`, `config.test.ts`; `test/parsers/syslog.test.ts`, `fortigate.test.ts`, `test/ingest/sender-hosts.test.ts`, `test/e2e/collector.test.ts`; residual: UDP and plain TCP from inside an allowed network, within the hosts of the sender whose address is used |
| **T**ampering through CSRF | A3 makes the browser close alerts or disable rules | Double-submit token bound to the session, `SameSite=Strict`, JSON-only bodies | `test/auth/csrf.test.ts`, `protected-routes.test.ts` |
| Tampering with detection | Disabling rules, editing rules | Rule flags only through the authenticated API (audited); rule files only from the repository | `protected-routes.test.ts`, `audit.test.ts` |
| Tampering with evidence | A4 injects fake events | Tokens are revocable, labeled and show their last use; a token can be scoped to source types and hosts, checked on the request and on the host each parsed event names (S11); every event records the stream, and so the token, that delivered it | `test/ingest/ingest-v2.test.ts`, `test/ingest/scope.test.ts`; residual: a token holder writes anything within its scope |
| Tampering with a configuration | A2 or A3 makes the add-host form write extra inputs or another server into `fluent-bit.yaml` | Host names and server addresses checked against allowlists of characters (no line breaks, quotes, `\` or whitespace), every value written as a double-quoted YAML string; the session and CSRF guard the form; `https` only, except to the same machine | `test/shippers/fluent-bit.test.ts`, `test/routes/hosts.test.ts` |
| Silencing a host | A4 stops or reconfigures the shipper on a host to hide what it does | `centinela-host-silent` raises an alert once the host has sent nothing for longer than its limit (a day unless stated); the limit is set per host, and `null` (never silent) is an audited choice | `test/monitors/host-silent.test.ts` |
| Spoofing Microsoft 365 (S17) | A6 answers the connector in Microsoft's name, or an answer names another server to receive the next request | TLS with certificate checks to the two fixed hosts; the tenant id is a GUID checked before it goes into a URL; a URL from an answer (`NextPageUri`, `contentUri`) gets the token only when it is `https://manage.office.com/api/v1.0/<this tenant>/activity/feed/...` without port, user or fragment; records from the feed still go through the parser like any log line | `test/connectors/m365-client.test.ts`, `test/connectors/m365-connector.test.ts` ("never sends the token to a URL outside the tenant feed") |
| Tampering with a connector's position | A crash, a failed transaction or a page that fails makes the connector skip records or store them twice, so an attack goes missing or is counted twice | The position is written in the transaction that stores the events it covers; a blob's records are stored in a fixed order; a restart resumes after the last chunk committed; a position that does not validate stops the connector instead of starting over | `test/connectors/m365-connector.test.ts` (restart after each chunk, failed transaction, failed page) |
| Silencing a connector | A1 with administrator rights in the tenant revokes the application's consent, deletes its secret or turns auditing off; the connector stops storing records | The run fails with `auth_failed` or `forbidden` and the connectors page shows it; the connector is a host, so `centinela-host-silent` raises an alert after its limit (a day unless stated) | `test/routes/connectors.test.ts`, `test/monitors/host-silent.test.ts`; residual below |
| **R**epudiation | "I did not close that alert" | Audit log with actor, time, IP and details for sign-ins, triage, rule, token, host and connector changes and uploads; triage, token, host and connector rows commit with the change | `audit.test.ts`, `test/routes/connectors.test.ts` |
| **I**nformation disclosure | Alerts cached by a proxy or browser; errors leaking internals; secrets in logs | `Cache-Control: no-store` on every API answer; problem+json without internal messages; pino redacts `Authorization`, `Cookie`, `X-CSRF-Token` and `Set-Cookie`; configuration errors name variables, never values; token secrets shown once and stored hashed | `test/security/headers.test.ts`, `test/routes/errors.test.ts`, `config.test.ts` |
| Information disclosure of connector credentials (S17) | A client secret read from an API answer, a log line, an error message, the audit log or a database dump | Write-only: sealed with AES-256-GCM under a key derived from `CONNECTOR_SECRET_KEY` and bound to its row (organization, connector, kind), so a dump without the key holds nothing usable and a sealed secret cannot be moved to another row; never in an answer, a log line, an error or an audit row (`credentials: 'replaced'`); validation errors name the field, not the value; error messages from Microsoft are never repeated, since they can quote what was sent; without the key, nothing is sealed or opened and nothing runs | `test/connectors/secrets.test.ts`, `test/routes/connectors.test.ts` (every answer, the audit rows, the stored row and the whole server log at `trace` level), `config.test.ts` |
| Information disclosure through the browser | Injected markup sending data elsewhere | CSP `connect-src 'self'`, `img-src 'self'`, `form-action 'self'`; `Referrer-Policy: no-referrer` | `packages/web/test/csp.test.ts` |
| Clickjacking | A3 frames the dashboard | `frame-ancestors 'none'` and `X-Frame-Options: DENY` on HTML and API | `csp.test.ts`, `headers.test.ts` |
| Denial of service against the collector | Floods, slow or endless frames, lying lengths, connection storms, a server that is down for days | Message size, messages per second per address, connections per listener and per address, a deadline for each frame and the TLS handshake, idle timeout, a bounded spool that drops the oldest and counts it; framing that never holds more than one message per connection | `packages/collector/test/framing.test.ts`, `collector.test.ts`, `spool.test.ts` |
| Denial of service against one shipper | A1 writes one line whose event PostgreSQL refuses (a value an index cannot hold, text jsonb does not take): the insert of its batch fails, the shipper sends the batch again, forever | The parsers cut what is known to be refused (S16-R01, S16-R11); for the rest, the event store stores the batch without the events PostgreSQL refuses and the pipeline rejects their lines, at a cost that grows with the number of refused events, not with its square (S16-R09) | `test/db/events-write.test.ts`, `test/pipeline/event-write.test.ts`, `test/ingest/refused-events.test.ts`, `test/e2e/collector.test.ts` |
| Denial of service by a source (S17) | A slow, throttled or failing Microsoft 365 API, or answers built to exhaust memory: an endless body, endless pages, a huge blob | A 60-second deadline per request; answers cut at 8 MiB (64 MiB for a blob) by declared length and by what arrives; at most 500 pages per listing and a page seen twice ends it; one run per connector at a time, backoff up to an hour and `Retry-After` up to an hour; the network work never holds the pipeline's queue, which only receives records already fetched; a blob that can never be read is counted and passed instead of blocking the connector | `test/connectors/m365-connector.test.ts` ("never holds back the rest of the pipeline while the API is slow", backoff, throttling, lost content), `m365-client.test.ts` |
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
- **Syslog without TLS.** Anyone who can send to an allowed network can forge a UDP datagram from any sender's address there, and anyone on the path can read or change plain TCP. The collector cannot tell: it marks the transport (`syslog.transport`: `udp`, `tcp`, `tls` or `mtls`) and the address it saw, and only `mtls` authenticates the sender. A forged datagram passes for the sender whose address it claims: it can name the hosts that sender may name, and no others, and it is counted against that address's rate, so a flood of them also crowds out the real sender's messages. A sender with `certificate_names` cannot be forged this way, because it is refused over UDP and plain TCP. Plain TCP and UDP are off unless configured ([decisions/S16.md](decisions/S16.md), S16-17 and S16-19).
- **The collector delivers at least once.** A crash after the server stored a batch and before the collector recorded it, or a disk that refuses the record (S16-R04), sends that batch again after a restart, so its events are stored twice; alerts are deduplicated, events are not. Past `spool.max_bytes` the oldest waiting messages are dropped, and messages over an address's rate are dropped as they arrive; both are counted in the collector's log, not in Centinela.
- **What a syslog sender can still name.** A sender names only the hosts its configuration lists, and the server rejects the rest (S16-R08, resolved). What remains is what the configuration grants. A sender that stands for a network (`match: 10.20.0.0/24`, `hosts: [web-*]`) is every address in it: one server there can write events as any other the list covers, and only `syslog.peer` tells them apart; one sender for each address closes that. A sender with `hosts: ['*']` or `certificate_names: ['*']` has what every sender had before. The names in a certificate are worth what the client CA checks before it signs. The list travels in the collector's envelope, so it holds only for messages through a collector that writes it and a server that reads it: a holder of the collector's token can write envelopes of its own, with any list, within the token's scope ([decisions/S16.md](decisions/S16.md), S16-17 to S16-19).
- **A failure that is not about the data still holds a sender back.** One event PostgreSQL refuses no longer fails its batch (S16-R09, resolved): its line is rejected, counted and gone, since the collector does not keep what the server rejects. That is also true when the fault is the database's: a constraint added by mistake that makes PostgreSQL refuse every event rejects every line, where a failed request would have left them in the shippers' spools until someone repaired it; the server logs each such batch (`the database refused events`) and the stream's `rejected` count grows. And the collector, like any shipper, still sends a batch again after every other `5xx` without end, which is right for an outage and wrong for a bug: a line that made the server fail in another way (an error in detection, a PostgreSQL error outside classes 22, 23 and 54) would stop every later message of its sender until the spool fills and drops it. None is known. Finding refused events also has a cost an attacker can ask for: a batch with refused events takes up to 1,255 inserts instead of one (0.4 to 2.6 seconds on two CPUs when all 1,000 are refused, against 0.03 for a batch PostgreSQL accepts), and it does not take 1,000 of them, since one refused event in every eight costs nearly as many (1,234 inserts for 125, S16-R14). Each failed insert writes an error of about 1 kB to PostgreSQL's own log, for some errors with the row, and one that had written a row before it failed uses a transaction id (1,256 for a batch refused by an index, where a batch PostgreSQL accepts uses one). A token holder with such a line could slow ingestion by that factor within its rate limit and grow that log about as fast as stored events grow the database; there is no such line known after S16-R01 and S16-R11 ([decisions/S16.md](decisions/S16.md), S16-20).
- **A host's configuration is a credential.** `fluent-bit.yaml` holds the host's token; anyone who can read it on the host, or wherever it was saved after download, can write events for that host and its sources until the token is revoked, and for no other host: the token's scope is the host's exact name (S14-R08). The screen and the file say to keep it readable only by administrators; Centinela cannot enforce it ([decisions/S14.md](decisions/S14.md)).
- **A silent host is noticed late, and a quiet one not at all.** `centinela-host-silent` waits for the host's limit, a day by default; an attacker who stops a shipper has that long before an alert, and one who keeps the shipper running but filters what it sends is not noticed by it. A host stated to have no limit is never silent. Behind a syslog sender that stands for several machines, the monitor sees the sender, not the machines (S14-18): one of them that stops is not noticed while the others send. Monitors run on the server's clock, outside the deterministic detection engine, and raise nothing for the first 45 minutes after Centinela starts, wakes up or gets its database back, so that its own downtime is not taken for its hosts' silence (S14-R09): a silent-host alert can come that much later, and a server that keeps restarting within 45 minutes never raises one. The server's clock must be kept right (NTP): if it ran ahead when an alert was raised and was then set back, a host that returns for a moment inside that difference and stops again is not raised a second time, because the alert's last sighting stays after the host's last signal.
- **Connector credentials live with the server.** A client secret can read the organization's whole Microsoft 365 audit log. It is sealed in the database, but the server holds `CONNECTOR_SECRET_KEY` in its environment to use it: whoever can read the server's environment and its database (A5, or a compromise of the server itself) can open every secret. Give the application `ActivityFeed.Read` and nothing else, keep the key apart from database backups, and replace the secret when the server is suspected. There is no rotation of the key that keeps the secrets: a new key means entering each secret again ([decisions/S17.md](decisions/S17.md), S17-08).
- **The tenant's administrators control what the connector sees.** An attacker who becomes an administrator in Microsoft 365 can turn auditing off, revoke the application or create rules Centinela cannot read: a forward to a contact named by its display name, a transport rule, a rule made in desktop Outlook. The first two stop the connector, which shows the error and goes silent after its limit; the others raise nothing. Centinela's rules see what Microsoft records, as Microsoft records it, up to the hours it takes to make it available (S17, known gaps).
- **The Microsoft 365 connector is experimental.** It was built from Microsoft's documentation, without a tenant: until recorded pages replace the built ones, a difference between the documented and the real format can make it read less than it should, and it says so only as a run error or as content counted lost ([decisions/S17.md](decisions/S17.md), S17-16).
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
