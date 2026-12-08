# Security guide

How Centinela protects its dashboard and API, how to sign in locally, and how to configure a production instance. The threat analysis behind these choices is in [`THREAT_MODEL.md`](THREAT_MODEL.md); decisions are recorded in [`decisions/S6.md`](decisions/S6.md).

## Signing in locally

Outside production, when `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` and `SESSION_SECRET` are empty or unset, the server uses the development sign-in:

| User name | Password |
| --- | --- |
| `admin` | `centinela-dev` |

The server logs a warning with these credentials when it starts with them, and `npm run demo` prints them at the end.

- `npm run dev`: open <http://localhost:5173>.
- `docker compose up -d --build --wait` (the stack runs with `NODE_ENV=development`): open <http://localhost:8080>.

Over plain HTTP on localhost the session and CSRF cookies are `centinela-local` and `centinela-local-csrf`, without `Secure` (see [Cookies](#cookies)), so every browser, Safari included, can sign in. Opening the dashboard over plain HTTP through another host name or a LAN address does not work: the server keeps the `__Host-` cookies with `Secure` there, the browser drops them, and every sign-in ends on the sign-in page again. Use `localhost`, or put TLS in front.

To use your own password locally, run `npm run hash-password --silent`, paste the printed `ADMIN_PASSWORD_HASH='…'` line into `.env` and restart the server.

## Production configuration

Production (`NODE_ENV=production`) refuses to start, naming the variable and never its value, when:

- `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` or `SESSION_SECRET` is missing;
- `ADMIN_PASSWORD_HASH` is not an argon2id hash, is weaker than argon2id with 19 MiB and 2 iterations (OWASP's minimum), is the development hash, or verifies the development password under another salt (checked at start-up);
- `SESSION_SECRET` is the development value or shorter than 32 characters;
- `INGEST_TOKEN` is the development value or shorter than 32 characters, or `DATABASE_URL` uses the development password (S0).

It starts without `CONNECTOR_SECRET_KEY`: connectors then stay off, and when some exist the server logs an error that names the variable (S17, [Connectors](#connectors-microsoft-365)). A value that is not 32 bytes of standard base64, or that repeats one byte, stops the server in every environment, naming the variable.

Steps:

1. `npm run hash-password --silent` (type the password twice; or `printf '%s' "$PASSWORD" | npm run hash-password --silent`). The password is never taken from the command line. It needs at least 12 characters, and the development password is refused. Store the printed line in your secret store; keep the single quotes in `.env` files because the hash contains `$`.
2. `openssl rand -hex 32` for `SESSION_SECRET` and again for `INGEST_TOKEN`.
3. Serve the dashboard and the API over HTTPS from one origin (the bundled nginx proxies `/api`). Set HSTS on the TLS terminator. Production always uses the `__Host-` cookies with `Secure`, so plain HTTP cannot work there.
4. Set `TRUST_PROXY` when a reverse proxy you control sits in front of the API: the number of proxy hops (`1` for the bundled nginx alone) or a comma-separated list of the proxies' addresses or subnets (`10.0.0.5`, `172.16.0.0/12`, `loopback`). Rate limits, the sign-in lockout and the audit log use the client IP Express derives from it. Without it every request seems to come from the proxy, so one lockout locks everyone out. `true` is refused: trusting every hop would let any client set its own IP with `X-Forwarded-For` and walk around the rate limits and the lockout.

Every variable is documented in [`.env.example`](../.env.example) and ARCHITECTURE §15.

## Authentication and sessions

- One admin account. The password is checked with argon2id (`ADMIN_PASSWORD_HASH`); the user name is compared in constant time, and the password is always checked, so a wrong user name takes as long as a wrong password.
- Signing in creates a server-side session in PostgreSQL (`admin_sessions`). The cookie carries a random 256-bit token; the table stores only HMAC-SHA256(`SESSION_SECRET`, token), so a database dump yields no usable cookies. Changing `SESSION_SECRET` signs everyone out.
- A session ends after `SESSION_IDLE_MINUTES` (120) without requests or after `SESSION_MAX_HOURS` (12), whichever comes first. The dashboard checks its session every minute without extending it, and goes to the sign-in page when it has ended.
- Signing in issues a new token and deletes the session the browser held before. Signing out deletes the session, clears both cookies and closes the session's live alert streams; a stream also ends when its session reaches its absolute expiry.
- Cookies: see below.

## Cookies

| Request | Session cookie | CSRF cookie |
| --- | --- | --- |
| Over HTTPS (TLS at the server, or any `X-Forwarded-Proto: https`), and every request with `NODE_ENV=production` | `__Host-centinela`: `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/` | `__Host-centinela-csrf`: readable by the dashboard, otherwise the same attributes |
| Plain HTTP to `localhost`, `127.0.0.0/8` or `::1`, outside production | `centinela-local`: `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Secure` | `centinela-local-csrf`: readable, `SameSite=Strict`, `Path=/`, no `Secure` |
| Plain HTTP to any other host, outside production | the `__Host-` cookies, which browsers drop over plain HTTP | |

The `__Host-` prefix makes browsers require `Secure`, `Path=/` and no `Domain`, so a sibling subdomain cannot set or overwrite the cookies. Chromium and Firefox accept `Secure` cookies from `http://localhost`, but WebKit (Safari) does not, so a development server reached over plain HTTP on localhost uses unprefixed names without `Secure` instead (S8-02 in [decisions/S8.md](decisions/S8.md)). `X-Forwarded-Proto` is believed even without `TRUST_PROXY` for this decision: it can only make the cookies stricter. Each mode reads only its own cookie names, so an unprefixed cookie never authenticates a production or HTTPS request. Signing in clears the other mode's cookies, so the dashboard, which reads whichever CSRF cookie exists, always repeats the current one.

## CSRF protection

Every state-changing request (any method except `GET`, `HEAD` and `OPTIONS`) behind the session must carry the `X-CSRF-Token` header with the value of the CSRF cookie (`__Host-centinela-csrf`, or `centinela-local-csrf` over plain HTTP on localhost). The server accepts it only when header, cookie and HMAC-SHA256(`SESSION_SECRET`, session token) all match, so a token from another session is refused. `SameSite=Strict` already keeps current browsers from sending the cookies on cross-site requests; the token covers older browsers and same-site attackers. The sign-in endpoint only reads JSON bodies, which an HTML form on another site cannot send.

## Which endpoints need what

| Endpoint | Credential |
| --- | --- |
| `GET /api/health` | none |
| `POST /api/auth/login` | none (rate limited, lockout) |
| `POST /api/ingest` | `Authorization: Bearer <token>`: `INGEST_TOKEN` or an active ingest token |
| everything else, including `POST /api/ingest/upload`, `GET /api/stream` and routes added later | dashboard session; plus `X-CSRF-Token` for state-changing requests |

Without a session the API answers `401` (also for unknown paths, so it does not reveal which routes exist); without a valid CSRF token, `403`.

## Brute-force and abuse protection

- `RATE_LIMIT_AUTH_PER_MINUTE` (30) requests per minute per client IP on `/api/auth/*`, and `RATE_LIMIT_UPLOAD_PER_MINUTE` (30) on `/api/ingest/upload`. Answers past the limit are `429` problem+json with `RateLimit` headers.
- `/api/ingest` (since S11): `RATE_LIMIT_INGEST_PER_MINUTE` (120) requests per minute per token, so many hosts behind one address do not share a budget, and `INGEST_TOKEN` has its own. Requests without a valid token are counted per client IP: after `RATE_LIMIT_AUTH_PER_MINUTE` of them in a minute, that IP is refused until the minute ends, whatever token it sends, so a guesser cannot go on. Both answer `429` with `Retry-After`.
- At most `INGEST_MAX_PENDING` (16) `/api/ingest` requests are in progress at once; the next is answered `503` with `Retry-After: 5` before its body is read. One token holds at most `INGEST_MAX_PENDING_PER_TOKEN` (4) of them, so a token that sends its bodies slowly cannot stop the other shippers; its next request is answered `429`. Shippers retry these answers.
- `/api/ingest` accepts `Content-Encoding: gzip` and nothing else (`415`). The 5 MB limit applies to the inflated body: a small body that inflates past it is refused with `413` after 5 MB of output.
- `LOGIN_MAX_FAILURES` (5) failed sign-ins from one client IP within `LOGIN_LOCKOUT_MINUTES` (15) lock that IP out for `LOGIN_LOCKOUT_MINUTES`, even with the right password (`429` with `Retry-After`). Locked clients cost no password work. A successful sign-in clears the count.
- At most 4 password checks run at once (each holds 64 MiB); more answer `503` with `Retry-After: 1`.
- Rate limit and lockout state is kept in memory, per process, and resets on restart.

## Ingest tokens

The Security page creates and revokes bearer tokens for `POST /api/ingest`. A token is `cnt_` followed by 43 random characters; it is shown once, at creation, and only its SHA-256 is stored. The dashboard shows its first 12 characters, when it was last used, and whether it was revoked. At most 50 tokens are active at once. Revoking takes effect immediately. `INGEST_TOKEN` from the environment keeps working next to stored tokens; rotate it by changing the variable and restarting.

A token can be limited to some sources and some hosts when it is created (S11). Hosts are exact names, or the start of a name followed by `*` (`web-*`), compared without regard to case; nothing typed there is ever used as a regular expression. A request for a source or host outside the token's scope is refused with `403` before its body is read, and a line that names its own host (a syslog header, Sysmon's `Computer`) outside the scope is rejected with `host not allowed for this token`. Give each shipper a token scoped to the host it runs on: a stolen token then writes only for that host. Empty lists allow everything, as tokens created before S11 do; `INGEST_TOKEN` is never scoped, so keep it for bootstrap and scripts. Creating a token records its scope in the audit log.

## Hosts and their Fluent Bit configuration

The hosts page (S14) adds a machine with one form: Centinela creates a token scoped to that host's exact name and to the sources chosen, and gives back a Fluent Bit configuration that holds the token. The token writes for no other host, so add the machine under the name its logs carry: what `hostname -s` prints on Linux (what `hostname` prints where the systemd journal is read, which carries the name the machine has), and on Windows what `(Get-WinEvent -LogName System -MaxEvents 1).MachineName` prints, which in a domain is the full name (`pc-07.corp.example`). Lines under any other name are refused and counted on the hosts page. The configuration is shown once, like a token's secret: download it or copy it then. Revoke the token in the Security page if the file is lost or the host is retired; adding the host again creates a new token.

- The file holds a bearer token: keep it readable only by administrators (the file's comments and the screen give the `chmod` and `icacls` commands) and do not commit it anywhere.
- The configuration sends over HTTPS and checks both the certificate and the name it was issued for (`tls.verify` and `tls.verify_hostname`; Fluent Bit leaves the second off unless asked). The server address must be `https`; plain `http` is accepted only to `localhost`, `127.0.0.1` or `[::1]`, for Fluent Bit running on the same machine as Centinela. Put a TLS proxy with a certificate the hosts trust in front of Centinela before you add machines from a network.
- Host names and the server address are checked against allowlists of characters, and every value is written as a quoted YAML string, so what is typed in the form cannot add keys or inputs to the file.
- Centinela never downloads, installs or runs Fluent Bit. Install it from its official page, <https://docs.fluentbit.io/manual/installation/getting-started-with-fluent-bit>, and verify the download as that page says: the signing key's fingerprint for the Linux package repositories, the SHA256 of the Windows installer.
- Fluent Bit drops a chunk the server answers with `400`, `401` or `403` and keeps retrying everything else, with a disk buffer of at most 500 MB per output, so a revoked token stops a host for good and an outage does not fill its disk.
- A Linux host sends its auth log or its systemd journal, never both: the journal holds the same sign-ins, and each would be stored and counted twice (S14b). To change a host from one to the other, add it again with the other, replace its file, restart Fluent Bit and then revoke the old token in the Security page. While two files are in use on one machine, both are sent.
- The journal's configuration leaves out what Fluent Bit itself logs there, which it knows by the program's path (`/opt/fluent-bit/bin/fluent-bit`, where its packages install it): Fluent Bit logs every delivery, so each delivery would be the content of the next. A Fluent Bit installed anywhere else needs its own path in that rule. For the same reason, do not send the journal of the machine that runs Centinela while Centinela logs to it, as a systemd service does: the server logs every request, so every delivery adds an entry to the next, about 17,000 a day.
- A host whose token is used from somewhere else can write only for its own name and sources (S11's scope). A host that stops sending raises the `centinela-host-silent` alert after its limit (a day unless stated), so a stopped or reconfigured shipper does not go unnoticed.

Captures of what shippers send are committed as test samples (`scripts/captures/`) only after `npm run captures:sanitize` and a read: the repository is public.

## Syslog collector

The collector (`packages/collector`, S16) is the only part of Centinela that listens to the network for logs, so it is where a sender's mistakes or an attacker's packets arrive first. Its configuration file is checked before it listens; `packages/collector/collector.example.yml` explains every key.

- **Use TLS.** Listen with `protocol: tls` on 6514 and give the collector a certificate the senders trust. Plain TCP lets anyone on the path read and change messages; UDP lets anyone forge the sender's address. Turn them on only for devices that cannot speak TLS, on their own networks.
- **Tie each sender to its certificate.** With `client_ca_file`, a sender must present a certificate signed by that CA, and one that is its own: give each sender `certificate_names`, the names its certificate carries (`openssl x509 -noout -subject -ext subjectAltName -in sender.pem` shows them). A name is one of the certificate's subject alternative names, a DNS name or an address, or its common name when it has no DNS name there; names are compared whole, without regard to case, and a wildcard in a certificate stands for nothing. A certificate of the CA that carries none of its sender's names is refused, counted (`refusedCertificate`) and logged with its fingerprint; so is a sender that states no names. A sender that states names is accepted nowhere without such a certificate, so its address cannot be used over plain TCP or forged over UDP on another listener. `certificate_names: ['*']` takes any certificate of the CA: every holder of one then passes for that sender, which is what the names are there to prevent. Messages that arrive this way are marked `mtls`, the only transport that authenticates the sender.
- **Allow only the senders' networks.** Every listener lists the networks that may send to it; anything else is refused before a byte is read and counted. A UDP listener may not allow every address. Each address must also match a sender in `senders`, which says what its messages are and the host they belong to.
- **Say which hosts each sender may name.** All senders share the collector's token, so the token cannot keep one from writing events as another. Each sender has `hosts`: the names its messages may carry in their header, or in `devname` for a FortiGate, as exact names or prefixes ending in `*` (`web-*`), compared without regard to case and never as a regular expression. Without `hosts` a sender may only name its own `host`, which is right for a firewall and for one server; a sender that stands for a network of servers lists their names. The server rejects a message that names any other host (`host not allowed for this sender`) and stores nothing in its place; the collector counts it in `rejectedByServer`, logs the reason and does not send it again. `hosts: ['*']` allows any name, and with it that sender can write events for every host the token allows, another sender's included. Upgrade the server before the collector: an older server ignores the list.
- **Give the collector its own token.** Create a token scoped to the sources `syslog` and `fortigate` and to the host names of the senders, so a stolen collector token writes only for those hosts. The scope must hold both the `host` of each sender in the configuration, which each request names, and every name in the senders' `hosts`, which the events take (the token takes the same patterns, `web-*`, including a device that names itself by an IPv6 address, `2001:db8::7`, S16-R16): a message whose host the token does not allow is rejected by the server and not sent again, so a scope with the senders' `host` alone loses every message that names another. The token comes from `COLLECTOR_TOKEN` or a file (`server.token_file`, readable only by the collector's user), never from the YAML. The collector refuses `http://` for the server unless `allow_http: true` says the network in between is trusted (the token would travel in clear); `docker compose --profile collector` uses it only inside the compose network.
- **What UDP and plain TCP still allow.** Nothing authenticates the source of a datagram, and little that of a plain TCP connection: whoever can send from inside an allowed network passes for the sender whose address it uses, and can name the hosts that sender may name, no others. The rate limit is per address, so forged datagrams also use up the rate of the address they claim. Senders that matter belong on `mtls` with their `certificate_names`.
- **Limits.** Message size (`max_message_bytes`, 16 KiB), messages per second per address (1,000), connections per listener (256) and per address (16), a deadline for each frame and for the TLS handshake (30 seconds), idle connections (15 minutes). What passes a limit is dropped and counted, and the counts are logged every minute.
- **The spool holds log messages.** Messages wait in `spool.directory` (folders `0700`, files `0600`) until the server has stored them, at most `spool.max_bytes` (100 MiB); past it the oldest are dropped and counted. Put it on a disk where filling it stops nothing else, and protect it like the logs themselves.
- **What the collector logs.** One JSON line per event to stderr, with counts and errors; never a message's text, since senders choose it, and never a certificate's subject. Watch `rejectedByServer` (messages the server rejected, with its reasons in the line of each delivery) and `refusedCertificate`: both should stay at zero once the configuration is right.
- **A message the database cannot store.** When PostgreSQL refuses one event for what it is, the server stores the rest of the request, rejects that line with `refused by the database: ...` and logs the error with the index or constraint that refused it; before, the whole request failed and the collector sent it again without end ([decisions/S16-review.md](decisions/S16-review.md), S16-R09). Such a line is a bug to report: a parser lets through what it should cut.

## Connectors (Microsoft 365)

A connector (S17, experimental) makes Centinela itself call a service on the Internet: it reads Microsoft 365's unified audit log through the Office 365 Management Activity API, with an application the organization registers in its own tenant. It is the only part of Centinela that holds a credential for another system.

- **Set `CONNECTOR_SECRET_KEY` first.** `openssl rand -base64 32`, kept with the other secrets; with Docker Compose, in `.env` beside `docker-compose.yml`, which hands it to the server. It keys the encryption of every connector's credentials (AES-256-GCM, under a key derived with HKDF-SHA256, bound to the connector's row). Without it no connector runs or can be added, the connectors page says so, and the server logs why at start-up, as an error in production when connectors exist. Changing it makes the stored secrets unreadable: each connector then shows `unavailable` and asks for its secret again. Keep the key apart from the database's backups: a dump without the key holds no usable secret.
- **Give the application one permission.** `ActivityFeed.Read` of the Office 365 Management APIs, as an application permission with admin consent: it reads the audit log and changes nothing. Do not reuse an application that has other permissions; its secret would carry them into Centinela.
- **The secret is write-only.** It is sent once, when the connector is added or its secret replaced, sealed before it is stored, and never shown again: no API answer, log line, error message or audit row carries it. The audit log records `connector.create`, `connector.update` (with `credentials: 'replaced'` when the secret changed) and `connector.delete`. Client secrets expire: replace it on the connectors page before it does; an expired one shows as `auth_failed` with Microsoft's AADSTS code.
- **Where it connects.** Outbound HTTPS only, to `login.microsoftonline.com` for a token and `manage.office.com` for the audit log; nothing listens for Microsoft. The token is sent only to URLs inside the tenant's own feed on `manage.office.com`, even when an answer names another URL, and a redirect is never followed: neither the client secret nor the token goes where an answer points. Every answer is checked, has a deadline and a size limit, and errors show Centinela's words with Microsoft's codes, never Microsoft's text. If a proxy stands between Centinela and Microsoft, it must pass these two hosts through unchanged: a page it answers in their place is refused, and content it answers for is asked for again for an hour before it is counted as lost.
- **Keep the clock right.** Content is listed by Microsoft's time, which Centinela reads from the `Date` of its answers, so a clock that runs ahead no longer makes the connector skip content; one that runs behind delays it. The server logs a warning when the two clocks differ by five minutes or more. The rest of Centinela still goes by the machine's clock: run NTP.
- **What it costs Microsoft and Centinela.** One run per connector at a time, every five minutes by default (one minute to one hour); a failing source is retried after 1, 2, 4 ... up to 60 minutes, and a throttled one after the time it asks for. Polling never holds back the shippers: records reach the pipeline only once they are fetched. At most 20 connectors.
- **A stopped connector is noticed.** It is a host on the hosts page under its name, so `centinela-host-silent` raises an alert when it stores nothing for a day (or the limit set there). Give a tenant with quiet days a longer limit rather than none.
- **A connector shown as "Cannot be read".** Another version of Centinela wrote it, or it was changed by hand in the database, and this version does not run it. Remove it on the connectors page and add it again with its secret; the events it stored stay. Going back to a version from before connectors existed is different: that version cannot show the Microsoft 365 events already stored (ARCHITECTURE §8.4).
- **A record is stored once.** Microsoft's feed can repeat an audit record; the connector knows the records it stored by their id for nine days and leaves a repeat out, so an alert that counts events is not reached by copies.
- **Turn auditing on.** Microsoft 365 Business plans start with the unified audit log off; the connectors page shows the two Exchange Online PowerShell commands that turn it on and check it.

## Audit log

The Security page and `GET /api/audit` list, newest first: sign-ins, failed sign-ins (with the attempted user name), lockouts, sign-outs, alert triage (single and bulk), rule enable/disable, token creation and revocation, dashboard uploads, hosts added or changed (S14), and connectors added, changed or removed (S17, never their secrets), each with the actor, the target, the client IP and details. Triage, token, host and connector changes are written in the same transaction as the change, and so are a failed sign-in and the lockout it triggers. Entries are listed in the order they were written (a database sequence), not by timestamp, so rows written in the same millisecond keep their order. The application only inserts audit rows; it cannot protect them from someone with direct write access to the database. Because rows are never rewritten, a rollback to an older version leaves entries whose action that version does not know: from S14 on they are listed with the action as it was stored, instead of failing the whole page (S14-R10). A version from before S14 cannot list them, so after rolling back past S14 read its audit log filtered by action.

## Security headers

| Where | Headers |
| --- | --- |
| API responses (`/api/*`) | `helmet`: `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, cross-origin policies, HSTS; plus `Cache-Control: no-store` |
| Dashboard HTML and files, nginx (Docker) and `vite preview` | `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Permissions-Policy` |
| Vite dev server | the same, plus a per-process nonce for the scripts and styles Vite injects and the HMR WebSocket on `localhost` |

The values are defined once in `packages/web/security/headers.ts`; `packages/web/nginx/security-headers.conf` repeats them for nginx and `packages/web/test/csp.test.ts` fails if the two differ. To check a running instance:

```bash
curl -sI http://localhost:8080/ | grep -i content-security-policy
curl -sI http://localhost:8080/api/health | grep -i content-security-policy
```

## Dependencies

`npm run audit` runs `npm audit --audit-level=high` and fails on high or critical advisories. CI does not run it yet (workflow changes are David's).

## Reporting a vulnerability

Please report security problems privately through GitHub's "Report a vulnerability" (security advisories) on the repository rather than in a public issue.
