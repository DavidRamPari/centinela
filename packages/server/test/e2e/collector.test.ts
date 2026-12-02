/**
 * PLAN S16 acceptance: an SSH brute force delivered through the collector raises the same
 * alerts as the same lines read from a file.
 *
 * Path A reads the auth.log lines as `linux_auth`, as `npm run ingest` does. Path B sends
 * the same lines over syslog, as rsyslog forwards them (facility authpriv, severity info),
 * to a collector that forwards them to a second server over HTTP with `ack=stored`. Each
 * path has its own database; their alerts must be the same rows.
 */
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import type { Server } from 'node:http';
import { connect } from 'node:net';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCollector, validateConfig, type Collector } from '@centinela/collector';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const HOST = 'bastion-01';
const FIREWALL = 'fw-01';
const ATTACKER = '203.0.113.45';

/** Fourteen failed passwords in a minute and a half, then a success, ten minutes ago. */
function bruteForceLines(): string[] {
  const start = Date.now() - 10 * 60_000;
  const at = (seconds: number) =>
    new Date(start + seconds * 1000).toISOString().replace('Z', '+00:00');
  const lines: string[] = [];
  for (let i = 0; i < 14; i += 1) {
    const user = i % 3 === 0 ? 'invalid user admin' : 'root';
    lines.push(
      `${at(i * 6)} ${HOST} sshd[${4100 + i}]: Failed password for ${user} from ${ATTACKER} port ${50000 + i} ssh2`,
    );
  }
  lines.push(
    `${at(95)} ${HOST} sshd[4200]: Accepted password for deploy from ${ATTACKER} port 50100 ssh2`,
  );
  return lines;
}

interface AlertRow {
  rule_id: string;
  rule_title: string;
  level: string;
  dedup_key: string;
  group_key: string | null;
  host: string | null;
  count: number;
  first_seen: Date;
  last_seen: Date;
  entities: unknown;
}

/** Lines of the bastion's stream the server rejected so far. */
async function rejectedLines(db: TestDatabase): Promise<number> {
  const { rows } = await db.pool.query<{ rejected: string }>(
    'SELECT rejected FROM ingest_streams WHERE host = $1',
    [HOST],
  );
  return Number(rows[0]?.rejected ?? 0);
}

async function alerts(db: TestDatabase): Promise<AlertRow[]> {
  const { rows } = await db.pool.query<AlertRow>(
    `SELECT rule_id, rule_title, level, dedup_key, group_key, host, count, first_seen, last_seen, entities
       FROM alerts ORDER BY rule_id, dedup_key`,
  );
  return rows;
}

describe('collector end to end', () => {
  let fileDb: TestDatabase;
  let syslogDb: TestDatabase;
  let server: Server;
  let collector: Collector;
  let spool: string;
  const lines = bruteForceLines();

  beforeAll(async () => {
    [fileDb, syslogDb] = await Promise.all([createTestDatabase(), createTestDatabase()]);
    // Evaluate on arrival, and whatever waits after a short pause: the test needs no window.
    const pipeline = { reorder: { windowMs: 0, idleMs: 100 } };
    const viaSyslog = createTestApp({ pool: syslogDb.pool, signedIn: false, pipeline });
    server = viaSyslog.app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => server.once('listening', () => resolve()));
    const port = (server.address() as AddressInfo).port;
    spool = mkdtempSync(join(tmpdir(), 'collector-e2e-'));
    collector = createCollector(
      validateConfig(
        {
          server: { url: `http://127.0.0.1:${port}`, allow_http: true },
          listeners: [{ protocol: 'tcp', host: '127.0.0.1', port: 0, allow: ['127.0.0.1/32'] }],
          senders: [
            {
              name: 'bastion',
              match: '127.0.0.1',
              source: 'syslog',
              product: 'linux',
              host: HOST,
              timezone: 'UTC',
            },
            // Another sender behind the same collector and token; it never connects here.
            { name: 'firewall', match: '192.0.2.1', source: 'fortigate', host: FIREWALL },
          ],
          spool: { directory: spool },
          batch: { max_messages: 1000, max_bytes: 1024 * 1024, flush_ms: 20 },
        },
        { COLLECTOR_TOKEN: DEV_INGEST_TOKEN },
        spool,
      ),
      { statsIntervalMs: 0 },
    );
    await collector.start();
  });

  afterAll(async () => {
    await collector.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(spool, { recursive: true, force: true });
    await Promise.all([fileDb.cleanup(), syslogDb.cleanup()]);
  });

  it('raises the same alerts as the same lines from a file', async () => {
    const fromFile = createTestApp({ pool: fileDb.pool, signedIn: false });
    const summary = await fromFile.deps.pipeline.ingest(lines, {
      source: 'linux_auth',
      host: HOST,
      receivedAt: new Date(),
      timezone: 'UTC',
    });
    expect(summary).toMatchObject({ accepted: lines.length, rejected: 0 });
    const expected = await alerts(fileDb);
    expect(expected.map((row) => row.rule_title)).toEqual(
      expect.arrayContaining([
        'SSH brute force from a single source',
        'Successful SSH login after a brute force',
      ]),
    );

    const port = collector.listeners()[0]?.port ?? 0;
    const socket = connect({ port, host: '127.0.0.1' });
    await new Promise<void>((resolve) => socket.once('connect', () => resolve()));
    // Half the messages octet-counted, half ended by LF, in one connection.
    socket.write(
      lines
        .map((line, i) => {
          const message = `<86>${line}`;
          return i % 2 === 0 ? `${Buffer.byteLength(message)} ${message}` : `${message}\n`;
        })
        .join(''),
    );

    const started = Date.now();
    let received: AlertRow[] = [];
    while (Date.now() - started < 15_000) {
      received = await alerts(syslogDb);
      if (received.length >= expected.length && collector.counters.sent === lines.length) break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    socket.destroy();
    expect(collector.counters).toMatchObject({ received: lines.length, sent: lines.length });
    expect(received).toEqual(expected);

    const { rows } = await syslogDb.pool.query<{ source: string; transport: string }>(
      `SELECT source, fields->>'syslog.transport' AS transport FROM events LIMIT 1`,
    );
    expect(rows[0]).toEqual({ source: 'syslog', transport: 'tcp' });
  });

  it('stores a message whose user name its index could not hold, and the messages after it', async () => {
    // Random bytes in base64 do not compress, so PostgreSQL cannot fit 4,000 of them in the
    // btree index on events.user_name (2,704 bytes). Before S16-R01 the whole request
    // failed with 500 and the collector sent it again forever, holding back every later
    // message of the sender: one line anyone can make a server log blinded it.
    const long = randomBytes(3000).toString('base64url');
    const at = new Date(Date.now() - 60_000).toISOString();
    const sent = collector.counters.sent;
    const socket = connect({ port: collector.listeners()[0]?.port ?? 0, host: '127.0.0.1' });
    await new Promise<void>((resolve) => socket.once('connect', () => resolve()));
    socket.write(
      `<86>${at} ${HOST} sshd[4300]: Invalid user ${long} from ${ATTACKER} port 50200\n`,
    );
    socket.write(`<86>${at} ${HOST} sshd[4301]: Invalid user after from ${ATTACKER} port 50201\n`);
    const started = Date.now();
    while (collector.counters.sent < sent + 2 && Date.now() - started < 8000) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    socket.destroy();
    expect(collector.counters.sent).toBe(sent + 2);
    const { rows } = await syslogDb.pool.query<{ user_name: string }>(
      `SELECT user_name FROM events WHERE fields->>'process.pid' IN ('4300', '4301')
        ORDER BY fields->>'process.pid'`,
    );
    expect(rows.map((row) => row.user_name)).toEqual([long.slice(0, 512), 'after']);
  });

  it('stores a message whose MSGID runs past its limit inside a character, and the one after it', async () => {
    // An RFC 5424 MSGID holds 32 characters. Counted in UTF-16 units, the cut fell inside
    // an emoji and left half of it in `log.syslog.msgid`, which PostgreSQL's jsonb refuses:
    // the request failed with 500 and the collector sent it again forever (S16-R11).
    const at = new Date(Date.now() - 60_000).toISOString();
    const sent = collector.counters.sent;
    const socket = connect({ port: collector.listeners()[0]?.port ?? 0, host: '127.0.0.1' });
    await new Promise<void>((resolve) => socket.once('connect', () => resolve()));
    socket.write(`<86>1 ${at} ${HOST} app 4400 x${'😀'.repeat(40)} - cut inside a character\n`);
    socket.write(`<86>1 ${at} ${HOST} app 4401 after - the message after it\n`);
    const started = Date.now();
    while (collector.counters.sent < sent + 2 && Date.now() - started < 8000) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    socket.destroy();
    expect(collector.counters.sent).toBe(sent + 2);
    const { rows } = await syslogDb.pool.query<{ msgid: string }>(
      `SELECT fields->>'log.syslog.msgid' AS msgid FROM events
        WHERE fields->>'process.pid' IN ('4400', '4401') ORDER BY fields->>'process.pid'`,
    );
    expect(rows.map((row) => row.msgid)).toEqual([`x${'😀'.repeat(31)}`, 'after']);
  });

  it('is not held back by a message the database refuses: the others are stored, that one is rejected once', async () => {
    // No parser lets such a message through today, so PostgreSQL gets a reason to refuse
    // one: a btree index on the messages of one process, which cannot hold 4,000
    // characters that do not compress, as the index on user names could not before
    // S16-R01. Before S16-R09 the request failed with 500 and the collector sent the batch
    // again forever.
    await syslogDb.pool.query(
      `CREATE INDEX events_message_e2e_idx ON events (message)
        WHERE fields->>'process.pid' = '4501'`,
    );
    try {
      const at = new Date(Date.now() - 60_000).toISOString();
      const { sent, rejectedByServer } = collector.counters;
      const rejectedBefore = await rejectedLines(syslogDb);
      const socket = connect({ port: collector.listeners()[0]?.port ?? 0, host: '127.0.0.1' });
      await new Promise<void>((resolve) => socket.once('connect', () => resolve()));
      const refused = randomBytes(3000).toString('base64url');
      socket.write(`<86>${at} ${HOST} app[4500]: before\n`);
      socket.write(`<86>${at} ${HOST} app[4501]: ${refused}\n`);
      socket.write(`<86>${at} ${HOST} app[4502]: after\n`);
      const started = Date.now();
      while (collector.counters.sent < sent + 3 && Date.now() - started < 8000) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      expect(collector.counters.sent).toBe(sent + 3);
      expect(collector.counters.rejectedByServer).toBe(rejectedByServer + 1);

      // The sender goes on: a later message is delivered, and nothing waits to be sent again.
      socket.write(`<86>${at} ${HOST} app[4503]: later\n`);
      while (collector.counters.sent < sent + 4 && Date.now() - started < 8000) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      socket.destroy();
      expect(collector.counters.sent).toBe(sent + 4);
      expect(collector.spool.stats().messages).toBe(0);
      const { rows } = await syslogDb.pool.query<{ pid: string }>(
        `SELECT fields->>'process.pid' AS pid FROM events
          WHERE fields->>'process.pid' IN ('4500', '4501', '4502', '4503') ORDER BY 1`,
      );
      expect(rows.map((row) => row.pid)).toEqual(['4500', '4502', '4503']);
      expect(await rejectedLines(syslogDb)).toBe(rejectedBefore + 1);
    } finally {
      await syslogDb.pool.query('DROP INDEX events_message_e2e_idx');
    }
  });

  it("rejects a message that names another sender's host, and stores the ones that name its own", async () => {
    // S16-R08: every sender shares the collector's token, which allows the firewall's host
    // too. Before, the bastion wrote a successful sign-in on fw-01 by naming it in its
    // header; now the envelope says which hosts the bastion may name, and the server
    // rejects the message without rewriting it.
    const at = new Date(Date.now() - 60_000).toISOString();
    const { sent, rejectedByServer } = collector.counters;
    const rejectedBefore = await rejectedLines(syslogDb);
    const socket = connect({ port: collector.listeners()[0]?.port ?? 0, host: '127.0.0.1' });
    await new Promise<void>((resolve) => socket.once('connect', () => resolve()));
    const signIn = (host: string, pid: number) =>
      `<86>${at} ${host} sshd[${pid}]: Accepted password for root from ${ATTACKER} port ${pid} ssh2\n`;
    socket.write(signIn(FIREWALL, 4600));
    socket.write(signIn(HOST, 4601));
    // An envelope as the message does not bring a list of its own.
    const forged = JSON.stringify({ message: signIn(FIREWALL, 4602).trim(), hosts: ['*'] });
    socket.write(`<86>${at} ${FIREWALL} sshd[4603]: ${forged}\n`);
    socket.write(`<86>${forged}\n`);
    const started = Date.now();
    while (collector.counters.sent < sent + 4 && Date.now() - started < 8000) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    socket.destroy();
    expect(collector.counters.sent).toBe(sent + 4);
    expect(collector.counters.rejectedByServer).toBe(rejectedByServer + 2);
    expect(await rejectedLines(syslogDb)).toBe(rejectedBefore + 2);
    const { rows } = await syslogDb.pool.query<{ host: string; pid: string | null }>(
      `SELECT host, fields->>'process.pid' AS pid FROM events
        WHERE host = $1 OR fields->>'process.pid' IN ('4600', '4601', '4602', '4603')
           OR message LIKE '%"hosts":["*"]%'
        ORDER BY pid NULLS LAST`,
      [FIREWALL],
    );
    // Nothing under the firewall's name; the forged envelope is the text of an event of
    // the bastion, which names no host of its own.
    expect(rows).toEqual([
      { host: HOST, pid: '4601' },
      { host: HOST, pid: null },
    ]);
  });
});
