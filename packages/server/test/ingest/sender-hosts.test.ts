/**
 * S16-R08 through the ingest API: the collector's envelope says which hosts its sender's
 * messages may name, and the server checks the host each message names against it and
 * against the token's scope. A message outside either is rejected with its own reason and
 * counted; nothing is stored under the host it named.
 */
import { ingestSummarySchema, ingestTokenCreatedSchema } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe("the hosts a collector's sender may name (S16-R08)", () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());

  const at = () => new Date(Date.now() - 60_000).toISOString();
  /** What the collector sends for one message of a Linux sender. */
  const envelope = (named: string, hosts?: string[]) =>
    JSON.stringify({
      message: `<86>${at()} ${named} sshd[1]: Accepted password for root from 203.0.113.45 port 4 ssh2`,
      product: 'linux',
      transport: 'tls',
      peer: '192.0.2.7',
      ...(hosts === undefined ? {} : { hosts }),
    });

  it('rejects a message outside its sender hosts or outside the token, each with its reason', async () => {
    const created = await request(app)
      .post('/api/tokens')
      .send({ label: 'collector', sources: ['syslog', 'fortigate'], hosts: ['web-*', 'fw-01'] })
      .expect(201);
    const { secret } = ingestTokenCreatedSchema.parse(created.body);
    const res = await request(app)
      .post('/api/ingest?source=syslog&host=web-01&ack=stored')
      .set('Authorization', `Bearer ${secret}`)
      .type('application/x-ndjson')
      .send(
        [
          envelope('web-01', ['web-01']),
          // The token allows the firewall's host; this sender may not name it.
          envelope('fw-01', ['web-01']),
          envelope('WEB-01', ['web-01']),
          // A sender allowed any name is still held to the token.
          envelope('db-01', ['*']),
          // Not from a collector that lists hosts: the token's scope alone.
          envelope('fw-01'),
          envelope('db-01'),
        ].join('\n'),
      )
      .expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({
      accepted: 3,
      rejected: 3,
      rejections: [
        { line: 2, reason: 'host not allowed for this sender' },
        { line: 4, reason: 'host not allowed for this token' },
        { line: 6, reason: 'host not allowed for this token' },
      ],
    });
    const { rows } = await db.pool.query<{ host: string }>('SELECT host FROM events ORDER BY id');
    expect(rows.map((row) => row.host)).toEqual(['web-01', 'WEB-01', 'fw-01']);
    const streams = await db.pool.query<{ accepted: string; rejected: string }>(
      `SELECT accepted, rejected FROM ingest_streams WHERE host = 'web-01'`,
    );
    expect(streams.rows).toEqual([{ accepted: '3', rejected: '3' }]);
  });

  it("scopes the collector's token to a device named by its IPv6 address (S16-R16)", async () => {
    // A token's host patterns used to refuse `:`, so the best scope was `2001*`.
    const created = await request(app)
      .post('/api/tokens')
      .send({ label: 'collector v6', sources: ['syslog'], hosts: ['edge-01', '2001:DB8::7'] })
      .expect(201);
    const { token, secret } = ingestTokenCreatedSchema.parse(created.body);
    expect(token.hosts).toEqual(['edge-01', '2001:db8::7']);
    const res = await request(app)
      .post('/api/ingest?source=syslog&host=edge-01&ack=stored')
      .set('Authorization', `Bearer ${secret}`)
      .type('application/x-ndjson')
      .send(
        [
          envelope('2001:db8::7', ['2001:db8::7']),
          // The sender may name its whole network; the token allows the one device.
          envelope('2001:db8::70', ['2001:db8::*']),
        ].join('\n'),
      )
      .expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({
      accepted: 1,
      rejected: 1,
      rejections: [{ line: 2, reason: 'host not allowed for this token' }],
    });
    const { rows } = await db.pool.query<{ host: string }>(
      `SELECT host FROM events WHERE host LIKE '2001:%' ORDER BY id`,
    );
    expect(rows.map((row) => row.host)).toEqual(['2001:db8::7']);
  });
});
