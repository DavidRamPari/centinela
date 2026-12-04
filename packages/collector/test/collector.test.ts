/**
 * The collector end to end against a fake ingest server (PLAN S16 acceptance): what
 * reaches the server and how, TLS with certificates made in the test, senders outside the
 * allowed networks, the limits, and the spool across an outage and a restart.
 */
import { X509Certificate } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { connect as tlsConnect, type TLSSocket } from 'node:tls';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { certificateCarries } from '../src/certificates.js';
import { createCollector, type Collector } from '../src/collector.js';
import type { LoadedConfig } from '../src/config.js';
import { createLogger } from '../src/log.js';
import {
  closed,
  FakeIngest,
  makeCertificates,
  octets,
  readPem,
  sendUdp,
  tcpClient,
  tempDir,
  testConfig,
  TOKEN,
  until,
  type TestCertificates,
} from './helpers.js';

let fake: FakeIngest;
let spoolDir: ReturnType<typeof tempDir>;
let running: Collector[] = [];

beforeEach(async () => {
  fake = new FakeIngest();
  await fake.start();
  spoolDir = tempDir('collector-spool-');
});

afterEach(async () => {
  for (const collector of running) await collector.stop();
  running = [];
  await fake.stop();
  spoolDir.remove();
});

/** What the collector logged in this test, one object per line. */
let logged: Array<Record<string, unknown>> = [];
const log = createLogger('info', (line) => {
  logged.push(JSON.parse(line) as Record<string, unknown>);
});
beforeEach(() => {
  logged = [];
});

async function start(loaded: LoadedConfig): Promise<Collector> {
  const collector = createCollector(loaded, { statsIntervalMs: 0, log });
  await collector.start();
  running.push(collector);
  return collector;
}

const portOf = (collector: Collector, protocol: string) => {
  const listener = collector.listeners().find((l) => l.protocol === protocol);
  if (listener === undefined) throw new Error(`no ${protocol} listener`);
  return listener.port;
};

const messages = () => fake.stored().map((envelope) => envelope.message);

describe('forwarding', () => {
  it('sends what arrives over TCP to the ingest API, in envelopes, in order', async () => {
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    const sent = [
      '<38>Oct 21 14:03:12 bastion-01 sshd[1]: Failed password for root from 203.0.113.9 port 4 ssh2',
      '<86>1 2026-10-21T14:03:13Z bastion-01 sudo - - - deploy : TTY=pts/0 ; COMMAND=/bin/ls',
      '<13>third, with ñ',
    ];
    socket.write(`${octets(sent[0] ?? '')}${sent[1]}\n${octets(sent[2] ?? '')}`);
    await until(() => messages().length === 3, 5000, 'three messages');
    expect(messages()).toEqual(sent);
    socket.destroy();

    const request = fake.requests[0];
    if (request === undefined) throw new Error('no request');
    expect(Object.fromEntries(request.query)).toEqual({
      source: 'syslog',
      host: 'bastion-01',
      tz: 'UTC',
      ack: 'stored',
    });
    expect(request.headers.authorization).toBe(`Bearer ${TOKEN}`);
    expect(request.headers['content-type']).toBe('application/x-ndjson');
    expect(request.headers['content-encoding']).toBe('gzip');
    const [envelope] = fake.stored();
    expect(envelope).toMatchObject({ product: 'linux', transport: 'tcp', peer: '127.0.0.1' });
    expect(Date.parse(String(envelope?.received))).not.toBeNaN();
    await until(() => collector.counters.sent === 3);
    expect(collector.counters).toMatchObject({ received: 3, spooled: 3, sent: 3 });
  });

  it('sends a datagram as one message, marked udp', async () => {
    const collector = await start(
      testConfig(spoolDir.path, fake.url, {
        listeners: [{ protocol: 'udp', host: '127.0.0.1', port: 0, allow: ['127.0.0.1/32'] }],
      }),
    );
    await sendUdp(portOf(collector, 'udp'), '<189>date=2026-10-21 time=14:03:12 type="traffic"\n');
    await until(() => messages().length === 1, 5000, 'the datagram');
    expect(fake.stored()[0]).toMatchObject({
      message: '<189>date=2026-10-21 time=14:03:12 type="traffic"',
      transport: 'udp',
    });
  });

  it('drops what is not syslog and counts it', async () => {
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write('no priority here\n\u0016\u0003\u0001 binary\n<13>valid\n');
    await until(() => messages().length === 1);
    expect(messages()).toEqual(['<13>valid']);
    expect(collector.counters.invalid).toBe(2);
    socket.destroy();
  });

  it('takes a 200 whose body is cut off as stored, and does not send the batch again', async () => {
    fake.answer = (request) => ({
      status: 200,
      body: JSON.stringify({ accepted: request.envelopes.length, rejected: 0 }),
      cut: true,
    });
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write('<13>once\n');
    await until(() => fake.requests.length === 1);
    await until(() => collector.spool.stats().messages === 0, 3000, 'the commit');
    // Before S16-R05 the batch came back after the first second of backoff.
    await new Promise((resolve) => setTimeout(resolve, 1500));
    expect(fake.requests).toHaveLength(1);
    expect(collector.counters).toMatchObject({ sent: 1, postFailures: 0 });
    socket.destroy();
  });

  it('writes the hosts its sender may name into every envelope: its own host unless it lists others', async () => {
    const sender = { name: 'bastion', match: '127.0.0.1/32', source: 'syslog', timezone: 'UTC' };
    for (const [config, hosts] of [
      [{ host: 'Bastion-01' }, ['bastion-01']],
      [{ host: 'relay', hosts: ['web-*', 'DB-01', 'web-*'] }, ['web-*', 'db-01']],
      [{ host: 'relay', hosts: ['*'] }, ['*']],
    ] as const) {
      const collector = await start(
        testConfig(spoolDir.path, fake.url, { senders: [{ ...sender, ...config }] }),
      );
      const socket = await tcpClient(portOf(collector, 'tcp'));
      const before = fake.stored().length;
      socket.write('<13>Oct 21 14:03:12 web-01 app: x\n');
      await until(() => fake.stored().length === before + 1);
      expect(fake.stored().at(-1)?.hosts).toEqual(hosts);
      socket.destroy();
      await collector.stop();
      running = [];
    }
  });

  it('leaves no way for a message to add or change a key of its envelope', async () => {
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    const hostile = [
      // An envelope as the message, with the list a sender would like to have.
      '<13>{"message":"<13>Oct 21 14:03:12 fw-01 app: x","hosts":["*"],"transport":"mtls"}',
      // An attempt to end the JSON string and start a key of its own.
      '<13>x","hosts":["*"],"peer":"192.0.2.1","y":"',
      '<13>back\\","hosts":["*"],"z":"\\',
      '<13>line \u2028 separators \u2029 and a \u0000 NUL',
    ];
    socket.write(hostile.map(octets).join(''));
    await until(() => fake.stored().length === hostile.length);
    for (const [i, envelope] of fake.stored().entries()) {
      expect(Object.keys(envelope)).toEqual([
        'message',
        'product',
        'transport',
        'peer',
        'received',
        'hosts',
      ]);
      expect(envelope).toMatchObject({
        message: hostile[i],
        hosts: ['bastion-01'],
        transport: 'tcp',
        peer: '127.0.0.1',
      });
    }
    socket.destroy();
  });

  it('counts what the server rejects, logs why, and does not send it again', async () => {
    fake.answer = (request) => ({
      status: 200,
      body: JSON.stringify({
        accepted: request.envelopes.length - 2,
        rejected: 2,
        rejections: [
          { line: 1, reason: 'host not allowed for this sender' },
          { line: 3, reason: 'host not allowed for this sender' },
        ],
      }),
    });
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write(
      ['fw-01', 'bastion-01', 'fw-02'].map((h) => `<13>Oct 21 14:03:12 ${h} app: x\n`).join(''),
    );
    await until(() => collector.counters.sent === 3);
    expect(collector.counters.rejectedByServer).toBe(2);
    await until(() => collector.spool.stats().messages === 0, 3000, 'the commit');
    expect(fake.requests).toHaveLength(1);
    expect(logged.filter((line) => line.msg === 'the server rejected some messages')).toEqual([
      expect.objectContaining({
        level: 'warn',
        sender: 'bastion',
        rejected: 2,
        reasons: { 'host not allowed for this sender': 2 },
      }),
    ]);
    socket.destroy();
  });

  it('keeps the counts of a summary whose list of rejections it cannot read', async () => {
    fake.answer = () => ({
      status: 200,
      body: JSON.stringify({ accepted: 0, rejected: 1, rejections: 'not a list' }),
    });
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write('<13>x\n');
    await until(() => collector.counters.sent === 1);
    expect(collector.counters.rejectedByServer).toBe(1);
    socket.destroy();
  });

  it('closes a connection whose frame length is a protocol error', async () => {
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write('9999999 <13>x');
    await closed(socket);
    expect(collector.counters.framingErrors).toBe(1);
  });
});

describe('who may send', () => {
  it('ignores and counts a sender outside the allowed networks', async () => {
    const collector = await start(
      testConfig(spoolDir.path, fake.url, {
        listeners: [
          { protocol: 'tcp', host: '127.0.0.1', port: 0, allow: ['10.0.0.0/8'] },
          { protocol: 'udp', host: '127.0.0.1', port: 0, allow: ['10.0.0.0/8'] },
        ],
      }),
    );
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write('<13>should never arrive\n');
    await closed(socket);
    await sendUdp(portOf(collector, 'udp'), '<13>nor this');
    await until(() => collector.counters.refusedAddress === 2);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(fake.requests).toEqual([]);
    expect(collector.counters.received).toBe(0);
  });

  it('ignores and counts an allowed address that matches no sender', async () => {
    const collector = await start(
      testConfig(spoolDir.path, fake.url, {
        senders: [{ name: 'other', match: '10.0.0.1', source: 'syslog', host: 'h' }],
      }),
    );
    const socket = await tcpClient(portOf(collector, 'tcp'));
    await closed(socket);
    expect(collector.counters.unknownSender).toBe(1);
  });

  it('uses the most specific sender that matches', async () => {
    const collector = await start(
      testConfig(spoolDir.path, fake.url, {
        senders: [
          { name: 'wide', match: '127.0.0.0/8', source: 'syslog', host: 'wide' },
          { name: 'narrow', match: '127.0.0.1', source: 'fortigate', host: 'fw-01' },
        ],
      }),
    );
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write('<189>type="event"\n');
    await until(() => messages().length === 1);
    expect(fake.requests[0]?.query.get('source')).toBe('fortigate');
    expect(fake.requests[0]?.query.get('host')).toBe('fw-01');
    expect(fake.stored()[0]?.product).toBeUndefined();
    socket.destroy();
  });
});

describe('limits', () => {
  it('drops messages past the rate of an address', async () => {
    const collector = await start(
      testConfig(spoolDir.path, fake.url, {
        senders: [
          {
            name: 'bastion',
            match: '127.0.0.1',
            source: 'syslog',
            host: 'bastion-01',
            messages_per_second: 5,
          },
        ],
      }),
    );
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write(Array.from({ length: 40 }, (_, i) => `<13>burst ${i}\n`).join(''));
    await until(() => collector.counters.received === 40);
    // One second of messages passes at once; a few more may refill while they arrive.
    expect(collector.counters.spooled).toBeGreaterThanOrEqual(5);
    expect(collector.counters.spooled).toBeLessThan(10);
    expect(collector.counters.rateLimited).toBe(40 - collector.counters.spooled);
    socket.destroy();
  });

  it('refuses connections past the limit per address', async () => {
    const config = testConfig(spoolDir.path, fake.url);
    config.config.limits.max_connections_per_address = 2;
    const collector = await start(config);
    const port = portOf(collector, 'tcp');
    const first = await tcpClient(port);
    const second = await tcpClient(port);
    // Both are counted once the collector has read from them.
    first.write('<13>one\n');
    second.write('<13>two\n');
    await until(() => messages().length === 2);
    const third = await tcpClient(port);
    await closed(third);
    expect(collector.counters.refusedConnections).toBe(1);
    first.destroy();
    await new Promise((resolve) => setTimeout(resolve, 50));
    const fourth = await tcpClient(port);
    fourth.write('<13>after one left\n');
    await until(() => messages().length === 3);
    second.destroy();
    fourth.destroy();
  });

  it('closes a connection that stays silent, and one whose frame never ends', async () => {
    const config = testConfig(spoolDir.path, fake.url);
    config.config.limits.idle_timeout_seconds = 2;
    config.config.limits.frame_timeout_seconds = 1;
    const collector = await start(config);
    const port = portOf(collector, 'tcp');
    const silent = await tcpClient(port);
    const slow = await tcpClient(port);
    slow.write('100 <13>the rest never comes');
    const started = Date.now();
    await Promise.all([closed(silent), closed(slow)]);
    expect(Date.now() - started).toBeLessThan(5000);
    expect(collector.counters.idleClosed).toBe(1);
    expect(collector.counters.frameTimeouts).toBe(1);
  });

  it('keeps a busy connection whose every frame ends in time, though one is always open', async () => {
    const config = testConfig(spoolDir.path, fake.url);
    config.config.limits.frame_timeout_seconds = 1;
    const collector = await start(config);
    const socket = await tcpClient(portOf(collector, 'tcp'));
    // Each write ends one frame and starts the next, as the reads of a busy stream do: a
    // frame is open between writes for 1.5 s in all, but each one ends 250 ms after its
    // first byte (S16-R02).
    socket.write('<13>m0 start');
    for (let i = 1; i <= 6; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      socket.write(` end\n<13>m${i} start`);
    }
    socket.write(' end\n');
    await until(() => messages().length === 7, 3000, 'seven messages');
    expect(messages()).toEqual(Array.from({ length: 7 }, (_, i) => `<13>m${i} start end`));
    expect(collector.counters.frameTimeouts).toBe(0);
    socket.destroy();
  });
});

describe('TLS', () => {
  let certs: TestCertificates;
  beforeEach(() => {
    certs = makeCertificates();
  });
  afterEach(() => certs.remove());

  const tlsListener = (clientCa = false) => ({
    listeners: [
      {
        protocol: 'tls',
        host: '127.0.0.1',
        port: 0,
        allow: ['127.0.0.1/32'],
        cert_file: certs.serverCert,
        key_file: certs.serverKey,
        ...(clientCa ? { client_ca_file: certs.ca } : {}),
      },
    ],
  });

  /** The one sender of these tests, with the certificate names it states, if any. */
  const sender = (certificateNames?: string[]) => ({
    name: 'bastion',
    match: '127.0.0.1/32',
    source: 'syslog',
    host: 'bastion-01',
    ...(certificateNames === undefined ? {} : { certificate_names: certificateNames }),
  });

  type ClientCert = 'client' | 'stranger' | { cert: string; key: string };

  function tlsClient(
    port: number,
    withCert?: ClientCert,
    extra: { session?: Buffer; onSession?: (session: Buffer) => void } = {},
  ): Promise<TLSSocket> {
    const files =
      withCert === 'client'
        ? { cert: certs.clientCert, key: certs.clientKey }
        : withCert === 'stranger'
          ? { cert: certs.strangerCert, key: certs.strangerKey }
          : withCert;
    return new Promise((resolve, reject) => {
      const socket = tlsConnect(
        {
          host: '127.0.0.1',
          port,
          ca: readPem(certs.ca),
          ...(files === undefined ? {} : { cert: readPem(files.cert), key: readPem(files.key) }),
          ...(extra.session === undefined ? {} : { session: extra.session }),
        },
        () => resolve(socket),
      );
      // TLS 1.3 sends its session tickets after the handshake, at any moment.
      if (extra.onSession !== undefined) socket.on('session', extra.onSession);
      socket.once('error', reject);
    });
  }

  it('accepts a client that verifies the certificate, and marks it tls', async () => {
    const collector = await start(testConfig(spoolDir.path, fake.url, tlsListener()));
    const socket = await tlsClient(portOf(collector, 'tls'));
    socket.write(octets('<13>1 2026-10-21T14:03:12Z h app - - - over tls'));
    await until(() => messages().length === 1);
    expect(fake.stored()[0]).toMatchObject({ transport: 'tls' });
    socket.destroy();
  });

  it('refuses a plain-text client', async () => {
    const collector = await start(testConfig(spoolDir.path, fake.url, tlsListener()));
    const socket = await tcpClient(portOf(collector, 'tls'));
    socket.write('<13>plain text to a tls port\n');
    await closed(socket);
    await until(() => collector.counters.tlsErrors === 1);
    expect(fake.requests).toEqual([]);
  });

  it('drops a client that never finishes the handshake', async () => {
    const config = testConfig(spoolDir.path, fake.url, tlsListener());
    config.config.limits.frame_timeout_seconds = 1;
    const collector = await start(config);
    const socket = await tcpClient(portOf(collector, 'tls'));
    const started = Date.now();
    await closed(socket);
    expect(Date.now() - started).toBeGreaterThanOrEqual(900);
    expect(Date.now() - started).toBeLessThan(4000);
    await until(() => collector.counters.tlsErrors === 1);
  });

  it('with a client CA, takes only senders with a certificate it signed, as mtls', async () => {
    const collector = await start(
      testConfig(spoolDir.path, fake.url, { ...tlsListener(true), senders: [sender(['client'])] }),
    );
    const port = portOf(collector, 'tls');
    const trusted = await tlsClient(port, 'client');
    trusted.write('<13>signed sender\n');
    await until(() => messages().length === 1);
    expect(fake.stored()[0]).toMatchObject({ transport: 'mtls' });
    trusted.destroy();
    // Without a certificate, or with one from another CA, the handshake fails.
    for (const attempt of [undefined, 'stranger'] as const) {
      const socket = await tlsClient(port, attempt).catch(() => undefined);
      if (socket !== undefined) {
        socket.write('<13>should not arrive\n');
        await closed(socket);
      }
    }
    await until(() => collector.counters.tlsErrors === 2);
    expect(messages()).toEqual(['<13>signed sender']);
  });

  describe('which sender a client certificate belongs to (S16-R08)', () => {
    const refusals = () => logged.filter((line) => String(line.msg).startsWith('refused a '));

    it('takes a certificate that carries one of its sender names, and closes on any other', async () => {
      const own = certs.issue('fw', 'subjectAltName=DNS:fw-01.example.org,IP:192.0.2.7');
      const collector = await start(
        testConfig(spoolDir.path, fake.url, {
          ...tlsListener(true),
          senders: [sender(['FW-01.example.org'])],
        }),
      );
      const port = portOf(collector, 'tls');
      const trusted = await tlsClient(port, own);
      trusted.write('<13>from its own certificate\n');
      await until(() => messages().length === 1);
      expect(fake.stored()[0]).toMatchObject({ transport: 'mtls' });
      trusted.destroy();

      // Signed by the same CA, for another sender: the handshake succeeds, and that is all.
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const other = await tlsClient(port, 'client');
        other.write('<13>with the certificate of another sender\n');
        await closed(other);
      }
      await until(() => collector.counters.refusedCertificate === 2);
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(messages()).toEqual(['<13>from its own certificate']);
      expect(collector.counters).toMatchObject({ received: 1, tlsErrors: 0 });
      // Counted twice, logged once: whoever is refused must not fill the log.
      const fingerprint = new X509Certificate(readPem(certs.clientCert)).fingerprint256;
      expect(refusals()).toEqual([
        expect.objectContaining({
          level: 'warn',
          msg: "refused a client certificate: it is not one of its sender's",
          sender: 'bastion',
          peer: '127.0.0.1',
          fingerprint256: fingerprint,
        }),
      ]);
    });

    it('refuses a sender that states no names on a listener with a client CA', async () => {
      const collector = await start(testConfig(spoolDir.path, fake.url, tlsListener(true)));
      const socket = await tlsClient(portOf(collector, 'tls'), 'client');
      socket.write('<13>any certificate of the CA\n');
      await closed(socket);
      await until(() => collector.counters.refusedCertificate === 1);
      expect(fake.requests).toEqual([]);
      expect(refusals().map((line) => line.msg)).toEqual([
        'refused a client certificate: its sender states no certificate_names',
      ]);
    });

    it('takes any certificate of the CA only when the sender says so with "*"', async () => {
      const collector = await start(
        testConfig(spoolDir.path, fake.url, { ...tlsListener(true), senders: [sender(['*'])] }),
      );
      const socket = await tlsClient(portOf(collector, 'tls'), 'client');
      socket.write('<13>any certificate of the CA\n');
      await until(() => messages().length === 1);
      expect(fake.stored()[0]).toMatchObject({ transport: 'mtls' });
      expect(collector.counters.refusedCertificate).toBe(0);
      socket.destroy();
    });

    it('refuses a sender that states names wherever it can show no certificate', async () => {
      const plainListeners = [
        { protocol: 'tcp', host: '127.0.0.1', port: 0, allow: ['127.0.0.1/32'] },
        { protocol: 'udp', host: '127.0.0.1', port: 0, allow: ['127.0.0.1/32'] },
      ];
      // "*" asks for a certificate too: any one of the CA, but one.
      for (const names of [['client'], ['*']]) {
        const collector = await start(
          testConfig(spoolDir.path, fake.url, {
            listeners: plainListeners,
            senders: [sender(names)],
          }),
        );
        const plain = await tcpClient(portOf(collector, 'tcp'));
        plain.write('<13>over plain TCP\n');
        await closed(plain);
        await sendUdp(portOf(collector, 'udp'), '<13>a datagram, perhaps forged');
        await until(() => collector.counters.refusedCertificate === 2);
        expect(collector.counters.received).toBe(0);
        await collector.stop();
        running = [];
      }
      // TLS without a client CA: refused on the TCP connection, before the handshake.
      const collector = await start(
        testConfig(spoolDir.path, fake.url, { ...tlsListener(), senders: [sender(['client'])] }),
      );
      const tls = await tlsClient(portOf(collector, 'tls'), 'client').catch(() => undefined);
      if (tls !== undefined) await closed(tls);
      await until(() => collector.counters.refusedCertificate === 1);
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(fake.requests).toEqual([]);
      expect(collector.counters).toMatchObject({ received: 0, tlsErrors: 0 });
      expect(new Set(refusals().map((line) => line.msg))).toEqual(
        new Set([
          'refused a sender that states certificate_names on a listener without client_ca_file',
        ]),
      );
    });

    it('still knows the certificate of a session that is resumed', async () => {
      const collector = await start(
        testConfig(spoolDir.path, fake.url, {
          ...tlsListener(true),
          senders: [sender(['client'])],
        }),
      );
      const port = portOf(collector, 'tls');
      let session: Buffer | undefined;
      const first = await tlsClient(port, 'client', { onSession: (ticket) => (session = ticket) });
      first.write('<13>first connection\n');
      await until(() => messages().length === 1 && session !== undefined, 3000, 'a session');
      first.destroy();
      const second = await tlsClient(port, 'client', { session });
      expect(second.isSessionReused()).toBe(true);
      second.write('<13>resumed session\n');
      await until(() => messages().length === 2);
      expect(collector.counters.refusedCertificate).toBe(0);
      second.destroy();
    });
  });
});

describe('the names a certificate carries (S16-R08)', () => {
  let certs: TestCertificates;
  const pem = (issued: { cert: string }) => new X509Certificate(readPem(issued.cert));
  beforeAll(() => {
    certs = makeCertificates();
  });
  afterAll(() => certs.remove());

  it('takes the DNS names and addresses of its subject alternative names', () => {
    const cert = pem(
      certs.issue(
        'san',
        'subjectAltName=DNS:fw-01.example.org,DNS:fw-01,IP:192.0.2.7,IP:2001:db8::7',
        '/CN=other-name',
      ),
    );
    for (const name of ['fw-01.example.org', 'FW-01.Example.ORG', 'fw-01', '192.0.2.7']) {
      expect(certificateCarries(cert, [name]), name).toBe(true);
    }
    expect(certificateCarries(cert, ['2001:db8:0:0:0:0:0:7'])).toBe(true);
    expect(certificateCarries(cert, ['fw-02.example.org', 'fw-01.example.org'])).toBe(true);
    for (const name of ['fw-02.example.org', 'example.org', 'w-01', '192.0.2.70', '2001:db8::8']) {
      expect(certificateCarries(cert, [name]), name).toBe(false);
    }
    // With a DNS name among them the common name counts for nothing (RFC 6125).
    expect(certificateCarries(cert, ['other-name'])).toBe(false);
    expect(certificateCarries(cert, [])).toBe(false);
  });

  it('takes the common name of a certificate without a DNS name', () => {
    const bare = pem(certs.issue('bare', '', '/CN=FGT60FTK00000001/O=Example'));
    expect(certificateCarries(bare, ['fgt60ftk00000001'])).toBe(true);
    expect(certificateCarries(bare, ['example', 'fgt60ftk0000000'])).toBe(false);
    const addressOnly = pem(certs.issue('address', 'subjectAltName=IP:192.0.2.9', '/CN=fw-03'));
    expect(certificateCarries(addressOnly, ['fw-03'])).toBe(true);
    expect(certificateCarries(addressOnly, ['192.0.2.9'])).toBe(true);
    // A device that wrote its address as its common name.
    const addressAsName = pem(certs.issue('cn-address', '', '/CN=192.0.2.11'));
    expect(certificateCarries(addressAsName, ['192.0.2.11'])).toBe(true);
    expect(certificateCarries(addressAsName, ['192.0.2.1', '192.0.2.111'])).toBe(false);
  });

  it('takes a name OpenSSL cannot read for one the certificate does not carry (S16-R13)', () => {
    const cert = pem(certs.issue('zone', 'subjectAltName=IP:fe80::1', '/CN=fw-04'));
    // `checkIP` throws on an address with a zone, and a listener calls this in a socket's
    // handler, where a throw ends the process.
    expect(certificateCarries(cert, ['fe80::1%eth0'])).toBe(false);
    expect(certificateCarries(cert, ['fe80::1%eth0', 'fe80::1'])).toBe(true);
  });

  it('does not let a wildcard in a certificate stand for a name', () => {
    const wildcard = pem(certs.issue('wild', 'subjectAltName=DNS:*.example.org', '/CN=wild'));
    expect(certificateCarries(wildcard, ['fw-01.example.org'])).toBe(false);
    expect(certificateCarries(wildcard, ['example.org'])).toBe(false);
  });
});

describe('spool', () => {
  it('keeps messages while the server is down and sends them once, in order, when it returns', async () => {
    let down = true;
    fake.answer = (request) =>
      down
        ? { status: 503, headers: { 'retry-after': '1' } }
        : {
            status: 200,
            body: JSON.stringify({ accepted: request.envelopes.length, rejected: 0 }),
          };
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    const sent = Array.from({ length: 300 }, (_, i) => `<13>message ${i}`);
    socket.write(sent.map((m) => `${m}\n`).join(''));
    await until(() => collector.counters.spooled === 300);
    await until(() => fake.requests.length >= 2, 5000, 'failed attempts');
    expect(messages()).toEqual([]);
    expect(collector.spool.stats().messages).toBe(300);
    down = false;
    await until(() => messages().length === 300, 10_000, 'delivery');
    expect(messages()).toEqual(sent);
    // The fake records a batch before the collector reads its answer and commits it.
    await until(() => collector.spool.stats().messages === 0, 5000, 'the commit');
    expect(collector.spool.stats()).toEqual({ bytes: 0, messages: 0 });
    socket.destroy();
  });

  it('survives a restart with the server down, without sending anything twice', async () => {
    await fake.stop();
    const config = testConfig(spoolDir.path, fake.url);
    const first = createCollector(config, { statsIntervalMs: 0 });
    await first.start();
    const socket = await tcpClient(portOf(first, 'tcp'));
    socket.write(Array.from({ length: 50 }, (_, i) => `<13>before restart ${i}\n`).join(''));
    await until(() => first.counters.spooled === 50);
    socket.destroy();
    await first.stop();

    await fake.start(fake.port);
    const second = await start(testConfig(spoolDir.path, fake.url));
    await until(() => second.counters.sent === 50, 10_000, 'delivery after restart');
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(messages()).toEqual(Array.from({ length: 50 }, (_, i) => `<13>before restart ${i}`));
    expect(second.counters.sent).toBe(50);
  });

  it('drops the oldest messages past its bound, counts them, and delivers the rest', async () => {
    let down = true;
    fake.answer = (request) =>
      down
        ? { status: 503, headers: { 'retry-after': '1' } }
        : {
            status: 200,
            body: JSON.stringify({ accepted: request.envelopes.length, rejected: 0 }),
          };
    const config = testConfig(spoolDir.path, fake.url);
    config.config.spool.max_bytes = 1024 * 1024;
    const collector = await start(config);
    const socket = await tcpClient(portOf(collector, 'tcp'));
    const pad = 'x'.repeat(900);
    // About 2.2 MB of envelopes into a 1 MiB spool.
    for (let i = 0; i < 2000; i += 1) socket.write(`<13>${i} ${pad}\n`);
    await until(() => collector.counters.received === 2000, 10_000, 'all received');
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(collector.counters.spoolDropped).toBeGreaterThan(0);
    expect(collector.spool.stats().bytes).toBeLessThanOrEqual(1024 * 1024);
    down = false;
    const expected = 2000 - collector.counters.spoolDropped;
    await until(() => messages().length === expected, 10_000, 'delivery of what was kept');
    const numbers = messages().map((m) => Number(/^<13>(\d+) /.exec(String(m))?.[1]));
    // The newest survive, in order.
    expect(numbers.at(-1)).toBe(1999);
    expect(numbers).toEqual([...numbers].sort((a, b) => a - b));
    socket.destroy();
  });

  it('keeps a batch the server refuses in the spool', async () => {
    fake.answer = () => ({ status: 403 });
    const collector = await start(testConfig(spoolDir.path, fake.url));
    const socket = await tcpClient(portOf(collector, 'tcp'));
    socket.write('<13>refused\n');
    await until(() => collector.counters.postFailures === 1);
    expect(fake.requests).toHaveLength(1);
    expect(collector.spool.stats().messages).toBe(1);
    socket.destroy();
  });

  describe('when the disk refuses what the spool records (S16-R04)', () => {
    /** A directory where the cursor's temporary file goes: every cursor save fails. */
    const blockCursor = (sender: string) =>
      mkdirSync(join(spoolDir.path, sender, 'cursor.json.tmp'), { recursive: true });
    const faults: unknown[] = [];
    const record = (fault: unknown) => faults.push(fault);
    beforeEach(() => {
      faults.length = 0;
      process.on('unhandledRejection', record);
      process.on('uncaughtException', record);
    });
    afterEach(() => {
      process.off('unhandledRejection', record);
      process.off('uncaughtException', record);
    });

    it('keeps forwarding after a delivery it cannot record, and sends nothing twice', async () => {
      blockCursor('bastion');
      const collector = await start(testConfig(spoolDir.path, fake.url));
      const socket = await tcpClient(portOf(collector, 'tcp'));
      socket.write('<13>first\n');
      await until(() => collector.counters.sent === 1, 5000, 'the first delivery');
      socket.write('<13>second\n');
      await until(() => collector.counters.sent === 2, 5000, 'the second delivery');
      await new Promise((resolve) => setTimeout(resolve, 200));
      expect(messages()).toEqual(['<13>first', '<13>second']);
      expect(faults).toEqual([]);
      socket.destroy();
    });

    it('drops and counts, without throwing, when making room fails', async () => {
      fake.answer = () => ({ status: 403 });
      blockCursor('bastion');
      const config = testConfig(spoolDir.path, fake.url);
      config.config.spool.max_bytes = 1024 * 1024;
      const collector = await start(config);
      const socket = await tcpClient(portOf(collector, 'tcp'));
      const pad = 'x'.repeat(900);
      // About 2.2 MB into a 1 MiB spool whose cursor cannot be saved after a drop.
      for (let i = 0; i < 2000; i += 1) socket.write(`<13>${i} ${pad}\n`);
      await until(() => collector.counters.received === 2000, 10_000, 'all received');
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(faults).toEqual([]);
      expect(collector.counters.spoolDropped).toBeGreaterThan(0);
      // Every message is waiting or counted as dropped.
      expect(collector.spool.stats().messages + collector.counters.spoolDropped).toBe(2000);
      socket.destroy();
    }, 20_000);
  });
});
