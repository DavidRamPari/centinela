/**
 * The collector end to end against a fake ingest server (PLAN S16 acceptance): what
 * reaches the server and how, TLS with certificates made in the test, senders outside the
 * allowed networks, the limits, and the spool across an outage and a restart.
 */
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { connect as tlsConnect, type TLSSocket } from 'node:tls';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createCollector, type Collector } from '../src/collector.js';
import type { LoadedConfig } from '../src/config.js';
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

async function start(loaded: LoadedConfig): Promise<Collector> {
  const collector = createCollector(loaded, { statsIntervalMs: 0 });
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

  function tlsClient(port: number, withCert?: 'client' | 'stranger'): Promise<TLSSocket> {
    return new Promise((resolve, reject) => {
      const socket = tlsConnect(
        {
          host: '127.0.0.1',
          port,
          ca: readPem(certs.ca),
          ...(withCert === 'client'
            ? { cert: readPem(certs.clientCert), key: readPem(certs.clientKey) }
            : withCert === 'stranger'
              ? { cert: readPem(certs.strangerCert), key: readPem(certs.strangerKey) }
              : {}),
        },
        () => resolve(socket),
      );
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
    const collector = await start(testConfig(spoolDir.path, fake.url, tlsListener(true)));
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
