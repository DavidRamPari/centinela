/**
 * Test helpers: a configuration with free ports and a temporary spool, a fake ingest
 * server that records what it receives and answers what a test tells it to, clients for
 * the three transports, and certificates made with openssl for the TLS tests.
 */
import { execFileSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { connect, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { validateConfig, type LoadedConfig } from '../src/config.js';

export const TOKEN = 'test-collector-token-0123456789';

export function tempDir(prefix = 'collector-'): { path: string; remove: () => void } {
  const path = mkdtempSync(join(tmpdir(), prefix));
  return { path, remove: () => rmSync(path, { recursive: true, force: true }) };
}

export interface Received {
  query: URLSearchParams;
  headers: IncomingMessage['headers'];
  /** The NDJSON lines, parsed. */
  envelopes: Array<Record<string, unknown>>;
  /** What the fake answered. */
  status: number;
}

/** `cut`: the status line and half the body, then the connection breaks. */
export type Answer = {
  status: number;
  headers?: Record<string, string>;
  body?: string;
  cut?: boolean;
};

/** An HTTP server standing in for Centinela's ingest endpoint. */
export class FakeIngest {
  readonly requests: Received[] = [];
  /** What to answer next; the default stores everything. */
  answer: (request: Received) => Answer = (request) => ({
    status: 200,
    body: JSON.stringify({ accepted: request.envelopes.length, rejected: 0 }),
  });
  private server: Server | undefined;
  port = 0;

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  /** Envelopes the fake answered 200 for, in order. */
  stored(): Array<Record<string, unknown>> {
    return this.requests.filter((r) => r.status === 200).flatMap((r) => r.envelopes);
  }

  async start(port = 0): Promise<void> {
    this.server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const raw = Buffer.concat(chunks);
        const text =
          req.headers['content-encoding'] === 'gzip'
            ? gunzipSync(raw).toString('utf8')
            : raw.toString('utf8');
        const received: Received = {
          query: new URL(req.url ?? '/', 'http://x').searchParams,
          headers: req.headers,
          envelopes: text
            .split('\n')
            .filter((line) => line !== '')
            .map((line) => JSON.parse(line) as Record<string, unknown>),
          status: 0,
        };
        const answer = this.answer(received);
        received.status = answer.status;
        this.requests.push(received);
        const body = answer.body ?? '{}';
        if (answer.cut === true) {
          res.writeHead(answer.status, {
            'content-type': 'application/json',
            'content-length': String(Buffer.byteLength(body) + 100),
            ...answer.headers,
          });
          res.write(body.slice(0, Math.ceil(body.length / 2)));
          setTimeout(() => res.socket?.destroy(), 20);
          return;
        }
        res.writeHead(answer.status, { 'content-type': 'application/json', ...answer.headers });
        res.end(body);
      });
    });
    await new Promise<void>((resolve) => this.server?.listen(port, '127.0.0.1', resolve));
    const address = this.server.address();
    this.port = typeof address === 'object' && address !== null ? address.port : port;
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    if (server === undefined) return;
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/** A valid configuration: one TCP listener on a free port for 127.0.0.1, one sender. */
export function testConfig(
  spool: string,
  serverUrl: string,
  overrides: Record<string, unknown> = {},
): LoadedConfig {
  const value = {
    server: { url: serverUrl, allow_http: true },
    listeners: [{ protocol: 'tcp', host: '127.0.0.1', port: 0, allow: ['127.0.0.0/8'] }],
    senders: [
      {
        name: 'bastion',
        match: '127.0.0.1/32',
        source: 'syslog',
        product: 'linux',
        host: 'bastion-01',
        timezone: 'UTC',
      },
    ],
    spool: { directory: spool, max_bytes: 4 * 1024 * 1024 },
    limits: {
      max_message_bytes: 16_384,
      messages_per_second: 10_000,
      max_connections: 64,
      max_connections_per_address: 16,
      idle_timeout_seconds: 60,
      frame_timeout_seconds: 5,
    },
    batch: { max_messages: 1000, max_bytes: 1024 * 1024, flush_ms: 20 },
    ...overrides,
  };
  return validateConfig(value, { COLLECTOR_TOKEN: TOKEN }, spool);
}

/** Wait until `check` holds, polling every 10 ms, or fail after `timeoutMs`. */
export async function until(
  check: () => boolean,
  timeoutMs = 5000,
  what = 'condition',
): Promise<void> {
  const started = Date.now();
  while (!check()) {
    if (Date.now() - started > timeoutMs) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/** Open a TCP connection to the collector. */
export function tcpClient(port: number, host = '127.0.0.1'): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = connect({ port, host }, () => resolve(socket));
    socket.once('error', reject);
  });
}

/** Resolves when the other side closes the connection. */
export function closed(socket: Socket): Promise<void> {
  return new Promise((resolve) => {
    if (socket.destroyed) resolve();
    else socket.once('close', () => resolve());
    socket.on('error', () => undefined);
    socket.resume();
  });
}

export function sendUdp(port: number, message: string | Buffer, host = '127.0.0.1'): Promise<void> {
  const socket = createSocket('udp4');
  return new Promise((resolve, reject) => {
    socket.send(message, port, host, (err) => {
      socket.close();
      if (err) reject(err);
      else resolve();
    });
  });
}

/** `LEN SP MSG` (RFC 6587 octet counting). */
export const octets = (message: string) => `${Buffer.byteLength(message)} ${message}`;

export interface TestCertificates {
  dir: string;
  ca: string;
  serverCert: string;
  serverKey: string;
  clientCert: string;
  clientKey: string;
  /** A client certificate from a CA the collector does not trust. */
  strangerCert: string;
  strangerKey: string;
  /**
   * Another client certificate signed by the trusted CA, with the subject and the
   * extensions given (`subjectAltName=DNS:fw-01.example.org`): the paths of its files.
   */
  issue: (name: string, extensions: string, subject?: string) => { cert: string; key: string };
  remove: () => void;
}

/** A CA, a server certificate for 127.0.0.1 and client certificates, made by openssl. */
export function makeCertificates(): TestCertificates {
  const { path: dir, remove } = tempDir('collector-tls-');
  const file = (name: string) => join(dir, name);
  const openssl = (...args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });
  const ca = (name: string) => {
    openssl(
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-keyout',
      file(`${name}-key.pem`),
      '-out',
      file(`${name}.pem`),
      '-days',
      '2',
      '-subj',
      `/CN=${name}`,
    );
  };
  const leaf = (name: string, issuer: string, extensions: string, subject = `/CN=${name}`) => {
    openssl(
      'req',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-keyout',
      file(`${name}-key.pem`),
      '-out',
      file(`${name}.csr`),
      '-subj',
      subject,
    );
    writeFileSync(file(`${name}.ext`), extensions);
    openssl(
      'x509',
      '-req',
      '-in',
      file(`${name}.csr`),
      '-CA',
      file(`${issuer}.pem`),
      '-CAkey',
      file(`${issuer}-key.pem`),
      '-CAcreateserial',
      '-out',
      file(`${name}.pem`),
      '-days',
      '2',
      '-extfile',
      file(`${name}.ext`),
    );
  };
  ca('test-ca');
  ca('stranger-ca');
  leaf(
    'server',
    'test-ca',
    'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n',
  );
  leaf('client', 'test-ca', 'extendedKeyUsage=clientAuth\n');
  leaf('stranger', 'stranger-ca', 'extendedKeyUsage=clientAuth\n');
  return {
    dir,
    ca: file('test-ca.pem'),
    serverCert: file('server.pem'),
    serverKey: file('server-key.pem'),
    clientCert: file('client.pem'),
    clientKey: file('client-key.pem'),
    strangerCert: file('stranger.pem'),
    strangerKey: file('stranger-key.pem'),
    issue: (name, extensions, subject) => {
      leaf(name, 'test-ca', `${extensions}\nextendedKeyUsage=clientAuth\n`, subject);
      return { cert: file(`${name}.pem`), key: file(`${name}-key.pem`) };
    },
    remove,
  };
}

export const readPem = (path: string) => readFileSync(path);
