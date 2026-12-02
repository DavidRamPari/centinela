/**
 * The listeners (ARCHITECTURE §2.4): syslog over TLS (RFC 5425), plain TCP (RFC 6587) and
 * UDP (RFC 5426). The last two are only on when the configuration lists them.
 *
 * Every connection or datagram passes, in order:
 * 1. Its address must be in the listener's `allow` networks and match a sender; for TLS
 *    this is checked on the TCP connection, before the handshake.
 * 2. Connections: at most `max_connections` per listener and `max_connections_per_address`
 *    per address. A TLS handshake must finish within `frame_timeout_seconds`.
 * 3. Each frame must arrive whole within `frame_timeout_seconds` of its first byte, and a
 *    connection silent for `idle_timeout_seconds` is closed.
 * 4. Each message must be syslog (`message.ts`) and fit the address's rate.
 * Whatever fails is dropped and counted, never forwarded.
 */
import { createSocket, type Socket as UdpSocket } from 'node:dgram';
import { readFileSync } from 'node:fs';
import { createServer as createTcpServer, isIPv6, type Server, type Socket } from 'node:net';
import { createServer as createTlsServer, type TLSSocket } from 'node:tls';
import type { CollectorConfig, ListenerConfig, SenderConfig } from './config.js';
import { SyslogFramer } from './framing.js';
import type { Logger } from './log.js';
import { readMessage } from './message.js';
import { allowed, normalizePeer } from './networks.js';
import type { RateLimiter } from './rate.js';

export type Transport = 'udp' | 'tcp' | 'tls' | 'mtls';

export interface Arrival {
  sender: SenderConfig;
  text: string;
  transport: Transport;
  peer: string;
  received: Date;
}

/** What the collector counts; logged every minute and on shutdown. */
export interface Counters {
  /** Frames and datagrams read from senders. */
  received: number;
  spooled: number;
  sent: number;
  /** Messages the server answered as rejected (it could not parse them). */
  rejectedByServer: number;
  /** Not syslog: no priority, binary noise. */
  invalid: number;
  /** Cut to `max_message_bytes`; still forwarded. */
  truncated: number;
  rateLimited: number;
  /** Dropped to keep the spool under its bound. */
  spoolDropped: number;
  /** Connections and datagrams from addresses outside `allow`. */
  refusedAddress: number;
  /** Allowed addresses that match no sender. */
  unknownSender: number;
  /** Connections refused for the connection limits. */
  refusedConnections: number;
  framingErrors: number;
  frameTimeouts: number;
  idleClosed: number;
  tlsErrors: number;
  postFailures: number;
}

export function newCounters(): Counters {
  return {
    received: 0,
    spooled: 0,
    sent: 0,
    rejectedByServer: 0,
    invalid: 0,
    truncated: 0,
    rateLimited: 0,
    spoolDropped: 0,
    refusedAddress: 0,
    unknownSender: 0,
    refusedConnections: 0,
    framingErrors: 0,
    frameTimeouts: 0,
    idleClosed: 0,
    tlsErrors: 0,
    postFailures: 0,
  };
}

/** The sender whose `match` is the most specific network containing the address. */
export class SenderRouter {
  constructor(private readonly senders: readonly SenderConfig[]) {}

  senderFor(peer: string): SenderConfig | undefined {
    let best: SenderConfig | undefined;
    for (const sender of this.senders) {
      if (!allowed([sender.match], peer)) continue;
      if (best === undefined || sender.match.prefix > best.match.prefix) best = sender;
    }
    return best;
  }
}

export interface ListenerDeps {
  router: SenderRouter;
  limits: CollectorConfig['limits'];
  rate: RateLimiter;
  counters: Counters;
  onMessage: (arrival: Arrival) => void;
  log: Logger;
  now?: () => Date;
}

export interface RunningListener {
  protocol: ListenerConfig['protocol'];
  host: string;
  port: number;
  close(): Promise<void>;
}

/** Check a message and hand it on: shared by the three transports. */
function deliver(
  deps: ListenerDeps,
  bytes: Buffer,
  truncated: boolean,
  peer: string,
  sender: SenderConfig,
  transport: Transport,
): void {
  const { counters, limits } = deps;
  counters.received += 1;
  if (truncated) counters.truncated += 1;
  const text = readMessage(bytes);
  if (text === undefined) {
    counters.invalid += 1;
    return;
  }
  if (!deps.rate.take(peer, sender.messages_per_second ?? limits.messages_per_second)) {
    counters.rateLimited += 1;
    return;
  }
  deps.onMessage({ sender, text, transport, peer, received: (deps.now ?? (() => new Date()))() });
}

/** The sender of an address the listener allows, or undefined (counted). */
function admit(listener: ListenerConfig, deps: ListenerDeps, address: string | undefined) {
  const peer = normalizePeer(address);
  if (peer === undefined || !allowed(listener.allow, peer)) {
    deps.counters.refusedAddress += 1;
    return undefined;
  }
  const sender = deps.router.senderFor(peer);
  if (sender === undefined) {
    deps.counters.unknownSender += 1;
    return undefined;
  }
  return { peer, sender };
}

function readStream(
  socket: Socket | TLSSocket,
  deps: ListenerDeps,
  peer: string,
  sender: SenderConfig,
  transport: Transport,
): void {
  const { limits, counters } = deps;
  const framer = new SyslogFramer(limits.max_message_bytes);
  let frameTimer: NodeJS.Timeout | undefined;
  const clearFrameTimer = () => {
    if (frameTimer !== undefined) clearTimeout(frameTimer);
    frameTimer = undefined;
  };
  socket.setTimeout(limits.idle_timeout_seconds * 1000, () => {
    counters.idleClosed += 1;
    socket.destroy();
  });
  socket.on('data', (data: Buffer) => {
    const results = framer.push(data);
    for (const result of results) {
      if (result.kind === 'error') {
        counters.framingErrors += 1;
        clearFrameTimer();
        socket.destroy();
        return;
      }
      deliver(deps, result.bytes, result.truncated, peer, sender, transport);
    }
    // A frame that started must end in time, however slowly its bytes trickle in. A frame
    // that ended in this chunk takes its deadline with it: the one still open started in
    // this chunk, so its deadline starts now. Reads of a busy stream rarely end where a
    // frame does, and the deadline of the first open frame must not outlive it (S16-R02).
    if (results.length > 0 || !framer.pending) clearFrameTimer();
    if (framer.pending && frameTimer === undefined) {
      frameTimer = setTimeout(() => {
        counters.frameTimeouts += 1;
        socket.destroy();
      }, limits.frame_timeout_seconds * 1000);
    }
  });
  socket.on('end', () => {
    for (const result of framer.end()) {
      if (result.kind === 'error') counters.framingErrors += 1;
      else deliver(deps, result.bytes, result.truncated, peer, sender, transport);
    }
    socket.end();
  });
  socket.on('close', clearFrameTimer);
  socket.on('error', () => socket.destroy());
}

function listen(server: Server, listener: ListenerConfig): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen({ port: listener.port, host: listener.host }, () => {
      server.off('error', reject);
      const address = server.address();
      resolve(typeof address === 'object' && address !== null ? address.port : listener.port);
    });
  });
}

async function startStream(listener: ListenerConfig, deps: ListenerDeps): Promise<RunningListener> {
  const { limits, counters } = deps;
  const tls = listener.protocol === 'tls';
  const clientCa = listener.client_ca_file;
  const server: Server = tls
    ? createTlsServer({
        cert: readFileSync(listener.cert_file ?? ''),
        key: readFileSync(listener.key_file ?? ''),
        minVersion: 'TLSv1.2',
        handshakeTimeout: limits.frame_timeout_seconds * 1000,
        ...(clientCa === undefined
          ? {}
          : { ca: readFileSync(clientCa), requestCert: true, rejectUnauthorized: true }),
      })
    : createTcpServer();
  server.maxConnections = limits.max_connections;
  server.on('drop', () => {
    counters.refusedConnections += 1;
  });
  const perAddress = new Map<string, number>();
  const sockets = new Set<Socket>();
  /** TLS connections whose handshake succeeded, by address and port. */
  const secured = new Set<string>();
  const keyOf = (socket: Socket) => `${socket.remoteAddress ?? ''}|${socket.remotePort ?? ''}`;

  // On TLS listeners this is the TCP connection, before the handshake starts.
  server.on('connection', (socket: Socket) => {
    const who = admit(listener, deps, socket.remoteAddress);
    if (who === undefined) {
      socket.destroy();
      return;
    }
    const open = perAddress.get(who.peer) ?? 0;
    if (open >= limits.max_connections_per_address) {
      counters.refusedConnections += 1;
      socket.destroy();
      return;
    }
    perAddress.set(who.peer, open + 1);
    sockets.add(socket);
    const key = keyOf(socket);
    socket.once('close', () => {
      sockets.delete(socket);
      const left = (perAddress.get(who.peer) ?? 1) - 1;
      if (left <= 0) perAddress.delete(who.peer);
      else perAddress.set(who.peer, left);
      // A plain-text client, a handshake that timed out, a certificate refused.
      if (tls && !secured.delete(key)) counters.tlsErrors += 1;
    });
    if (!tls) readStream(socket, deps, who.peer, who.sender, 'tcp');
  });
  if (tls) {
    server.on('secureConnection', (socket: TLSSocket) => {
      const who = admit(listener, deps, socket.remoteAddress);
      if (who === undefined) {
        socket.destroy();
        return;
      }
      secured.add(keyOf(socket));
      const transport: Transport = clientCa !== undefined && socket.authorized ? 'mtls' : 'tls';
      readStream(socket, deps, who.peer, who.sender, transport);
    });
    // Counted when the connection closes, with the other failed handshakes.
    server.on('tlsClientError', (_err: Error, socket: TLSSocket) => socket.destroy());
  }
  const port = await listen(server, listener);
  return {
    protocol: listener.protocol,
    host: listener.host,
    port,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        for (const socket of sockets) socket.destroy();
      }),
  };
}

async function startUdp(listener: ListenerConfig, deps: ListenerDeps): Promise<RunningListener> {
  const max = deps.limits.max_message_bytes;
  const socket: UdpSocket = createSocket({ type: isIPv6(listener.host) ? 'udp6' : 'udp4' });
  socket.on('message', (msg: Buffer, rinfo) => {
    const who = admit(listener, deps, rinfo.address);
    if (who === undefined) return;
    const truncated = msg.length > max;
    deliver(deps, truncated ? msg.subarray(0, max) : msg, truncated, who.peer, who.sender, 'udp');
  });
  socket.on('error', (err) => deps.log.error('udp listener error', { error: err.message }));
  const port = await new Promise<number>((resolve, reject) => {
    socket.once('error', reject);
    socket.bind({ port: listener.port, address: listener.host }, () => {
      socket.off('error', reject);
      resolve(socket.address().port);
    });
  });
  return {
    protocol: 'udp',
    host: listener.host,
    port,
    close: () => new Promise<void>((resolve) => socket.close(() => resolve())),
  };
}

export function startListener(
  listener: ListenerConfig,
  deps: ListenerDeps,
): Promise<RunningListener> {
  return listener.protocol === 'udp' ? startUdp(listener, deps) : startStream(listener, deps);
}
