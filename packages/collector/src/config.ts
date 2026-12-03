/**
 * The collector's configuration: one YAML file, validated with zod before anything listens
 * (ARCHITECTURE §2.4). `collector.example.yml` explains every key. The ingest token comes
 * from `COLLECTOR_TOKEN` or from the file `server.token_file` names, never from the YAML
 * itself, so the configuration can be shared without the secret.
 */
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { isAbsolute, resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { parseNetwork, type Network } from './networks.js';

/** Sources the collector forwards to: the generic parser and the device parser (S16). */
export const COLLECTOR_SOURCES = ['syslog', 'fortigate'] as const;
export type CollectorSource = (typeof COLLECTOR_SOURCES)[number];

export const PROTOCOLS = ['tls', 'tcp', 'udp'] as const;
export type Protocol = (typeof PROTOCOLS)[number];

/** The server's rule for `host` (`ingestQuerySchema` in `packages/shared`). */
const HOST_NAME = /^[A-Za-z0-9._-]{1,255}$/;
/** A Sigma product, as the server's envelope reader checks it. */
const PRODUCT = /^[a-z][a-z0-9_-]{0,31}$/;
/** Names sender folders in the spool, so nothing a user types becomes a path. */
const SENDER_NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;
/** What an `Authorization: Bearer` value may hold. */
const TOKEN = /^[\x21-\x7e]{8,512}$/;
/**
 * A host a sender's messages may name: a host name as a syslog header writes it, or the
 * start of one followed by `*`. The same patterns as an ingest token's hosts (ARCHITECTURE
 * §9), plus `:` for a device that names itself by its IPv6 address.
 */
const HOST_PATTERN = /^[A-Za-z0-9._:-]*\*?$/;
/** Most host patterns one sender may list: every envelope carries them. */
export const MAX_SENDER_HOSTS = 32;
/** `*` alone: any host name, or any certificate the client CA signed. */
export const ANY = '*';
/**
 * A name a client certificate carries: a DNS name or a device's own name, such as a serial
 * number. It starts with a letter or a digit: OpenSSL takes a name that starts with a dot
 * for every name below that domain.
 */
const CERTIFICATE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;
/** Most certificate names one sender may list. */
export const MAX_CERTIFICATE_NAMES = 16;
/**
 * An address a certificate can carry. Node takes a zone for part of an address
 * (`fe80::1%eth0`); a certificate holds none, and OpenSSL, which compares the names, throws
 * on one (S16-R13).
 */
const isCertificateAddress = (name: string): boolean => isIP(name) !== 0 && !name.includes('%');

/** A to Z lower-cased and nothing else, as the server compares host names. */
function asciiLower(text: string): string {
  return text.replace(/[A-Z]+/g, (run) => run.toLowerCase());
}

function isIanaTimeZone(zone: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

const networkSchema = z.string().transform((text, ctx): Network => {
  const network = parseNetwork(text);
  if (network === undefined) {
    ctx.addIssue({ code: 'custom', message: `not an address or a network: ${text}` });
    return z.NEVER;
  }
  return network;
});

const listenerSchema = z
  .object({
    protocol: z.enum(PROTOCOLS),
    host: z.string().min(1).max(255).default('0.0.0.0'),
    /** 0 lets the system pick a free port (tests). */
    port: z.number().int().min(0).max(65535),
    /** Sender networks this listener accepts; every other address is refused and counted. */
    allow: z.array(networkSchema).min(1).max(1000),
    cert_file: z.string().min(1).optional(),
    key_file: z.string().min(1).optional(),
    /** With it, a TLS client must present a certificate signed by this CA (`mtls`). */
    client_ca_file: z.string().min(1).optional(),
  })
  .strict()
  .superRefine((listener, ctx) => {
    const tls = listener.protocol === 'tls';
    if (tls && (listener.cert_file === undefined || listener.key_file === undefined)) {
      ctx.addIssue({ code: 'custom', message: 'a tls listener needs cert_file and key_file' });
    }
    if (!tls && (listener.cert_file ?? listener.key_file ?? listener.client_ca_file)) {
      ctx.addIssue({ code: 'custom', message: 'only a tls listener takes certificates' });
    }
    // Anyone can forge the source address of a UDP datagram: never from everywhere.
    if (listener.protocol === 'udp' && listener.allow.some((network) => network.prefix === 0)) {
      ctx.addIssue({ code: 'custom', message: 'a udp listener may not allow every address' });
    }
  });

const senderSchema = z
  .object({
    name: z.string().regex(SENDER_NAME, 'lower-case letters, digits and "-", at most 32'),
    /** One address or a network; the most specific sender that matches wins. */
    match: networkSchema,
    source: z.enum(COLLECTOR_SOURCES),
    /** The Sigma product of a `syslog` sender (`linux`, `pfsense`, ...). */
    product: z.string().regex(PRODUCT).optional(),
    /** The host the server records for this sender's messages when they name none. */
    host: z.string().regex(HOST_NAME),
    /**
     * The hosts this sender's messages may name, in their header or `devname`: exact names
     * or prefixes ending in `*`, compared without regard to ASCII case and never as a
     * regex. Without it, only `host`. `['*']` allows any name: the sender can then write
     * events for every host the collector's token allows, another sender's included.
     */
    hosts: z
      .array(
        z
          .string()
          .min(1)
          .max(256)
          .regex(HOST_PATTERN, 'a host name, or the start of one followed by "*"')
          .transform(asciiLower),
      )
      .min(1)
      .max(MAX_SENDER_HOSTS)
      .optional(),
    /**
     * The names this sender's client certificate may carry: a DNS name or an address in
     * its subject alternative names, or its common name when it has no DNS name there.
     * With it, the sender is accepted only on a listener with `client_ca_file`, with a
     * certificate that carries one of them. `['*']` takes any certificate that CA signed.
     */
    certificate_names: z
      .array(
        z
          .string()
          .min(1)
          .max(253)
          .refine(
            (name) => name === ANY || isCertificateAddress(name) || CERTIFICATE_NAME.test(name),
            'a DNS name, a common name of letters, digits, ".", "_" and "-", an address without a zone, or "*"',
          )
          .transform(asciiLower),
      )
      .min(1)
      .max(MAX_CERTIFICATE_NAMES)
      .optional(),
    timezone: z.string().max(64).refine(isIanaTimeZone, 'unknown IANA time zone').default('UTC'),
    /** Overrides `limits.messages_per_second` for each address of this sender. */
    messages_per_second: z.number().int().min(1).max(100_000).optional(),
  })
  .strict()
  .superRefine((sender, ctx) => {
    if (sender.source === 'fortigate' && sender.product !== undefined) {
      ctx.addIssue({ code: 'custom', message: 'a fortigate sender takes no product' });
    }
    const names = sender.certificate_names;
    if (names !== undefined && names.length > 1 && names.includes(ANY)) {
      ctx.addIssue({
        code: 'custom',
        path: ['certificate_names'],
        message: '"*" takes any certificate, so it stands alone',
      });
    }
  })
  // Secure by default: a sender that lists no hosts may only name its own.
  .transform((sender) => ({
    ...sender,
    hosts: [...new Set(sender.hosts ?? [asciiLower(sender.host)])],
  }));

const configSchema = z
  .object({
    server: z
      .object({
        url: z.url({ protocol: /^https?$/ }),
        token_file: z.string().min(1).optional(),
        ca_file: z.string().min(1).optional(),
        /** The token travels in clear over http: refused unless this says otherwise. */
        allow_http: z.boolean().default(false),
      })
      .strict(),
    listeners: z.array(listenerSchema).min(1).max(16),
    senders: z.array(senderSchema).min(1).max(1000),
    spool: z
      .object({
        directory: z.string().min(1),
        max_bytes: z
          .number()
          .int()
          .min(1024 * 1024)
          .max(1024 ** 4)
          .default(100 * 1024 * 1024),
      })
      .strict(),
    limits: z
      .object({
        max_message_bytes: z.number().int().min(480).max(65_536).default(16_384),
        messages_per_second: z.number().int().min(1).max(100_000).default(1000),
        max_connections: z.number().int().min(1).max(10_000).default(256),
        max_connections_per_address: z.number().int().min(1).max(1000).default(16),
        idle_timeout_seconds: z.number().int().min(1).max(86_400).default(900),
        frame_timeout_seconds: z.number().int().min(1).max(600).default(30),
      })
      .strict()
      .default({
        max_message_bytes: 16_384,
        messages_per_second: 1000,
        max_connections: 256,
        max_connections_per_address: 16,
        idle_timeout_seconds: 900,
        frame_timeout_seconds: 30,
      }),
    batch: z
      .object({
        max_messages: z.number().int().min(1).max(1000).default(1000),
        max_bytes: z
          .number()
          .int()
          .min(64 * 1024)
          .max(4 * 1024 * 1024)
          .default(1024 * 1024),
        flush_ms: z.number().int().min(10).max(60_000).default(1000),
      })
      .strict()
      .default({ max_messages: 1000, max_bytes: 1024 * 1024, flush_ms: 1000 }),
  })
  .strict()
  .superRefine((config, ctx) => {
    if (new URL(config.server.url).protocol === 'http:' && !config.server.allow_http) {
      ctx.addIssue({
        code: 'custom',
        path: ['server', 'url'],
        message: 'http sends the token in clear; use https or set allow_http: true',
      });
    }
    const names = new Set<string>();
    for (const sender of config.senders) {
      if (names.has(sender.name)) {
        ctx.addIssue({
          code: 'custom',
          path: ['senders'],
          message: `two senders named ${sender.name}`,
        });
      }
      names.add(sender.name);
    }
    const ports = new Set<string>();
    for (const listener of config.listeners) {
      const key = `${listener.protocol === 'udp' ? 'udp' : 'tcp'}/${listener.host}/${listener.port}`;
      if (ports.has(key)) {
        ctx.addIssue({ code: 'custom', path: ['listeners'], message: `two listeners on ${key}` });
      }
      ports.add(key);
    }
  });

export type CollectorConfig = z.infer<typeof configSchema>;
export type ListenerConfig = CollectorConfig['listeners'][number];
export type SenderConfig = CollectorConfig['senders'][number];

export interface LoadedConfig {
  config: CollectorConfig;
  token: string;
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

/** Validate a parsed configuration and find the token. Paths are relative to `baseDir`. */
export function validateConfig(
  value: unknown,
  env: Readonly<Record<string, string | undefined>>,
  baseDir: string,
): LoadedConfig {
  const parsed = configSchema.safeParse(value);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((issue) => `${issue.path.join('.')}: ${issue.message}`);
    throw new ConfigError(`invalid collector configuration:\n  ${issues.join('\n  ')}`);
  }
  const config = parsed.data;
  const absolute = (path: string) => (isAbsolute(path) ? path : resolve(baseDir, path));
  config.spool.directory = absolute(config.spool.directory);
  if (config.server.token_file !== undefined) {
    config.server.token_file = absolute(config.server.token_file);
  }
  if (config.server.ca_file !== undefined) config.server.ca_file = absolute(config.server.ca_file);
  for (const listener of config.listeners) {
    if (listener.cert_file !== undefined) listener.cert_file = absolute(listener.cert_file);
    if (listener.key_file !== undefined) listener.key_file = absolute(listener.key_file);
    if (listener.client_ca_file !== undefined) {
      listener.client_ca_file = absolute(listener.client_ca_file);
    }
  }
  const token =
    env.COLLECTOR_TOKEN ??
    (config.server.token_file === undefined
      ? undefined
      : readFileSync(config.server.token_file, 'utf8').trim());
  if (token === undefined) {
    throw new ConfigError('no ingest token: set COLLECTOR_TOKEN or server.token_file');
  }
  if (!TOKEN.test(token)) {
    throw new ConfigError('the ingest token must be 8 to 512 printable characters, no spaces');
  }
  return { config, token };
}

/** Read and validate the YAML file at `path`. */
export function loadConfig(
  path: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): LoadedConfig {
  const text = readFileSync(path, 'utf8');
  let value: unknown;
  try {
    value = parseYaml(text, { maxAliasCount: 10, uniqueKeys: true });
  } catch (err) {
    throw new ConfigError(`${path} is not valid YAML: ${String(err)}`);
  }
  return validateConfig(value, env, resolve(path, '..'));
}
