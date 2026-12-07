/**
 * Server configuration from environment variables (ARCHITECTURE §15), validated with zod.
 * Development defaults let `npm run dev` work out of the box; production refuses to start
 * with the development secrets or without the admin credentials.
 */
import { isAbsolute, resolve } from 'node:path';
import ipaddr from 'ipaddr.js';
import { z } from 'zod';
import { MIN_PRODUCTION_ARGON2, parseArgon2idHash } from './auth/phc.js';
import { repoRoot } from './paths.js';

export const DEV_DATABASE_URL = 'postgres://centinela:centinela@localhost:5432/centinela';
export const DEV_INGEST_TOKEN = 'dev-ingest-token-change-me';
export const DEV_DATABASE_PASSWORD = 'centinela';
export const MIN_PRODUCTION_TOKEN_LENGTH = 32;

/** Development sign-in (`admin` / `centinela-dev`); production refuses both the hash and the password. */
export const DEV_ADMIN_USERNAME = 'admin';
export const DEV_ADMIN_PASSWORD = 'centinela-dev';
export const DEV_ADMIN_PASSWORD_HASH =
  '$argon2id$v=19$m=65536,p=4,t=3$YhaR1/jbzCvM/0fnfvl7XQ$UCStiHN2Xq4nZZzKQc5nvLrr9HxSkIehlpNuQDkifzk';
export const DEV_SESSION_SECRET = 'dev-session-secret-change-me';
export const MIN_PRODUCTION_SECRET_LENGTH = 32;

const LOG_LEVELS = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'] as const;

/**
 * Express `trust proxy`: `false` (default: the socket address is the client), the number of
 * proxy hops in front of the server, or the proxies' addresses and subnets. `true` is
 * refused: it trusts every hop, so any client could choose its own IP with
 * `X-Forwarded-For` and walk around the rate limits, the sign-in lockout and the audit log
 * (express-rate-limit reports it as ERR_ERL_PERMISSIVE_TRUST_PROXY).
 */
export type TrustProxy = false | number | string[];

/** proxy-addr's names for the special ranges. */
const TRUST_PROXY_KEYWORDS = new Set(['loopback', 'linklocal', 'uniquelocal']);
export const MAX_TRUST_PROXY_HOPS = 32;

function isStrictIp(text: string): boolean {
  return ipaddr.IPv4.isValidFourPartDecimal(text) || ipaddr.IPv6.isValid(text);
}

/** An address, a subnet in CIDR notation or a keyword (`loopback`, ...). */
function isTrustedProxyEntry(entry: string): boolean {
  if (TRUST_PROXY_KEYWORDS.has(entry)) return true;
  const slash = entry.indexOf('/');
  if (slash === -1) return isStrictIp(entry);
  const address = entry.slice(0, slash);
  const prefix = entry.slice(slash + 1);
  if (!isStrictIp(address) || !/^\d{1,3}$/.test(prefix)) return false;
  return Number(prefix) <= (ipaddr.IPv4.isValidFourPartDecimal(address) ? 32 : 128);
}

/** `TRUST_PROXY` → Express setting, or undefined when the value is not allowed. */
export function parseTrustProxy(raw: string): TrustProxy | undefined {
  const value = raw.trim();
  if (value === '' || value === 'false' || value === '0') return false;
  if (/^\d+$/.test(value)) {
    const hops = Number(value);
    return hops <= MAX_TRUST_PROXY_HOPS ? hops : undefined;
  }
  const entries = value.split(',').map((entry) => entry.trim());
  return entries.every(isTrustedProxyEntry) ? entries : undefined;
}

/** Empty strings count as unset, so `FOO=` in a .env file falls back to the default. */
const optionalString = z
  .string()
  .optional()
  .transform((v) => (v === undefined || v.trim() === '' ? undefined : v));

/** A whole number in `[min, max]` with a default. */
const intVar = (min: number, max: number, fallback: number) =>
  optionalString.pipe(
    z.coerce.number<string | undefined>().int().min(min).max(max).default(fallback),
  );

const ADMIN_USERNAME_PATTERN = /^[\x21-\x7e]{1,128}$/;

/** Bytes of `CONNECTOR_SECRET_KEY` (S17): an AES-256 key. */
export const CONNECTOR_KEY_BYTES = 32;

/**
 * `CONNECTOR_SECRET_KEY` (S17, ARCHITECTURE §15): 32 random bytes in standard base64, as
 * `openssl rand -base64 32` prints them, which encrypt connector credentials. Undefined for
 * anything else: other alphabets, missing padding, another length, or the same byte 32
 * times (a placeholder such as `AAAA…`), which no random key is.
 */
export function parseConnectorKey(text: string): Buffer | undefined {
  const value = text.trim();
  // Buffer.from skips characters outside the alphabet without a word; check them first.
  if (!/^[A-Za-z0-9+/]{43}=$/.test(value)) return undefined;
  const key = Buffer.from(value, 'base64');
  if (key.length !== CONNECTOR_KEY_BYTES) return undefined;
  return key.every((byte) => byte === key[0]) ? undefined : key;
}

const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: optionalString.pipe(
      z.coerce.number<string | undefined>().int().min(1).max(65535).default(3000),
    ),
    DATABASE_URL: optionalString.pipe(
      z.url({ protocol: /^postgres(?:ql)?$/ }).default(DEV_DATABASE_URL),
    ),
    LOG_LEVEL: optionalString.pipe(z.enum(LOG_LEVELS).default('info')),
    INGEST_TOKEN: optionalString.pipe(z.string().default(DEV_INGEST_TOKEN)),
    RULES_DIR: optionalString.pipe(z.string().default('./rules')),
    CONTENT_DIR: optionalString.pipe(z.string().default('./content')),
    TRUST_PROXY: optionalString.pipe(
      z
        .string()
        .default('false')
        .refine((value) => parseTrustProxy(value) !== undefined, {
          message:
            'must be false, a hop count (1-32) or a comma-separated list of proxy addresses, subnets or loopback/linklocal/uniquelocal; true is refused because it lets any client choose its IP',
        }),
    ),
    ADMIN_USERNAME: optionalString.pipe(
      z
        .string()
        .regex(ADMIN_USERNAME_PATTERN, 'must be 1-128 printable characters without spaces')
        .optional(),
    ),
    ADMIN_PASSWORD_HASH: optionalString.pipe(
      z
        .string()
        .refine((hash) => parseArgon2idHash(hash) !== undefined, {
          message: 'must be an argon2id hash (run `npm run hash-password`)',
        })
        .optional(),
    ),
    SESSION_SECRET: optionalString,
    RATE_LIMIT_INGEST_PER_MINUTE: intVar(1, 100_000, 120),
    RATE_LIMIT_UPLOAD_PER_MINUTE: intVar(1, 10_000, 30),
    RATE_LIMIT_AUTH_PER_MINUTE: intVar(1, 10_000, 30),
    INGEST_MAX_PENDING: intVar(1, 1_000, 16),
    INGEST_MAX_PENDING_PER_TOKEN: intVar(1, 1_000, 4),
    LOGIN_MAX_FAILURES: intVar(1, 100, 5),
    LOGIN_LOCKOUT_MINUTES: intVar(1, 1_440, 15),
    SESSION_IDLE_MINUTES: intVar(1, 10_080, 120),
    SESSION_MAX_HOURS: intVar(1, 168, 12),
    REORDER_WINDOW_SECONDS: intVar(0, 3_600, 10),
    REORDER_IDLE_MS: intVar(100, 600_000, 5_000),
    REORDER_MAX_EVENTS: intVar(1_000, 5_000_000, 100_000),
    MAX_FUTURE_SKEW_SECONDS: intVar(0, 604_800, 86_400),
    DETECTOR_CHECKPOINT_SECONDS: intVar(1, 3_600, 15),
    CONNECTOR_SECRET_KEY: optionalString.pipe(
      z
        .string()
        .refine((value) => parseConnectorKey(value) !== undefined, {
          message: 'must be 32 random bytes in base64 (openssl rand -base64 32)',
        })
        .optional(),
    ),
  })
  .superRefine((env, ctx) => {
    if (env.SESSION_IDLE_MINUTES > env.SESSION_MAX_HOURS * 60) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_IDLE_MINUTES'],
        message: 'must not be longer than SESSION_MAX_HOURS',
      });
    }
    if (env.NODE_ENV !== 'production') return;
    if (env.ADMIN_USERNAME === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['ADMIN_USERNAME'],
        message: 'is required in production',
      });
    }
    if (env.ADMIN_PASSWORD_HASH === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['ADMIN_PASSWORD_HASH'],
        message: 'is required in production (run `npm run hash-password`)',
      });
    } else if (env.ADMIN_PASSWORD_HASH === DEV_ADMIN_PASSWORD_HASH) {
      ctx.addIssue({
        code: 'custom',
        path: ['ADMIN_PASSWORD_HASH'],
        message: 'must not be the development password hash in production',
      });
    } else {
      const params = parseArgon2idHash(env.ADMIN_PASSWORD_HASH);
      if (params && (params.m < MIN_PRODUCTION_ARGON2.m || params.t < MIN_PRODUCTION_ARGON2.t)) {
        ctx.addIssue({
          code: 'custom',
          path: ['ADMIN_PASSWORD_HASH'],
          message: `must use at least m=${MIN_PRODUCTION_ARGON2.m} and t=${MIN_PRODUCTION_ARGON2.t} in production`,
        });
      }
    }
    if (env.SESSION_SECRET === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_SECRET'],
        message: 'is required in production',
      });
    } else if (env.SESSION_SECRET === DEV_SESSION_SECRET) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_SECRET'],
        message: 'must be changed from the development default in production',
      });
    } else if (env.SESSION_SECRET.length < MIN_PRODUCTION_SECRET_LENGTH) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_SECRET'],
        message: `must be at least ${MIN_PRODUCTION_SECRET_LENGTH} characters in production`,
      });
    }
    if (env.INGEST_TOKEN === DEV_INGEST_TOKEN) {
      ctx.addIssue({
        code: 'custom',
        path: ['INGEST_TOKEN'],
        message: 'must be changed from the development default in production',
      });
    } else if (env.INGEST_TOKEN.length < MIN_PRODUCTION_TOKEN_LENGTH) {
      ctx.addIssue({
        code: 'custom',
        path: ['INGEST_TOKEN'],
        message: `must be at least ${MIN_PRODUCTION_TOKEN_LENGTH} characters in production`,
      });
    }
    if (decodeURIComponent(new URL(env.DATABASE_URL).password) === DEV_DATABASE_PASSWORD) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_URL'],
        message: 'must not use the development database password in production',
      });
    }
  });

export interface RateLimitOptions {
  windowMs: number;
  /** Requests per client IP per window. */
  limit: number;
}

export interface Config {
  nodeEnv: 'development' | 'test' | 'production';
  isProduction: boolean;
  port: number;
  databaseUrl: string;
  logLevel: (typeof LOG_LEVELS)[number];
  ingestToken: string;
  /** Absolute path; relative values are resolved against the repository root. */
  rulesDir: string;
  /** Absolute path; relative values are resolved against the repository root. */
  contentDir: string;
  trustProxy: TrustProxy;
  admin: {
    username: string;
    /** argon2id PHC string. */
    passwordHash: string;
    /** True when the development password hash is in use (never in production). */
    usingDevPassword: boolean;
  };
  /** Keys the session id hashes and CSRF tokens; changing it signs everyone out. */
  sessionSecret: string;
  /**
   * One-minute windows. `ingest` is per token (S11); `upload` and `auth` are per client IP,
   * and `auth` also limits requests to `/api/ingest` without a valid token, per client IP.
   */
  rateLimits: { ingest: RateLimitOptions; upload: RateLimitOptions; auth: RateLimitOptions };
  /**
   * `/api/ingest` requests in progress at once before the next is answered `503`, and
   * how many of them one token may hold before its next is answered `429` (S11, S11-09).
   */
  ingest: { maxPending: number; maxPendingPerToken: number };
  /** Temporary lockout: `maxFailures` failed sign-ins from one client lock it for `lockoutMs`. */
  login: { maxFailures: number; lockoutMs: number };
  /** Sessions end after `idleMs` without requests, and at the latest after `maxAgeMs`. */
  session: { idleMs: number; maxAgeMs: number };
  /** Ordering of live events and the detector checkpoint (ARCHITECTURE §6.2, §6.3). */
  detection: {
    /** How far behind the newest event the reorder buffer waits before evaluating. */
    reorderWindowMs: number;
    /** With no new batch for this long, everything buffered is evaluated. */
    reorderIdleMs: number;
    reorderMaxEvents: number;
    /** Events dated further ahead of the receive time than this are rejected. */
    maxFutureSkewMs: number;
    /** How often the detector's state is saved while it changes. */
    checkpointMs: number;
  };
  /**
   * Connectors (S17): the key that encrypts their credentials, or null when
   * `CONNECTOR_SECRET_KEY` is unset. Without it no connector runs and none can be added;
   * the server says so when it starts.
   */
  connectors: { secretKey: Buffer | null };
}

const MINUTE_MS = 60_000;
const perMinute = (limit: number): RateLimitOptions => ({ windowMs: MINUTE_MS, limit });

export class ConfigError extends Error {
  constructor(readonly issues: string[]) {
    super(`Invalid configuration:\n${issues.map((issue) => `  - ${issue}`).join('\n')}`);
    this.name = 'ConfigError';
  }
}

function resolveDir(dir: string): string {
  return isAbsolute(dir) ? dir : resolve(repoRoot, dir);
}

/** Parse configuration from an environment object (defaults to `process.env`). */
export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const result = envSchema.safeParse(env);
  if (!result.success) {
    // Messages name the variable and the rule, never the value (it may be a secret).
    throw new ConfigError(
      result.error.issues.map((issue) => `${issue.path.join('.') || '(env)'}: ${issue.message}`),
    );
  }
  const parsed = result.data;
  return {
    nodeEnv: parsed.NODE_ENV,
    isProduction: parsed.NODE_ENV === 'production',
    port: parsed.PORT,
    databaseUrl: parsed.DATABASE_URL,
    logLevel: parsed.LOG_LEVEL,
    ingestToken: parsed.INGEST_TOKEN,
    rulesDir: resolveDir(parsed.RULES_DIR),
    contentDir: resolveDir(parsed.CONTENT_DIR),
    trustProxy: parseTrustProxy(parsed.TRUST_PROXY) ?? false,
    admin: {
      username: parsed.ADMIN_USERNAME ?? DEV_ADMIN_USERNAME,
      passwordHash: parsed.ADMIN_PASSWORD_HASH ?? DEV_ADMIN_PASSWORD_HASH,
      usingDevPassword:
        (parsed.ADMIN_PASSWORD_HASH ?? DEV_ADMIN_PASSWORD_HASH) === DEV_ADMIN_PASSWORD_HASH,
    },
    sessionSecret: parsed.SESSION_SECRET ?? DEV_SESSION_SECRET,
    rateLimits: {
      ingest: perMinute(parsed.RATE_LIMIT_INGEST_PER_MINUTE),
      upload: perMinute(parsed.RATE_LIMIT_UPLOAD_PER_MINUTE),
      auth: perMinute(parsed.RATE_LIMIT_AUTH_PER_MINUTE),
    },
    ingest: {
      maxPending: parsed.INGEST_MAX_PENDING,
      maxPendingPerToken: parsed.INGEST_MAX_PENDING_PER_TOKEN,
    },
    login: {
      maxFailures: parsed.LOGIN_MAX_FAILURES,
      lockoutMs: parsed.LOGIN_LOCKOUT_MINUTES * MINUTE_MS,
    },
    session: {
      idleMs: parsed.SESSION_IDLE_MINUTES * MINUTE_MS,
      maxAgeMs: parsed.SESSION_MAX_HOURS * 60 * MINUTE_MS,
    },
    detection: {
      reorderWindowMs: parsed.REORDER_WINDOW_SECONDS * 1000,
      reorderIdleMs: parsed.REORDER_IDLE_MS,
      reorderMaxEvents: parsed.REORDER_MAX_EVENTS,
      maxFutureSkewMs: parsed.MAX_FUTURE_SKEW_SECONDS * 1000,
      checkpointMs: parsed.DETECTOR_CHECKPOINT_SECONDS * 1000,
    },
    connectors: {
      secretKey:
        parsed.CONNECTOR_SECRET_KEY === undefined
          ? null
          : (parseConnectorKey(parsed.CONNECTOR_SECRET_KEY) ?? null),
    },
  };
}
