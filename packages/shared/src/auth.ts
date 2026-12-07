/**
 * Authentication, ingest tokens and the audit log (session S6): request and response
 * schemas for `/api/auth/*`, `/api/tokens` and `/api/audit` (ARCHITECTURE §9).
 */
import { z } from 'zod';
import { cursorSchema, csvEnumSchema, limitSchema, pageSchema } from './api.js';
import { sourceTypeSchema, SOURCE_TYPES, utcTimestampSchema } from './events.js';

// ---------------------------------------------------------------------------
// Cookies and headers shared by the server and the dashboard
// ---------------------------------------------------------------------------

/** httpOnly session cookie; the `__Host-` prefix forces `Secure`, `Path=/` and no `Domain`. */
export const SESSION_COOKIE = '__Host-centinela';
/** CSRF double-submit cookie, readable by the dashboard's JavaScript. */
export const CSRF_COOKIE = '__Host-centinela-csrf';
/**
 * The same two cookies without the prefix and without `Secure`, used only in development
 * over plain HTTP on `localhost`: WebKit (Safari) does not store `Secure` cookies from
 * `http://localhost`, and a `__Host-` cookie must be `Secure`. HTTPS and production always
 * use the `__Host-` names.
 */
export const LOCAL_SESSION_COOKIE = 'centinela-local';
export const LOCAL_CSRF_COOKIE = 'centinela-local-csrf';
/** Header that must repeat the CSRF cookie on every state-changing request. */
export const CSRF_HEADER = 'X-CSRF-Token';

// ---------------------------------------------------------------------------
// POST /api/auth/login, GET /api/auth/me, POST /api/auth/logout
// ---------------------------------------------------------------------------

export const MAX_USERNAME_LENGTH = 128;
export const MAX_PASSWORD_LENGTH = 1024;

export const loginBodySchema = z.strictObject({
  username: z.string().min(1).max(MAX_USERNAME_LENGTH),
  password: z.string().min(1).max(MAX_PASSWORD_LENGTH),
});
export type LoginBody = z.infer<typeof loginBodySchema>;

/** The signed-in analyst; answer of `POST /api/auth/login` and `GET /api/auth/me`. */
export const sessionInfoSchema = z.object({
  username: z.string().min(1),
  /** Absolute end of the session; idle sessions end earlier. */
  expiresAt: utcTimestampSchema,
});
export type SessionInfo = z.infer<typeof sessionInfoSchema>;

// ---------------------------------------------------------------------------
// Ingest tokens: GET/POST /api/tokens, POST /api/tokens/:id/revoke
// ---------------------------------------------------------------------------

export const MAX_TOKEN_LABEL_LENGTH = 100;
/** Most host names or prefixes one token may name. */
export const MAX_TOKEN_HOSTS = 100;

/**
 * A host a scoped token may send for (ARCHITECTURE §9): a host name as a request or one of
 * its lines may carry it, or the start of one followed by `*`. A name holds letters,
 * digits, `.`, `_` and `-`, and `:` for a device that names itself by an IPv6 address, as
 * a collector sender's `hosts` do (S16-R16). Hosts compare without regard to case, so
 * patterns are stored lower-cased. Nothing here is ever compiled as a regex.
 */
export const tokenHostPatternSchema = z
  .string()
  .trim()
  .min(1)
  .max(256)
  .regex(/^[A-Za-z0-9._:-]*\*?$/, 'a host name, or the start of one followed by "*"')
  .toLowerCase();

const unique = <T>(values: T[]): T[] => [...new Set(values)];

/** A stored ingest token. The secret itself is shown once, when the token is created. */
export const ingestTokenSchema = z.object({
  id: z.uuid(),
  label: z.string().min(1).max(MAX_TOKEN_LABEL_LENGTH),
  /** First characters of the secret, so an operator can tell tokens apart. */
  prefix: z.string().min(1),
  /** Source types the token may send; empty: every source. */
  sources: z.array(sourceTypeSchema),
  /** Host names, or prefixes ending in `*`, the token may send for; empty: every host. */
  hosts: z.array(z.string().min(1)),
  createdAt: utcTimestampSchema,
  lastUsedAt: utcTimestampSchema.nullable(),
  revokedAt: utcTimestampSchema.nullable(),
});
export type IngestToken = z.infer<typeof ingestTokenSchema>;

export const ingestTokenListSchema = z.object({ items: z.array(ingestTokenSchema) });
export type IngestTokenList = z.infer<typeof ingestTokenListSchema>;

export const ingestTokenCreateBodySchema = z.strictObject({
  label: z
    .string()
    .trim()
    .min(1)
    .max(MAX_TOKEN_LABEL_LENGTH)
    // Printable text only: the label is shown in the dashboard and written to the audit log.
    .regex(/^[^\p{Cc}\p{Cf}]+$/u, 'label must not contain control characters'),
  /** Leave empty to allow every source. */
  sources: z.array(sourceTypeSchema).max(SOURCE_TYPES.length).default([]).transform(unique),
  /** Leave empty to allow every host. */
  hosts: z.array(tokenHostPatternSchema).max(MAX_TOKEN_HOSTS).default([]).transform(unique),
});
/** What the dashboard sends; `sources` and `hosts` may be left out. */
export type IngestTokenCreateBody = z.input<typeof ingestTokenCreateBodySchema>;

export const ingestTokenCreatedSchema = z.object({
  token: ingestTokenSchema,
  /** The bearer token for `POST /api/ingest`; it cannot be shown again. */
  secret: z.string().min(32),
});
export type IngestTokenCreated = z.infer<typeof ingestTokenCreatedSchema>;

// ---------------------------------------------------------------------------
// Audit log: GET /api/audit
// ---------------------------------------------------------------------------

export const AUDIT_ACTIONS = [
  'auth.login',
  'auth.login_failed',
  'auth.lockout',
  'auth.logout',
  'alert.triage',
  'alert.bulk_triage',
  'rule.update',
  'token.create',
  'token.revoke',
  'ingest.upload',
  'host.create',
  'host.update',
  'connector.create',
  'connector.update',
  'connector.delete',
] as const;
export const auditActionSchema = z.enum(AUDIT_ACTIONS);
export type AuditAction = z.infer<typeof auditActionSchema>;

/** The longest action name an entry may carry. */
export const MAX_AUDIT_ACTION_LENGTH = 100;

/**
 * The action of a stored entry: one of `AUDIT_ACTIONS`, or a name this version does not
 * know. Entries are never rewritten, so after a rollback the log holds actions a newer
 * version wrote; they must not stop the log from being read (S14-R10). Writing an entry
 * and filtering the log still take only known actions (`auditActionSchema`).
 */
export const storedAuditActionSchema = z.string().min(1).max(MAX_AUDIT_ACTION_LENGTH);

export function isAuditAction(action: string): action is AuditAction {
  return auditActionSchema.safeParse(action).success;
}

export const auditEntrySchema = z.object({
  id: z.uuid(),
  at: utcTimestampSchema,
  /** Signed-in analyst, or the attempted user name for a failed login (attacker-chosen). */
  actor: z.string().nullable(),
  action: storedAuditActionSchema,
  /** Alert, rule or token id the action applies to. */
  target: z.string().nullable(),
  ip: z.string().nullable(),
  details: z.record(z.string(), z.json()),
});
export type AuditEntry = z.infer<typeof auditEntrySchema>;

export const auditQuerySchema = z.object({
  action: csvEnumSchema(AUDIT_ACTIONS).optional(),
  cursor: cursorSchema.optional(),
  limit: limitSchema,
});
export type AuditQuery = z.infer<typeof auditQuerySchema>;

export const auditPageSchema = pageSchema(auditEntrySchema);
export type AuditPage = z.infer<typeof auditPageSchema>;
