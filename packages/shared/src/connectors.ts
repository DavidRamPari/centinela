/**
 * Connectors (S17, ARCHITECTURE §2.6, §8.4 and §9): sources Centinela reads by polling
 * them itself, such as Microsoft 365's unified audit log, instead of waiting for a
 * shipper to send. A connector keeps its settings, its credentials (encrypted, and never
 * read back by the dashboard) and its position in the source.
 */
import { z } from 'zod';
import { utcTimestampSchema } from './events.js';

export const CONNECTOR_KINDS = ['m365'] as const;
export const connectorKindSchema = z.enum(CONNECTOR_KINDS);
export type ConnectorKind = z.infer<typeof connectorKindSchema>;

/** Most connectors one installation keeps; each one polls its source on its own. */
export const MAX_CONNECTORS = 20;

/**
 * A connector's name. It is also the host of its events and of its delivery stream, so it
 * follows the ingest endpoint's rule for host names, in lower case; it cannot be changed
 * once the connector exists (S17-12).
 */
export const connectorNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .regex(
    /^[a-z0-9][a-z0-9._-]*$/,
    'lower-case letters, digits, ".", "_" and "-", starting with a letter or a digit',
  );

const GUID = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;

/** A GUID, as Microsoft Entra writes tenant and application ids; kept lower-cased. */
export const guidSchema = z
  .string()
  .trim()
  .regex(GUID, 'a GUID such as 00000000-0000-0000-0000-000000000000')
  .toLowerCase();

/**
 * Content types of the Office 365 Management Activity API that a connector may read
 * (S17-03). `DLP.All` needs another permission and is left out.
 */
export const M365_CONTENT_TYPES = [
  'Audit.AzureActiveDirectory',
  'Audit.Exchange',
  'Audit.SharePoint',
  'Audit.General',
] as const;
export const m365ContentTypeSchema = z.enum(M365_CONTENT_TYPES);
export type M365ContentType = z.infer<typeof m365ContentTypeSchema>;

/** What a new connector reads unless told otherwise: sign-ins, directory and mailbox changes. */
export const M365_DEFAULT_CONTENT_TYPES: readonly M365ContentType[] = [
  'Audit.AzureActiveDirectory',
  'Audit.Exchange',
];

/** One label of a domain name: letters, digits and inner hyphens. */
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * A mail domain of the organization (`example.org`, `example.onmicrosoft.com`), lower-cased.
 * Checked label by label, so no pattern with nested repetition ever reads it.
 */
export const mailDomainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .refine(
    (domain) => {
      if (domain.length < 3 || domain.length > 253) return false;
      const labels = domain.split('.');
      return labels.length >= 2 && labels.every((label) => DOMAIN_LABEL.test(label));
    },
    { message: 'a domain name such as example.org' },
  );

export const M365_MIN_POLL_SECONDS = 60;
export const M365_MAX_POLL_SECONDS = 3600;
export const M365_DEFAULT_POLL_SECONDS = 300;
/** Most mail domains one connector lists. */
export const MAX_CONNECTOR_DOMAINS = 50;

const unique = <T>(values: readonly T[]): T[] => [...new Set(values)];

/**
 * Settings of a Microsoft 365 connector: the tenant and the application registered in it
 * (S17-02), what to read, the organization's mail domains (a forwarding address outside
 * them is outside the organization, S17-09) and how often to poll.
 */
export const m365SettingsSchema = z.strictObject({
  tenantId: guidSchema,
  clientId: guidSchema,
  contentTypes: z
    .array(m365ContentTypeSchema)
    .min(1)
    .max(M365_CONTENT_TYPES.length)
    .transform(unique),
  domains: z.array(mailDomainSchema).min(1).max(MAX_CONNECTOR_DOMAINS).transform(unique),
  pollSeconds: z
    .number()
    .int()
    .min(M365_MIN_POLL_SECONDS)
    .max(M365_MAX_POLL_SECONDS)
    .default(M365_DEFAULT_POLL_SECONDS),
});
export type M365Settings = z.infer<typeof m365SettingsSchema>;
export type M365SettingsInput = z.input<typeof m365SettingsSchema>;

/**
 * The secret of the registered application. Write-only: the server encrypts it and no
 * answer ever carries it back. Messages never repeat the value.
 */
export const m365CredentialsSchema = z.strictObject({
  clientSecret: z
    .string()
    .min(1, 'the client secret is required')
    .max(1024, 'the client secret is too long')
    .regex(/^[\x21-\x7e]+$/, 'the client secret holds printable characters without spaces'),
});
export type M365Credentials = z.infer<typeof m365CredentialsSchema>;

export const connectorCreateBodySchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('m365'),
    name: connectorNameSchema,
    settings: m365SettingsSchema,
    credentials: m365CredentialsSchema,
  }),
]);
export type ConnectorCreateBody = z.input<typeof connectorCreateBodySchema>;

/** Change what a connector reads, its secret, or whether it runs. Its name stays. */
export const connectorPatchBodySchema = z
  .strictObject({
    enabled: z.boolean().optional(),
    settings: m365SettingsSchema.optional(),
    credentials: m365CredentialsSchema.optional(),
  })
  .refine(
    (body) =>
      body.enabled !== undefined || body.settings !== undefined || body.credentials !== undefined,
    { message: 'send enabled, settings, credentials or several of them' },
  );
export type ConnectorPatchBody = z.input<typeof connectorPatchBodySchema>;

/**
 * - `waiting`: added, not run yet;
 * - `ok`: its last run read everything there was;
 * - `failing`: its last run failed and it tries again later, waiting longer each time;
 * - `throttled`: the source asked it to wait;
 * - `disabled`: an analyst turned it off;
 * - `unavailable`: it cannot run on this server: no `CONNECTOR_SECRET_KEY`, or its
 *   credentials were encrypted with another key and must be entered again.
 */
export const CONNECTOR_STATUSES = [
  'ok',
  'waiting',
  'failing',
  'throttled',
  'disabled',
  'unavailable',
] as const;
export const connectorStatusSchema = z.enum(CONNECTOR_STATUSES);
export type ConnectorStatus = z.infer<typeof connectorStatusSchema>;

/**
 * Why a run or a test failed. The dashboard explains each in the analyst's language; the
 * message adds the source's own codes (`AADSTS7000215`, `AF10001`), never its free text.
 */
export const CONNECTOR_ERROR_CODES = [
  'auth_failed',
  'forbidden',
  'throttled',
  'unavailable',
  'invalid_response',
  'subscription',
  'credentials_unreadable',
  'missing_key',
  'storage',
  'internal',
] as const;
export const connectorErrorCodeSchema = z.enum(CONNECTOR_ERROR_CODES);
export type ConnectorErrorCode = z.infer<typeof connectorErrorCodeSchema>;

export const MAX_CONNECTOR_ERROR_LENGTH = 500;

export const connectorErrorSchema = z.object({
  code: connectorErrorCodeSchema,
  message: z.string().max(MAX_CONNECTOR_ERROR_LENGTH),
  at: utcTimestampSchema,
});
export type ConnectorError = z.infer<typeof connectorErrorSchema>;

export const connectorProgressSchema = z.object({
  contentType: z.string().min(1),
  /** Content made available before this time has been read, or null before the first read. */
  readThrough: utcTimestampSchema.nullable(),
});
export type ConnectorProgress = z.infer<typeof connectorProgressSchema>;

export const connectorSummarySchema = z.object({
  id: z.uuid(),
  kind: connectorKindSchema,
  name: z.string().min(1),
  enabled: z.boolean(),
  settings: m365SettingsSchema,
  status: connectorStatusSchema,
  lastRunAt: utcTimestampSchema.nullable(),
  lastSuccessAt: utcTimestampSchema.nullable(),
  nextRunAt: utcTimestampSchema.nullable(),
  /** Failed runs in a row; the wait before the next one grows with it. */
  failures: z.number().int().nonnegative(),
  lastError: connectorErrorSchema.nullable(),
  progress: z.array(connectorProgressSchema),
  /** Pieces of content the source no longer had, or that could not be read, and were passed. */
  contentLost: z.number().int().nonnegative(),
  /** Events stored from it, as its delivery stream counts them. */
  eventsStored: z.number().int().nonnegative(),
  createdAt: utcTimestampSchema,
  updatedAt: utcTimestampSchema,
});
export type ConnectorSummary = z.infer<typeof connectorSummarySchema>;

/**
 * A stored connector this version cannot read (S17-R16): its kind or its settings do not
 * validate, because another version wrote them, or someone did by hand. It does not run
 * and shows only what names it; it can be removed, and added again.
 */
export const unreadableConnectorSchema = z.object({
  id: z.uuid(),
  name: z.string().min(1).max(64),
  /** The kind as stored, which this version may not know. */
  kind: z.string().max(64),
  updatedAt: utcTimestampSchema,
});
export type UnreadableConnector = z.infer<typeof unreadableConnectorSchema>;

export const connectorListSchema = z.object({
  items: z.array(connectorSummarySchema),
  /** Stored connectors this version cannot read; they are not among `items`. */
  unreadable: z.array(unreadableConnectorSchema).default([]),
  /**
   * False when the server has no `CONNECTOR_SECRET_KEY`: no connector runs and none can
   * be added until it is set.
   */
  available: z.boolean(),
});
export type ConnectorList = z.infer<typeof connectorListSchema>;

/** What `POST /api/connectors/:id/test` found: a token, and the subscriptions it can see. */
export const connectorTestResultSchema = z.object({
  ok: z.boolean(),
  error: connectorErrorSchema.nullable(),
  /** Content types whose subscription is on for this application. */
  subscriptions: z.array(z.string()),
  checkedAt: utcTimestampSchema,
});
export type ConnectorTestResult = z.infer<typeof connectorTestResultSchema>;
