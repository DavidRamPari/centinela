/**
 * The input of the `m365_audit` parser (ARCHITECTURE §4.9): one audit record of the Office
 * 365 Management Activity API as JSON, or the connector's envelope around one.
 *
 * - A record is a JSON object with the common schema's `Id`, `RecordType`, `CreationTime`
 *   and `Operation` (Microsoft's "Office 365 Management Activity API schema").
 * - The envelope, written by the Microsoft 365 connector, is `{"m365": <record>, "domains":
 *   [...]}`: the record and the organization's mail domains from the connector's settings,
 *   which say what "outside the organization" means for a forwarding address (S17-09).
 *   Other keys are ignored. A line read from a file or sent by a shipper is a bare record,
 *   without domains.
 *
 * Everything here is untrusted: the record comes from Microsoft over the network, or from
 * whoever holds an ingest token. Values are read by type and cut, never evaluated.
 */
import { MAX_CONNECTOR_DOMAINS, mailDomainSchema } from '@centinela/shared';
import { z } from 'zod';
import { MAX_LINE_LENGTH, sanitizeLine } from '../common.js';

export interface AuditRecord {
  /** The record's own fields, as parsed. */
  fields: Record<string, unknown>;
  id: string;
  recordType: number;
  creationTime: string;
  operation: string;
}

export interface M365Input {
  record: AuditRecord;
  /** The organization's mail domains, from the connector's envelope; empty without one. */
  domains: string[];
  /** The record as JSON text: the event's `message`. */
  text: string;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const envelopeDomainsSchema = z.array(mailDomainSchema).max(MAX_CONNECTOR_DOMAINS);

const recordCoreSchema = z.object({
  Id: z.string().trim().min(1).max(128),
  RecordType: z.number().int().min(0).max(1_000_000),
  CreationTime: z.string().trim().min(1).max(64),
  Operation: z.string().trim().min(1).max(256),
});

/** A record, the envelope around one, or the reason the line is neither. */
export function readM365Input(raw: string): M365Input | string {
  if (raw.length > MAX_LINE_LENGTH) return 'line too long';
  let value: unknown;
  try {
    value = JSON.parse(sanitizeLine(raw));
  } catch {
    return 'invalid JSON';
  }
  if (!isObject(value)) return 'not a JSON object';
  let fields = value;
  let domains: string[] = [];
  if (Object.hasOwn(value, 'm365')) {
    // The envelope is read once: a record that is itself an envelope stays a record.
    const inner = value['m365'];
    if (!isObject(inner)) return 'invalid Microsoft 365 envelope';
    const parsedDomains = envelopeDomainsSchema.safeParse(value['domains'] ?? []);
    if (!parsedDomains.success) return 'invalid Microsoft 365 envelope';
    fields = inner;
    domains = [...new Set(parsedDomains.data)];
  }
  const core = recordCoreSchema.safeParse(fields);
  if (!core.success) return 'not a Microsoft 365 audit record';
  return {
    record: {
      fields,
      id: sanitizeLine(core.data.Id),
      recordType: core.data.RecordType,
      creationTime: core.data.CreationTime,
      operation: sanitizeLine(core.data.Operation),
    },
    domains,
    text: JSON.stringify(fields),
  };
}

/** A string property of the record, made storable; undefined when absent, blank or not text. */
export function textOf(fields: Record<string, unknown>, key: string): string | undefined {
  if (!Object.hasOwn(fields, key)) return undefined;
  const value = fields[key];
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return typeof value === 'string' && value.trim() !== '' ? sanitizeLine(value.trim()) : undefined;
}

/** Most entries read from one of the record's collections (`ExtendedProperties`, ...). */
export const MAX_COLLECTION_ENTRIES = 256;

/** The objects of an array property, at most `MAX_COLLECTION_ENTRIES` of them. */
export function objectsOf(
  fields: Record<string, unknown>,
  key: string,
): Array<Record<string, unknown>> {
  if (!Object.hasOwn(fields, key)) return [];
  const value = fields[key];
  if (!Array.isArray(value)) return [];
  const out: Array<Record<string, unknown>> = [];
  for (const entry of value.slice(0, MAX_COLLECTION_ENTRIES)) {
    if (isObject(entry)) out.push(entry);
  }
  return out;
}

export type Scalar = string | number | boolean;

/** A scalar made storable: strings sanitized, numbers finite; anything else undefined. */
export function scalarOf(value: unknown): Scalar | undefined {
  if (typeof value === 'string') return sanitizeLine(value);
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  if (typeof value === 'boolean') return value;
  return undefined;
}

/** `Name`/`Value` pairs (`ExtendedProperties`, `Parameters`) as a list, names checked by the caller. */
export function pairsOf(
  fields: Record<string, unknown>,
  key: string,
): Array<{ name: string; value: Scalar }> {
  const pairs: Array<{ name: string; value: Scalar }> = [];
  for (const entry of objectsOf(fields, key)) {
    const name = entry['Name'];
    const value = scalarOf(entry['Value']);
    if (typeof name === 'string' && value !== undefined) pairs.push({ name: name.trim(), value });
  }
  return pairs;
}
