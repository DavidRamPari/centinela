/**
 * `m365_audit` parser (ARCHITECTURE §4.9, S17): one record of Microsoft 365's unified audit
 * log, as the Office 365 Management Activity API returns it, or the connector's envelope
 * around one (`record.ts`).
 *
 * - Time: `CreationTime`, which Microsoft documents as UTC and writes without an offset
 *   (`2015-06-29T20:03:19`); a record without a readable time is rejected.
 * - Host: the request's (for the connector, its name): a record names no machine.
 * - User: `UserId`, the user principal name of whoever acted, with A to Z lower-cased, so
 *   one account is one correlation group however its name was typed (S17-09).
 * - Address: `ClientIP`, else `ActorIpAddress` (Entra ID records), else `ClientIPAddress`
 *   (mailbox records); a port after an address is dropped.
 * - Fields: the record's own scalar properties under their own names, which is what
 *   SigmaHQ's `m365` audit rules test (`Operation`, `Workload`, `ResultStatus`,
 *   `ApplicationId`); then the `Name`/`Value` pairs of `ExtendedProperties` and
 *   `Parameters` under their names when the record has no property of that name
 *   (`RequestType`, `ForwardTo`); `ModifiedProperties` under
 *   `ModifiedProperties.<Name>.NewValue` and `.OldValue`. Names that are not field names
 *   are left out, and at most 256 fields come from the record.
 * - ECS-style: `event.provider` (the workload), `event.code` (the record type),
 *   `organization.id`, `user.target.name` (the account an Entra ID change was made to),
 *   `m365.role` (the role an account was added to or removed from), `m365.forward_to` and
 *   `m365.forward_external` (`forwarding.ts`).
 * - Logsources: `{product: m365, service: audit}`, the one SigmaHQ's rules for the unified
 *   audit log use (S17-10).
 */
import type { FieldValue, LogSource } from '@centinela/shared';
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import { buildEvent, normalizeIp, parsePort, reject } from '../common.js';
import { parseRfc3339Time } from '../time.js';
import { forwardingAddresses, forwardsOutside } from './forwarding.js';
import { SIGNIN_ACTION, classifyOperation, outcomeOfStatus, signinOutcome } from './operations.js';
import { objectsOf, pairsOf, readM365Input, scalarOf, textOf, type AuditRecord } from './record.js';

export { classifyOperation, operationKey } from './operations.js';

export const M365_LOGSOURCE: LogSource = { product: 'm365', service: 'audit' };

/** Logsources of every Microsoft 365 record. Exported for `db/logsources.ts`. */
export function m365Logsources(): LogSource[] {
  return [{ ...M365_LOGSOURCE }];
}

/** Most fields one record contributes (the ECS-style ones come on top). */
export const MAX_RECORD_FIELDS = 256;

/** `AzureActiveDirectory`, Entra ID's directory changes, in the record type list. */
export const ENTRA_ID_RECORD = 8;

const FIELD_NAME = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
/** A `ModifiedProperties` name: Entra ID writes dotted ones (`Role.DisplayName`). */
const MODIFIED_NAME = /^[A-Za-z][A-Za-z0-9_.]{0,127}$/;

/** `CreationTime` as epoch milliseconds: UTC unless the text carries its own offset. */
export function creationTimeMs(text: string): number | undefined {
  return parseRfc3339Time(text.trim(), 'UTC');
}

/** An address, with a port after it removed (`203.0.113.7:4431`, `[2001:db8::7]:4431`). */
export function addressOf(text: string | undefined): string | undefined {
  if (text === undefined) return undefined;
  const value = text.trim();
  const bracketed = /^\[([0-9A-Fa-f:.]{2,45})\](?::(\d{1,5}))?$/.exec(value);
  if (bracketed?.[1] !== undefined) {
    return bracketed[2] === undefined || parsePort(bracketed[2]) !== undefined
      ? normalizeIp(bracketed[1])
      : undefined;
  }
  const withPort = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(value);
  if (withPort?.[1] !== undefined) {
    return parsePort(withPort[2]) === undefined ? undefined : normalizeIp(withPort[1]);
  }
  return normalizeIp(value);
}

/** `Ana@Example.org` → `ana@example.org`: only A to Z fold, as token scopes do (S11). */
function foldAscii(text: string): string {
  return text.replace(/[A-Z]+/g, (run) => run.toLowerCase());
}

/** The record's fields as rules see them (see the module comment). */
function recordFields(record: AuditRecord): Record<string, FieldValue> {
  const fields: Record<string, FieldValue> = {};
  let count = 0;
  const add = (name: string, value: FieldValue) => {
    if (count >= MAX_RECORD_FIELDS || Object.hasOwn(fields, name)) return;
    fields[name] = value;
    count += 1;
  };
  for (const [name, raw] of Object.entries(record.fields)) {
    const value = scalarOf(raw);
    if (value !== undefined && FIELD_NAME.test(name)) add(name, value);
  }
  for (const collection of ['ExtendedProperties', 'Parameters']) {
    for (const { name, value } of pairsOf(record.fields, collection)) {
      if (FIELD_NAME.test(name)) add(name, value);
    }
  }
  for (const entry of objectsOf(record.fields, 'ModifiedProperties')) {
    const name = entry['Name'];
    if (typeof name !== 'string' || !MODIFIED_NAME.test(name.trim())) continue;
    const newValue = scalarOf(entry['NewValue']);
    const oldValue = scalarOf(entry['OldValue']);
    if (newValue !== undefined) add(`ModifiedProperties.${name.trim()}.NewValue`, newValue);
    if (oldValue !== undefined) add(`ModifiedProperties.${name.trim()}.OldValue`, oldValue);
  }
  return fields;
}

/**
 * The account an Entra ID change was made to: `ObjectId` ("for Microsoft Entra ID
 * activity, the name of the user account that was modified") when it is a user principal
 * name, else the first `Target` entry that is one.
 */
function targetUser(record: AuditRecord): string | undefined {
  const objectId = textOf(record.fields, 'ObjectId');
  if (objectId?.includes('@') === true) return foldAscii(objectId);
  for (const target of objectsOf(record.fields, 'Target')) {
    const id = scalarOf(target['ID']);
    if (typeof id === 'string' && id.includes('@')) return foldAscii(id.trim());
  }
  return undefined;
}

/** `Role.DisplayName` of a role change, as Entra ID names the modified property. */
function roleName(fields: Record<string, FieldValue>): string | undefined {
  const value = fields['ModifiedProperties.Role.DisplayName.NewValue'];
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined;
}

export function parseM365Audit(raw: string, ctx: IngestContext): ParseResult {
  const input = readM365Input(raw);
  if (typeof input === 'string') return reject(input);
  const { record, domains, text } = input;

  const ts = creationTimeMs(record.creationTime);
  if (ts === undefined) return reject('invalid timestamp');

  const kind = classifyOperation(record.operation);
  const userId = textOf(record.fields, 'UserId');
  const user = userId === undefined ? undefined : foldAscii(userId);
  const outcome =
    kind.action === SIGNIN_ACTION
      ? signinOutcome({
          operation: record.operation,
          logonError: textOf(record.fields, 'LogonError'),
          errorCode: textOf(record.fields, 'ErrorCode'),
        })
      : outcomeOfStatus(textOf(record.fields, 'ResultStatus'));
  const srcIp =
    addressOf(textOf(record.fields, 'ClientIP')) ??
    addressOf(textOf(record.fields, 'ActorIpAddress')) ??
    addressOf(textOf(record.fields, 'ClientIPAddress'));

  const own = recordFields(record);
  const forwardTo = forwardingAddresses(pairsOf(record.fields, 'Parameters'));
  const fields: Record<string, FieldValue | undefined> = {
    ...own,
    'event.provider': textOf(record.fields, 'Workload'),
    'event.code': String(record.recordType),
    'organization.id': textOf(record.fields, 'OrganizationId'),
    'user.target.name': record.recordType === ENTRA_ID_RECORD ? targetUser(record) : undefined,
    'm365.role': kind.category === 'iam' ? roleName(own) : undefined,
    'm365.forward_to': forwardTo.length === 0 ? undefined : forwardTo.join(', '),
    'm365.forward_external': forwardsOutside(forwardTo, domains, user),
  };

  return buildEvent({
    ts,
    source: 'm365_audit',
    host: ctx.host,
    logsources: m365Logsources(),
    category: kind.category,
    action: kind.action,
    outcome,
    user,
    srcIp,
    message: text,
    fields,
  });
}

export const m365AuditParser: Parser = {
  source: 'm365_audit',
  input: 'object',
  parse: parseM365Audit,
};
