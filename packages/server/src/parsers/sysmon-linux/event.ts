/**
 * Sysmon for Linux's event data → the parts of a normalized event (ARCHITECTURE §4.7).
 *
 * `sysmonLinuxParts` takes plain name/value pairs and the envelope, not XML and not a
 * syslog line, so every reader of these events shares one mapping: the `sysmon_linux`
 * parser (a syslog line), `journald` (a journal entry whose MESSAGE is the XML), and any
 * later source that sends events with the same field names.
 *
 * - What an event is comes from data: the table of Sysmon event IDs that Windows and Linux
 *   share (`windows/sysmon.ts`, the taxonomy of the Sigma specification) and the Linux-only
 *   IDs below. Its logsources are `{product: linux, category}` for each Sigma category,
 *   then `{product: linux, service: sysmon}`.
 * - Event data names become Sigma fields as Sysmon writes them (`Image`, `CommandLine`,
 *   `ParentImage`, `DestinationIp`, `TargetFilename`, ...), by the Windows parser's rule:
 *   names that are not field names stay out, the first value of a name wins, at most 256.
 * - Values stay as logged. A process whose parent Sysmon could not resolve keeps `-` in
 *   `ParentImage`, `ParentCommandLine` and `ParentUser` and the id Sysmon wrote in
 *   `ParentProcessId`, which for a child of a thread other than the main one is that
 *   thread's id (microsoft/SysmonForLinux#253, docs/DETECTION.md); the ECS-style parent
 *   keys are then absent, because `-` means no value.
 */
import type { FieldValue, LogSource } from '@centinela/shared';
import { normalizeIp, parsePort } from '../common.js';
import { asciiLower } from '../windows/channels.js';
import { dataFields, textOf } from '../windows/fields.js';
import { sysmonEcsFields, sysmonKind, type WindowsKind } from '../windows/sysmon.js';

export const SYSMON_LINUX_PROVIDER = 'Linux-Sysmon';
export const SYSMON_LINUX_CHANNEL = 'Linux-Sysmon/Operational';

/**
 * Event IDs that only Sysmon for Linux has (its schema 4.90 starts them at 100). The Sigma
 * taxonomy names no category for them, so they have the Sysmon service only.
 */
const LINUX_ONLY_EVENTS: ReadonlyMap<number, WindowsKind> = new Map([
  [100, { action: 'ebpf_program_load', category: 'driver', outcome: 'success', categories: [] }],
]);

/** What a Sysmon for Linux event is, by its ID (and `EventType`, which only ID 12 has). */
export function sysmonLinuxKind(eventId: number, eventType?: string): WindowsKind {
  return LINUX_ONLY_EVENTS.get(eventId) ?? sysmonKind(eventId, eventType);
}

const SYSMON_SERVICE: LogSource = { product: 'linux', service: 'sysmon' };

/** Logsources of a kind, primary first: its Sigma categories, then the Sysmon service. */
export function sysmonLinuxLogsourcesOf(kind: WindowsKind): LogSource[] {
  return [
    ...kind.categories.map((category): LogSource => ({ product: 'linux', category })),
    SYSMON_SERVICE,
  ];
}

/**
 * The logsources of a stored event (`db/logsources.ts`), from the fields the parsers keep:
 * `event.code` and, for ID 12, `EventType`.
 */
export function sysmonLinuxLogsources(fields: Readonly<Record<string, FieldValue>>): LogSource[] {
  const code = fields['event.code'];
  const eventId = typeof code === 'string' && /^\d{1,5}$/.test(code) ? Number(code) : -1;
  const eventType = fields.EventType;
  return sysmonLinuxLogsourcesOf(
    sysmonLinuxKind(eventId, typeof eventType === 'string' ? eventType : undefined),
  );
}

/** The envelope of an event: what `System` says, or what another sender states. */
export interface SysmonLinuxEnvelope {
  eventId: number;
  provider?: string | undefined;
  channel?: string | undefined;
  computer?: string | undefined;
}

export interface SysmonLinuxParts {
  kind: WindowsKind;
  logsources: LogSource[];
  /** The account in `User`; Linux has no domain part. */
  user: string | undefined;
  /** `SourceIp` and `SourcePort` of a network connection (ID 3). */
  srcIp: string | undefined;
  srcPort: number | undefined;
  /** Sysmon's own time of the event (`UtcTime`, UTC), as written. */
  utcTime: string | undefined;
  /** Sigma fields (event data, then the envelope's) and ECS-style keys. */
  fields: Record<string, FieldValue | undefined>;
}

/**
 * Pairs → a record for `dataFields`, the first value of a name winning. A `Map` keeps
 * names such as `__proto__` as data; `Object.fromEntries` defines them as own properties.
 */
function firstOfEachName(pairs: Iterable<readonly [string, unknown]>): Record<string, unknown> {
  const first = new Map<string, unknown>();
  for (const [name, value] of pairs) if (!first.has(name)) first.set(name, value);
  return Object.fromEntries(first);
}

export function sysmonLinuxParts(
  envelope: SysmonLinuxEnvelope,
  pairs: Iterable<readonly [string, unknown]>,
): SysmonLinuxParts {
  const data = dataFields(firstOfEachName(pairs));
  const eventType = data.EventType;
  const kind = sysmonLinuxKind(
    envelope.eventId,
    typeof eventType === 'string' ? eventType : undefined,
  );
  const fields: Record<string, FieldValue | undefined> = {
    ...data,
    ...sysmonEcsFields(kind.action, data),
  };

  // The envelope's values win over data of the same name, except `Channel` and `Computer`,
  // as for Windows events (ARCHITECTURE §4.4).
  fields.EventID = envelope.eventId;
  if (envelope.provider !== undefined) fields.Provider_Name = envelope.provider;
  if (envelope.channel !== undefined) fields.Channel ??= envelope.channel;
  if (envelope.computer !== undefined) fields.Computer ??= envelope.computer;
  fields['event.code'] = String(envelope.eventId);
  fields['event.provider'] = envelope.provider;

  const network = kind.action === 'network_connection';
  const sourceIp = network ? textOf(data, 'SourceIp') : undefined;
  return {
    kind,
    logsources: sysmonLinuxLogsourcesOf(kind),
    user: textOf(data, 'User'),
    srcIp: sourceIp === undefined ? undefined : normalizeIp(sourceIp),
    srcPort: network ? parsePort(textOf(data, 'SourcePort')) : undefined,
    utcTime: textOf(data, 'UtcTime'),
    fields,
  };
}

/** True for the provider Sysmon for Linux writes, without regard to ASCII case. */
export function isSysmonLinuxProvider(provider: string | undefined): boolean {
  return provider !== undefined && asciiLower(provider) === asciiLower(SYSMON_LINUX_PROVIDER);
}
