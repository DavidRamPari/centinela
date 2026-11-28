/**
 * Security log events (channel `Security`, ARCHITECTURE §4.4). Each event below gets an
 * `action`, a `category` and an `outcome`; an audit result in the envelope's keywords
 * (`Audit Success`, `Audit Failure`) overrides the outcome, so a failed password change
 * (4723 with `Audit Failure`) is a failure. Every other Security event is `other`.
 *
 * | Event ID | action | category | `user` is |
 * | --- | --- | --- | --- |
 * | 4624, 4625 | `windows_logon` (success, failure) | authentication | the account signed in |
 * | 4634, 4647 | `windows_logoff` | session | the account signed out |
 * | 4648 | `explicit_credentials_logon` | authentication | the account that used them |
 * | 4672 | `special_privileges_assigned` | iam | the account signed in |
 * | 4688, 4689 | `process_start`, `process_end` | process | the process's account |
 * | 4697 | `service_installed` | configuration | the account that installed it |
 * | 4698–4702 | `scheduled_task_created`, `_deleted`, `_enabled`, `_disabled`, `_updated` | configuration | the account that changed it |
 * | 4719 | `audit_policy_changed` | configuration | the account that changed it |
 * | 4720, 4722–4726, 4738, 4740, 4767 | `user_created`, `user_enabled`, `password_change_attempt`, `password_reset`, `user_disabled`, `user_deleted`, `user_changed`, `user_locked_out`, `user_unlocked` | iam | the account changed |
 * | 4727, 4731, 4754 / 4730, 4734, 4758 / 4735, 4737, 4755 | `group_created` / `group_deleted` / `group_changed` | iam | none (`group.*`) |
 * | 4728, 4732, 4756 / 4729, 4733, 4757 | `user_added_to_group` / `user_removed_from_group` | iam | the member, when its name is known |
 * | 1102 | `audit_log_cleared` (provider `Microsoft-Windows-Eventlog`) | configuration | the account that cleared it |
 *
 * Event 4688 is also `{product: windows, category: process_creation}`. Every Security
 * event gets the field names of pySigma's Windows audit pipeline next to its own:
 * `Image` (`NewProcessName`), `ParentImage` (`ParentProcessName`), `Details`
 * (`NewValue`) and `LogonId` (`SubjectLogonId`), so SigmaHQ's process-creation rules,
 * written for Sysmon, read event 4688 as a backend using that pipeline would.
 */
import type { EventCategory, FieldValue, Outcome } from '@centinela/shared';
import { normalizeIp, parsePort } from '../common.js';
import { baseName, integerOf, textOf } from './fields.js';
import type { WindowsKind } from './sysmon.js';

/** Whose account `user` names. */
type UserRole = 'target' | 'subject' | 'process' | 'member' | 'none';

export interface SecurityKind extends WindowsKind {
  /** Provider that writes the event: the auditing subsystem, or the event log service. */
  provider: 'audit' | 'eventlog';
  user: UserRole;
  /** `IpAddress` and `IpPort` name the remote end. */
  network: boolean;
  /** `TargetUserName`, `TargetDomainName` and `TargetSid` name a group. */
  group: boolean;
}

interface Options {
  outcome?: Outcome;
  categories?: readonly string[];
  provider?: SecurityKind['provider'];
  network?: boolean;
  group?: boolean;
}

function kind(
  action: string,
  category: EventCategory,
  user: UserRole,
  options: Options = {},
): SecurityKind {
  return {
    action,
    category,
    outcome: options.outcome ?? 'success',
    categories: options.categories ?? [],
    provider: options.provider ?? 'audit',
    user,
    network: options.network ?? false,
    group: options.group ?? false,
  };
}

const each = (ids: readonly number[], value: SecurityKind) => ids.map((id) => [id, value] as const);

const SECURITY: ReadonlyMap<number, SecurityKind> = new Map([
  [4624, kind('windows_logon', 'authentication', 'target', { network: true })],
  [4625, kind('windows_logon', 'authentication', 'target', { network: true, outcome: 'failure' })],
  ...each([4634, 4647], kind('windows_logoff', 'session', 'target')),
  [4648, kind('explicit_credentials_logon', 'authentication', 'subject', { network: true })],
  [4672, kind('special_privileges_assigned', 'iam', 'subject')],
  [4688, kind('process_start', 'process', 'process', { categories: ['process_creation'] })],
  [4689, kind('process_end', 'process', 'subject')],
  [4697, kind('service_installed', 'configuration', 'subject')],
  [4698, kind('scheduled_task_created', 'configuration', 'subject')],
  [4699, kind('scheduled_task_deleted', 'configuration', 'subject')],
  [4700, kind('scheduled_task_enabled', 'configuration', 'subject')],
  [4701, kind('scheduled_task_disabled', 'configuration', 'subject')],
  [4702, kind('scheduled_task_updated', 'configuration', 'subject')],
  [4719, kind('audit_policy_changed', 'configuration', 'subject')],
  [4720, kind('user_created', 'iam', 'target')],
  [4722, kind('user_enabled', 'iam', 'target')],
  [4723, kind('password_change_attempt', 'iam', 'target')],
  [4724, kind('password_reset', 'iam', 'target')],
  [4725, kind('user_disabled', 'iam', 'target')],
  [4726, kind('user_deleted', 'iam', 'target')],
  [4738, kind('user_changed', 'iam', 'target')],
  [4740, kind('user_locked_out', 'iam', 'target')],
  [4767, kind('user_unlocked', 'iam', 'target')],
  ...each([4727, 4731, 4754], kind('group_created', 'iam', 'none', { group: true })),
  ...each([4730, 4734, 4758], kind('group_deleted', 'iam', 'none', { group: true })),
  ...each([4735, 4737, 4755], kind('group_changed', 'iam', 'none', { group: true })),
  ...each([4728, 4732, 4756], kind('user_added_to_group', 'iam', 'member', { group: true })),
  ...each([4729, 4733, 4757], kind('user_removed_from_group', 'iam', 'member', { group: true })),
  [1102, kind('audit_log_cleared', 'configuration', 'subject', { provider: 'eventlog' })],
]);

/** A Security event this table does not describe. */
export const SECURITY_OTHER: WindowsKind = {
  action: 'other',
  category: 'other',
  outcome: 'unknown',
  categories: [],
};

/** Event IDs with an action, for tests and documentation. */
export const SECURITY_EVENT_IDS: readonly number[] = [...SECURITY.keys()];

/**
 * The kind of a Security event. `provider` is the lower-cased provider name, undefined
 * when the event does not say; a provider other than the one that writes the event ID
 * makes it `other`, so another provider's 4624 is never read as a sign-in.
 */
export function securityKind(
  eventId: number,
  provider: string | undefined,
): SecurityKind | undefined {
  const entry = SECURITY.get(eventId);
  if (entry === undefined) return undefined;
  if (provider === undefined) return entry;
  const expected =
    entry.provider === 'audit'
      ? 'microsoft-windows-security-auditing'
      : 'microsoft-windows-eventlog';
  return provider === expected ? entry : undefined;
}

/** pySigma's Windows audit pipeline: Sysmon field name → the Security log's. */
const AUDIT_FIELD_NAMES: ReadonlyArray<readonly [sigma: string, security: string]> = [
  ['Image', 'NewProcessName'],
  ['ParentImage', 'ParentProcessName'],
  ['Details', 'NewValue'],
  ['LogonId', 'SubjectLogonId'],
];

/** The pipeline's names for the event's values; a name the data already has is kept. */
export function auditFieldAliases(
  fields: Readonly<Record<string, FieldValue>>,
): Record<string, FieldValue> {
  const aliases: Record<string, FieldValue> = {};
  for (const [sigma, security] of AUDIT_FIELD_NAMES) {
    const value = fields[security];
    if (value !== undefined && !Object.hasOwn(fields, sigma)) aliases[sigma] = value;
  }
  return aliases;
}

interface Account {
  name: string | undefined;
  domain: string | undefined;
  id: string | undefined;
}

function account(fields: Readonly<Record<string, FieldValue>>, prefix: string): Account {
  return {
    name: textOf(fields, `${prefix}UserName`),
    domain: textOf(fields, `${prefix}DomainName`),
    id: textOf(fields, `${prefix}UserSid`) ?? textOf(fields, `${prefix}Sid`),
  };
}

/** `CN=Ana Torres,OU=Ventas,DC=andes,DC=local` → `Ana Torres`; anything else → undefined. */
export function commonName(distinguishedName: string | undefined): string | undefined {
  const match =
    distinguishedName === undefined ? null : /^CN=((?:\\,|[^,])+)/i.exec(distinguishedName);
  return match?.[1]?.replaceAll('\\,', ',');
}

function userOf(kind: SecurityKind, fields: Readonly<Record<string, FieldValue>>): Account {
  switch (kind.user) {
    case 'target':
      return account(fields, 'Target');
    case 'subject':
      return account(fields, 'Subject');
    case 'process': {
      // 4688 names the new process's account as Target on Windows 10 and later; older
      // versions only have the creator's (Subject).
      const target = account(fields, 'Target');
      return target.name === undefined ? account(fields, 'Subject') : target;
    }
    case 'member':
      return {
        name: commonName(textOf(fields, 'MemberName')),
        domain: undefined,
        id: textOf(fields, 'MemberSid'),
      };
    case 'none':
      return { name: undefined, domain: undefined, id: undefined };
  }
}

export interface SecurityParts {
  user: string | undefined;
  srcIp: string | undefined;
  srcPort: number | undefined;
  /** ECS-style keys; undefined values are dropped. */
  ecs: Record<string, FieldValue | undefined>;
}

/** The account, the remote end and the ECS-style keys of a Security event. */
export function securityParts(
  kind: SecurityKind | undefined,
  fields: Readonly<Record<string, FieldValue>>,
): SecurityParts {
  const ecs: Record<string, FieldValue | undefined> = {};
  if (kind === undefined) return { user: undefined, srcIp: undefined, srcPort: undefined, ecs };

  const user = userOf(kind, fields);
  ecs['user.domain'] = user.name === undefined ? undefined : user.domain;
  ecs['user.id'] = user.id;
  if (kind.action === 'explicit_credentials_logon') {
    const target = account(fields, 'Target');
    ecs['user.target.name'] = target.name;
    ecs['user.target.domain'] = target.domain;
  }
  if (kind.group) {
    ecs['group.name'] = textOf(fields, 'TargetUserName');
    ecs['group.domain'] = textOf(fields, 'TargetDomainName');
    ecs['group.id'] = textOf(fields, 'TargetSid');
  }

  if (kind.action === 'process_start') {
    const image = textOf(fields, 'NewProcessName');
    const parent = textOf(fields, 'ParentProcessName');
    Object.assign(ecs, {
      'process.executable': image,
      'process.name': image === undefined ? undefined : baseName(image),
      'process.pid': integerOf(fields, 'NewProcessId'),
      'process.command_line': textOf(fields, 'CommandLine'),
      'process.parent.executable': parent,
      'process.parent.name': parent === undefined ? undefined : baseName(parent),
      'process.parent.pid': integerOf(fields, 'ProcessId'),
    });
  } else {
    const image = textOf(fields, 'ProcessName');
    Object.assign(ecs, {
      'process.executable': image,
      'process.name': image === undefined ? undefined : baseName(image),
      'process.pid': integerOf(fields, 'ProcessId'),
    });
  }

  let srcIp: string | undefined;
  let srcPort: number | undefined;
  if (kind.network) {
    const address = textOf(fields, 'IpAddress');
    srcIp = address === undefined ? undefined : normalizeIp(address);
    const port = parsePort(textOf(fields, 'IpPort'));
    srcPort = srcIp === undefined || port === 0 ? undefined : port;
  }
  return { user: user.name, srcIp, srcPort, ecs };
}
