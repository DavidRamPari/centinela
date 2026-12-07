/**
 * Microsoft 365 audit records for tests (S17), built from the documented format: the
 * common, Entra ID, STS logon and Exchange admin schemas of Microsoft's "Office 365
 * Management Activity API schema" page and the records in its API reference's sample. No
 * tenant was available, so nothing here was recorded: every id, name and address is a
 * placeholder (documentation ranges for addresses, `example.org` for domains).
 */

export const TENANT_ID = '00000000-0000-4000-8000-00000000aaaa';
export const CLIENT_ID = '00000000-0000-4000-8000-00000000bbbb';
export const DOMAINS = ['example.org', 'example.onmicrosoft.com'];

export type AuditRecordJson = Record<string, unknown>;

let sequence = 0;

/** A record id in the form the schema documents (a GUID), unique within a test run. */
export function recordId(): string {
  sequence += 1;
  return `00000000-0000-4000-9000-${sequence.toString(16).padStart(12, '0')}`;
}

/** `CreationTime` as Microsoft writes it: UTC, to the second, without an offset. */
export function creationTime(at: Date): string {
  return at.toISOString().slice(0, 19);
}

interface SigninInput {
  at: Date;
  user: string;
  ip: string;
  /** `UserLoginFailed` with an AADSTS code and a reason, or `UserLoggedIn`. */
  failed: boolean;
  id?: string;
}

/** A sign-in (record type 15, Entra ID STS logon). */
export function signin(input: SigninInput): AuditRecordJson {
  return {
    CreationTime: creationTime(input.at),
    Id: input.id ?? recordId(),
    Operation: input.failed ? 'UserLoginFailed' : 'UserLoggedIn',
    OrganizationId: TENANT_ID,
    RecordType: 15,
    ResultStatus: input.failed ? 'Failed' : 'Succeeded',
    UserKey: '00000000-0000-4000-8000-0000000000c1',
    UserType: 0,
    Version: 1,
    Workload: 'AzureActiveDirectory',
    ClientIP: null,
    ObjectId: '00000000-0000-0000-c000-000000000000',
    UserId: input.user,
    AzureActiveDirectoryEventType: 0,
    ExtendedProperties: [
      { Name: 'UserAgent', Value: 'Mozilla/5.0 (placeholder)' },
      { Name: 'RequestType', Value: 'Login:login' },
    ],
    ModifiedProperties: [],
    Actor: [{ ID: input.user, Type: 5 }],
    ActorContextId: TENANT_ID,
    ActorIpAddress: input.ip,
    Target: [{ ID: '00000000-0000-0000-c000-000000000000', Type: 0 }],
    TargetContextId: TENANT_ID,
    ApplicationId: '00000000-0000-4000-8000-0000000000a1',
    ErrorCode: input.failed ? '50126' : '0',
    ...(input.failed ? { LogonError: 'InvalidUserNameOrPassword' } : {}),
  };
}

/** An Entra ID directory change (record type 8), such as `Add member to role.`. */
export function directoryChange(input: {
  at: Date;
  operation: string;
  actor: string;
  target: string;
  modified?: Array<{ Name: string; NewValue: string; OldValue: string }>;
  status?: string;
}): AuditRecordJson {
  return {
    CreationTime: creationTime(input.at),
    Id: recordId(),
    Operation: input.operation,
    OrganizationId: TENANT_ID,
    RecordType: 8,
    ResultStatus: input.status ?? 'Success',
    UserKey: '00000000-0000-4000-8000-0000000000c2',
    UserType: 2,
    Workload: 'AzureActiveDirectory',
    ObjectId: input.target,
    UserId: input.actor,
    AzureActiveDirectoryEventType: 1,
    ExtendedProperties: [{ Name: 'additionalDetails', Value: '{}' }],
    ModifiedProperties: input.modified ?? [],
    Actor: [
      { ID: '00000000-0000-4000-8000-0000000000c2', Type: 2 },
      { ID: input.actor, Type: 5 },
    ],
    ActorContextId: TENANT_ID,
    InterSystemsId: '00000000-0000-4000-8000-0000000000d1',
    IntraSystemId: '00000000-0000-4000-8000-0000000000d2',
    Target: [
      { ID: input.target, Type: 5 },
      { ID: '00000000-0000-4000-8000-0000000000c3', Type: 2 },
    ],
    TargetContextId: TENANT_ID,
  };
}

/** `Add member to role.` with the role Entra ID names in `ModifiedProperties`. */
export function roleGranted(at: Date, actor: string, target: string, role: string) {
  return directoryChange({
    at,
    operation: 'Add member to role.',
    actor,
    target,
    modified: [
      { Name: 'Role.DisplayName', NewValue: role, OldValue: '' },
      { Name: 'Role.TemplateId', NewValue: '00000000-0000-4000-8000-0000000000e1', OldValue: '' },
    ],
  });
}

/** An Exchange admin cmdlet (record type 1): `New-InboxRule`, `Set-Mailbox`, ... */
export function exchangeCmdlet(input: {
  at: Date;
  operation: string;
  user: string;
  parameters: Array<{ Name: string; Value: string }>;
  objectId?: string;
  status?: string;
  ip?: string;
}): AuditRecordJson {
  return {
    CreationTime: creationTime(input.at),
    Id: recordId(),
    Operation: input.operation,
    OrganizationId: TENANT_ID,
    RecordType: 1,
    ResultStatus: input.status ?? 'True',
    UserKey: '00000000-0000-4000-8000-0000000000c4',
    UserType: 0,
    Version: 1,
    Workload: 'Exchange',
    ClientIP: input.ip ?? '198.51.100.20:51234',
    ObjectId: input.objectId ?? `${input.user}\\rule`,
    UserId: input.user,
    AppId: '00000000-0000-4000-8000-0000000000a2',
    ExternalAccess: false,
    OrganizationName: 'example.onmicrosoft.com',
    OriginatingServer: 'SERVER01 (15.20.0.0)',
    Parameters: input.parameters,
  };
}

/** An inbox rule made in Outlook on the web that forwards mail to `to`. */
export function forwardingRule(at: Date, user: string, to: string, operation = 'New-InboxRule') {
  return exchangeCmdlet({
    at,
    operation,
    user,
    parameters: [
      { Name: 'Name', Value: 'Facturas' },
      { Name: 'From', Value: 'billing@example.net' },
      { Name: 'ForwardTo', Value: to },
      { Name: 'StopProcessingRules', Value: 'True' },
    ],
  });
}

/** The connector's envelope around a record (the parser's input). */
export function envelope(record: AuditRecordJson, domains: readonly string[] = DOMAINS): string {
  return JSON.stringify({ m365: record, domains });
}
