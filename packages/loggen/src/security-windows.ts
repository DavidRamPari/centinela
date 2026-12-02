/**
 * Windows Security log of the "Andes Retail" workstations (S13), one event per line as
 * JSON in `<host>/security.jsonl`, ingested with the `windows_event` source:
 *
 * - `ws-0142` exports the nested `Event.System` / `Event.EventData` shape, like its Sysmon;
 * - `ws-0187` ships Winlogbeat's documents (`winlog.*`, `@timestamp`).
 *
 * Event data follows the Security log's field names and order for Windows 10 and 11, as
 * Microsoft documents each event, with every value as text, as the event's XML has it.
 * The workstations do not audit process creation (4688), Windows' default.
 *
 * Accounts and SIDs are fictional. Domain accounts belong to `ANDES`; each workstation
 * also has its built-in `Administrador` (RID 500) and a local support account, `soporte`.
 */
import type { WindowsHost } from './model.js';
import type { LineCollector } from './output.js';
import { Random } from './prng.js';
import { DOMAIN, WORKSTATIONS, type Workstation } from './windows.js';

export const SECURITY_PROVIDER = {
  name: 'Microsoft-Windows-Security-Auditing',
  guid: '{54849625-5478-4994-A5BA-3E3B0328C30D}',
};
export const EVENTLOG_PROVIDER = {
  name: 'Microsoft-Windows-Eventlog',
  guid: '{FC65DDD8-D6EF-4962-83D5-6E5CFE9CE148}',
};

/** Fictional domain SID; a domain account's SID is this plus its RID. */
export const DOMAIN_SID = 'S-1-5-21-2817309841-1408475266-3874139820';
/** Fictional machine SIDs, for the workstations' local accounts. */
const MACHINE_SID: Readonly<Record<WindowsHost, string>> = {
  'ws-0142': 'S-1-5-21-4106392875-2563019547-1735229611',
  'ws-0187': 'S-1-5-21-1950332674-3082814465-2204856093',
};
/** RIDs of the staff accounts (the workstation's user). */
const USER_RID: Readonly<Record<WindowsHost, number>> = { 'ws-0142': 1108, 'ws-0187': 1112 };

export const SYSTEM_SID = 'S-1-5-18';
export const ADMINISTRATORS_SID = 'S-1-5-32-544';
const NULL_SID = 'S-1-0-0';

export const AUDIT_SUCCESS = '0x8020000000000000';
export const AUDIT_FAILURE = '0x8010000000000000';

/** What a sign-in names about the account. */
export interface Account {
  name: string;
  domain: string;
  sid: string;
  logonId: string;
}

/** Where a network sign-in came from. */
export interface Remote {
  ip: string;
  port: number;
  workstation: string;
}

export const LOGON_TYPE = { interactive: 2, network: 3, service: 5, unlock: 7 } as const;
export type LogonType = (typeof LOGON_TYPE)[keyof typeof LOGON_TYPE];

/** Privileges Windows lists for SYSTEM and for an administrator's sign-in (event 4672). */
const SYSTEM_PRIVILEGES = [
  'SeAssignPrimaryTokenPrivilege',
  'SeTcbPrivilege',
  'SeSecurityPrivilege',
  'SeTakeOwnershipPrivilege',
  'SeLoadDriverPrivilege',
  'SeBackupPrivilege',
  'SeRestorePrivilege',
  'SeDebugPrivilege',
  'SeAuditPrivilege',
  'SeSystemEnvironmentPrivilege',
  'SeImpersonatePrivilege',
  'SeDelegateSessionUserImpersonatePrivilege',
].join('\n\t\t\t');
const ADMIN_PRIVILEGES = [
  'SeSecurityPrivilege',
  'SeTakeOwnershipPrivilege',
  'SeLoadDriverPrivilege',
  'SeBackupPrivilege',
  'SeRestorePrivilege',
  'SeDebugPrivilege',
  'SeSystemEnvironmentPrivilege',
  'SeImpersonatePrivilege',
  'SeDelegateSessionUserImpersonatePrivilege',
].join('\n\t\t\t');

/** The event log's `SystemTime`, with 100-nanosecond precision. */
function systemTime(tsUs: number): string {
  const date = new Date(Math.floor(tsUs / 1000));
  const micros = String(((tsUs % 1_000_000) + 1_000_000) % 1_000_000).padStart(6, '0');
  return `${date.toISOString().slice(0, 19)}.${micros}0Z`;
}

/** Winlogbeat's `@timestamp` (milliseconds). */
function isoMs(tsUs: number): string {
  return new Date(Math.floor(tsUs / 1000)).toISOString();
}

/** Task category of each event (the System `Task` element) and Winlogbeat's name for it. */
const TASKS: Readonly<Record<number, readonly [number, string]>> = {
  4624: [12544, 'Logon'],
  4625: [12544, 'Logon'],
  4634: [12545, 'Logoff'],
  4672: [12548, 'Special Logon'],
  4720: [13824, 'User Account Management'],
  4732: [13826, 'Security Group Management'],
  1102: [104, 'Log clear'],
};

/**
 * Writes the Security events of one workstation. Logon IDs and record numbers come from
 * the writer's own seeded stream.
 */
export class SecurityWriter {
  private record: number;

  constructor(
    private readonly out: LineCollector,
    readonly ws: Workstation,
    private readonly rng: Random,
  ) {
    this.record = Random.for(0, `security-record:${ws.host}`).int(40_000, 90_000);
  }

  /** The machine account (`WS-0142$`), which signs in for the machine itself. */
  get machine(): Account {
    return {
      name: `${this.ws.host.toUpperCase()}$`,
      domain: DOMAIN,
      sid: `${DOMAIN_SID}-${this.ws.host === 'ws-0142' ? 2611 : 2614}`,
      logonId: '0x3e7',
    };
  }

  /** SYSTEM, as event 4624 names it for service sign-ins. */
  get system(): Account {
    return { name: 'SYSTEM', domain: 'NT AUTHORITY', sid: SYSTEM_SID, logonId: '0x3e7' };
  }

  /** The workstation's user, a domain account. */
  user(logonId = this.newLogonId()): Account {
    return {
      name: this.ws.user,
      domain: DOMAIN,
      sid: `${DOMAIN_SID}-${USER_RID[this.ws.host]}`,
      logonId,
    };
  }

  /** A local account of the workstation (`Administrador` is RID 500). */
  local(name: string, rid: number, logonId = this.newLogonId()): Account {
    return {
      name,
      domain: this.ws.host.toUpperCase(),
      sid: `${MACHINE_SID[this.ws.host]}-${rid}`,
      logonId,
    };
  }

  newLogonId(): string {
    return `0x${this.rng.int(0x100000, 0xffffff).toString(16)}`;
  }

  /** Event 4624: an account signed in. */
  logon(tsUs: number, type: LogonType, account: Account, remote?: Remote): void {
    const network = type === LOGON_TYPE.network;
    const service = type === LOGON_TYPE.service;
    this.write(tsUs, 4624, SECURITY_PROVIDER, AUDIT_SUCCESS, {
      SubjectUserSid: network ? NULL_SID : SYSTEM_SID,
      SubjectUserName: network ? '-' : this.machine.name,
      SubjectDomainName: network ? '-' : DOMAIN,
      SubjectLogonId: network ? '0x0' : '0x3e7',
      TargetUserSid: account.sid,
      TargetUserName: account.name,
      TargetDomainName: account.domain,
      TargetLogonId: account.logonId,
      LogonType: String(type),
      LogonProcessName: network ? 'NtLmSsp ' : service ? 'Advapi  ' : 'User32 ',
      AuthenticationPackageName: network ? 'NTLM' : 'Negotiate',
      WorkstationName: network ? (remote?.workstation ?? '-') : this.ws.host.toUpperCase(),
      LogonGuid: '{00000000-0000-0000-0000-000000000000}',
      TransmittedServices: '-',
      LmPackageName: network ? 'NTLM V2' : '-',
      KeyLength: network ? '128' : '0',
      ProcessId: network ? '0x0' : service ? '0x2a4' : '0x3f8',
      ProcessName: network
        ? '-'
        : service
          ? 'C:\\Windows\\System32\\services.exe'
          : 'C:\\Windows\\System32\\svchost.exe',
      IpAddress: remote?.ip ?? (service ? '-' : '127.0.0.1'),
      IpPort: remote === undefined ? (service ? '-' : '0') : String(remote.port),
      ImpersonationLevel: '%%1833',
      RestrictedAdminMode: '-',
      RemoteCredentialGuard: '-',
      TargetOutboundUserName: '-',
      TargetOutboundDomainName: '-',
      VirtualAccount: '%%1843',
      TargetLinkedLogonId: '0x0',
      ElevatedToken: service || account.sid.endsWith('-500') ? '%%1842' : '%%1843',
    });
  }

  /**
   * Event 4625: a sign-in failed, by default because of a wrong password (`0xc000006a`;
   * `0xc0000064` is an account that does not exist).
   */
  logonFailed(
    tsUs: number,
    type: LogonType,
    account: Account,
    remote?: Remote,
    subStatus = '0xc000006a',
  ): void {
    const network = type === LOGON_TYPE.network;
    this.write(tsUs, 4625, SECURITY_PROVIDER, AUDIT_FAILURE, {
      SubjectUserSid: network ? NULL_SID : SYSTEM_SID,
      SubjectUserName: network ? '-' : this.machine.name,
      SubjectDomainName: network ? '-' : DOMAIN,
      SubjectLogonId: network ? '0x0' : '0x3e7',
      TargetUserSid: NULL_SID,
      TargetUserName: account.name,
      TargetDomainName: account.domain,
      Status: '0xc000006d',
      FailureReason: '%%2313',
      SubStatus: subStatus,
      LogonType: String(type),
      LogonProcessName: network ? 'NtLmSsp ' : 'User32 ',
      AuthenticationPackageName: network ? 'NTLM' : 'Negotiate',
      WorkstationName: network ? (remote?.workstation ?? '-') : this.ws.host.toUpperCase(),
      TransmittedServices: '-',
      LmPackageName: '-',
      KeyLength: '0',
      ProcessId: network ? '0x0' : '0x3f8',
      ProcessName: network ? '-' : 'C:\\Windows\\System32\\svchost.exe',
      IpAddress: remote?.ip ?? '127.0.0.1',
      IpPort: remote === undefined ? '0' : String(remote.port),
    });
  }

  /** Event 4672: special privileges assigned to a new sign-in (SYSTEM, administrators). */
  specialPrivileges(tsUs: number, account: Account): void {
    this.write(tsUs, 4672, SECURITY_PROVIDER, AUDIT_SUCCESS, {
      SubjectUserSid: account.sid,
      SubjectUserName: account.name,
      SubjectDomainName: account.domain,
      SubjectLogonId: account.logonId,
      PrivilegeList: account.sid === SYSTEM_SID ? SYSTEM_PRIVILEGES : ADMIN_PRIVILEGES,
    });
  }

  /** Event 4634: a sign-in session ended. */
  logoff(tsUs: number, type: LogonType, account: Account): void {
    this.write(tsUs, 4634, SECURITY_PROVIDER, AUDIT_SUCCESS, {
      TargetUserSid: account.sid,
      TargetUserName: account.name,
      TargetDomainName: account.domain,
      TargetLogonId: account.logonId,
      LogonType: String(type),
    });
  }

  /** Event 4720: a local account was created by `by`. */
  userCreated(tsUs: number, account: Account, by: Account): void {
    this.write(tsUs, 4720, SECURITY_PROVIDER, AUDIT_SUCCESS, {
      TargetUserName: account.name,
      TargetDomainName: account.domain,
      TargetSid: account.sid,
      SubjectUserSid: by.sid,
      SubjectUserName: by.name,
      SubjectDomainName: by.domain,
      SubjectLogonId: by.logonId,
      PrivilegeList: '-',
      SamAccountName: account.name,
      DisplayName: '%%1793',
      UserPrincipalName: '-',
      HomeDirectory: '%%1793',
      HomePath: '%%1793',
      ScriptPath: '%%1793',
      ProfilePath: '%%1793',
      UserWorkstations: '%%1793',
      PasswordLastSet: '%%1794',
      AccountExpires: '%%1794',
      PrimaryGroupId: '513',
      AllowedToDelegateTo: '-',
      OldUacValue: '0x0',
      NewUacValue: '0x15',
      UserAccountControl: '\n\t\t%%2080\n\t\t%%2082\n\t\t%%2084',
      UserParameters: '%%1793',
      SidHistory: '-',
      LogonHours: '%%1797',
    });
  }

  /** Event 4732: a local account was added to the built-in Administrators group by `by`. */
  addedToAdministrators(tsUs: number, member: Account, by: Account): void {
    this.write(tsUs, 4732, SECURITY_PROVIDER, AUDIT_SUCCESS, {
      // A local account has no distinguished name.
      MemberName: '-',
      MemberSid: member.sid,
      TargetUserName: 'Administradores',
      TargetDomainName: 'Builtin',
      TargetSid: ADMINISTRATORS_SID,
      SubjectUserSid: by.sid,
      SubjectUserName: by.name,
      SubjectDomainName: by.domain,
      SubjectLogonId: by.logonId,
      PrivilegeList: '-',
    });
  }

  /** Event 1102: the Security log was cleared (written by the event log service). */
  logCleared(tsUs: number, by: Account): void {
    this.write(
      tsUs,
      1102,
      EVENTLOG_PROVIDER,
      AUDIT_SUCCESS,
      {
        SubjectUserSid: by.sid,
        SubjectUserName: by.name,
        SubjectDomainName: by.domain,
        SubjectLogonId: by.logonId,
      },
      'LogFileCleared',
    );
  }

  private write(
    tsUs: number,
    eventId: number,
    provider: { name: string; guid: string },
    keywords: string,
    data: Record<string, string>,
    userDataElement?: string,
  ): void {
    const us = Math.round(tsUs);
    this.record += 1;
    const [task, taskName] = TASKS[eventId] ?? [0, 'None'];
    const object =
      this.ws.shape === 'nested'
        ? {
            // Exports also carry the XML namespaces; they are left out, as in the Sysmon file.
            Event: {
              System: {
                Provider: { '#attributes': { Name: provider.name, Guid: provider.guid } },
                EventID: eventId,
                Version: eventId === 4624 ? 2 : eventId === 1102 ? 1 : 0,
                Level: eventId === 1102 ? 4 : 0,
                Task: task,
                Opcode: 0,
                Keywords: keywords,
                TimeCreated: { '#attributes': { SystemTime: systemTime(us) } },
                EventRecordID: this.record,
                Correlation: null,
                Execution: { '#attributes': { ProcessID: 652, ThreadID: 4120 } },
                Channel: 'Security',
                Computer: this.ws.host,
                Security: null,
              },
              ...(userDataElement === undefined
                ? { EventData: data }
                : {
                    UserData: { [userDataElement]: data },
                  }),
            },
          }
        : {
            '@timestamp': isoMs(us),
            event: {
              code: String(eventId),
              kind: 'event',
              provider: provider.name,
              created: isoMs(us + 1_500_000),
            },
            host: { name: this.ws.host },
            log: { level: 'information' },
            winlog: {
              channel: 'Security',
              provider_name: provider.name,
              provider_guid: provider.guid,
              computer_name: this.ws.host,
              event_id: String(eventId),
              record_id: this.record,
              task: taskName,
              opcode: 'Info',
              keywords: [keywords === AUDIT_FAILURE ? 'Audit Failure' : 'Audit Success'],
              process: { pid: 652, thread: { id: 4120 } },
              api: 'wineventlog',
              ...(userDataElement === undefined
                ? { event_data: data }
                : { user_data: { xml_name: userDataElement, ...data } }),
            },
            agent: { type: 'winlogbeat', version: '8.17.0' },
            ecs: { version: '8.0.0' },
          };
    this.out.security(this.ws.host, us, JSON.stringify(object));
  }
}

export function securityWriter(out: LineCollector, host: WindowsHost, rng: Random): SecurityWriter {
  return new SecurityWriter(out, WORKSTATIONS[host], rng);
}
