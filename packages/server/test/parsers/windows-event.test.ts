/**
 * `windows_event` parser (S13, S14, ARCHITECTURE §4.4): the four shapes, the Sysmon table, the
 * Security log, PowerShell script blocks and other channels, and the logsources that
 * reading an event back from the database rebuilds.
 */
import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor } from '../../src/db/logsources.js';
import { MAX_DATA_FIELDS } from '../../src/parsers/windows/fields.js';
import {
  auditOfMask,
  auditOfNames,
  SECURITY_EVENT_IDS,
  SYSMON_EVENT_IDS,
  sysmonParser,
  windowsEventParser,
} from '../../src/parsers/windows/index.js';
import { commonName } from '../../src/parsers/windows/security.js';
import type { IngestContext, Parser } from '../../src/pipeline/types.js';

const ctx: IngestContext = {
  source: 'windows_event',
  host: 'fallback-host',
  receivedAt: new Date('2026-10-26T12:00:00Z'),
  timezone: 'America/Lima',
};

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;

function parseWith(parser: Parser, line: string): Event {
  const result = parser.parse(line, { ...ctx, source: parser.source });
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  normalizedEventSchema.parse({
    ...result.event,
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ingestedAt: '2026-10-26T12:00:00.000Z',
  });
  return result.event;
}

const parse = (line: string) => parseWith(windowsEventParser, line);

function rejection(line: string): string {
  const result = windowsEventParser.parse(line, ctx);
  if (result.ok) throw new Error('accepted');
  return result.reason;
}

const SECURITY = {
  provider: 'Microsoft-Windows-Security-Auditing',
  guid: '{54849625-5478-4994-A5BA-3E3B0328C30D}',
};

interface NestedOptions {
  provider?: string | null;
  channel?: string | null;
  keywords?: string;
  systemTime?: string;
  userData?: Record<string, unknown>;
}

/** The nested shape, as Windows' XML rendering gives it: every data value is text. */
function nested(
  eventId: number,
  data: Record<string, unknown> | null,
  options: NestedOptions = {},
) {
  const provider = options.provider === undefined ? SECURITY.provider : options.provider;
  const channel = options.channel === undefined ? 'Security' : options.channel;
  return JSON.stringify({
    Event: {
      '#attributes': { xmlns: 'http://schemas.microsoft.com/win/2004/08/events/event' },
      System: {
        ...(provider === null
          ? {}
          : { Provider: { '#attributes': { Name: provider, Guid: SECURITY.guid } } }),
        EventID: eventId,
        Version: 0,
        Level: 0,
        Task: 12544,
        Opcode: 0,
        Keywords: options.keywords ?? '0x8020000000000000',
        TimeCreated: {
          '#attributes': { SystemTime: options.systemTime ?? '2026-10-22T02:14:07.5123456Z' },
        },
        EventRecordID: 98213,
        Correlation: null,
        Execution: { '#attributes': { ProcessID: 652, ThreadID: 4120 } },
        ...(channel === null ? {} : { Channel: channel }),
        Computer: 'ws-0187',
        Security: null,
      },
      ...(data === null ? {} : { EventData: data }),
      ...(options.userData === undefined ? {} : { UserData: options.userData }),
    },
  });
}

interface WinlogbeatOptions {
  provider?: string;
  channel?: string;
  keywords?: string[];
  eventId?: string | number;
  userData?: Record<string, unknown>;
}

/** Winlogbeat 8's document for the same event (documented `winlog.*` fields). */
function winlogbeat(
  eventId: number,
  data: Record<string, unknown> | null,
  options: WinlogbeatOptions = {},
) {
  return JSON.stringify({
    '@timestamp': '2026-10-22T02:14:07.512Z',
    event: {
      code: String(eventId),
      kind: 'event',
      provider: options.provider ?? SECURITY.provider,
      created: '2026-10-22T02:14:09.104Z',
    },
    host: { name: 'ws-0187' },
    log: { level: 'information' },
    message: 'An account failed to log on.',
    winlog: {
      channel: options.channel ?? 'Security',
      provider_name: options.provider ?? SECURITY.provider,
      provider_guid: SECURITY.guid.toLowerCase(),
      computer_name: 'ws-0187',
      event_id: options.eventId ?? String(eventId),
      record_id: 98213,
      task: 'Logon',
      opcode: 'Info',
      keywords: options.keywords ?? ['Audit Success'],
      process: { pid: 652, thread: { id: 4120 } },
      api: 'wineventlog',
      ...(data === null ? {} : { event_data: data }),
      ...(options.userData === undefined ? {} : { user_data: options.userData }),
    },
    ecs: { version: '8.11.0' },
  });
}

const FAILED_LOGON = {
  SubjectUserSid: 'S-1-0-0',
  SubjectUserName: '-',
  SubjectDomainName: '-',
  SubjectLogonId: '0x0',
  TargetUserSid: 'S-1-0-0',
  TargetUserName: 'administrador',
  TargetDomainName: 'WS-0187',
  Status: '0xc000006d',
  FailureReason: '%%2313',
  SubStatus: '0xc000006a',
  LogonType: '3',
  LogonProcessName: 'NtLmSsp ',
  AuthenticationPackageName: 'NTLM',
  WorkstationName: '-',
  TransmittedServices: '-',
  LmPackageName: '-',
  KeyLength: '0',
  ProcessId: '0x0',
  ProcessName: '-',
  IpAddress: '198.51.100.77',
  IpPort: '51234',
};

const SYSMON_PROCESS = {
  RuleName: '-',
  UtcTime: '2026-10-22 02:14:07.501',
  ProcessGuid: '{4F2A7C11-6B3E-6716-1A02-000000001F00}',
  ProcessId: '7412',
  Image: 'C:\\Windows\\System32\\cmd.exe',
  OriginalFileName: 'Cmd.Exe',
  CommandLine: 'cmd.exe /c whoami',
  User: 'ANDES\\j.mamani',
  ParentProcessId: '5120',
  ParentImage: 'C:\\Windows\\explorer.exe',
};
const SYSMON = {
  provider: 'Microsoft-Windows-Sysmon',
  channel: 'Microsoft-Windows-Sysmon/Operational',
};

describe('windows_event: the three shapes', () => {
  it('parses a Winlogbeat sample into the same event as its nested form', () => {
    const cases = [
      [
        nested(4625, FAILED_LOGON, { keywords: '0x8010000000000000' }),
        winlogbeat(4625, FAILED_LOGON, { keywords: ['Audit Failure'] }),
      ],
      [
        nested(1, SYSMON_PROCESS, SYSMON),
        winlogbeat(1, SYSMON_PROCESS, { ...SYSMON, keywords: [] }),
      ],
    ] as const;
    for (const [nestedLine, winlogbeatLine] of cases) {
      const fromNested = parse(nestedLine);
      const fromWinlogbeat = parse(winlogbeatLine);
      expect(fromWinlogbeat.message).toBe(winlogbeatLine);
      expect({ ...fromWinlogbeat, message: '' }).toEqual({ ...fromNested, message: '' });
    }
  });

  it('reads Winlogbeat 7, which writes the event ID as a number', () => {
    const event = parse(
      winlogbeat(4625, FAILED_LOGON, { eventId: 4625, keywords: ['Audit Failure'] }),
    );
    expect(event).toMatchObject({ action: 'windows_logon', outcome: 'failure' });
  });

  it('takes the time from @timestamp, then winlog.time_created', () => {
    const document = JSON.parse(winlogbeat(4624, FAILED_LOGON)) as Record<string, unknown>;
    delete document['@timestamp'];
    (document.winlog as Record<string, unknown>).time_created = '2026-10-22T02:15:00.250Z';
    expect(parse(JSON.stringify(document)).ts).toBe('2026-10-22T02:15:00.250Z');
  });

  it('gives the flat shape the same event, whose envelope keys are also data', () => {
    const flat = JSON.stringify({
      EventID: 4625,
      Computer: 'ws-0187',
      Channel: 'Security',
      ProviderName: SECURITY.provider,
      TimeCreated: '2026-10-22T02:14:07.512Z',
      Keywords: '0x8010000000000000',
      ...FAILED_LOGON,
    });
    const fromFlat = parse(flat);
    const fromNested = parse(nested(4625, FAILED_LOGON, { keywords: '0x8010000000000000' }));
    expect(fromFlat.fields).toEqual({
      ...fromNested.fields,
      ProviderName: SECURITY.provider,
      TimeCreated: '2026-10-22T02:14:07.512Z',
      Keywords: '0x8010000000000000',
    });
    expect(fromFlat.outcome).toBe('failure');
  });

  it('rejects what is not a Windows event', () => {
    expect(rejection('{"winlog": {"channel": "Security"}}')).toBe(
      'not a Windows event (invalid winlog)',
    );
    expect(rejection('{"winlog": "x", "Image": "a"}')).toBe(
      'not a Windows event (EventID missing or invalid)',
    );
    expect(rejection('{"Event": {"System": {"EventID": 1}, "UserData": "x"}}')).toBe(
      'not a Windows event (invalid Event.System, Event.EventData or Event.UserData)',
    );
    expect(
      rejection(winlogbeat(4624, FAILED_LOGON).replace('"2026-10-22T02:14:07.512Z"', '"soon"')),
    ).toBe('invalid timestamp');
  });
});

interface FluentBitOptions {
  provider?: string;
  channel?: string;
  keywords?: string;
  timeCreated?: string;
  /** `StringInserts` instead of `EventData`, as with `event_data_as_map` off. */
  inserts?: boolean;
}

/**
 * Fluent Bit's `winevtlog` record for the same event, keys in the order its `pack.c`
 * writes them: data values keep their Windows types (`UInt32` as a number, `HexInt64` as
 * `0x` text, SIDs as text), `TimeCreated` is local time with its offset, to the second.
 */
function fluentBit(eventId: number, data: Record<string, unknown>, options: FluentBitOptions = {}) {
  return JSON.stringify({
    ProviderName: options.provider ?? SECURITY.provider,
    ProviderGuid: SECURITY.guid,
    Qualifiers: '',
    EventID: eventId,
    Version: 0,
    Level: 0,
    Task: 12544,
    Opcode: 0,
    Keywords: options.keywords ?? '0x8020000000000000',
    TimeCreated: options.timeCreated ?? '2026-10-21 21:14:07 -0500',
    EventRecordID: 98213,
    ActivityID: '',
    RelatedActivityID: '',
    ProcessID: 652,
    ThreadID: 4120,
    Channel: options.channel ?? 'Security',
    Computer: 'ws-0187',
    UserID: 'NT AUTHORITY\\SYSTEM',
    Message: 'An account failed to log on.',
    ...(options.inserts ? { StringInserts: Object.values(data) } : { EventData: data }),
  });
}

/** 4625's data as Fluent Bit types it (`LogonType` and `KeyLength` are `UInt32`). */
const FAILED_LOGON_TYPED = { ...FAILED_LOGON, LogonType: 3, KeyLength: 0 };
const SYSMON_PROCESS_TYPED = { ...SYSMON_PROCESS, ProcessId: 7412, ParentProcessId: 5120 };

describe("windows_event: Fluent Bit's shape", () => {
  it('parses a record into the same event as its nested form', () => {
    const cases = [
      [
        nested(4625, FAILED_LOGON_TYPED, {
          keywords: '0x8010000000000000',
          systemTime: '2026-10-22T02:14:07Z',
        }),
        fluentBit(4625, FAILED_LOGON_TYPED, { keywords: '0x8010000000000000' }),
      ],
      [
        nested(1, SYSMON_PROCESS_TYPED, SYSMON),
        fluentBit(1, SYSMON_PROCESS_TYPED, { ...SYSMON, keywords: '0x8000000000000000' }),
      ],
    ] as const;
    for (const [nestedLine, fluentBitLine] of cases) {
      const fromNested = parse(nestedLine);
      const fromFluentBit = parse(fluentBitLine);
      expect(fromFluentBit.message).toBe(fluentBitLine);
      expect({ ...fromFluentBit, message: '' }).toEqual({ ...fromNested, message: '' });
    }
  });

  it('reads a failed sign-in with its typed values as the Security log maps it', () => {
    const event = parse(fluentBit(4625, FAILED_LOGON_TYPED, { keywords: '0x8010000000000000' }));
    expect(event).toMatchObject({
      ts: '2026-10-22T02:14:07.000Z',
      host: 'ws-0187',
      action: 'windows_logon',
      outcome: 'failure',
      user: 'administrador',
      srcIp: '198.51.100.77',
      srcPort: 51234,
    });
    expect(event.fields).toMatchObject({ LogonType: 3, Status: '0xc000006d', EventID: 4625 });
  });

  it('keeps the record envelope out of the fields: only EventData is the event', () => {
    const event = parse(fluentBit(4625, FAILED_LOGON_TYPED));
    for (const key of ['Message', 'UserID', 'Qualifiers', 'EventRecordID', 'ProcessID', 'Task']) {
      expect(event.fields[key]).toBeUndefined();
    }
  });

  it('reads TimeCreated in any offset, and prefers Sysmon UtcTime', () => {
    const at = (timeCreated: string) =>
      parse(fluentBit(4624, FAILED_LOGON_TYPED, { timeCreated })).ts;
    expect(at('2026-10-21 21:14:07 -0500')).toBe('2026-10-22T02:14:07.000Z');
    expect(at('2026-10-22 07:44:07 +0530')).toBe('2026-10-22T02:14:07.000Z');
    expect(at('2026-10-22 02:14:07 +0000')).toBe('2026-10-22T02:14:07.000Z');
    expect(
      parse(
        fluentBit(1, SYSMON_PROCESS_TYPED, { ...SYSMON, timeCreated: '2026-10-21 21:00:00 -0500' }),
      ).ts,
    ).toBe('2026-10-22T02:14:07.501Z');
  });

  it('classifies a record whose data came without names, and keeps no data field', () => {
    const event = parse(
      fluentBit(4625, FAILED_LOGON_TYPED, { inserts: true, keywords: '0x8010000000000000' }),
    );
    expect(event).toMatchObject({ action: 'windows_logon', outcome: 'failure', host: 'ws-0187' });
    expect(event.user).toBeUndefined();
    expect(event.fields.TargetUserName).toBeUndefined();
    expect(event.fields.EventID).toBe(4625);
  });

  it('reads a record whose Keywords Fluent Bit wrote as the number 0 (none in the event)', () => {
    // pack.c writes a null Keywords variant as the integer 0, not as `0x` text.
    const record = JSON.parse(fluentBit(4625, FAILED_LOGON_TYPED)) as Record<string, unknown>;
    const line = JSON.stringify({ ...record, Keywords: 0 });
    expect(parse(line)).toMatchObject({
      action: 'windows_logon',
      outcome: 'failure',
      user: 'administrador',
      host: 'ws-0187',
    });
    expect(parse(line).fields.EventID).toBe(4625);
  });

  it('rejects a record whose envelope or data is not what Fluent Bit writes', () => {
    const record = JSON.parse(fluentBit(4625, FAILED_LOGON_TYPED)) as Record<string, unknown>;
    expect(rejection(JSON.stringify({ ...record, EventID: 'x' }))).toBe(
      'not a Windows event (EventID or EventData missing or invalid)',
    );
    expect(rejection(JSON.stringify({ ...record, EventData: 'x' }))).toBe(
      'not a Windows event (EventID or EventData missing or invalid)',
    );
    expect(rejection(JSON.stringify({ ...record, TimeCreated: '2026-10-21 21:14:07 -05' }))).toBe(
      'invalid timestamp',
    );
  });
});

describe('windows_event: Security log', () => {
  it('maps a failed sign-in (4625): the account, the remote address and the failure', () => {
    const event = parse(nested(4625, FAILED_LOGON, { keywords: '0x8010000000000000' }));
    expect(event).toMatchObject({
      ts: '2026-10-22T02:14:07.512Z',
      source: 'windows_event',
      host: 'ws-0187',
      logsources: [{ product: 'windows', service: 'security' }],
      category: 'authentication',
      action: 'windows_logon',
      outcome: 'failure',
      user: 'administrador',
      srcIp: '198.51.100.77',
      srcPort: 51234,
    });
    expect(event.fields).toMatchObject({
      EventID: 4625,
      Provider_Name: SECURITY.provider,
      Channel: 'Security',
      Computer: 'ws-0187',
      TargetUserName: 'administrador',
      LogonType: '3',
      'event.code': '4625',
      'user.name': 'administrador',
      'user.domain': 'WS-0187',
      'user.id': 'S-1-0-0',
      'source.ip': '198.51.100.77',
      // pySigma's audit pipeline: LogonId is SubjectLogonId for every Security event.
      LogonId: '0x0',
    });
    expect(event.fields['process.name']).toBeUndefined();
  });

  it('maps a successful sign-in (4624) and ignores "-" and loopback-free placeholders', () => {
    const event = parse(
      nested(4624, { ...FAILED_LOGON, IpAddress: '-', IpPort: '-', LogonType: '2' }),
    );
    expect(event).toMatchObject({
      action: 'windows_logon',
      outcome: 'success',
      user: 'administrador',
    });
    expect(event.srcIp).toBeUndefined();
    expect(event.srcPort).toBeUndefined();
  });

  it('lets the audit keywords decide the outcome (a failed password change, 4723)', () => {
    const data = {
      TargetUserName: 'j.mamani',
      TargetDomainName: 'ANDES',
      TargetSid: 'S-1-5-21-1-2-3-1105',
    };
    expect(parse(nested(4723, data, { keywords: '0x8010000000000000' })).outcome).toBe('failure');
    expect(parse(nested(4723, data)).outcome).toBe('success');
    expect(parse(winlogbeat(4723, data, { keywords: ['Audit Failure'] })).outcome).toBe('failure');
  });

  it('maps process creation (4688) to process_creation with the audit pipeline names', () => {
    const data = {
      SubjectUserSid: 'S-1-5-21-1-2-3-1105',
      SubjectUserName: 'j.mamani',
      SubjectDomainName: 'ANDES',
      SubjectLogonId: '0x5d3a1',
      NewProcessId: '0x1cf4',
      NewProcessName: 'C:\\Windows\\System32\\whoami.exe',
      TokenElevationType: '%%1938',
      ProcessId: '0x1400',
      CommandLine: 'whoami /priv',
      TargetUserSid: 'S-1-0-0',
      TargetUserName: '-',
      TargetDomainName: '-',
      TargetLogonId: '0x0',
      ParentProcessName: 'C:\\Windows\\System32\\cmd.exe',
      MandatoryLabel: 'S-1-16-8192',
    };
    const event = parse(nested(4688, data));
    expect(event).toMatchObject({
      logsources: [
        { product: 'windows', category: 'process_creation' },
        { product: 'windows', service: 'security' },
      ],
      category: 'process',
      action: 'process_start',
      outcome: 'success',
      // TargetUserName is "-" before Windows 10: the creator's account.
      user: 'j.mamani',
    });
    expect(event.fields).toMatchObject({
      Image: data.NewProcessName,
      ParentImage: data.ParentProcessName,
      LogonId: '0x5d3a1',
      CommandLine: 'whoami /priv',
      'process.executable': data.NewProcessName,
      'process.name': 'whoami.exe',
      'process.pid': 0x1cf4,
      'process.parent.name': 'cmd.exe',
      'process.parent.pid': 0x1400,
      'process.command_line': 'whoami /priv',
    });
    // Sysmon-only fields stay absent, so rules that need them do not match.
    expect(event.fields.OriginalFileName).toBeUndefined();
    const windows10 = parse(nested(4688, { ...data, TargetUserName: 'svc_backup' }));
    expect(windows10.user).toBe('svc_backup');
  });

  it('keeps a data key that already has an audit pipeline name', () => {
    const event = parse(nested(4688, { NewProcessName: 'C:\\a.exe', Image: 'C:\\b.exe' }));
    expect(event.fields.Image).toBe('C:\\b.exe');
  });

  it('maps account and group changes: the member of a group and the group itself', () => {
    const added = parse(
      nested(4732, {
        MemberName: 'CN=Ana Torres\\, Soporte,OU=TI,DC=andes,DC=example',
        MemberSid: 'S-1-5-21-1-2-3-1121',
        TargetUserName: 'Administrators',
        TargetDomainName: 'Builtin',
        TargetSid: 'S-1-5-32-544',
        SubjectUserName: 'j.mamani',
        SubjectDomainName: 'ANDES',
        SubjectLogonId: '0x5d3a1',
      }),
    );
    expect(added).toMatchObject({
      action: 'user_added_to_group',
      category: 'iam',
      user: 'Ana Torres, Soporte',
    });
    expect(added.fields).toMatchObject({
      'group.name': 'Administrators',
      'group.id': 'S-1-5-32-544',
      'user.id': 'S-1-5-21-1-2-3-1121',
    });
    const local = parse(
      nested(4732, {
        MemberName: '-',
        MemberSid: 'S-1-5-21-9-9-9-1013',
        TargetUserName: 'Administrators',
        TargetSid: 'S-1-5-32-544',
      }),
    );
    expect(local.user).toBeUndefined();
    expect(local.fields['user.id']).toBe('S-1-5-21-9-9-9-1013');
    const created = parse(
      nested(4720, {
        TargetUserName: 'soporte2',
        TargetDomainName: 'WS-0187',
        TargetSid: 'S-1-5-21-9-9-9-1013',
        SubjectUserName: 'j.mamani',
      }),
    );
    expect(created).toMatchObject({ action: 'user_created', user: 'soporte2' });
    const locked = parse(
      nested(4740, { TargetUserName: 'm.condori', TargetDomainName: 'WS-0142' }),
    );
    expect(locked).toMatchObject({ action: 'user_locked_out', category: 'iam', user: 'm.condori' });
  });

  it('reads the log cleared event (1102) from UserData, written by the event log service', () => {
    const userData = {
      LogFileCleared: {
        '#attributes': { xmlns: 'http://manifests.microsoft.com/win/2004/08/windows/eventlog' },
        SubjectUserSid: 'S-1-5-21-1-2-3-1105',
        SubjectUserName: 'j.mamani',
        SubjectDomainName: 'ANDES',
        SubjectLogonId: '0x5d3a1',
      },
    };
    const event = parse(nested(1102, null, { provider: 'Microsoft-Windows-Eventlog', userData }));
    expect(event).toMatchObject({
      logsources: [{ product: 'windows', service: 'security' }],
      category: 'configuration',
      action: 'audit_log_cleared',
      user: 'j.mamani',
    });
    expect(event.fields).toMatchObject({
      SubjectUserName: 'j.mamani',
      Provider_Name: 'Microsoft-Windows-Eventlog',
    });
    // Winlogbeat flattens user_data and names its element in xml_name.
    const { '#attributes': _attributes, ...children } = userData.LogFileCleared;
    const flatUserData = { xml_name: 'LogFileCleared', ...children };
    const fromWinlogbeat = parse(
      winlogbeat(1102, null, { provider: 'Microsoft-Windows-Eventlog', userData: flatUserData }),
    );
    expect({ ...fromWinlogbeat, message: '' }).toEqual({ ...event, message: '' });
  });

  it("reads another provider's Security event ID as `other`", () => {
    const event = parse(nested(4624, FAILED_LOGON, { provider: 'Microsoft-Windows-Eventlog' }));
    expect(event).toMatchObject({ action: 'other', category: 'other', outcome: 'success' });
    expect(event.logsources).toEqual([{ product: 'windows', service: 'security' }]);
    expect(parse(nested(4624, FAILED_LOGON, { channel: null })).action).toBe('windows_logon');
  });

  it('gives every Security event the audit pipeline names, even without an action', () => {
    const event = parse(
      nested(4657, {
        SubjectLogonId: '0x3e7',
        NewValue: '1',
        ObjectName: '\\REGISTRY\\MACHINE\\x',
      }),
    );
    expect(event).toMatchObject({ action: 'other', outcome: 'success' });
    expect(event.fields).toMatchObject({ Details: '1', LogonId: '0x3e7' });
  });

  it('has an action for every event of the table', () => {
    for (const id of SECURITY_EVENT_IDS) {
      const provider = id === 1102 ? 'Microsoft-Windows-Eventlog' : SECURITY.provider;
      expect(parse(nested(id, FAILED_LOGON, { provider })).action, String(id)).not.toBe('other');
    }
  });
});

describe('windows_event: Sysmon, PowerShell and other channels', () => {
  const data = { UtcTime: '2026-10-22 02:14:07.501', Image: 'C:\\x.exe', User: 'ANDES\\j.mamani' };

  it.each([
    [1, 'process_start', ['process_creation']],
    [2, 'file_time_change', ['file_change']],
    [3, 'network_connection', ['network_connection']],
    [4, 'sysmon_state_change', ['sysmon_status']],
    [5, 'process_end', ['process_termination']],
    [6, 'driver_load', ['driver_load']],
    [7, 'image_load', ['image_load']],
    [8, 'remote_thread_create', ['create_remote_thread']],
    [9, 'raw_disk_read', ['raw_access_thread']],
    [10, 'process_access', ['process_access']],
    [11, 'file_create', ['file_event']],
    [12, 'registry_change', ['registry_event']],
    [13, 'registry_value_set', ['registry_set', 'registry_event']],
    [14, 'registry_key_rename', ['registry_rename', 'registry_event']],
    [15, 'file_stream_create', ['create_stream_hash']],
    [16, 'sysmon_config_change', ['sysmon_status']],
    [17, 'pipe_create', ['pipe_created']],
    [18, 'pipe_connect', ['pipe_created']],
    [19, 'wmi_filter_register', ['wmi_event']],
    [20, 'wmi_consumer_register', ['wmi_event']],
    [21, 'wmi_binding_register', ['wmi_event']],
    [22, 'dns_query', ['dns_query']],
    [23, 'file_delete', ['file_delete']],
    [24, 'clipboard_change', ['clipboard_capture']],
    [25, 'process_tampering', ['process_tampering']],
    [26, 'file_delete_detected', ['file_delete_detected']],
    [27, 'file_block_executable', ['file_block_executable']],
    [28, 'file_block_shredding', ['file_block_shredding']],
    [29, 'file_executable_detected', ['file_executable_detected']],
    [255, 'sysmon_error', ['sysmon_error']],
  ] as const)('maps Sysmon event %i to %s', (id, action, categories) => {
    const event = parse(nested(id, data, SYSMON));
    expect(event.action).toBe(action);
    expect(event.logsources).toEqual([
      ...categories.map((category) => ({ product: 'windows', category })),
      { product: 'windows', service: 'sysmon' },
    ]);
    expect(event.user).toBe('j.mamani');
  });

  it('covers every Sysmon event ID of its table', () => {
    expect(SYSMON_EVENT_IDS).toHaveLength(30);
  });

  it.each([
    ['CreateKey', 'registry_key_create', 'registry_add'],
    ['DeleteKey', 'registry_key_delete', 'registry_delete'],
    ['DeleteValue', 'registry_value_delete', 'registry_delete'],
    ['deletevalue', 'registry_value_delete', 'registry_delete'],
  ])('reads event 12 with EventType %s as %s', (eventType, action, category) => {
    const event = parse(
      nested(12, { ...data, EventType: eventType, TargetObject: 'HKLM\\x' }, SYSMON),
    );
    expect(event.action).toBe(action);
    expect(event.logsources).toEqual([
      { product: 'windows', category },
      { product: 'windows', category: 'registry_event' },
      { product: 'windows', service: 'sysmon' },
    ]);
    expect(event.fields['registry.path']).toBe('HKLM\\x');
  });

  it('adds ECS keys for loaded images, DNS queries and deleted files', () => {
    expect(
      parse(nested(7, { ...data, ImageLoaded: 'C:\\Windows\\System32\\amsi.dll' }, SYSMON)).fields,
    ).toMatchObject({ 'dll.name': 'amsi.dll' });
    expect(
      parse(nested(22, { ...data, QueryName: 'proxy-01.andes-retail.example' }, SYSMON)).fields,
    ).toMatchObject({ 'dns.question.name': 'proxy-01.andes-retail.example' });
    expect(
      parse(nested(23, { ...data, TargetFilename: 'C:\\Users\\Public\\x.ps1' }, SYSMON)).fields,
    ).toMatchObject({ 'file.name': 'x.ps1' });
  });

  it('reads Sysmon by its provider even when the channel says otherwise', () => {
    expect(parse(nested(1, data, { provider: SYSMON.provider, channel: 'Security' })).action).toBe(
      'process_start',
    );
    expect(parse(nested(1, data, { provider: null, channel: SYSMON.channel })).action).toBe(
      'process_start',
    );
  });

  it('maps a PowerShell script block (4104) to ps_script; other PowerShell events by service', () => {
    const block = {
      MessageNumber: '1',
      MessageTotal: '1',
      ScriptBlockText: 'Get-Process',
      ScriptBlockId: '{1}',
      Path: '',
    };
    const ps = {
      provider: 'Microsoft-Windows-PowerShell',
      channel: 'Microsoft-Windows-PowerShell/Operational',
    };
    expect(parse(nested(4104, block, ps))).toMatchObject({
      action: 'powershell_script_block',
      category: 'process',
      logsources: [
        { product: 'windows', category: 'ps_script' },
        { product: 'windows', service: 'powershell' },
      ],
    });
    const core = parse(
      nested(4104, block, { provider: 'PowerShellCore', channel: 'PowerShellCore/Operational' }),
    );
    expect(core.action).toBe('powershell_script_block');
    expect(parse(nested(4103, block, ps))).toMatchObject({
      action: 'other',
      logsources: [{ product: 'windows', service: 'powershell' }],
    });
    // Without a channel, the provider tells where PowerShell writes.
    expect(parse(nested(4104, block, { provider: ps.provider, channel: null })).action).toBe(
      'powershell_script_block',
    );
  });

  it('gives other channels their Sigma service, and drops the spaces of their data names', () => {
    const defender = parse(
      nested(
        5007,
        {
          'Product Name': 'Microsoft Defender Antivirus',
          'New Value':
            'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\x = 0x0',
          NewValue: 'second',
        },
        {
          provider: 'Microsoft-Windows-Windows Defender',
          channel: 'Microsoft-Windows-Windows Defender/Operational',
        },
      ),
    );
    expect(defender.logsources).toEqual([{ product: 'windows', service: 'windefend' }]);
    expect(defender.fields.ProductName).toBe('Microsoft Defender Antivirus');
    // The first value of a name wins.
    expect(defender.fields.NewValue).toMatch(/Exclusions/);
    expect(defender).toMatchObject({ action: 'other', category: 'other', outcome: 'unknown' });

    const service = parse(
      nested(
        7045,
        { ServiceName: 'x', ImagePath: 'C:\\x.exe' },
        { provider: 'Service Control Manager', channel: 'System' },
      ),
    );
    expect(service.logsources).toEqual([{ product: 'windows', service: 'system' }]);
    expect(service.fields.Provider_Name).toBe('Service Control Manager');

    const bus = parse(
      nested(
        1,
        {},
        {
          provider: 'Microsoft-ServiceBus-Client',
          channel: 'microsoft-servicebus-client/operational',
        },
      ),
    );
    expect(bus.logsources).toEqual([
      { product: 'windows', service: 'servicebus-client' },
      { product: 'windows', service: 'microsoft-servicebus-client' },
    ]);
  });

  it('keeps the log a 104 event names as Channel, and its own channel apart', () => {
    const event = parse(
      nested(104, null, {
        provider: 'Microsoft-Windows-Eventlog',
        channel: 'System',
        userData: {
          LogFileCleared: {
            SubjectUserName: 'j.mamani',
            Channel: 'Windows PowerShell',
            BackupPath: '',
          },
        },
      }),
    );
    expect(event.fields.Channel).toBe('Windows PowerShell');
    expect(event.fields['winlog.channel']).toBe('System');
    expect(event.logsources).toEqual([{ product: 'windows', service: 'system' }]);
  });

  it('cannot tell where an event without provider or channel comes from', () => {
    const event = parse(nested(1, data, { provider: null, channel: null }));
    expect(event).toMatchObject({ action: 'other', logsources: [{ product: 'windows' }] });
    // The sysmon source type takes the same event for Sysmon, as it always has.
    expect(parseWith(sysmonParser, nested(1, data, { provider: null, channel: null })).action).toBe(
      'process_start',
    );
    expect(
      parse(nested(1, data, { provider: 'Someone', channel: 'Someone/Operational' })).logsources,
    ).toEqual([{ product: 'windows' }]);
  });

  it('never folds characters other than A to Z when it reads channel names', () => {
    const kelvin = parse(
      nested(1, data, { provider: null, channel: 'Microsoft-Windows-\u212Aernel-EventTracing' }),
    );
    expect(kelvin.logsources).toEqual([{ product: 'windows' }]);
    expect(parse(nested(1, data, { provider: null, channel: 'SECURITY' })).logsources).toEqual([
      { product: 'windows', service: 'security' },
    ]);
  });
});

describe('windows_event: stored events and limits', () => {
  it('gives the logsources that reading events back from the database rebuilds', () => {
    const lines = [
      nested(4625, FAILED_LOGON),
      nested(4688, { NewProcessName: 'C:\\a.exe' }),
      nested(1102, null, {
        provider: 'Microsoft-Windows-Eventlog',
        userData: { LogFileCleared: { SubjectUserName: 'x' } },
      }),
      nested(4624, FAILED_LOGON, { provider: 'Microsoft-Windows-Eventlog' }),
      nested(12, { UtcTime: '2026-10-22 02:14:07.501', EventType: 'CreateKey' }, SYSMON),
      nested(4104, { ScriptBlockText: 'x' }, { provider: 'PowerShellCore', channel: null }),
      nested(
        5007,
        {},
        { provider: 'x', channel: 'Microsoft-Windows-Windows Defender/Operational' },
      ),
      nested(1, {}, { provider: null, channel: null }),
      winlogbeat(4625, FAILED_LOGON),
    ];
    for (const line of lines) {
      const event = parse(line);
      expect(event.logsources).toEqual(logsourcesFor('windows_event', event.action, event.fields));
    }
  });

  it('keeps at most MAX_DATA_FIELDS fields from EventData and UserData together', () => {
    const many = Object.fromEntries(
      Array.from({ length: MAX_DATA_FIELDS }, (_, i) => [`F${i}`, i]),
    );
    const event = parse(nested(4624, many, { userData: { Extra: { Late: 'x' } } }));
    expect(event.fields.F0).toBe(0);
    expect(event.fields.Late).toBeUndefined();
  });

  it('keeps out data keys that are not field names, whatever the shape', () => {
    const hostile = {
      'event.code': '1',
      '@timestamp': 'x',
      __proto__: 'x',
      'process.name': 'x',
      'A B': 'kept',
    };
    const event = parse(winlogbeat(4625, { ...FAILED_LOGON, ...hostile }));
    expect(event.fields['event.code']).toBe('4625');
    expect(event.fields['process.name']).toBeUndefined();
    expect(event.fields.AB).toBe('kept');
    expect(Object.getPrototypeOf(event.fields)).toBe(Object.prototype);
  });

  it.each(['constructor', '__proto__', 'toString', 'hasOwnProperty'])(
    'finds nothing for a provider, channel or EventType named %s',
    (name) => {
      const sysmon = { UtcTime: '2026-10-22 02:14:07.501', EventType: name };
      expect(parse(nested(12, sysmon, SYSMON)).action).toBe('registry_change');
      expect(parse(nested(4624, FAILED_LOGON, { provider: name, channel: null }))).toMatchObject({
        action: 'other',
        logsources: [{ product: 'windows' }],
      });
      expect(parse(nested(4624, FAILED_LOGON, { provider: null, channel: name }))).toMatchObject({
        action: 'other',
        logsources: [{ product: 'windows' }],
      });
      const event = parse(nested(4624, { [name]: 'x', TargetUserName: 'a' }));
      expect(Object.getPrototypeOf(event.fields)).toBe(Object.prototype);
    },
  );

  it('reads the audit result of keyword masks and names', () => {
    expect(auditOfMask('0x8010000000000000')).toBe('failure');
    expect(auditOfMask('0x8020000000000000')).toBe('success');
    expect(auditOfMask('0x8000000000000000')).toBeUndefined();
    expect(auditOfMask('0xZZ')).toBeUndefined();
    expect(auditOfMask(`0x${'f'.repeat(17)}`)).toBeUndefined();
    expect(auditOfNames(['Audit Failure'])).toBe('failure');
    expect(auditOfNames(['audit success'])).toBe('success');
    expect(auditOfNames(['Classic'])).toBeUndefined();
  });

  it('reads the common name of a distinguished name', () => {
    expect(commonName('CN=Ana,OU=TI,DC=andes,DC=example')).toBe('Ana');
    expect(commonName('cn=Torres\\, Ana,DC=x')).toBe('Torres, Ana');
    expect(commonName('-')).toBeUndefined();
    expect(commonName(undefined)).toBeUndefined();
  });
});
