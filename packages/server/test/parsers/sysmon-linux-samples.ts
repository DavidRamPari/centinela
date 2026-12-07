/**
 * Sysmon for Linux events built from its documented format (S15), not recorded: the XML
 * that `outputxml.cpp` writes with pugixml, the field lists of SysmonCommon's
 * `manifest.xml` (schema 4.90) and the way rsyslog and journald store the message. Names
 * and addresses are placeholders, as `npm run captures:sanitize` would leave them
 * (`host01`, `user01`, `svc01`, documentation ranges). Recorded captures replace them
 * (docs/decisions/S15.md, S15-12).
 */

export const PROVIDER_GUID = '{ff032593-a8d3-4f13-b0d6-01fc615a0f97}';
export const ZERO_GUID = '{00000000-0000-0000-0000-000000000000}';

/** System's `Version` of each event, from the manifest. */
const VERSIONS: Readonly<Record<number, number>> = {
  1: 5,
  3: 5,
  4: 3,
  5: 3,
  9: 2,
  10: 3,
  11: 2,
  16: 3,
  23: 5,
  100: 1,
  255: 3,
};

export type DataPairs = ReadonlyArray<readonly [string, string]>;

/** XML text escaped as pugixml escapes text and attribute values. */
export function escapeXml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

export interface XmlOptions {
  computer?: string;
  systemTime?: string;
  recordId?: number;
  provider?: string;
}

/** One event as Sysmon for Linux writes it (raw pugixml output, no declaration). */
export function sysmonXml(eventId: number, data: DataPairs, options: XmlOptions = {}): string {
  const items = data
    .map(([name, value]) => `<Data Name="${escapeXml(name)}">${escapeXml(value)}</Data>`)
    .join('');
  return (
    `<Event><System><Provider Name="${options.provider ?? 'Linux-Sysmon'}" Guid="${PROVIDER_GUID}"/>` +
    `<EventID>${eventId}</EventID><Version>${VERSIONS[eventId] ?? 1}</Version>` +
    `<Level>${eventId === 255 ? 2 : 4}</Level><Task>${eventId}</Task><Opcode>0</Opcode>` +
    '<Keywords>0x8000000000000000</Keywords>' +
    `<TimeCreated SystemTime="${options.systemTime ?? '2026-10-21T19:03:12.131204000Z'}"/>` +
    `<EventRecordID>${options.recordId ?? 48211}</EventRecordID><Correlation/>` +
    '<Execution ProcessID="812" ThreadID="812"/><Channel>Linux-Sysmon/Operational</Channel>' +
    `<Computer>${options.computer ?? 'host01'}</Computer><Security UserId="0"/></System>` +
    `<EventData>${items}</EventData></Event>`
  );
}

/** The line rsyslog writes on Ubuntu 24.04 (RFC 3339 time, `sysmon` without a pid). */
export function syslogLine(
  xml: string,
  time = '2026-10-21T14:03:12.131204-05:00',
  host = 'host01',
): string {
  return `${time} ${host} sysmon: ${xml}`;
}

/** Process creation (event 1) with every field Sysmon for Linux writes. */
export function processCreate(overrides: Readonly<Record<string, string>> = {}): DataPairs {
  const fields: Record<string, string> = {
    RuleName: '-',
    UtcTime: '2026-10-21 19:03:12.127',
    ProcessGuid: '{5a2c9f10-e7a0-6718-c5a1-9b3e01560000}',
    ProcessId: '23210',
    Image: '/usr/bin/bash',
    FileVersion: '-',
    Description: '-',
    Product: '-',
    Company: '-',
    OriginalFileName: '-',
    CommandLine: 'bash -c whoami',
    CurrentDirectory: '/home/user01',
    User: 'user01',
    LogonGuid: '{5a2c9f10-0000-0000-e903-000000000000}',
    LogonId: '1001',
    TerminalSessionId: '4294967295',
    IntegrityLevel: 'no level',
    Hashes: '-',
    ParentProcessGuid: '{5a2c9f10-e79c-6718-15b6-5a1c3a550000}',
    ParentProcessId: '23207',
    ParentImage: '/usr/bin/python3.12',
    ParentCommandLine: 'python3 spawn.py',
    ParentUser: 'user01',
    ...overrides,
  };
  return Object.entries(fields);
}

/**
 * A child of a Java service, as Sysmon for Linux 1.4 logs it (microsoft/SysmonForLinux#253):
 * the JVM runs `main()` on a thread other than its first, so every child it starts is
 * created by a thread whose id is not a process id. Sysmon writes that thread id as
 * `ParentProcessId`, finds no process for it, and leaves the parent unresolved: the zero
 * GUID and `-` for the image, the command line and the user.
 */
export const JAVA_THREAD_CHILD: DataPairs = processCreate({
  UtcTime: '2026-10-21 19:05:40.903',
  ProcessGuid: '{5a2c9f10-e834-6718-0a7c-31c0b7550000}',
  ProcessId: '4402',
  Image: '/usr/bin/dash',
  CommandLine: '/bin/sh -c id',
  CurrentDirectory: '/opt/app',
  User: 'svc01',
  LogonGuid: '{5a2c9f10-0000-0000-eb03-000000000000}',
  LogonId: '1003',
  ParentProcessGuid: ZERO_GUID,
  ParentProcessId: '4121',
  ParentImage: '-',
  ParentCommandLine: '-',
  ParentUser: '-',
});

/** The same child as a fixed Sysmon would log it: the JVM as its parent. */
export const JAVA_CHILD_RESOLVED: DataPairs = processCreate({
  ...Object.fromEntries(JAVA_THREAD_CHILD),
  ParentProcessGuid: '{5a2c9f10-e6f2-6718-4f13-8de1a4550000}',
  ParentProcessId: '4120',
  ParentImage: '/usr/lib/jvm/java-17-openjdk-amd64/bin/java',
  ParentCommandLine: '/usr/bin/java -jar /opt/app/app.jar',
  ParentUser: 'svc01',
});

export const NETWORK_CONNECT: DataPairs = [
  ['RuleName', '-'],
  ['UtcTime', '2026-10-21 19:05:41.217'],
  ['ProcessGuid', '{5a2c9f10-e835-6718-8d3f-0f12c5550000}'],
  ['ProcessId', '4410'],
  ['Image', '/usr/bin/bash'],
  ['User', 'svc01'],
  ['Protocol', 'tcp'],
  ['Initiated', 'true'],
  ['SourceIsIpv6', 'false'],
  ['SourceIp', '10.20.0.50'],
  ['SourceHostname', '-'],
  ['SourcePort', '48122'],
  ['SourcePortName', '-'],
  ['DestinationIsIpv6', 'false'],
  ['DestinationIp', '203.0.113.120'],
  ['DestinationHostname', '-'],
  ['DestinationPort', '4444'],
  ['DestinationPortName', '-'],
];

export const FILE_CREATE: DataPairs = [
  ['RuleName', '-'],
  ['UtcTime', '2026-10-21 19:05:42.008'],
  ['ProcessGuid', '{5a2c9f10-e836-6718-11aa-0c3e91550000}'],
  ['ProcessId', '4415'],
  ['Image', '/usr/bin/wget'],
  ['TargetFilename', '/tmp/.cache-upd'],
  ['CreationUtcTime', '2026-10-21 19:05:42.008'],
  ['User', 'svc01'],
];

export const FILE_DELETE: DataPairs = [
  ['RuleName', '-'],
  ['UtcTime', '2026-10-21 19:05:50.441'],
  ['ProcessGuid', '{5a2c9f10-e83e-6718-77d0-e2a4c1550000}'],
  ['ProcessId', '4431'],
  ['User', 'svc01'],
  ['Image', '/usr/bin/rm'],
  ['TargetFilename', '/tmp/.cache-upd'],
  ['Hashes', '-'],
  ['IsExecutable', 'false'],
  ['Archived', 'false'],
];

export const PROCESS_TERMINATE: DataPairs = [
  ['RuleName', '-'],
  ['UtcTime', '2026-10-21 19:05:43.120'],
  ['ProcessGuid', '{5a2c9f10-e836-6718-11aa-0c3e91550000}'],
  ['ProcessId', '4415'],
  ['Image', '/usr/bin/wget'],
  ['User', 'svc01'],
];

export const RAW_ACCESS_READ: DataPairs = [
  ['RuleName', '-'],
  ['UtcTime', '2026-10-21 19:07:01.005'],
  ['ProcessGuid', '{5a2c9f10-e8b5-6718-3c11-7e0a5d550000}'],
  ['ProcessId', '5120'],
  ['Image', '/usr/bin/dd'],
  ['Device', '/dev/sda'],
  ['User', 'root'],
];

/** Sysmon for Linux writes event 10 for ptrace: here gdb attaching to the JVM. */
export const PROCESS_ACCESS: DataPairs = [
  ['RuleName', '-'],
  ['UtcTime', '2026-10-21 19:06:30.410'],
  ['SourceProcessGUID', '{5a2c9f10-e886-6718-2b7d-4c1f9e550000}'],
  ['SourceProcessId', '4602'],
  ['SourceThreadId', '4602'],
  ['SourceImage', '/usr/bin/gdb'],
  ['TargetProcessGUID', '{5a2c9f10-e1a2-6718-5c3e-8a0b6d550000}'],
  ['TargetProcessId', '2214'],
  ['TargetImage', '/usr/lib/jvm/java-17-openjdk-amd64/bin/java'],
  ['GrantedAccess', '0x10'],
  ['CallTrace', '-'],
  ['SourceUser', 'root'],
  ['TargetUser', 'svc01'],
];

export const STATE_CHANGE: DataPairs = [
  ['UtcTime', '2026-10-21 18:59:58.000'],
  ['State', 'Started'],
  ['Version', '1.4.0'],
  ['SchemaVersion', '4.90'],
];

export const CONFIG_CHANGE: DataPairs = [
  ['UtcTime', '2026-10-21 18:59:58.000'],
  ['Configuration', '/opt/sysmon/config.xml'],
  ['ConfigurationFileHash', '-'],
];

export const EBPF_LOAD: DataPairs = [
  ['RuleName', '-'],
  ['UtcTime', '2026-10-21 19:08:10.312'],
  ['ProcessGuid', '{5a2c9f10-e8fa-6718-9e41-58a7b2550000}'],
  ['ProcessId', '6001'],
  ['Image', '/usr/bin/bpftrace'],
  ['User', 'root'],
  ['BpfCommand', 'BPF_PROG_LOAD'],
  ['BpfProgramType', 'BPF_PROG_TYPE_KPROBE'],
  ['BpfProgramId', '311'],
  ['BpfProgramName', 'kprobe_execve'],
];

export const ERROR_REPORT: DataPairs = [
  ['UtcTime', '2026-10-21 19:09:00.000'],
  ['ID', 'Failed to open file'],
  ['Description', 'Failed to open /proc/6002/cmdline'],
];

/**
 * One entry as `journalctl -o json --all` writes it for a message sent through syslog().
 * `fields` replace or add keys; a key set to undefined is left out.
 */
export function journalEntry(
  fields: Readonly<Record<string, unknown>>,
  realtimeUs = '1792609392131204',
): string {
  const entry: Record<string, unknown> = {
    __CURSOR:
      's=6c1e0a3d5b8f4e2a9d7c1b0e3f5a7c9e;i=1a2b3;b=0f1e2d3c4b5a69788796a5b4c3d2e1f0;m=3b9aca00;t=65f1a2b3c4d5e;x=8d3c1f0e2b4a6978',
    __REALTIME_TIMESTAMP: realtimeUs,
    __MONOTONIC_TIMESTAMP: '1000000000',
    _BOOT_ID: '0f1e2d3c4b5a69788796a5b4c3d2e1f0',
    _TRANSPORT: 'syslog',
    PRIORITY: '6',
    SYSLOG_FACILITY: '4',
    SYSLOG_IDENTIFIER: 'sshd',
    SYSLOG_PID: '4123',
    SYSLOG_TIMESTAMP: 'Oct 21 14:03:12 ',
    MESSAGE: 'Accepted publickey for user01 from 10.20.0.10 port 51022 ssh2',
    _PID: '4123',
    _UID: '0',
    _GID: '0',
    _COMM: 'sshd',
    _EXE: '/usr/sbin/sshd',
    _CMDLINE: 'sshd: user01 [priv]',
    _CAP_EFFECTIVE: '1ffffffffff',
    _SYSTEMD_CGROUP: '/system.slice/ssh.service',
    _SYSTEMD_UNIT: 'ssh.service',
    _SYSTEMD_SLICE: 'system.slice',
    _SOURCE_REALTIME_TIMESTAMP: realtimeUs,
    _MACHINE_ID: '5a2c9f10b3e14c7d8e9f0a1b2c3d4e5f',
    _HOSTNAME: 'host01',
    _RUNTIME_SCOPE: 'system',
    ...fields,
  };
  for (const [key, value] of Object.entries(entry)) if (value === undefined) delete entry[key];
  return JSON.stringify(entry);
}

/** Sysmon's entry in the journal: identifier `sysmon`, facility `user`, no pid. */
export function sysmonJournalEntry(xml: string, extra: Readonly<Record<string, unknown>> = {}) {
  return journalEntry({
    SYSLOG_FACILITY: '1',
    SYSLOG_IDENTIFIER: 'sysmon',
    SYSLOG_PID: undefined,
    MESSAGE: xml,
    _PID: '812',
    _COMM: 'sysmon',
    _EXE: '/opt/sysmon/sysmon',
    _CMDLINE: '/opt/sysmon/sysmon -i /opt/sysmon/config.xml -service',
    _SYSTEMD_CGROUP: '/system.slice/sysmon.service',
    _SYSTEMD_UNIT: 'sysmon.service',
    ...extra,
  });
}
