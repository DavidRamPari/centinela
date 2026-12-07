/**
 * Sysmon for Linux's events (S15), as its `outputxml.cpp` formats them with pugixml and
 * sends them to syslog as `sysmon`, here into the server's journal: process creation (ID
 * 1), network connection (3) and file creation (11), with every field of SysmonCommon's
 * manifest (schema 4.90) in its order. Times are UTC (`UtcTime: 2026-10-21 14:36:05.123`).
 *
 * GUIDs follow Sysmon's layout: the machine part, the event's seconds and a start key.
 * Linux has no version information or integrity levels, so those fields are `-` and
 * `no level`; `LogonId` is the login uid, which `LogonGuid` carries too.
 *
 * A process started by a thread other than its parent's first is logged as Sysmon for
 * Linux 1.4 logs it (microsoft/SysmonForLinux#253): the thread id as `ParentProcessId`, the
 * zero GUID and `-` for the parent's image, command line and user. Every child of a Java
 * service is such a process, because the JVM runs `main()` on its second thread.
 */
import { FACILITY, PRIORITY, type JournalSender, type JournalWriter } from './journal.js';
import { US_PER_MS } from './linux.js';
import type { Random } from './prng.js';

const PROVIDER_GUID = '{ff032593-a8d3-4f13-b0d6-01fc615a0f97}';
const ZERO_GUID = '{00000000-0000-0000-0000-000000000000}';
/** No audit session: daemons and everything cron or systemd starts. */
export const NO_SESSION = 4294967295;

/** The Sysmon daemon, as journald sees it. */
export const SYSMON_DAEMON: JournalSender = {
  pid: 812,
  uid: 0,
  gid: 0,
  comm: 'sysmon',
  exe: '/opt/sysmon/sysmon',
  cmdline: '/opt/sysmon/sysmon -i /opt/sysmon/config.xml -service',
  unit: 'sysmon.service',
};

export interface LinuxAccount {
  user: string;
  uid: number;
}

export const ROOT: LinuxAccount = { user: 'root', uid: 0 };

/** A process Sysmon has seen start. */
export interface LinuxProcess {
  guid: string;
  pid: number;
  image: string;
  commandLine: string;
  cwd: string;
  account: LinuxAccount;
  session: number;
}

export interface ProcessSpec {
  pid: number;
  image: string;
  commandLine: string;
  cwd: string;
  account: LinuxAccount;
  session?: number;
}

/** A parent Sysmon could not resolve: the id of the thread that created the process. */
export interface UnresolvedParent {
  threadId: number;
}

function escapeXml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function pad(value: number, width = 2): string {
  return String(value).padStart(width, '0');
}

/** `2026-10-21 14:36:05.123` (UTC). */
function utcTime(us: number): string {
  const d = new Date(Math.floor(us / US_PER_MS));
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.` +
    pad(d.getUTCMilliseconds(), 3)
  );
}

/** `2026-10-21T14:36:05.123456000Z`: nanoseconds, as Sysmon's `SystemTime`. */
function systemTime(us: number): string {
  const d = new Date(Math.floor(us / US_PER_MS));
  const micros = pad(((us % 1_000_000) + 1_000_000) % 1_000_000, 6);
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.${micros}000Z`
  );
}

const hex4 = (value: number) => (value & 0xffff).toString(16).padStart(4, '0');

export class LinuxSysmon {
  private record: number;

  constructor(
    private readonly journal: JournalWriter,
    private readonly rng: Random,
    firstRecord: number,
  ) {
    this.record = firstRecord;
  }

  /** `{machine-ssss-SSSS-kkkk-kkkkkkkk0000}`: Sysmon's process GUID. */
  private processGuid(us: number): string {
    const seconds = Math.floor(us / 1_000_000);
    const key = this.rng.hex(12);
    return (
      `{${this.journal.machinePrefix}-${hex4(seconds)}-${hex4(seconds >>> 16)}-` +
      `${key.slice(0, 4)}-${key.slice(4)}0000}`
    );
  }

  /** The GUID of a process Sysmon saw start before the data does (its event is not here). */
  knownGuid(pid: number): string {
    const key = this.rng.hex(8);
    return `{${this.journal.machinePrefix}-${this.rng.hex(4)}-${this.rng.hex(4)}-${hex4(pid)}-${key}0000}`;
  }

  /** The logon GUID of a login uid: its two low bytes, little-endian, after the machine. */
  private logonGuid(uid: number): string {
    const le = `${hex4(uid).slice(2)}${hex4(uid).slice(0, 2)}`;
    return `{${this.journal.machinePrefix}-0000-0000-${le}-000000000000}`;
  }

  private write(us: number, eventId: number, version: number, data: Array<[string, string]>) {
    this.record += 1;
    const writtenUs = us + this.rng.int(800, 6_000);
    const items = data
      .map(([name, value]) => `<Data Name="${name}">${escapeXml(value)}</Data>`)
      .join('');
    const xml =
      `<Event><System><Provider Name="Linux-Sysmon" Guid="${PROVIDER_GUID}"/>` +
      `<EventID>${eventId}</EventID><Version>${version}</Version><Level>4</Level>` +
      `<Task>${eventId}</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>` +
      `<TimeCreated SystemTime="${systemTime(writtenUs)}"/>` +
      `<EventRecordID>${this.record}</EventRecordID><Correlation/>` +
      `<Execution ProcessID="${SYSMON_DAEMON.pid}" ThreadID="${SYSMON_DAEMON.pid}"/>` +
      `<Channel>Linux-Sysmon/Operational</Channel><Computer>${this.journal.host}</Computer>` +
      `<Security UserId="0"/></System><EventData>${items}</EventData></Event>`;
    this.journal.syslog(
      writtenUs + this.rng.int(50, 300),
      {
        identifier: 'sysmon',
        facility: FACILITY.user,
        priority: PRIORITY.info,
        message: xml,
        sender: SYSMON_DAEMON,
      },
      us,
    );
  }

  /** Process creation: `parent` is a process Sysmon has seen, or an unresolved thread. */
  start(us: number, spec: ProcessSpec, parent: LinuxProcess | UnresolvedParent): LinuxProcess {
    const process: LinuxProcess = {
      guid: this.processGuid(us),
      pid: spec.pid,
      image: spec.image,
      commandLine: spec.commandLine,
      cwd: spec.cwd,
      account: spec.account,
      session: spec.session ?? NO_SESSION,
    };
    const resolved = 'guid' in parent;
    this.write(us, 1, 5, [
      ['RuleName', '-'],
      ['UtcTime', utcTime(us)],
      ['ProcessGuid', process.guid],
      ['ProcessId', String(process.pid)],
      ['Image', process.image],
      ['FileVersion', '-'],
      ['Description', '-'],
      ['Product', '-'],
      ['Company', '-'],
      ['OriginalFileName', '-'],
      ['CommandLine', process.commandLine],
      ['CurrentDirectory', process.cwd],
      ['User', process.account.user],
      ['LogonGuid', this.logonGuid(process.account.uid)],
      ['LogonId', String(process.account.uid & 0xffff)],
      ['TerminalSessionId', String(process.session)],
      ['IntegrityLevel', 'no level'],
      ['Hashes', '-'],
      ['ParentProcessGuid', resolved ? parent.guid : ZERO_GUID],
      ['ParentProcessId', String(resolved ? parent.pid : parent.threadId)],
      ['ParentImage', resolved ? parent.image : '-'],
      ['ParentCommandLine', resolved ? parent.commandLine : '-'],
      ['ParentUser', resolved ? parent.account.user : '-'],
    ]);
    return process;
  }

  /** A program replacing its own image (`exec` without `fork`): same pid, a new GUID. */
  exec(
    us: number,
    process: LinuxProcess,
    image: string,
    commandLine: string,
    parent: LinuxProcess | UnresolvedParent,
  ) {
    return this.start(
      us,
      {
        pid: process.pid,
        image,
        commandLine,
        cwd: process.cwd,
        account: process.account,
        session: process.session,
      },
      parent,
    );
  }

  /** An outgoing TCP connection (`Initiated: true`). */
  connect(
    us: number,
    process: LinuxProcess,
    c: { sourceIp: string; sourcePort: number; destinationIp: string; destinationPort: number },
  ): void {
    this.write(us, 3, 5, [
      ['RuleName', '-'],
      ['UtcTime', utcTime(us)],
      ['ProcessGuid', process.guid],
      ['ProcessId', String(process.pid)],
      ['Image', process.image],
      ['User', process.account.user],
      ['Protocol', 'tcp'],
      ['Initiated', 'true'],
      ['SourceIsIpv6', 'false'],
      ['SourceIp', c.sourceIp],
      ['SourceHostname', '-'],
      ['SourcePort', String(c.sourcePort)],
      ['SourcePortName', '-'],
      ['DestinationIsIpv6', 'false'],
      ['DestinationIp', c.destinationIp],
      ['DestinationHostname', '-'],
      ['DestinationPort', String(c.destinationPort)],
      ['DestinationPortName', '-'],
    ]);
  }

  /** A file the process created. */
  fileCreate(us: number, process: LinuxProcess, target: string): void {
    this.write(us, 11, 2, [
      ['RuleName', '-'],
      ['UtcTime', utcTime(us)],
      ['ProcessGuid', process.guid],
      ['ProcessId', String(process.pid)],
      ['Image', process.image],
      ['TargetFilename', target],
      ['CreationUtcTime', utcTime(us)],
      ['User', process.account.user],
    ]);
  }
}
