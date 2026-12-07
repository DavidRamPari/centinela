/**
 * The systemd journal of a Linux server (S15), one entry per line as
 * `journalctl -o json --all` exports it: the journal's address fields (`__CURSOR`,
 * `__REALTIME_TIMESTAMP`, `__MONOTONIC_TIMESTAMP`, `_BOOT_ID`), the fields a program sends
 * through syslog() (`PRIORITY`, `SYSLOG_FACILITY`, `SYSLOG_IDENTIFIER`, `SYSLOG_PID`,
 * `SYSLOG_TIMESTAMP`, `MESSAGE`) and the trusted fields journald adds about the sender
 * (`_PID`, `_UID`, `_COMM`, `_EXE`, `_CMDLINE`, `_SYSTEMD_UNIT`, `_HOSTNAME`, ...), in the
 * order journalctl prints them. Every value is text, as journalctl writes it.
 *
 * Machine and boot ids, and the cursor's sequence id, come from the seed: random-looking,
 * like real ones, and the same in every run.
 */
import type { JournalHost } from './model.js';
import type { LineCollector } from './output.js';
import { Random } from './prng.js';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
/** Lima, UTC−05:00 all year: the servers' local time. */
const LIMA_OFFSET_MS = -5 * 60 * 60 * 1000;

/** syslog facilities and priorities, by name. */
export const FACILITY = { kern: 0, user: 1, daemon: 3, auth: 4, cron: 9, authpriv: 10 } as const;
export const PRIORITY = { notice: 5, info: 6 } as const;

/** What journald knows about the process that sent an entry. */
export interface JournalSender {
  pid: number;
  uid: number;
  gid: number;
  comm: string;
  exe: string;
  cmdline: string;
  /** systemd unit, `ssh.service`; user sessions run in `session-N.scope`. */
  unit: string;
}

export interface SyslogEntry {
  identifier: string;
  /** The pid in the tag (`sshd[4123]:`); programs that do not log one have none. */
  pid?: number;
  facility: number;
  priority: number;
  message: string;
  sender: JournalSender;
}

/** `Oct 21 14:03:12 `: the RFC 3164 time journald keeps, local time, with its space. */
export function syslogTimestamp(us: number): string {
  const local = new Date(Math.floor(us / 1000) + LIMA_OFFSET_MS);
  const pad = (n: number) => String(n).padStart(2, '0');
  const day = String(local.getUTCDate()).padStart(2, ' ');
  return (
    `${MONTHS[local.getUTCMonth()] ?? 'Jan'} ${day} ` +
    `${pad(local.getUTCHours())}:${pad(local.getUTCMinutes())}:${pad(local.getUTCSeconds())} `
  );
}

export class JournalWriter {
  private seqnum: number;
  private readonly seqnumId: string;
  private readonly bootId: string;
  private readonly machineId: string;
  private readonly rng: Random;

  /**
   * Writers of one host share its ids (they are the same journal); `firstSeqnum` keeps the
   * cursors of separate writers (background and scenarios) apart.
   */
  constructor(
    private readonly out: LineCollector,
    readonly host: JournalHost,
    seed: number,
    private readonly bootUs: number,
    firstSeqnum: number,
  ) {
    const ids = Random.for(seed, `journal:${host}:ids`);
    this.machineId = ids.hex(32);
    this.bootId = ids.hex(32);
    this.seqnumId = ids.hex(32);
    this.seqnum = firstSeqnum;
    this.rng = Random.for(seed, `journal:${host}:${firstSeqnum}`);
  }

  /** The first eight hex digits of the machine id: Sysmon's machine part of its GUIDs. */
  get machinePrefix(): string {
    return this.machineId.slice(0, 8);
  }

  /**
   * One entry a program sent through syslog() at `sentUs`; journald receives it a few
   * hundred microseconds later. `lineUs`, the event time the file is sorted by, defaults
   * to `sentUs`.
   */
  syslog(sentUs: number, e: SyslogEntry, lineUs = sentUs): void {
    const receivedUs = sentUs + this.rng.int(40, 400);
    const monotonicUs = receivedUs - this.bootUs;
    this.seqnum += 1;
    const cursor =
      `s=${this.seqnumId};i=${this.seqnum.toString(16)};b=${this.bootId};` +
      `m=${monotonicUs.toString(16)};t=${receivedUs.toString(16)};x=${this.rng.hex(16)}`;
    const entry: Record<string, string> = {
      __CURSOR: cursor,
      __REALTIME_TIMESTAMP: String(receivedUs),
      __MONOTONIC_TIMESTAMP: String(monotonicUs),
      _BOOT_ID: this.bootId,
      _TRANSPORT: 'syslog',
      PRIORITY: String(e.priority),
      SYSLOG_FACILITY: String(e.facility),
      SYSLOG_IDENTIFIER: e.identifier,
      ...(e.pid === undefined ? {} : { SYSLOG_PID: String(e.pid) }),
      SYSLOG_TIMESTAMP: syslogTimestamp(sentUs),
      MESSAGE: e.message,
      _PID: String(e.sender.pid),
      _UID: String(e.sender.uid),
      _GID: String(e.sender.gid),
      _COMM: e.sender.comm,
      _EXE: e.sender.exe,
      _CMDLINE: e.sender.cmdline,
      _SYSTEMD_CGROUP: e.sender.unit.endsWith('.scope')
        ? `/user.slice/user-${e.sender.uid}.slice/${e.sender.unit}`
        : `/system.slice/${e.sender.unit}`,
      _SYSTEMD_UNIT: e.sender.unit,
      _SYSTEMD_SLICE: e.sender.unit.endsWith('.scope')
        ? `user-${e.sender.uid}.slice`
        : 'system.slice',
      _SOURCE_REALTIME_TIMESTAMP: String(sentUs),
      _MACHINE_ID: this.machineId,
      _HOSTNAME: this.host,
      _RUNTIME_SCOPE: 'system',
    };
    this.out.journal(this.host, lineUs, JSON.stringify(entry));
  }
}
