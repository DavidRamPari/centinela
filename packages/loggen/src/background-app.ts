/**
 * Background of the inventory server `app-01` (S15): its journal, Sysmon for Linux's events
 * among the rest. Like the workstations' background, it must not fire any rule at any
 * level (tested in `packages/server/test/detection/linux-server.test.ts`).
 *
 * - Every ten minutes cron runs the stock export as `inventario`: CRON's PAM session and its
 *   CMD line; Sysmon's process starts of `/bin/sh -c`, the export script it execs and the
 *   gzip the script runs; and the file gzip writes.
 * - Every 15 to 25 minutes the Java service opens a connection to PostgreSQL on db-01.
 * - On working days, once or twice between 09:00 and 18:00 Lima time, an administrator
 *   signs in from the bastion with a key, reads the service's log with journalctl and
 *   sometimes restarts the service with sudo, which starts a new Java process.
 *
 * Nothing here uses curl, wget, rm, find or the discovery commands SigmaHQ's Linux rules
 * look for, and no command line holds `/tmp/`.
 */
import { ADMINS, ADDRESSES, keyFingerprint } from './catalog.js';
import { FACILITY, PRIORITY, type JournalSender } from './journal.js';
import { US_PER_MS } from './linux.js';
import {
  APP_ADDRESS,
  APP_HOST,
  appServer,
  bootJvm,
  DATABASE,
  JAVA,
  JAVA_COMMAND_LINE,
  SERVICE_ACCOUNT,
  SERVICE_HOME,
  SYSTEMD,
  type AppServer,
} from './linux-server.js';
import type { Interval } from './model.js';
import type { LineCollector } from './output.js';
import { Random } from './prng.js';
import { ROOT, type LinuxAccount, type LinuxProcess } from './sysmon-linux.js';

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;
const LIMA_OFFSET_MS = -5 * HOUR_MS;
const S = 1_000_000;

const LOGIND: JournalSender = {
  pid: 655,
  uid: 0,
  gid: 0,
  comm: 'systemd-logind',
  exe: '/usr/lib/systemd/systemd-logind',
  cmdline: '/usr/lib/systemd/systemd-logind',
  unit: 'systemd-logind.service',
};

interface State {
  server: AppServer;
  rng: Random;
  /** Next process id: Linux hands them out in increasing order. */
  pid: number;
  jvm: LinuxProcess;
  session: number;
}

function nextPid(state: State, gap = 1): number {
  state.pid += gap + state.rng.int(0, 3);
  return state.pid;
}

/** Whole local days (Lima midnights, in UTC milliseconds) that overlap the interval. */
function limaDays(interval: Interval): number[] {
  const first = Math.floor((interval.fromMs + LIMA_OFFSET_MS) / DAY_MS) * DAY_MS - LIMA_OFFSET_MS;
  const days: number[] = [];
  for (let day = first; day < interval.toMs; day += DAY_MS) days.push(day);
  return days;
}

/** The stock export, every ten minutes on the minute. */
function exportJob(state: State, us: number): void {
  const { journal, sysmon } = state.server;
  const child = nextPid(state, 2);
  const cron: JournalSender = {
    pid: child,
    uid: 0,
    gid: 0,
    comm: 'cron',
    exe: '/usr/sbin/cron',
    cmdline: '/usr/sbin/CRON -f -P',
    unit: 'cron.service',
  };
  const say = (at: number, facility: number, message: string) =>
    journal.syslog(at, {
      identifier: 'CRON',
      pid: child,
      facility,
      priority: PRIORITY.info,
      message,
      sender: cron,
    });
  const { user, uid } = SERVICE_ACCOUNT;
  say(
    us,
    FACILITY.authpriv,
    `pam_unix(cron:session): session opened for user ${user}(uid=${uid}) by ${user}(uid=0)`,
  );
  say(us + 900, FACILITY.cron, `(${user}) CMD (/opt/inventario/bin/export-stock)`);

  const cronChild: LinuxProcess = {
    guid: sysmon.knownGuid(child),
    pid: child,
    image: '/usr/sbin/cron',
    commandLine: '/usr/sbin/CRON -f -P',
    cwd: '/var/spool/cron',
    account: ROOT,
    session: 4294967295,
  };
  let t = us + state.rng.int(2_000, 6_000);
  const shell = sysmon.start(
    t,
    {
      pid: nextPid(state),
      image: '/usr/bin/dash',
      commandLine: '/bin/sh -c /opt/inventario/bin/export-stock',
      cwd: SERVICE_HOME,
      account: SERVICE_ACCOUNT,
    },
    cronChild,
  );
  t += state.rng.int(1_000, 3_000);
  const script = sysmon.exec(
    t,
    shell,
    '/usr/bin/bash',
    '/bin/bash /opt/inventario/bin/export-stock',
    cronChild,
  );
  const stamp = new Date(Math.floor(us / US_PER_MS) + LIMA_OFFSET_MS)
    .toISOString()
    .slice(0, 16)
    .replace(/[-:]/g, '')
    .replace('T', '-');
  const csv = `/var/lib/inventario/export/stock-${stamp}.csv`;
  t += state.rng.int(400_000, 1_500_000);
  const gzip = sysmon.start(
    t,
    {
      pid: nextPid(state),
      image: '/usr/bin/gzip',
      commandLine: `gzip -9 ${csv}`,
      cwd: SERVICE_HOME,
      account: SERVICE_ACCOUNT,
    },
    script,
  );
  sysmon.fileCreate(t + state.rng.int(500, 2_000), gzip, `${csv}.gz`);
  say(
    t + state.rng.int(200_000, 600_000),
    FACILITY.authpriv,
    `pam_unix(cron:session): session closed for user ${user}`,
  );
}

/** A connection of the Java service's pool to PostgreSQL. */
function databaseConnection(state: State, us: number): void {
  state.server.sysmon.connect(us, state.jvm, {
    sourceIp: APP_ADDRESS,
    sourcePort: state.rng.int(32_768, 60_999),
    destinationIp: DATABASE.ip,
    destinationPort: DATABASE.port,
  });
}

/** An administrator's SSH session from the bastion. */
function adminSession(state: State, us: number): void {
  const { journal, sysmon } = state.server;
  const { rng } = state;
  const admin = rng.pick(ADMINS);
  const account: LinuxAccount = { user: admin.user, uid: admin.uid };
  const port = rng.int(40_000, 60_999);
  const sshdPid = nextPid(state, 5);
  const sshd: JournalSender = {
    pid: sshdPid,
    uid: 0,
    gid: 0,
    comm: 'sshd',
    exe: '/usr/sbin/sshd',
    cmdline: `sshd: ${admin.user} [priv]`,
    unit: 'ssh.service',
  };
  const ssh = (at: number, facility: number, message: string) =>
    journal.syslog(at, {
      identifier: 'sshd',
      pid: sshdPid,
      facility,
      priority: PRIORITY.info,
      message,
      sender: sshd,
    });
  state.session += 1;
  const session = state.session;
  let t = us;
  ssh(
    t,
    FACILITY.auth,
    `Accepted publickey for ${admin.user} from ${ADDRESSES.bastion} port ${port} ssh2: ED25519 ${keyFingerprint(rng)}`,
  );
  t += rng.int(3_000, 9_000);
  ssh(
    t,
    FACILITY.authpriv,
    `pam_unix(sshd:session): session opened for user ${admin.user}(uid=${admin.uid}) by ${admin.user}(uid=0)`,
  );
  journal.syslog(t + rng.int(1_000, 4_000), {
    identifier: 'systemd-logind',
    pid: LOGIND.pid,
    facility: FACILITY.auth,
    priority: PRIORITY.info,
    message: `New session ${session} of user ${admin.user}.`,
    sender: LOGIND,
  });

  const sessionSshd: LinuxProcess = {
    guid: sysmon.knownGuid(sshdPid + 2),
    pid: sshdPid + 2,
    image: '/usr/sbin/sshd',
    commandLine: `sshd: ${admin.user}@pts/0`,
    cwd: '/',
    account,
    session,
  };
  t += rng.int(40_000, 120_000);
  const shell = sysmon.start(
    t,
    {
      pid: nextPid(state, 3),
      image: '/usr/bin/bash',
      commandLine: '-bash',
      cwd: `/home/${admin.user}`,
      account,
      session,
    },
    sessionSshd,
  );
  t += rng.int(5, 40) * S;
  sysmon.start(
    t,
    {
      pid: nextPid(state),
      image: '/usr/bin/journalctl',
      commandLine: 'journalctl -u inventario --since -1h --no-pager',
      cwd: `/home/${admin.user}`,
      account,
      session,
    },
    shell,
  );

  if (rng.chance(0.4)) {
    t += rng.int(20, 90) * S;
    const sudoPid = nextPid(state);
    const sudo: JournalSender = {
      pid: sudoPid,
      uid: admin.uid,
      gid: admin.uid,
      comm: 'sudo',
      exe: '/usr/bin/sudo',
      cmdline: 'sudo systemctl restart inventario',
      unit: `session-${session}.scope`,
    };
    const sudoSay = (at: number, priority: number, message: string) =>
      journal.syslog(at, {
        identifier: 'sudo',
        pid: sudoPid,
        facility: FACILITY.authpriv,
        priority,
        message,
        sender: sudo,
      });
    const sudoProcess = sysmon.start(
      t,
      {
        pid: sudoPid,
        image: '/usr/bin/sudo',
        commandLine: 'sudo systemctl restart inventario',
        cwd: `/home/${admin.user}`,
        account,
        session,
      },
      shell,
    );
    sudoSay(
      t + rng.int(300_000, 900_000),
      PRIORITY.notice,
      `${admin.user.padStart(8)} : TTY=pts/0 ; PWD=/home/${admin.user} ; USER=root ; COMMAND=/usr/bin/systemctl restart inventario`,
    );
    t += rng.int(1_000_000, 1_400_000);
    sudoSay(
      t,
      PRIORITY.info,
      `pam_unix(sudo:session): session opened for user root(uid=0) by ${admin.user}(uid=${admin.uid})`,
    );
    sysmon.start(
      t + 5_000,
      {
        pid: nextPid(state),
        image: '/usr/bin/systemctl',
        commandLine: 'systemctl restart inventario',
        cwd: `/home/${admin.user}`,
        account: ROOT,
        session,
      },
      sudoProcess,
    );
    t += rng.int(2, 6) * S;
    state.jvm = sysmon.start(
      t,
      {
        pid: nextPid(state, 4),
        image: JAVA,
        commandLine: JAVA_COMMAND_LINE,
        cwd: SERVICE_HOME,
        account: SERVICE_ACCOUNT,
      },
      SYSTEMD,
    );
    sudoSay(
      t + rng.int(10_000, 60_000),
      PRIORITY.info,
      'pam_unix(sudo:session): session closed for user root',
    );
    databaseConnection(state, t + rng.int(8, 20) * S);
  }

  t += rng.int(60, 600) * S;
  ssh(
    t,
    FACILITY.auth,
    `Received disconnect from ${ADDRESSES.bastion} port ${port}:11: disconnected by user`,
  );
  ssh(
    t + 300,
    FACILITY.auth,
    `Disconnected from user ${admin.user} ${ADDRESSES.bastion} port ${port}`,
  );
  ssh(t + 900, FACILITY.authpriv, `pam_unix(sshd:session): session closed for user ${admin.user}`);
  journal.syslog(t + 2_000, {
    identifier: 'systemd-logind',
    pid: LOGIND.pid,
    facility: FACILITY.auth,
    priority: PRIORITY.info,
    message: `Removed session ${session}.`,
    sender: LOGIND,
  });
}

export function generateBackgroundApp(
  out: LineCollector,
  seed: number,
  startMs: number,
  intervals: readonly Interval[],
): void {
  const server = appServer(out, seed, startMs, 'background');
  const state: State = {
    server,
    rng: Random.for(seed, `background:${APP_HOST}`),
    pid: 3000,
    jvm: bootJvm(server.sysmon),
    session: 30,
  };
  // Events in time order across the run, so the process ids grow and a restarted Java
  // service is the one whose connections follow.
  const events: Array<{ us: number; run: () => void }> = [];
  for (const interval of intervals) {
    const firstJob = Math.ceil(interval.fromMs / (10 * MINUTE_MS)) * 10 * MINUTE_MS;
    for (let ms = firstJob; ms < interval.toMs; ms += 10 * MINUTE_MS) {
      const us = ms * US_PER_MS + 3_000 + state.rng.int(0, 400_000);
      events.push({ us, run: () => exportJob(state, us) });
    }
    for (
      let ms = interval.fromMs + state.rng.int(1, 15) * MINUTE_MS;
      ms < interval.toMs;
      ms += state.rng.int(15, 25) * MINUTE_MS
    ) {
      const us = ms * US_PER_MS + state.rng.int(0, 999_999);
      events.push({ us, run: () => databaseConnection(state, us) });
    }
    for (const day of limaDays(interval)) {
      const weekday = new Date(day - LIMA_OFFSET_MS).getUTCDay();
      if (weekday === 0 || weekday === 6) continue;
      const sessions = state.rng.int(1, 2);
      for (let i = 0; i < sessions; i += 1) {
        const ms = day + 9 * HOUR_MS + state.rng.int(0, 8 * 60) * MINUTE_MS;
        if (ms < interval.fromMs || ms + 20 * MINUTE_MS >= interval.toMs) continue;
        const us = ms * US_PER_MS + state.rng.int(0, 999_999);
        events.push({ us, run: () => adminSession(state, us) });
      }
    }
  }
  events.sort((a, b) => a.us - b.us);
  for (const event of events) event.run();
}
