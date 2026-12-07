/**
 * The inventory server `app-01` (S15): a Linux server running Andes Retail's inventory
 * service, a Java application, as the account `inventario`. It runs Sysmon for Linux,
 * whose events go to syslog and so to the systemd journal, and the journal is what the
 * server ships, exported with `journalctl -o json --all` (`journal.jsonl`, source
 * `journald`). The background (`background-app.ts`) and the scenario
 * (`scenarios-linux.ts`) write to the same journal through separate writers.
 */
import { ADDRESSES } from './catalog.js';
import { JournalWriter, type JournalSender } from './journal.js';
import type { JournalHost } from './model.js';
import type { LineCollector } from './output.js';
import { Random } from './prng.js';
import { LinuxSysmon, ROOT, type LinuxAccount, type LinuxProcess } from './sysmon-linux.js';

export const APP_HOST: JournalHost = 'app-01';
export const APP_ADDRESS = ADDRESSES.appServer;
/** PostgreSQL on db-01, which the inventory service uses. */
export const DATABASE = { ip: ADDRESSES.database, port: 5432 } as const;

export const SERVICE_ACCOUNT: LinuxAccount = { user: 'inventario', uid: 1010 };
export const SERVICE_HOME = '/opt/inventario';
export const JAVA = '/usr/lib/jvm/java-17-openjdk-amd64/bin/java';
export const JAVA_COMMAND_LINE =
  '/usr/bin/java -Xms512m -Xmx1g -jar /opt/inventario/inventario.jar --spring.profiles.active=prod';

/** The server booted a day and a half before the data starts. */
export function bootUs(startMs: number): number {
  return (startMs - 36 * 60 * 60 * 1000) * 1000;
}

/** First cursor sequence number and Sysmon record id of each writer of the journal. */
export const WRITERS = {
  background: { seqnum: 0x10000, record: 10_000 },
  scenario: { seqnum: 0x900000, record: 900_000 },
} as const;

export interface AppServer {
  journal: JournalWriter;
  sysmon: LinuxSysmon;
}

export function appServer(
  out: LineCollector,
  seed: number,
  startMs: number,
  writer: keyof typeof WRITERS,
): AppServer {
  const journal = new JournalWriter(out, APP_HOST, seed, bootUs(startMs), WRITERS[writer].seqnum);
  const sysmon = new LinuxSysmon(
    journal,
    Random.for(seed, `sysmon-linux:${APP_HOST}:${writer}`),
    WRITERS[writer].record,
  );
  return { journal, sysmon };
}

/** systemd, the parent of every service. */
export const SYSTEMD: LinuxProcess = {
  guid: '{00000000-0000-0000-0000-000000000001}',
  pid: 1,
  image: '/usr/lib/systemd/systemd',
  commandLine: '/sbin/init',
  cwd: '/',
  account: ROOT,
  session: 4294967295,
};

/** The Java service as Sysmon saw it start at boot (that event is before the data). */
export function bootJvm(sysmon: LinuxSysmon): LinuxProcess {
  return {
    guid: sysmon.knownGuid(2214),
    pid: 2214,
    image: JAVA,
    commandLine: JAVA_COMMAND_LINE,
    cwd: SERVICE_HOME,
    account: SERVICE_ACCOUNT,
    session: 4294967295,
  };
}

/** The cron daemon, which logs when it reloads a crontab. */
export const CRON_DAEMON: JournalSender = {
  pid: 1032,
  uid: 0,
  gid: 0,
  comm: 'cron',
  exe: '/usr/sbin/cron',
  cmdline: '/usr/sbin/cron -f -P',
  unit: 'cron.service',
};
