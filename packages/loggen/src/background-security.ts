/**
 * Background Security log of the Windows workstations (S13). It must not trigger any rule
 * at any level, SigmaHQ's or Centinela's (tested like the Sysmon background).
 *
 * - All day: services start under SYSTEM (4624 type 5 with 4672), and the IT inventory
 *   server checks each workstation every four hours with its domain service account over
 *   the network (4624 type 3 from 10.20.0.60, with 4672).
 * - Working days, about 08:30 to 18:30 Lima time: the user signs in at the console after
 *   at most two mistyped passwords and unlocks the screen a few times (4624 type 7).
 *
 * Sign-outs (4634, 4647) and locks (4800) are left out: two informational SigmaHQ rules,
 * `win_security_user_logoff` and `win_security_workstation_was_locked`, match every one
 * of them by design (they exist to correlate during forensic work), and the background
 * must raise nothing (`docs/decisions/S13.md`, S13-09).
 *
 * Its streams are seeded apart from the Sysmon background, so the Sysmon files are the
 * same as before S13.
 */
import { DOMAIN } from './windows.js';
import type { Interval } from './model.js';
import { WINDOWS_HOSTS } from './model.js';
import type { LineCollector } from './output.js';
import { Random } from './prng.js';
import { US_PER_MS } from './linux.js';
import { DOMAIN_SID, LOGON_TYPE, securityWriter, type SecurityWriter } from './security-windows.js';

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;
/** Lima is UTC−05:00 all year. */
const LIMA_OFFSET_MS = -5 * HOUR_MS;

/** The IT inventory server and its account (10.20.0.0/24, ARCHITECTURE §4.3). */
export const INVENTORY = { ip: '10.20.0.60', workstation: 'INV-01', account: 'svc_inventario' };

function arrivals(rng: Random, fromMs: number, toMs: number, meanGapMs: number): number[] {
  const times: number[] = [];
  for (let t = fromMs + rng.exponential(meanGapMs); t < toMs; t += rng.exponential(meanGapMs)) {
    times.push(Math.floor(t));
  }
  return times;
}

const inside = (interval: Interval, ms: number) => ms >= interval.fromMs && ms < interval.toMs;

function services(w: SecurityWriter, rng: Random, interval: Interval): void {
  for (const t of arrivals(rng, interval.fromMs, interval.toMs, 35 * MINUTE_MS)) {
    const us = t * US_PER_MS + rng.int(0, 999);
    w.logon(us, LOGON_TYPE.service, w.system);
    w.specialPrivileges(us + rng.int(50, 400), w.system);
  }
}

function inventory(w: SecurityWriter, rng: Random, interval: Interval): void {
  const first = Math.ceil(interval.fromMs / (4 * HOUR_MS)) * 4 * HOUR_MS;
  for (let t = first + 17 * MINUTE_MS; t < interval.toMs; t += 4 * HOUR_MS) {
    const us = (t + rng.int(0, 90_000)) * US_PER_MS;
    const account = {
      name: INVENTORY.account,
      domain: DOMAIN,
      sid: `${DOMAIN_SID}-1650`,
      logonId: w.newLogonId(),
    };
    const remote = {
      ip: INVENTORY.ip,
      port: rng.int(49_152, 65_535),
      workstation: INVENTORY.workstation,
    };
    w.logon(us, LOGON_TYPE.network, account, remote);
    w.specialPrivileges(us + rng.int(100, 900), account);
  }
}

function workday(w: SecurityWriter, rng: Random, interval: Interval, day: number): void {
  const signIn = day + 8 * HOUR_MS + rng.int(25, 70) * MINUTE_MS;
  const leaves = day + 18 * HOUR_MS + rng.int(0, 40) * MINUTE_MS;
  const typos = rng.weighted([0, 1, 2], [16, 3, 1]);
  const user = w.user();
  const at = (ms: number) => ms * US_PER_MS + rng.int(0, 999);
  for (let i = typos; i > 0; i -= 1) {
    const ms = signIn - i * rng.int(4, 9) * 1000;
    if (inside(interval, ms)) w.logonFailed(at(ms), LOGON_TYPE.interactive, user);
  }
  if (inside(interval, signIn)) w.logon(at(signIn), LOGON_TYPE.interactive, user);
  // Back from lunch and a couple of short breaks: the screen is unlocked.
  for (const t of arrivals(rng, signIn + HOUR_MS, leaves - HOUR_MS, 2.5 * HOUR_MS)) {
    const back = t + rng.int(5, 60) * MINUTE_MS;
    if (inside(interval, back)) {
      w.logon(at(back), LOGON_TYPE.unlock, { ...user, logonId: w.newLogonId() });
    }
  }
}

function workdays(w: SecurityWriter, rng: Random, interval: Interval): void {
  const firstDay =
    Math.floor((interval.fromMs + LIMA_OFFSET_MS) / DAY_MS) * DAY_MS - LIMA_OFFSET_MS;
  for (let day = firstDay; day < interval.toMs; day += DAY_MS) {
    const weekday = new Date(day - LIMA_OFFSET_MS).getUTCDay();
    if (weekday === 0 || weekday === 6) continue;
    workday(w, rng, interval, day);
  }
}

export function generateBackgroundSecurity(
  out: LineCollector,
  seed: number,
  intervals: readonly Interval[],
): void {
  for (const host of WINDOWS_HOSTS) {
    const rng = Random.for(seed, `security:${host}`);
    const writer = securityWriter(out, host, rng);
    for (const interval of intervals) {
      services(writer, rng, interval);
      inventory(writer, rng, interval);
      workdays(writer, rng, interval);
    }
  }
}
