/**
 * Windows Security log scenarios (S13), mirroring the SSH family on the workstations:
 *
 * - `windows-bruteforce` (`ws-0187`): Remote Desktop exposed by mistake; 60 network
 *   sign-ins fail for `administrador`, `admin` and `soporte` from 198.51.100.77 in about
 *   three minutes.
 * - `windows-bruteforce-success` (`ws-0142`): 24 failures for the local support account
 *   `soporte` from 203.0.113.88, then the right password. In the same session the
 *   attacker creates `soporte2`, adds it to the local Administrators group
 *   (`local-admin-added`) and clears the Security log (`audit-log-cleared`).
 *
 * Addresses are documentation ranges and every account is fictional.
 */
import { US_PER_SECOND } from './linux.js';
import { Random } from './prng.js';
import type { ScenarioContext, ScenarioMeta } from './scenarios.js';
import { LOGON_TYPE, securityWriter, type Account } from './security-windows.js';

const S = US_PER_SECOND;

const RDP_GUESSER = '198.51.100.77';
const SUPPORT_GUESSER = '203.0.113.88';

export const SECURITY_SCENARIOS: readonly ScenarioMeta[] = [
  {
    id: 'windows-bruteforce',
    host: 'ws-0187',
    techniques: ['T1110.001'],
    entities: { ips: [RDP_GUESSER], users: ['administrador', 'admin', 'soporte'] },
    expected: ['centinela-win-bruteforce'],
  },
  {
    id: 'windows-bruteforce-success',
    host: 'ws-0142',
    techniques: ['T1110.001', 'T1078'],
    entities: { ips: [SUPPORT_GUESSER], users: ['soporte'] },
    expected: ['centinela-win-bruteforce', 'centinela-win-bruteforce-success'],
  },
  {
    id: 'local-admin-added',
    host: 'ws-0142',
    techniques: ['T1136.001', 'T1098.007'],
    // A local account added to a group has no name in event 4732, only its SID.
    entities: { ips: [], users: [] },
    expected: [
      'centinela-win-local-admin-group-member-added',
      'win_security_user_added_to_local_administrators',
    ],
  },
  {
    id: 'audit-log-cleared',
    host: 'ws-0142',
    techniques: ['T1685.005'],
    entities: { ips: [], users: ['soporte'] },
    expected: ['centinela-win-audit-log-cleared', 'win_security_audit_log_cleared'],
  },
];

/** When each chain starts, in hours after the start of a 3-day run (Lima night). */
export const SECURITY_SCHEDULE_HOURS: Readonly<Record<string, number>> = {
  'windows-bruteforce': 33.4,
  /** windows-bruteforce-success, then local-admin-added and audit-log-cleared. */
  'windows-bruteforce-success': 57.8,
};

/** Guesses spread over `durationUs`, a client port per attempt as NTLM tools do. */
function guesses(
  rng: Random,
  startUs: number,
  count: number,
  durationUs: number,
  attempt: (us: number, port: number, i: number) => void,
): number {
  const step = durationUs / count;
  let us = startUs;
  for (let i = 0; i < count; i += 1) {
    us = startUs + Math.round(i * step) + rng.int(0, Math.max(1, Math.round(step / 2)));
    attempt(us, rng.int(49_152, 65_535), i);
  }
  return us;
}

function rdpBruteforce(ctx: ScenarioContext, startUs: number): void {
  const rng = Random.for(ctx.seed, 'scenario:windows-bruteforce');
  const w = securityWriter(ctx.out('windows-bruteforce'), 'ws-0187', rng);
  // `admin` does not exist on the workstation: Windows reports an unknown user name.
  const targets: Array<[Account, string]> = [
    [w.local('administrador', 500), '0xc000006a'],
    [w.local('admin', 0), '0xc0000064'],
    [w.local('soporte', 1001), '0xc000006a'],
  ];
  guesses(rng, startUs, 60, 180 * S, (us, port, i) => {
    const [target, subStatus] = targets[i % targets.length] as [Account, string];
    const remote = { ip: RDP_GUESSER, port, workstation: '-' };
    w.logonFailed(us, LOGON_TYPE.network, target, remote, subStatus);
  });
}

function supportCompromise(ctx: ScenarioContext, startUs: number): void {
  const rng = Random.for(ctx.seed, 'scenario:windows-support-chain');
  const ws = 'ws-0142' as const;
  const remote = (port: number) => ({ ip: SUPPORT_GUESSER, port, workstation: 'KALI' });

  const brute = securityWriter(ctx.out('windows-bruteforce-success'), ws, rng);
  const support = brute.local('soporte', 1001);
  const lastGuess = guesses(rng, startUs, 24, 150 * S, (us, port) => {
    brute.logonFailed(us, LOGON_TYPE.network, support, remote(port));
  });
  const signInUs = lastGuess + rng.int(8, 25) * S;
  brute.logon(signInUs, LOGON_TYPE.network, support, remote(rng.int(49_152, 65_535)));
  brute.specialPrivileges(signInUs + rng.int(200, 900), support);

  const admin = securityWriter(ctx.out('local-admin-added'), ws, rng);
  const created = admin.local('soporte2', 1003);
  const createdUs = signInUs + rng.int(90, 150) * S;
  admin.userCreated(createdUs, created, support);
  admin.addedToAdministrators(createdUs + rng.int(3, 9) * S, created, support);

  const cleared = securityWriter(ctx.out('audit-log-cleared'), ws, rng);
  const clearedUs = createdUs + rng.int(240, 420) * S;
  cleared.logCleared(clearedUs, support);
  // The attacker's network session ends.
  cleared.logoff(clearedUs + rng.int(20, 60) * S, LOGON_TYPE.network, support);
}

export const SECURITY_SCENARIO_GENERATORS: Readonly<
  Record<string, (ctx: ScenarioContext, startUs: number) => void>
> = {
  'windows-bruteforce': rdpBruteforce,
  'windows-bruteforce-success': supportCompromise,
};
