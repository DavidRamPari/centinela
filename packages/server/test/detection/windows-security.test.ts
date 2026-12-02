/**
 * Centinela's Windows Security rules (S13) on hand-built Security log events through the
 * `windows_event` parser and the detector: the sign-in family that mirrors SSH's, the
 * cleared log and the account added to the local Administrators group.
 */
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { windowsEventParser } from '../../src/parsers/windows/index.js';
import { repoRoot } from '../../src/paths.js';

const rulesDir = join(repoRoot, 'rules');
const RECEIVED_AT = new Date('2026-10-26T00:00:00Z');
const START = Date.parse('2026-10-22T02:00:00Z');

const ruleSet = loadRuleSet(rulesDir);
const nameOf = new Map(ruleSet.rules.map(({ meta }) => [meta.id, meta.name ?? meta.id]));

function securityLine(
  eventId: number,
  atMs: number,
  data: Record<string, string>,
  options: { provider?: string; computer?: string; userData?: boolean } = {},
): string {
  const body = options.userData ? { UserData: { LogFileCleared: data } } : { EventData: data };
  return JSON.stringify({
    Event: {
      System: {
        Provider: {
          '#attributes': { Name: options.provider ?? 'Microsoft-Windows-Security-Auditing' },
        },
        EventID: eventId,
        Keywords: eventId === 4625 ? '0x8010000000000000' : '0x8020000000000000',
        TimeCreated: { '#attributes': { SystemTime: new Date(atMs).toISOString() } },
        Channel: 'Security',
        Computer: options.computer ?? 'ws-0187',
      },
      ...body,
    },
  });
}

const logon = (eventId: 4624 | 4625, atMs: number, ip: string, user = 'administrador') =>
  securityLine(eventId, atMs, {
    TargetUserSid: 'S-1-0-0',
    TargetUserName: user,
    TargetDomainName: 'WS-0187',
    LogonType: ip === '-' ? '2' : '3',
    IpAddress: ip,
    IpPort: ip === '-' ? '-' : '50123',
    ...(eventId === 4625 ? { Status: '0xc000006d', SubStatus: '0xc000006a' } : {}),
  });

/** Rule names that alert on the lines (building blocks never do), in order. */
function alerting(lines: readonly string[]): string[] {
  const detector = createDetector({ rulesDir });
  const events: NormalizedEvent[] = lines.map((line, i) => {
    const parsed = windowsEventParser.parse(line, {
      source: 'windows_event',
      host: 'unknown',
      receivedAt: RECEIVED_AT,
      timezone: 'UTC',
    });
    if (!parsed.ok) throw new Error(`rejected: ${parsed.reason}`);
    return {
      ...parsed.event,
      id: `01930f6e-8a4b-7c2d-9e1f-${i.toString(16).padStart(12, '0')}`,
      ingestedAt: RECEIVED_AT.toISOString(),
    };
  });
  const candidates = events.flatMap((event) => detector.process(event));
  const last = events[events.length - 1];
  if (last) candidates.push(...detector.flush(new Date(last.ts)));
  return candidates.map((c) => nameOf.get(c.rule.id) ?? c.rule.id);
}

const failures = (count: number, ip: string, everyMs = 5_000) =>
  Array.from({ length: count }, (_, i) => logon(4625, START + i * everyMs, ip));

describe('Windows sign-in family', () => {
  it('ten failures from one address against one host within five minutes are a brute force', () => {
    expect(alerting(failures(10, '198.51.100.77'))).toContain('centinela-win-bruteforce');
    expect(alerting(failures(9, '198.51.100.77'))).not.toContain('centinela-win-bruteforce');
    // Spread over more than five minutes, they are not.
    expect(alerting(failures(10, '198.51.100.77', 40_000))).not.toContain(
      'centinela-win-bruteforce',
    );
  });

  it('a success from that address afterwards is a compromised account', () => {
    const lines = [...failures(12, '198.51.100.77'), logon(4624, START + 90_000, '198.51.100.77')];
    const fired = alerting(lines);
    expect(fired).toContain('centinela-win-bruteforce');
    expect(fired).toContain('centinela-win-bruteforce-success');
  });

  it('typos and successes without a brute force alert on nothing of the family', () => {
    const lines = [
      logon(4625, START, '10.20.10.87'),
      logon(4625, START + 4_000, '10.20.10.87'),
      logon(4624, START + 9_000, '10.20.10.87'),
    ];
    const fired = alerting(lines);
    expect(fired.filter((name) => name.startsWith('centinela-win-'))).toEqual([]);
  });

  it('failures at the console carry no address and never add up', () => {
    expect(alerting(failures(30, '-'))).not.toContain('centinela-win-bruteforce');
  });

  it('failures against two hosts do not add up', () => {
    const lines = Array.from({ length: 10 }, (_, i) =>
      securityLine(
        4625,
        START + i * 5_000,
        {
          TargetUserName: 'administrador',
          IpAddress: '198.51.100.77',
          IpPort: '50123',
          LogonType: '3',
        },
        { computer: i % 2 === 0 ? 'ws-0187' : 'ws-0142' },
      ),
    );
    expect(alerting(lines)).not.toContain('centinela-win-bruteforce');
  });
});

describe('Windows rules that alert on their own', () => {
  it('the Security log cleared (1102 from the event log service)', () => {
    const cleared = securityLine(
      1102,
      START,
      {
        SubjectUserSid: 'S-1-5-21-1-2-3-1105',
        SubjectUserName: 'j.mamani',
        SubjectDomainName: 'ANDES',
        SubjectLogonId: '0x5d3a1',
      },
      { provider: 'Microsoft-Windows-Eventlog', userData: true },
    );
    expect(alerting([cleared])).toContain('centinela-win-audit-log-cleared');
    // The same event ID from another provider is not the cleared log.
    const other = securityLine(
      1102,
      START,
      { SubjectUserName: 'j.mamani' },
      { provider: 'Someone' },
    );
    expect(alerting([other])).not.toContain('centinela-win-audit-log-cleared');
  });

  const added = (group: string, sid: string) =>
    securityLine(4732, START, {
      MemberName: '-',
      MemberSid: 'S-1-5-21-9-9-9-1013',
      TargetUserName: group,
      TargetDomainName: 'Builtin',
      TargetSid: sid,
      SubjectUserName: 'j.mamani',
      SubjectDomainName: 'ANDES',
      SubjectLogonId: '0x5d3a1',
    });

  it.each([
    ['Administrators', 'S-1-5-32-544', true],
    // Spanish Windows names the group differently; the SID is the same.
    ['Administradores', 'S-1-5-32-544', true],
    ['Remote Desktop Users', 'S-1-5-32-555', false],
  ])('an account added to %s (%s)', (group, sid, expected) => {
    expect(
      alerting([added(group, sid)]).includes('centinela-win-local-admin-group-member-added'),
    ).toBe(expected);
  });
});
