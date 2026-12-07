/**
 * Centinela's Microsoft 365 rules (S17, ARCHITECTURE §6.1): their metadata, and for each
 * rule records that fire it and records that must not, through the `m365_audit` parser and
 * the detector. Records follow Microsoft's documented format (`../connectors/m365-records.ts`).
 */
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { m365AuditParser } from '../../src/parsers/m365/index.js';
import { repoRoot } from '../../src/paths.js';
import {
  directoryChange,
  envelope,
  exchangeCmdlet,
  forwardingRule,
  roleGranted,
  signin,
  type AuditRecordJson,
} from '../connectors/m365-records.js';

const rulesDir = join(repoRoot, 'rules');
const ruleSet = loadRuleSet(rulesDir);
const nameOf = new Map(ruleSet.rules.map(({ meta }) => [meta.id, meta.name ?? meta.id]));
const byName = (name: string) => ruleSet.rules.find((r) => r.meta.name === name)?.meta;

const RECEIVED_AT = new Date('2026-12-07T12:00:00Z');
const START = Date.parse('2026-12-07T03:00:00Z');
const at = (seconds: number) => new Date(START + seconds * 1000);

/** Rule names that alert on the records (building blocks never do), in order. */
function alerting(records: readonly AuditRecordJson[], host = 'm365-andes'): string[] {
  const detector = createDetector({ rulesDir });
  const events: NormalizedEvent[] = records.map((record, i) => {
    const parsed = m365AuditParser.parse(envelope(record), {
      source: 'm365_audit',
      host,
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

const failures = (count: number, user = 'ana@example.org', everySeconds = 20) =>
  Array.from({ length: count }, (_, i) =>
    signin({ at: at(i * everySeconds), user, ip: `203.0.113.${10 + (i % 5)}`, failed: true }),
  );

describe('Microsoft 365 rules: metadata', () => {
  const base: Array<[string, string, boolean, string[]]> = [
    ['centinela-m365-signin-failure', 'low', true, ['T1110']],
    ['centinela-m365-signin-success', 'informational', true, ['T1078.004']],
    ['centinela-m365-mail-forwarding-external', 'high', false, ['T1114.003']],
    ['centinela-m365-admin-role-granted', 'high', false, ['T1098.003']],
    ['centinela-m365-mfa-removed', 'high', false, ['T1556.006']],
  ];

  it.each(base)(
    '%s: logsource, level, building block, techniques',
    (name, level, block, techniques) => {
      expect(byName(name)).toMatchObject({
        type: 'sigma',
        logsource: { product: 'm365', service: 'audit' },
        level,
        buildingBlock: block,
        techniques,
        supported: true,
        author: 'DavidRamPari',
        license: 'MIT',
        origin: 'centinela',
      });
      expect(byName(name)?.tactics.length).toBeGreaterThan(0);
    },
  );

  it('the two correlations group by account and connector', () => {
    const find = (name: string) => ruleSet.correlations.find((c) => c.meta.name === name);
    const bruteforce = find('centinela-m365-bruteforce');
    expect(bruteforce?.refs.map((id) => ruleSet.rule(id)?.meta.name)).toEqual([
      'centinela-m365-signin-failure',
    ]);
    expect(bruteforce).toMatchObject({
      type: 'event_count',
      groupBy: ['user.name', 'host.name'],
      timespanMs: 600_000,
      gte: 10,
      generate: false,
    });
    expect(bruteforce?.meta).toMatchObject({ level: 'high', techniques: ['T1110.001'] });
    const success = find('centinela-m365-bruteforce-success');
    expect(success?.refs.map((id) => ruleSet.rule(id)?.meta.name)).toEqual([
      'centinela-m365-bruteforce',
      'centinela-m365-signin-success',
    ]);
    expect(success).toMatchObject({
      type: 'temporal_ordered',
      groupBy: ['user.name', 'host.name'],
      timespanMs: 1_800_000,
      generate: false,
    });
    expect(success?.meta).toMatchObject({ level: 'high', techniques: ['T1110.001', 'T1078.004'] });
  });
});

describe('many failed sign-ins for one account', () => {
  it('fires on ten failures within ten minutes, from any addresses', () => {
    expect(alerting(failures(10))).toEqual(['centinela-m365-bruteforce']);
  });

  it('counts an account however its name was typed', () => {
    const records = failures(10).map((record, i) => ({
      ...record,
      UserId: i % 2 === 0 ? 'ANA@EXAMPLE.ORG' : 'ana@example.org',
    }));
    expect(alerting(records)).toEqual(['centinela-m365-bruteforce']);
  });

  it('does not fire on nine, on ten spread past the window, or on ten accounts once each', () => {
    expect(alerting(failures(9))).toEqual([]);
    expect(alerting(failures(10, 'ana@example.org', 70))).toEqual([]);
    const spray = Array.from({ length: 10 }, (_, i) =>
      signin({ at: at(i * 10), user: `user${i}@example.org`, ip: '203.0.113.9', failed: true }),
    );
    expect(alerting(spray)).toEqual([]);
  });

  it('does not add up the same account of two connectors (two organizations)', () => {
    const detector = createDetector({ rulesDir });
    const events = failures(10).map((record, i) => {
      const parsed = m365AuditParser.parse(envelope(record), {
        source: 'm365_audit',
        host: i % 2 === 0 ? 'm365-andes' : 'm365-otra',
        receivedAt: RECEIVED_AT,
        timezone: 'UTC',
      });
      if (!parsed.ok) throw new Error(parsed.reason);
      return {
        ...parsed.event,
        id: `01930f6e-8a4b-7c2d-9e1f-${String(i).padStart(12, '0')}`,
        ingestedAt: RECEIVED_AT.toISOString(),
      };
    });
    expect(events.flatMap((event) => detector.process(event))).toEqual([]);
  });
});

describe('a sign-in after the failures', () => {
  it('fires when the account signs in within thirty minutes of the brute force', () => {
    const records = [
      ...failures(12),
      signin({ at: at(600), user: 'Ana@example.org', ip: '198.51.100.70', failed: false }),
    ];
    expect(alerting(records)).toEqual([
      'centinela-m365-bruteforce',
      'centinela-m365-bruteforce-success',
    ]);
  });

  it('does not fire on a sign-in after a few typos, or long after the failures', () => {
    const typos = [
      ...failures(3),
      signin({ at: at(90), user: 'ana@example.org', ip: '198.51.100.70', failed: false }),
    ];
    expect(alerting(typos)).toEqual([]);
    const late = [
      ...failures(10),
      signin({
        at: at(200 + 31 * 60),
        user: 'ana@example.org',
        ip: '198.51.100.70',
        failed: false,
      }),
    ];
    expect(alerting(late)).toEqual(['centinela-m365-bruteforce']);
    const otherAccount = [
      ...failures(10),
      signin({ at: at(300), user: 'luis@example.org', ip: '198.51.100.70', failed: false }),
    ];
    expect(alerting(otherAccount)).toEqual(['centinela-m365-bruteforce']);
  });
});

describe('mail forwarded outside the organization', () => {
  it('fires on an inbox rule or a mailbox setting that forwards outside', () => {
    expect(alerting([forwardingRule(at(0), 'ana@example.org', 'drop@example.net')])).toEqual([
      'centinela-m365-mail-forwarding-external',
    ]);
    expect(
      alerting([forwardingRule(at(0), 'ana@example.org', 'drop@example.net', 'Set-InboxRule')]),
    ).toEqual(['centinela-m365-mail-forwarding-external']);
    const mailbox = exchangeCmdlet({
      at: at(0),
      operation: 'Set-Mailbox',
      user: 'admin@example.org',
      parameters: [
        { Name: 'Identity', Value: 'ana' },
        { Name: 'ForwardingSmtpAddress', Value: 'smtp:copy@example.net' },
      ],
    });
    expect(alerting([mailbox])).toEqual(['centinela-m365-mail-forwarding-external']);
  });

  it('fires on an address written so that it is not a plain one (S17-R10)', () => {
    for (const to of [
      'drop@exämple.net',
      'dröp@example.net',
      '用户@例子.广告',
      'drop@example.net.',
      'drop@example.org@attacker.net',
      'drop@[203.0.113.5]',
    ]) {
      expect(alerting([forwardingRule(at(0), 'ana@example.org', to)]), to).toEqual([
        'centinela-m365-mail-forwarding-external',
      ]);
    }
    // The organization's own domain written with a final dot, or a name without an address.
    expect(alerting([forwardingRule(at(0), 'ana@example.org', 'luis@example.org.')])).toEqual([]);
    expect(alerting([forwardingRule(at(0), 'ana@example.org', 'Ventas @ Lima')])).toEqual([]);
  });

  it('does not fire inside the organization, for a refused cmdlet, or without forwarding', () => {
    expect(alerting([forwardingRule(at(0), 'ana@example.org', 'luis@example.org')])).toEqual([]);
    expect(
      alerting([forwardingRule(at(0), 'ana@example.org', 'luis@sub.example.onmicrosoft.com')]),
    ).toEqual([]);
    const refused = {
      ...forwardingRule(at(0), 'ana@example.org', 'drop@example.net'),
      ResultStatus: 'False',
    };
    expect(alerting([refused])).toEqual([]);
    const moveOnly = exchangeCmdlet({
      at: at(0),
      operation: 'New-InboxRule',
      user: 'ana@example.org',
      parameters: [
        { Name: 'Name', Value: 'Newsletters' },
        { Name: 'MoveToFolder', Value: 'ana@example.org:\\Newsletters' },
      ],
    });
    expect(alerting([moveOnly])).toEqual([]);
    // A forwarding address in another parameter is not forwarding.
    const from = exchangeCmdlet({
      at: at(0),
      operation: 'New-InboxRule',
      user: 'ana@example.org',
      parameters: [{ Name: 'From', Value: 'drop@example.net' }],
    });
    expect(alerting([from])).toEqual([]);
  });
});

describe('an administrator role granted', () => {
  it('fires when an account is added to a role', () => {
    expect(
      alerting([
        roleGranted(at(0), 'admin@example.org', 'mallory@example.org', 'Global Administrator'),
      ]),
    ).toEqual(['centinela-m365-admin-role-granted']);
  });

  it('does not fire on a refused change, a removal or another directory change', () => {
    const refused = {
      ...roleGranted(at(0), 'admin@example.org', 'x@example.org', 'Global Administrator'),
      ResultStatus: 'Failed',
    };
    expect(alerting([refused])).toEqual([]);
    for (const operation of ['Remove member from role.', 'Add user.', 'Update user.']) {
      expect(
        alerting([
          directoryChange({
            at: at(0),
            operation,
            actor: 'admin@example.org',
            target: 'x@example.org',
          }),
        ]),
        operation,
      ).toEqual([]);
    }
  });
});

describe('a second factor removed', () => {
  it('fires when MFA is turned off or a method deleted', () => {
    for (const operation of [
      'Disable Strong Authentication.',
      'User deleted security info',
      'Admin deleted security info',
    ]) {
      expect(
        alerting([
          directoryChange({
            at: at(0),
            operation,
            actor: 'admin@example.org',
            target: 'ana@example.org',
          }),
        ]),
        operation,
      ).toEqual(['centinela-m365-mfa-removed']);
    }
  });

  it('does not fire when MFA is turned on, a method added, or the change refused', () => {
    for (const operation of ['Enable Strong Authentication.', 'User registered security info']) {
      expect(
        alerting([
          directoryChange({
            at: at(0),
            operation,
            actor: 'admin@example.org',
            target: 'ana@example.org',
          }),
        ]),
        operation,
      ).toEqual([]);
    }
    const refused = directoryChange({
      at: at(0),
      operation: 'Disable Strong Authentication.',
      actor: 'admin@example.org',
      target: 'ana@example.org',
      status: 'Failed',
    });
    expect(alerting([refused])).toEqual([]);
  });
});

describe('ordinary activity', () => {
  it('alerts on nothing: sign-ins, a few typos, inside forwarding and routine changes', () => {
    const records = [
      signin({ at: at(0), user: 'ana@example.org', ip: '198.51.100.7', failed: false }),
      ...failures(2, 'luis@example.org'),
      signin({ at: at(60), user: 'luis@example.org', ip: '198.51.100.8', failed: false }),
      forwardingRule(at(120), 'ana@example.org', 'luis@example.org'),
      directoryChange({
        at: at(180),
        operation: 'Update user.',
        actor: 'admin@example.org',
        target: 'ana@example.org',
      }),
      directoryChange({
        at: at(240),
        operation: 'Reset user password.',
        actor: 'admin@example.org',
        target: 'ana@example.org',
      }),
    ];
    expect(alerting(records)).toEqual([]);
  });
});
