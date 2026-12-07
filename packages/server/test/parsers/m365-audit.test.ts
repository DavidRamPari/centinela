/**
 * `m365_audit` parser (ARCHITECTURE §4.9, S17) on records built from Microsoft's documented
 * format (`test/connectors/m365-records.ts`), with placeholder tenants, users and
 * documentation addresses: what each record becomes, the fields SigmaHQ's `m365` audit
 * rules read, and hostile records.
 */
import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor } from '../../src/db/logsources.js';
import { MAX_LINE_LENGTH, parserInputOf } from '../../src/parsers/index.js';
import {
  addressOf,
  creationTimeMs,
  m365Logsources,
  parseM365Audit,
} from '../../src/parsers/m365/index.js';
import {
  emailAddressOf,
  forwardingAddresses,
  forwardsOutside,
  looseAddressOf,
} from '../../src/parsers/m365/forwarding.js';
import { classifyOperation } from '../../src/parsers/m365/operations.js';
import type { IngestContext } from '../../src/pipeline/types.js';
import {
  DOMAINS,
  TENANT_ID,
  directoryChange,
  envelope,
  exchangeCmdlet,
  forwardingRule,
  roleGranted,
  signin,
} from '../connectors/m365-records.js';

const ctx: IngestContext = {
  source: 'm365_audit',
  host: 'm365-andes',
  receivedAt: new Date('2026-12-07T12:00:00Z'),
  timezone: 'America/Lima',
};

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;
const AT = new Date('2026-12-07T11:03:12Z');

function parse(line: string): Event {
  const result = parseM365Audit(line, ctx);
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  normalizedEventSchema.parse({
    ...result.event,
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ingestedAt: '2026-12-07T12:00:00.000Z',
  });
  return result.event;
}

function rejection(line: string): string {
  const result = parseM365Audit(line, ctx);
  if (result.ok) throw new Error('expected a rejection');
  return result.reason;
}

describe('m365_audit parser', () => {
  it('reads JSON objects, and is registered for its source', () => {
    expect(parserInputOf('m365_audit')).toBe('object');
  });

  it('reads a failed sign-in: account, address, AADSTS code and reason', () => {
    const event = parse(
      envelope(signin({ at: AT, user: 'Ana@Example.org', ip: '203.0.113.45', failed: true })),
    );
    expect(event).toMatchObject({
      ts: '2026-12-07T11:03:12.000Z',
      source: 'm365_audit',
      host: 'm365-andes',
      logsources: [{ product: 'm365', service: 'audit' }],
      category: 'authentication',
      action: 'm365_signin',
      outcome: 'failure',
      user: 'ana@example.org',
      srcIp: '203.0.113.45',
    });
    expect(event.fields).toMatchObject({
      'event.action': 'm365_signin',
      'event.outcome': 'failure',
      'user.name': 'ana@example.org',
      'source.ip': '203.0.113.45',
      'event.provider': 'AzureActiveDirectory',
      'event.code': '15',
      'organization.id': TENANT_ID,
      Operation: 'UserLoginFailed',
      UserId: 'Ana@Example.org',
      ErrorCode: '50126',
      LogonError: 'InvalidUserNameOrPassword',
      RequestType: 'Login:login',
      RecordType: 15,
    });
    expect(event.message).toContain('"Operation":"UserLoginFailed"');
    expect(event.message).not.toContain('"domains"');
  });

  it('takes a sign-in as failed only on what Microsoft says decides it', () => {
    const ok = signin({ at: AT, user: 'ana@example.org', ip: '198.51.100.7', failed: false });
    expect(parse(JSON.stringify(ok)).outcome).toBe('success');
    // "a value of Succeeded for ResultStatus indicates only that the HTTP operation was
    // successful": the logon result is in LogonError and ErrorCode.
    const withReason = { ...ok, LogonError: 'UserAccountNotFound' };
    expect(parse(JSON.stringify(withReason)).outcome).toBe('failure');
    expect(parse(JSON.stringify({ ...ok, ErrorCode: '50053' })).outcome).toBe('failure');
    expect(parse(JSON.stringify({ ...ok, ErrorCode: 0 })).outcome).toBe('success');
    expect(parse(JSON.stringify({ ...ok, Operation: 'UserLoginFailed' })).outcome).toBe('failure');
  });

  it('folds the account name so one account is one group however it was typed', () => {
    const lines = ['ANA@EXAMPLE.ORG', 'ana@example.org', 'Ana@Example.Org'].map((user) =>
      envelope(signin({ at: AT, user, ip: '203.0.113.45', failed: true })),
    );
    expect(new Set(lines.map((line) => parse(line).fields['user.name']))).toEqual(
      new Set(['ana@example.org']),
    );
    // Only A to Z fold: another letter is another name.
    expect(
      parse(envelope(signin({ at: AT, user: 'Ánä@example.org', ip: '203.0.113.45', failed: true })))
        .user,
    ).toBe('Ánä@example.org');
  });

  it('reads an administrator role granted, with the account and the role', () => {
    const event = parse(
      envelope(roleGranted(AT, 'Admin@example.org', 'Luis@Example.org', 'Global Administrator')),
    );
    expect(event).toMatchObject({
      category: 'iam',
      action: 'm365_role_member_added',
      outcome: 'success',
      user: 'admin@example.org',
    });
    expect(event.fields).toMatchObject({
      'user.target.name': 'luis@example.org',
      'm365.role': 'Global Administrator',
      'ModifiedProperties.Role.DisplayName.NewValue': 'Global Administrator',
      'ModifiedProperties.Role.DisplayName.OldValue': '',
      'event.code': '8',
    });
    expect(event.srcIp).toBeUndefined();
  });

  it('reads the second factor turned off or removed', () => {
    for (const operation of [
      'Disable Strong Authentication.',
      'disable strong authentication',
      'User deleted security info',
      'Admin deleted security info.',
    ]) {
      const event = parse(
        envelope(
          directoryChange({
            at: AT,
            operation,
            actor: 'admin@example.org',
            target: 'luis@example.org',
          }),
        ),
      );
      expect(event.category, operation).toBe('iam');
      expect(['m365_mfa_disabled', 'm365_mfa_method_removed'], operation).toContain(event.action);
    }
  });

  it('reads an inbox rule that forwards outside, with its addresses', () => {
    const event = parse(
      envelope(
        forwardingRule(AT, 'ana@example.org', 'SMTP:Drop@Mail.Example.NET; luis@example.org'),
      ),
    );
    expect(event).toMatchObject({
      category: 'configuration',
      action: 'm365_inbox_rule_created',
      outcome: 'success',
      user: 'ana@example.org',
      srcIp: '198.51.100.20',
    });
    expect(event.fields).toMatchObject({
      Operation: 'New-InboxRule',
      ForwardTo: 'SMTP:Drop@Mail.Example.NET; luis@example.org',
      'm365.forward_to': 'drop@mail.example.net, luis@example.org',
      'm365.forward_external': true,
      ClientIP: '198.51.100.20:51234',
    });
  });

  it('takes the organization domains and those below them as inside', () => {
    for (const to of [
      'luis@example.org',
      'luis@mail.example.org',
      'luis@example.onmicrosoft.com',
    ]) {
      const event = parse(envelope(forwardingRule(AT, 'ana@example.org', to, 'Set-InboxRule')));
      expect(event.action).toBe('m365_inbox_rule_changed');
      expect(event.fields['m365.forward_external'], to).toBe(false);
    }
    // `notexample.org` is not below `example.org`.
    const lookAlike = parse(envelope(forwardingRule(AT, 'ana@example.org', 'x@notexample.org')));
    expect(lookAlike.fields['m365.forward_external']).toBe(true);
  });

  it('without the connector, compares with the domain of the user who made the change', () => {
    const outside = parse(JSON.stringify(forwardingRule(AT, 'ana@example.org', 'x@example.net')));
    expect(outside.fields['m365.forward_external']).toBe(true);
    const inside = parse(JSON.stringify(forwardingRule(AT, 'ana@example.org', 'luis@example.org')));
    expect(inside.fields['m365.forward_external']).toBe(false);
  });

  it('reads mailbox forwarding set with Set-Mailbox', () => {
    const record = exchangeCmdlet({
      at: AT,
      operation: 'Set-Mailbox',
      user: 'admin@example.org',
      objectId: 'ana',
      parameters: [
        { Name: 'Identity', Value: 'ana' },
        { Name: 'ForwardingSmtpAddress', Value: 'smtp:copy@example.net' },
        { Name: 'DeliverToMailboxAndForward', Value: 'True' },
      ],
    });
    const event = parse(envelope(record));
    expect(event.action).toBe('m365_mailbox_changed');
    expect(event.fields).toMatchObject({
      'm365.forward_to': 'copy@example.net',
      'm365.forward_external': true,
    });
  });

  it('leaves the forwarding fields out when no address can be read', () => {
    const event = parse(envelope(forwardingRule(AT, 'ana@example.org', 'Luis Pérez')));
    expect(event.fields['m365.forward_to']).toBeUndefined();
    expect(event.fields['m365.forward_external']).toBeUndefined();
  });

  it('takes an address it cannot read for one outside the organization (S17-R10)', () => {
    // Whoever sets the forwarding chooses the address. One written so that it is not a
    // plain address must not pass for no forwarding at all.
    const outside: Array<[string, string]> = [
      ['drop@exämple.net', 'drop@xn--exmple-cua.net'],
      ['dröp@example.net', 'dröp@example.net'],
      ['用户@例子.广告', '用户@xn--fsqu00a.xn--4rr70v'],
      ['drop@example.net.', 'drop@example.net'],
      ['drop@example．net', 'drop@example.net'],
      ['drop@example.org@attacker.net', 'drop@example.org@attacker.net'],
      ['drop@[203.0.113.5]', 'drop@'],
      ['drop@localhost', 'drop@localhost'],
      ['a b@example.net', 'b@example.net'],
    ];
    for (const [typed, read] of outside) {
      const event = parse(envelope(forwardingRule(AT, 'ana@example.org', typed)));
      expect(event.fields['m365.forward_to'], typed).toBe(read);
      expect(event.fields['m365.forward_external'], typed).toBe(true);
    }
    // The organization's own domain is inside however it is written.
    for (const typed of ['luis@example.org.', 'luis@EXAMPLE．ORG', 'lüis@mail.example.org']) {
      const event = parse(envelope(forwardingRule(AT, 'ana@example.org', typed)));
      expect(event.fields['m365.forward_external'], typed).toBe(false);
    }
    // A recipient named without an address is still not one: a name, an alias, a lone sign.
    for (const typed of ['Luis Pérez', 'lperez', 'Ventas @ Lima', '@']) {
      const event = parse(envelope(forwardingRule(AT, 'ana@example.org', typed)));
      expect(event.fields['m365.forward_to'], typed).toBeUndefined();
      expect(event.fields['m365.forward_external'], typed).toBeUndefined();
    }
    expect(looseAddressOf('SMTP:Drop@Exämple.NET.')).toBe('drop@xn--exmple-cua.net');
    expect(looseAddressOf('no address')).toBeUndefined();
    expect(looseAddressOf('@')).toBeUndefined();
    expect(looseAddressOf(`${'x'.repeat(8000)}@example.net`)).toHaveLength(320);
    // A cut never leaves half a character, which PostgreSQL's jsonb would refuse.
    const cut = looseAddressOf(`${'x'.repeat(319)}😀😀@example.net`);
    expect(cut).toBe(`${'x'.repeat(319)}\uFFFD`);
    const stored = parse(
      envelope(forwardingRule(AT, 'ana@example.org', `${'x'.repeat(319)}😀😀@example.net`)),
    );
    expect(stored.fields['m365.forward_to']).toBe(cut);
    expect(forwardsOutside(['drop@'], DOMAINS, undefined)).toBe(true);
  });

  it('keeps any other record, as other, with its own fields', () => {
    // The first record of the API reference's sample (record type 9), with placeholders.
    const sample = {
      CreationTime: '2015-06-29T20:03:19',
      Id: '00000000-0000-4000-9000-0000000000f1',
      Operation: 'PasswordLogonInitialAuthUsingPassword',
      OrganizationId: TENANT_ID,
      RecordType: 9,
      ResultStatus: 'failed',
      UserKey: '0000000000000000@example.onmicrosoft.com',
      UserType: 0,
      Workload: 'AzureActiveDirectory',
      ClientIP: '192.0.2.21',
      ObjectId: 'admin@example.onmicrosoft.com',
      UserId: 'admin@example.onmicrosoft.com',
      AzureActiveDirectoryEventType: 0,
      ExtendedProperties: [
        { Name: 'LoginError', Value: '-2147217390;PP_E_BAD_PASSWORD;placeholder' },
      ],
      Client: 'Exchange',
      LoginStatus: -2147217390,
      UserDomain: 'example.onmicrosoft.com',
    };
    const event = parse(JSON.stringify(sample));
    expect(event).toMatchObject({
      ts: '2015-06-29T20:03:19.000Z',
      action: 'other',
      category: 'other',
      outcome: 'failure',
      srcIp: '192.0.2.21',
    });
    expect(event.fields).toMatchObject({
      LoginStatus: -2147217390,
      LoginError: '-2147217390;PP_E_BAD_PASSWORD;placeholder',
    });
  });

  it('rebuilds the logsources of a stored event as the parser gave them', () => {
    const event = parse(
      envelope(signin({ at: AT, user: 'a@example.org', ip: '192.0.2.1', failed: true })),
    );
    expect(logsourcesFor('m365_audit', event.action, event.fields)).toEqual(event.logsources);
    expect(m365Logsources()).toEqual([{ product: 'm365', service: 'audit' }]);
  });

  describe('time, addresses and operations', () => {
    it('reads CreationTime as UTC unless it carries an offset', () => {
      expect(creationTimeMs('2026-12-07T11:03:12')).toBe(Date.parse('2026-12-07T11:03:12Z'));
      expect(creationTimeMs('2026-12-07T11:03:12.1234567')).toBe(
        Date.parse('2026-12-07T11:03:12.123Z'),
      );
      expect(creationTimeMs('2026-12-07T06:03:12-05:00')).toBe(Date.parse('2026-12-07T11:03:12Z'));
      for (const bad of [
        '',
        'yesterday',
        '2026-13-01T00:00:00',
        '2026-02-30T00:00:00',
        '1792609392',
      ]) {
        expect(creationTimeMs(bad), bad).toBeUndefined();
      }
    });

    it('drops a port after an address and refuses what is not one', () => {
      expect(addressOf('203.0.113.7:4431')).toBe('203.0.113.7');
      expect(addressOf('[2001:db8::7]:4431')).toBe('2001:db8::7');
      expect(addressOf('2001:DB8::7')).toBe('2001:db8::7');
      expect(addressOf('::ffff:192.0.2.9')).toBe('192.0.2.9');
      for (const bad of ['', 'localhost', '999.1.1.1', '203.0.113.7:99999', '<script>']) {
        expect(addressOf(bad), bad).toBeUndefined();
      }
    });

    it('compares operations without regard to case or a final period', () => {
      expect(classifyOperation('Add member to role.').action).toBe('m365_role_member_added');
      expect(classifyOperation(' ADD MEMBER TO ROLE ').action).toBe('m365_role_member_added');
      expect(classifyOperation('Add member to role..').action).toBe('other');
      expect(classifyOperation('Add User.').action).toBe('m365_user_created');
      expect(classifyOperation('New-InboxRule').action).toBe('m365_inbox_rule_created');
      expect(classifyOperation('__proto__').action).toBe('other');
    });

    it('reads email addresses piece by piece', () => {
      expect(emailAddressOf('SMTP:Ana@Example.ORG')).toBe('ana@example.org');
      for (const bad of [
        'ana',
        'ana@',
        '@example.org',
        'a@b@example.org',
        'ana@example',
        'ana@-x.org',
      ]) {
        expect(emailAddressOf(bad), bad).toBeUndefined();
      }
      expect(
        forwardingAddresses([
          { name: 'ForwardTo', value: '"a@example.net","b@example.net"' },
          { name: 'RedirectTo', value: '<c@example.net>; a@example.net' },
          { name: 'ForwardAsAttachmentTo', value: 'd@example.net' },
          { name: 'From', value: 'e@example.net' },
          { name: 'ForwardTo', value: 7 },
        ]),
      ).toEqual(['a@example.net', 'b@example.net', 'c@example.net', 'd@example.net']);
      expect(forwardsOutside([], DOMAINS, 'ana@example.org')).toBeUndefined();
      expect(forwardsOutside(['x@example.net'], [], undefined)).toBeUndefined();
    });
  });

  describe('hostile records', () => {
    it('rejects what is not an audit record, with a reason', () => {
      expect(rejection('not json')).toBe('invalid JSON');
      expect(rejection('[1,2]')).toBe('not a JSON object');
      expect(rejection('{"Operation":"UserLoggedIn"}')).toBe('not a Microsoft 365 audit record');
      const ok = signin({ at: AT, user: 'a@example.org', ip: '192.0.2.1', failed: true });
      expect(rejection(JSON.stringify({ ...ok, RecordType: '15' }))).toBe(
        'not a Microsoft 365 audit record',
      );
      expect(rejection(JSON.stringify({ ...ok, CreationTime: 'soon' }))).toBe('invalid timestamp');
      expect(rejection(JSON.stringify({ m365: 'x' }))).toBe('invalid Microsoft 365 envelope');
      expect(rejection(JSON.stringify({ m365: ok, domains: ['not a domain'] }))).toBe(
        'invalid Microsoft 365 envelope',
      );
      expect(rejection(`{"a":"${'x'.repeat(MAX_LINE_LENGTH)}"}`)).toBe('line too long');
    });

    it('reads the envelope once: a record cannot bring its own domains', () => {
      const inner = {
        m365: forwardingRule(AT, 'ana@example.org', 'x@example.net'),
        domains: ['example.net'],
      };
      // The inner envelope is a record without the record's keys: it is refused.
      expect(rejection(JSON.stringify({ m365: inner, domains: DOMAINS }))).toBe(
        'not a Microsoft 365 audit record',
      );
      // A record's own `domains` key is a field, not the organization's domains.
      const record = {
        ...forwardingRule(AT, 'ana@example.org', 'x@example.net'),
        domains: ['example.net'],
      };
      expect(parse(envelope(record)).fields['m365.forward_external']).toBe(true);
    });

    it('stores hostile text as text: NUL, lone surrogates, markup and long values', () => {
      const record = {
        ...signin({
          at: AT,
          user: '<script>alert(1)</script>@example.org',
          ip: '192.0.2.1',
          failed: true,
        }),
        LogonError: `bad\u0000reason\ud800 ' OR 1=1--`,
        Long: 'x'.repeat(20_000),
        'bad key': 'kept out',
        'event.action': 'forged',
        __proto__x: 'kept out',
        ExtendedProperties: [
          { Name: 'host.name', Value: 'forged' },
          { Name: 'Operation', Value: 'forged' },
          { Name: 'Nested', Value: { a: 1 } },
          { Name: 'Valid', Value: 'kept' },
        ],
        ModifiedProperties: [{ Name: 'event.outcome', NewValue: 'success', OldValue: '' }],
      };
      const event = parse(envelope(record));
      expect(event.fields['LogonError']).toBe("bad�reason� ' OR 1=1--");
      expect(String(event.fields['Long'])).toHaveLength(8192);
      expect(event.fields['event.action']).toBe('m365_signin');
      expect(event.fields['event.outcome']).toBe('failure');
      expect(event.fields['host.name']).toBe('m365-andes');
      expect(event.fields['Operation']).toBe('UserLoginFailed');
      expect(event.fields['Valid']).toBe('kept');
      expect(event.fields['ModifiedProperties.event.outcome.NewValue']).toBe('success');
      expect(Object.keys(event.fields)).not.toEqual(
        expect.arrayContaining(['bad key', 'Nested', '__proto__x']),
      );
      expect(event.user).toBe('<script>alert(1)</script>@example.org');
      expect(event.message.length).toBeLessThanOrEqual(8192);
    });

    it('takes at most 256 fields from a record, in a bounded time', () => {
      const record: Record<string, unknown> = signin({
        at: AT,
        user: 'a@example.org',
        ip: '192.0.2.1',
        failed: true,
      });
      for (let i = 0; i < 1500; i += 1) record[`Extra${i}`] = i;
      record['Parameters'] = Array.from({ length: 1000 }, (_, i) => ({
        Name: `P${i}`,
        Value: 'x',
      }));
      const started = performance.now();
      const event = parse(JSON.stringify(record));
      expect(performance.now() - started).toBeLessThan(500);
      const fromRecord = Object.keys(event.fields).filter((key) => !key.includes('.'));
      expect(fromRecord.length).toBe(256);
    });

    it('stays linear on a forwarding value built to make a pattern backtrack', () => {
      const value = `${'a.'.repeat(4000)}@${'b-'.repeat(4000)}!`;
      const started = performance.now();
      const event = parse(envelope(forwardingRule(AT, 'ana@example.org', value)));
      expect(performance.now() - started).toBeLessThan(200);
      // Not a plain address, but it has an `@`: kept, cut, and outside (S17-R10).
      expect(event.fields['m365.forward_to']).toHaveLength(320);
      expect(event.fields['m365.forward_external']).toBe(true);
      // The longest value a line can carry, made of what an IDN conversion works hardest on.
      for (const domain of ['ä'.repeat(60_000), 'xn--'.repeat(15_000), '。'.repeat(60_000)]) {
        const long = performance.now();
        expect(looseAddressOf(`x@${domain}`)).toBeDefined();
        expect(performance.now() - long).toBeLessThan(200);
      }
    });
  });
});
