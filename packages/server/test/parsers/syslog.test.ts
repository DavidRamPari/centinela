/**
 * `syslog` parser (ARCHITECTURE §4.5): RFC 5424 and RFC 3164 headers, file lines, the
 * collector's envelope, logsources by product and facility, Linux messages classified as
 * auth.log lines, and hostile input.
 */
import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor } from '../../src/db/logsources.js';
import { parseLinuxAuth } from '../../src/parsers/linux-auth.js';
import { parserInputOf } from '../../src/parsers/index.js';
import { parseSyslog, serviceOfProgram, syslogLogsources } from '../../src/parsers/syslog/index.js';
import { readSyslogHeader, splitStructuredData } from '../../src/parsers/syslog/header.js';
import type { IngestContext } from '../../src/pipeline/types.js';

const ctx: IngestContext = {
  source: 'syslog',
  host: 'fallback-host',
  receivedAt: new Date('2026-10-21T19:05:00Z'),
  timezone: 'UTC',
};

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;

function parse(line: string, context: IngestContext = ctx): Event {
  const result = parseSyslog(line, context);
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  normalizedEventSchema.parse({
    ...result.event,
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ingestedAt: '2026-10-21T19:05:00.000Z',
  });
  return result.event;
}

function rejection(line: string): string {
  const result = parseSyslog(line, ctx);
  if (result.ok) throw new Error('expected a rejection');
  return result.reason;
}

/** The collector's envelope around one message. */
const envelope = (message: string, extra: Record<string, unknown> = {}) =>
  JSON.stringify({ message, product: 'linux', transport: 'tcp', peer: '10.0.4.7', ...extra });

describe('syslog parser', () => {
  it('reads envelopes whole, so it takes objects', () => {
    expect(parserInputOf('syslog')).toBe('object');
  });

  describe('RFC 5424', () => {
    it('reads the example of RFC 5424 §6.5 with a BOM before the message', () => {
      const line =
        "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - ﻿'su root' failed for lonvick on /dev/pts/8";
      const event = parse(line);
      expect(event.ts).toBe('2003-10-11T22:14:15.003Z');
      expect(event.host).toBe('mymachine.example.com');
      expect(event.message).toBe(line);
      expect(event.fields).toMatchObject({
        'log.syslog.priority': 34,
        'log.syslog.facility.code': 4,
        'log.syslog.facility.name': 'auth',
        'log.syslog.severity.code': 2,
        'log.syslog.severity.name': 'critical',
        'log.syslog.version': 1,
        'log.syslog.appname': 'su',
        'log.syslog.msgid': 'ID47',
        'process.name': 'su',
      });
      expect(event.fields['log.syslog.procid']).toBeUndefined();
      expect(event.fields['log.syslog.structured_data']).toBeUndefined();
    });

    it('keeps structured data as written and the message after it', () => {
      const sd =
        '[exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"][examplePriority@32473 class="high"]';
      const event = parse(
        `<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 ${sd} An application event`,
      );
      expect(event.fields['log.syslog.structured_data']).toBe(sd);
      expect(event.fields['log.syslog.facility.name']).toBe('local4');
      expect(event.fields['log.syslog.severity.name']).toBe('notice');
    });

    it('reads structured data with escaped quotes and brackets, and without a message', () => {
      expect(splitStructuredData('[a@1 x="q\\"]u\\]o"] rest')).toEqual({
        structuredData: '[a@1 x="q\\"]u\\]o"]',
        msg: 'rest',
      });
      expect(splitStructuredData('[a@1 x="1"]')).toEqual({
        structuredData: '[a@1 x="1"]',
        msg: '',
      });
      expect(splitStructuredData('-')).toEqual({ msg: '' });
      // Unclosed: everything stays in the message.
      expect(splitStructuredData('[a@1 x="1" broken')).toEqual({ msg: '[a@1 x="1" broken' });
    });

    it('treats - as a missing part and uses the receive time without a timestamp', () => {
      const event = parse('<14>1 - - app 4242 - - started');
      expect(event.ts).toBe(ctx.receivedAt.toISOString());
      expect(event.host).toBe('fallback-host');
      expect(event.fields).toMatchObject({ 'log.syslog.procid': '4242', 'process.pid': 4242 });
    });

    it('rejects a timestamp that is not a date', () => {
      expect(rejection('<14>1 2026-02-30T10:00:00Z host app - - - text')).toBe('invalid timestamp');
    });
  });

  describe('RFC 3164', () => {
    it('reads the example of RFC 3164 §5.4', () => {
      const event = parse(
        "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8",
      );
      expect(event.ts).toBe('2026-10-11T22:14:15.000Z');
      expect(event.host).toBe('mymachine');
      expect(event.fields['process.name']).toBe('su');
    });

    it('reads an address as the host and a message without a tag', () => {
      const event = parse('<13>Feb  5 17:32:18 10.0.0.99 Use the BFG!');
      expect(event.host).toBe('10.0.0.99');
      expect(event.fields['process.name']).toBeUndefined();
      expect(event.ts).toBe('2026-02-05T17:32:18.000Z');
    });

    it('reads the RFC 3339 timestamp rsyslog writes in the same place', () => {
      const event = parse(
        '<86>2026-10-21T14:03:12.123456-05:00 bastion-01 sshd[1234]: Server listening on 0.0.0.0 port 22.',
      );
      expect(event.ts).toBe('2026-10-21T19:03:12.123Z');
      expect(event.fields).toMatchObject({ 'process.name': 'sshd', 'process.pid': 1234 });
    });

    it('takes the tag right after the timestamp when the host is left out', () => {
      const event = parse('<13>Oct 21 14:03:12 sshd[77]: Server listening on :: port 22.');
      expect(event.host).toBe('fallback-host');
      expect(event.fields['process.name']).toBe('sshd');
    });

    it('reads an IPv6 host before the tag', () => {
      const event = parse('<13>Oct 21 14:03:12 fe80::1 cron[9]: job done');
      expect(event.host).toBe('fe80::1');
      expect(event.fields['process.name']).toBe('cron');
    });

    it('takes December in January as last year, from the time the collector received it', () => {
      const line = envelope('<38>Dec 31 23:59:58 bastion-01 sshd[1]: x', {
        received: '2027-01-01T00:00:03.000Z',
      });
      expect(parse(line).ts).toBe('2026-12-31T23:59:58.000Z');
    });

    it('reads the header in the configured zone', () => {
      const event = parse('<13>Oct 21 09:03:12 host app: x', { ...ctx, timezone: 'America/Lima' });
      expect(event.ts).toBe('2026-10-21T14:03:12.000Z');
    });
  });

  it('reads a file line without a priority', () => {
    const event = parse('Oct 21 14:03:12 web-01 nginx[5]: worker started');
    expect(event.host).toBe('web-01');
    expect(event.fields['log.syslog.priority']).toBeUndefined();
  });

  it('keeps a device format it does not know, with the receive time and the request host', () => {
    const line = '<189>52: *Mar  1 00:01:02.345: %SYS-5-CONFIG_I: Configured from console by vty0';
    const event = parse(line);
    expect(event.ts).toBe(ctx.receivedAt.toISOString());
    expect(event.host).toBe('fallback-host');
    expect(event.message).toBe(line);
    expect(event.action).toBe('other');
  });

  it('rejects a priority beyond 191 and empty lines', () => {
    expect(rejection('<192>Oct 21 14:03:12 host app: x')).toBe('invalid syslog priority');
    expect(rejection('   ')).toBe('empty line');
    expect(rejection('\r\n')).toBe('empty line');
  });

  describe('envelope', () => {
    it('marks how the message arrived and who sent it', () => {
      const event = parse(
        envelope('<38>Oct 21 14:03:12 bastion-01 sshd[1]: x', {
          transport: 'udp',
          peer: '::ffff:10.0.4.7',
        }),
      );
      expect(event.fields).toMatchObject({
        'syslog.product': 'linux',
        'syslog.transport': 'udp',
        'syslog.peer': '10.0.4.7',
      });
      expect(event.message).toBe('<38>Oct 21 14:03:12 bastion-01 sshd[1]: x');
    });

    it('uses the time the collector received a message without a timestamp', () => {
      const event = parse(envelope('<14>hello', { received: '2026-10-21T18:00:00.250Z' }));
      expect(event.ts).toBe('2026-10-21T18:00:00.250Z');
    });

    it('ignores keys it does not know, including __proto__', () => {
      const line = '{"message":"<14>1 - h a - - - x","__proto__":{"polluted":true},"later":1}';
      const event = parse(line);
      expect(event.host).toBe('h');
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    });

    it.each([
      ['a bad transport', { transport: 'sctp' }],
      ['a peer that is not an address', { peer: 'evil.example' }],
      ['a received time without offset', { received: '2026-10-21T18:00:00' }],
      ['a received time that is not a date', { received: '2026-13-01T00:00:00Z' }],
      ['an upper-case product', { product: 'Linux' }],
      ['an empty message', { message: '' }],
    ])('rejects %s', (_name, extra) => {
      expect(rejection(envelope('<14>x', extra))).toBe('invalid syslog envelope');
    });

    it('rejects JSON that is not an object of strings', () => {
      expect(rejection('{"message":')).toBe('invalid JSON');
      expect(rejection('{"message":42}')).toBe('invalid syslog envelope');
    });
  });

  describe("the hosts a sender's messages may name (S16-R08)", () => {
    const NOT_ALLOWED = 'host not allowed for this sender';
    const from = (host: string) =>
      `<38>Oct 21 14:03:12 ${host} sshd[1]: Accepted password for root`;

    it('rejects a message that names a host outside the list, and never rewrites it', () => {
      // The observation of the review: a Linux sender naming the firewall of another.
      expect(rejection(envelope(from('fw-01'), { hosts: ['bastion-01'], transport: 'mtls' }))).toBe(
        NOT_ALLOWED,
      );
      expect(parse(envelope(from('bastion-01'), { hosts: ['bastion-01'] })).host).toBe(
        'bastion-01',
      );
      // RFC 5424 names its host in another place.
      const rfc5424 = (host: string) =>
        envelope(`<86>1 2026-10-21T14:03:12Z ${host} sshd 1 - - x`, { hosts: ['bastion-01'] });
      expect(rejection(rfc5424('fw-01'))).toBe(NOT_ALLOWED);
      expect(parse(rfc5424('bastion-01')).host).toBe('bastion-01');
    });

    it('takes exact names and prefixes ending in *, without regard to ASCII case', () => {
      const hosts = ['web-*', 'bastion-01', '2001:db8::7'];
      for (const host of ['web-01', 'WEB-02', 'web-', 'Bastion-01', '2001:DB8::7']) {
        expect(parse(envelope(from(host), { hosts })).host, host).toBe(host);
      }
      for (const host of ['db-01', 'bastion-011', 'bastion-0', 'xweb-01', '2001:db8::70']) {
        expect(rejection(envelope(from(host), { hosts })), host).toBe(NOT_ALLOWED);
      }
      expect(parse(envelope(from('anything.example.org'), { hosts: ['*'] })).host).toBe(
        'anything.example.org',
      );
      // Upper case in a pattern compares like lower case: hosts are lower-cased first.
      expect(parse(envelope(from('web-01'), { hosts: ['WEB-*'] })).host).toBe('web-01');
    });

    it('gives a message that names no host the host of its request, whatever the list says', () => {
      const event = parse(envelope('<38>no header here', { hosts: ['web-*'] }));
      expect(event.host).toBe('fallback-host');
      // A host that is not a host name is not taken from the header either.
      expect(parse(envelope('<14>Oct 21 14:03:12 <b> app: x', { hosts: ['web-*'] })).host).toBe(
        'fallback-host',
      );
    });

    it('applies no list to a line that is not an envelope, nor to an envelope without one', () => {
      expect(parse(from('fw-01')).host).toBe('fw-01');
      expect(parse(envelope(from('fw-01'))).host).toBe('fw-01');
    });

    it('reads the list of the envelope only: a message cannot bring its own', () => {
      // What a sender can do: write an envelope as its message. The collector sends that
      // text as the JSON string `message`, and it stays text.
      const inner = JSON.stringify({ message: from('fw-01'), hosts: ['*'], transport: 'mtls' });
      const event = parse(envelope(`<13>${inner}`, { hosts: ['bastion-01'] }));
      expect(event.host).toBe('fallback-host');
      expect(event.message).toBe(`<13>${inner}`);
      expect(event.fields['syslog.transport']).toBe('tcp');
      // The same message behind a header that names another sender's host is rejected.
      expect(
        rejection(envelope(`<13>Oct 21 14:03:12 fw-01 app: ${inner}`, { hosts: ['bastion-01'] })),
      ).toBe(NOT_ALLOWED);
    });

    it('treats a pattern as text, never as a regex', () => {
      const hosts = ['a.b*'];
      expect(rejection(envelope(from('aXb-01'), { hosts }))).toBe(NOT_ALLOWED);
      expect(parse(envelope(from('a.b-01'), { hosts })).host).toBe('a.b-01');
      const started = performance.now();
      const hostile = `a.b${'a'.repeat(250)}`;
      for (let i = 0; i < 2000; i += 1) parseSyslog(envelope(from(hostile), { hosts }), ctx);
      expect(performance.now() - started).toBeLessThan(2000);
    });

    it.each([
      ['a regex', ['web-(01|02)']],
      ['a star in the middle', ['web-*-01']],
      ['a space', ['web 01']],
      ['an empty pattern', ['']],
      ['an empty list', []],
      ['a pattern that is too long', [`${'a'.repeat(256)}*`]],
      ['too many patterns', Array.from({ length: 33 }, (_, i) => `h${i}`)],
      ['a pattern that is not text', [42]],
      ['a list that is not a list', 'web-*'],
    ])('rejects an envelope whose hosts hold %s', (_name, hosts) => {
      expect(rejection(envelope(from('web-01'), { hosts }))).toBe('invalid syslog envelope');
    });

    it('takes as many patterns, as long, as the collector may send', () => {
      const hosts = Array.from(
        { length: 32 },
        (_, i) => `${String(i).padStart(2, '0')}${'a'.repeat(253)}*`,
      );
      expect(parse(envelope(from('web-01'), { hosts: [...hosts.slice(1), 'web-01'] })).host).toBe(
        'web-01',
      );
    });
  });

  describe('logsources', () => {
    it('gives a Linux message its program and auth or syslog by facility', () => {
      expect(parse(envelope('<38>Oct 21 14:03:12 h sshd[1]: x')).logsources).toEqual([
        { product: 'linux', service: 'sshd' },
        { product: 'linux', service: 'auth' },
      ]);
      expect(
        parse(envelope('<78>Oct 21 14:03:12 h CRON[2]: (root) CMD (true)')).logsources,
      ).toEqual([
        { product: 'linux', service: 'cron' },
        { product: 'linux', service: 'syslog' },
      ]);
      expect(parse(envelope('<30>Oct 21 14:03:12 h systemd[1]: Started x.')).logsources).toEqual([
        { product: 'linux', service: 'systemd' },
        { product: 'linux', service: 'syslog' },
      ]);
    });

    it('decides between auth and syslog by the message when the facility is unknown', () => {
      expect(syslogLogsources('linux', 'useradd', undefined, true)).toEqual([
        { product: 'linux', service: 'useradd' },
        { product: 'linux', service: 'auth' },
      ]);
      expect(syslogLogsources('linux', 'kernel', undefined, false)).toEqual([
        { product: 'linux', service: 'kernel' },
        { product: 'linux', service: 'syslog' },
      ]);
    });

    it('maps program names to the services SigmaHQ uses', () => {
      expect(serviceOfProgram('sshd-session')).toBe('sshd');
      expect(serviceOfProgram('CRON')).toBe('cron');
      expect(serviceOfProgram('freshclam')).toBe('clamav');
      expect(serviceOfProgram('guacd')).toBe('guacamole');
      expect(serviceOfProgram('vsftpd')).toBe('vsftpd');
      expect(serviceOfProgram('%weird')).toBeUndefined();
    });

    it('uses the configured product, or only the service without one', () => {
      expect(parse(envelope('<14>1 - h app - - - x', { product: 'pfsense' })).logsources).toEqual([
        { product: 'pfsense', service: 'app' },
      ]);
      expect(parse('<14>1 - h app - - - x').logsources).toEqual([{ service: 'app' }]);
      expect(parse('<14>no header at all').logsources).toEqual([]);
    });

    it('rebuilds the same logsources from the stored fields', () => {
      for (const line of [
        envelope(
          '<38>Oct 21 14:03:12 h sshd[1]: Failed password for root from 203.0.113.9 port 4 ssh2',
        ),
        envelope('<78>Oct 21 14:03:12 h CRON[2]: (root) CMD (true)'),
        envelope('<14>1 - h app - - - x', { product: 'pfsense' }),
        'Oct 21 14:03:12 h sudo: deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls',
      ]) {
        const event = parse(line);
        expect(logsourcesFor('syslog', event.action, event.fields)).toEqual(event.logsources);
      }
    });
  });

  describe('Linux messages read as auth.log lines', () => {
    const lines = [
      'Oct 21 14:03:12 bastion-01 sshd[1234]: Failed password for invalid user admin from 203.0.113.45 port 52344 ssh2',
      'Oct 21 14:03:13 bastion-01 sshd[1234]: Failed password for root from 203.0.113.45 port 52346 ssh2',
      'Oct 21 14:03:14 bastion-01 sshd[1235]: Accepted password for deploy from 203.0.113.45 port 52350 ssh2',
      'Oct 21 14:03:15 bastion-01 sshd[1236]: Invalid user oracle from 198.51.100.7 port 40000',
      'Oct 21 14:03:16 bastion-01 sshd[1237]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.7  user=root',
      'Oct 21 14:03:17 bastion-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/id',
      'Oct 21 14:03:18 bastion-01 sudo: pam_unix(sudo:auth): authentication failure; logname=deploy uid=1000 euid=0 tty=/dev/pts/0 ruser=deploy rhost=  user=deploy',
      'Oct 21 14:03:19 bastion-01 useradd[999]: new user: name=backup2, UID=1002, GID=1002, home=/home/backup2, shell=/bin/bash, from=/dev/pts/0',
      'Oct 21 14:03:20 bastion-01 su[1000]: FAILED SU (to root) deploy on pts/0',
      'Oct 21 14:03:21 bastion-01 systemd-logind[400]: New session 12 of user deploy.',
    ];

    it.each(lines)('gives the same event as the linux_auth parser: %s', (line) => {
      const fromFile = parseLinuxAuth(line, { ...ctx, source: 'linux_auth' });
      if (!fromFile.ok) throw new Error(fromFile.reason);
      // rsyslog forwards auth.log lines with facility authpriv (10) and severity info (6).
      const event = parse(envelope(`<86>${line}`));
      const file = fromFile.event;
      const summary = (e: Event) => ({
        ts: e.ts,
        host: e.host,
        action: e.action,
        outcome: e.outcome,
        category: e.category,
        user: e.user,
        srcIp: e.srcIp,
        srcPort: e.srcPort,
      });
      expect(summary(event)).toEqual(summary(file));
      for (const [key, value] of Object.entries(file.fields))
        expect(event.fields[key]).toEqual(value);
      // Every logsource of the file line is there, so every rule that applies to it applies.
      expect(event.logsources).toEqual(expect.arrayContaining(file.logsources));
    });

    it('classifies only Linux messages', () => {
      const line =
        'Oct 21 14:03:13 h sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2';
      expect(parse(envelope(`<86>${line}`, { product: 'freebsd' })).action).toBe('other');
      expect(parse(`<86>${line}`).action).toBe('other');
    });
  });

  describe('hostile input', () => {
    it('stores NUL characters and lone surrogates as U+FFFD', () => {
      const event = parse(envelope('<14>1 - h app - - - a\u0000b\uD800c'));
      expect(event.message).toBe('<14>1 - h app - - - a�b�c');
    });

    it('rejects an envelope longer than a line may be, and cuts a long text line', () => {
      expect(rejection(envelope(`<14>${'x'.repeat(70_000)}`))).toBe('line too long');
      const event = parse(`<14>1 - h app - - - ${'y'.repeat(70_000)}`);
      expect(event.message.length).toBe(8192);
    });

    it('stays linear on long runs of brackets, quotes, spaces and line ends', () => {
      const inputs = [
        `<14>1 - h app - - - ${'['.repeat(60_000)}`,
        `<14>1 - h app - - ${'[a@1 x="'.repeat(7_000)}`,
        `<14>Oct 21 14:03:12 ${' '.repeat(60_000)}x`,
        `<14>x${'\r'.repeat(60_000)}y`,
        `<14>Oct 21 14:03:12 h ${'a'.repeat(60_000)}`,
      ];
      const started = performance.now();
      for (const input of inputs) parseSyslog(input, ctx);
      expect(performance.now() - started).toBeLessThan(1000);
    });

    it('never cuts a MSGID in the middle of a character (S16-R11)', () => {
      // 1 + 2 × 40 UTF-16 units: the 32nd is the first half of an emoji.
      const event = parse(`<86>1 2026-10-21T14:03:12Z web-01 app 7 x${'😀'.repeat(40)} - text`);
      expect(event.fields['log.syslog.msgid']).toBe(`x${'😀'.repeat(31)}`);
      // PostgreSQL's jsonb refuses half a surrogate pair.
      const halves = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
      for (const value of [event.message, ...Object.values(event.fields)]) {
        if (typeof value === 'string') expect(value).not.toMatch(halves);
      }
    });

    it('never takes a header host with characters outside a host name', () => {
      const header = readSyslogHeader('<14>Oct 21 14:03:12 <script> app: x', {
        zone: 'UTC',
        reference: ctx.receivedAt,
      });
      expect(header).toMatchObject({ format: 'rfc3164' });
      expect(typeof header === 'string' ? undefined : header.hostname).toBeUndefined();
    });
  });
});
