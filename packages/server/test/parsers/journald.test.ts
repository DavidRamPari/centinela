/**
 * `journald` parser (ARCHITECTURE §4.8): `journalctl -o json` entries and Fluent Bit's
 * systemd records, routed by `SYSLOG_IDENTIFIER` to the auth.log classification and to
 * Sysmon for Linux. An sshd or sudo entry gives the event its auth.log line gives (PLAN
 * S15); a Sysmon entry gives the event its syslog line gives.
 */
import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor } from '../../src/db/logsources.js';
import { MAX_LINE_LENGTH } from '../../src/parsers/common.js';
import { parserInputOf } from '../../src/parsers/index.js';
import {
  MAX_JOURNAL_ENTRY_LENGTH,
  MESSAGE_OMITTED_REASON,
  parseJournald,
} from '../../src/parsers/journald.js';
import { parseLinuxAuth } from '../../src/parsers/linux-auth.js';
import { parseSysmonLinux } from '../../src/parsers/sysmon-linux/index.js';
import type { IngestContext } from '../../src/pipeline/types.js';
import {
  FILE_CREATE,
  JAVA_THREAD_CHILD,
  journalEntry,
  NETWORK_CONNECT,
  processCreate,
  syslogLine,
  sysmonJournalEntry,
  sysmonXml,
} from './sysmon-linux-samples.js';

const ctx: IngestContext = {
  source: 'journald',
  host: 'fallback-host',
  receivedAt: new Date('2026-10-21T19:10:00Z'),
  timezone: 'America/Lima',
};

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;

function check(event: Event): Event {
  normalizedEventSchema.parse({
    ...event,
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ingestedAt: '2026-10-21T19:10:00.000Z',
  });
  return event;
}

function parse(line: string, context: IngestContext = ctx): Event {
  const result = parseJournald(line, context);
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  return check(result.event);
}

function rejection(line: string): string {
  const result = parseJournald(line, ctx);
  if (result.ok) throw new Error('expected a rejection');
  return result.reason;
}

/** 14:03:12.131204 in Lima is 19:03:12.131204 UTC: the auth.log line and the entry agree. */
const LIMA_TIME = '2026-10-21T14:03:12.131204-05:00';
const REALTIME_US = String(Date.parse('2026-10-21T19:03:12.131Z') * 1000 + 204);

describe('journald: sshd and sudo give the events of their auth.log lines', () => {
  const cases: Array<
    [label: string, program: string, pid: string, facility: string, message: string]
  > = [
    [
      'a failed password',
      'sshd',
      '4123',
      '4',
      'Failed password for root from 203.0.113.45 port 50122 ssh2',
    ],
    [
      'an invalid user',
      'sshd',
      '4124',
      '4',
      'Failed password for invalid user admin from 203.0.113.45 port 50124 ssh2',
    ],
    [
      'an accepted public key',
      'sshd',
      '4125',
      '4',
      'Accepted publickey for user01 from 10.20.0.10 port 51022 ssh2: ED25519 SHA256:fingerprint00000000000000000000000000000001',
    ],
    [
      'an accepted password, from OpenSSH 9.8 on',
      'sshd-session',
      '4126',
      '4',
      'Accepted password for user01 from 203.0.113.77 port 40112 ssh2',
    ],
    ['Invalid user', 'sshd', '4127', '4', 'Invalid user oracle from 198.51.100.23 port 40022'],
    [
      'a PAM failure',
      'sshd',
      '4128',
      '10',
      'pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.45  user=root',
    ],
    [
      'a session opened',
      'sshd',
      '4129',
      '10',
      'pam_unix(sshd:session): session opened for user user01(uid=1001) by user01(uid=0)',
    ],
    ['a disconnect', 'sshd', '4130', '4', 'Disconnected from user user01 10.20.0.10 port 51022'],
    [
      'a sudo command',
      'sudo',
      '5120',
      '10',
      '  user01 : TTY=pts/0 ; PWD=/home/user01 ; USER=root ; COMMAND=/usr/bin/systemctl restart app',
    ],
    [
      'sudo by a user not in sudoers',
      'sudo',
      '5121',
      '10',
      '  user02 : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/user02 ; USER=root ; COMMAND=/usr/bin/id',
    ],
    [
      'a sudo password failure',
      'sudo',
      '5122',
      '10',
      'pam_unix(sudo:auth): authentication failure; logname=user02 uid=1002 euid=0 tty=/dev/pts/1 ruser=user02 rhost=  user=user02',
    ],
    [
      'three wrong sudo passwords',
      'sudo',
      '5123',
      '10',
      '  user02 : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/user02 ; USER=root ; COMMAND=/usr/bin/bash',
    ],
    ['an unknown sshd message', 'sshd', '4131', '4', 'Server listening on 0.0.0.0 port 22.'],
  ];

  it.each(cases)('%s', (_label, program, pid, facility, message) => {
    const line = `${LIMA_TIME} host01 ${program}[${pid}]: ${message}`;
    const auth = parseLinuxAuth(line, { ...ctx, source: 'linux_auth' });
    if (!auth.ok) throw new Error(auth.reason);
    const fromLog = check(auth.event);
    const fromJournal = parse(
      journalEntry(
        {
          SYSLOG_IDENTIFIER: program,
          SYSLOG_PID: pid,
          SYSLOG_FACILITY: facility,
          MESSAGE: message,
          _PID: pid,
          _COMM: program,
        },
        REALTIME_US,
      ),
    );
    const { message: _a, fields: logFields, source: _s1, ...logRest } = fromLog;
    const { message: journalMessage, fields: journalFields, source, ...journalRest } = fromJournal;
    expect(source).toBe('journald');
    expect(journalMessage).toBe(message);
    expect(journalRest).toEqual(logRest);
    // Every field of the auth.log event, with the same value; journald adds its own.
    expect(journalFields).toMatchObject(logFields);
    const added = Object.keys(journalFields).filter((key) => !(key in logFields));
    for (const key of added) expect(key).toMatch(/^(log\.syslog|journald|systemd)\./);
    expect(logsourcesFor('journald', fromJournal.action, journalFields)).toEqual(
      fromJournal.logsources,
    );
  });

  it('keeps what journald knows about the program that logged', () => {
    const parsed = parse(journalEntry({}));
    expect(parsed.fields).toMatchObject({
      'process.name': 'sshd',
      'process.pid': 4123,
      'log.syslog.facility.code': 4,
      'log.syslog.facility.name': 'auth',
      'log.syslog.severity.code': 6,
      'log.syslog.severity.name': 'informational',
      'journald.pid': 4123,
      'journald.uid': 0,
      'journald.gid': 0,
      'journald.process.name': 'sshd',
      'journald.process.executable': '/usr/sbin/sshd',
      'journald.process.command_line': 'sshd: user01 [priv]',
      'journald.cursor': expect.stringMatching(/^s=6c1e0a3d/) as unknown,
      'systemd.unit': 'ssh.service',
      'systemd.transport': 'syslog',
    });
    // The machine and boot ids identify a machine and help no rule: left out.
    expect(Object.keys(parsed.fields).some((key) => /machine|boot/i.test(key))).toBe(false);
  });
});

describe('journald: Sysmon for Linux', () => {
  it.each([
    ['a process creation', 1, processCreate()],
    ['the child of a Java thread', 1, JAVA_THREAD_CHILD],
    ['a network connection', 3, NETWORK_CONNECT],
    ['a file creation', 11, FILE_CREATE],
  ] as const)('gives %s the event of its syslog line', (_label, eventId, data) => {
    const xml = sysmonXml(eventId, data);
    const fromSyslog = parseSysmonLinux(syslogLine(xml), { ...ctx, source: 'sysmon_linux' });
    if (!fromSyslog.ok) throw new Error(fromSyslog.reason);
    const fromJournal = parse(sysmonJournalEntry(xml));
    const { message: _m1, fields: syslogFields, source: _s1, ...syslogRest } = fromSyslog.event;
    const { message, fields, source, ...journalRest } = fromJournal;
    expect(source).toBe('journald');
    expect(message).toBe(xml);
    expect(journalRest).toEqual(syslogRest);
    expect(fields).toMatchObject(syslogFields);
    expect(fields['journald.process.name']).toBe('sysmon');
    expect(logsourcesFor('journald', fromJournal.action, fields)).toEqual(fromJournal.logsources);
  });

  it('reads an entry as Sysmon only when journald says the sysmon process wrote it', () => {
    const xml = sysmonXml(1, processCreate());
    // `logger -t sysmon '<Event>...'` by any local user: _COMM is logger.
    const forged = parse(
      sysmonJournalEntry(xml, { _COMM: 'logger', _EXE: '/usr/bin/logger', _UID: '1001' }),
    );
    expect(forged).toMatchObject({ action: 'other', category: 'other', message: xml });
    expect(forged.fields).toMatchObject({
      'process.name': 'sysmon',
      'journald.process.name': 'logger',
      'journald.uid': 1001,
    });
    expect(forged.fields).not.toHaveProperty(['Image']);
    expect(forged.logsources).toEqual([
      { product: 'linux', service: 'sysmon' },
      { product: 'linux', service: 'syslog' },
    ]);
    expect(logsourcesFor('journald', 'other', forged.fields)).toEqual(forged.logsources);
    // journald reads _COMM from /proc, which a sender that exited at once (logger) no longer
    // has; _UID comes from the kernel with the message, and Sysmon runs as root.
    const raced = parse(
      sysmonJournalEntry(xml, {
        _COMM: undefined,
        _EXE: undefined,
        _CMDLINE: undefined,
        _UID: '1001',
      }),
    );
    expect(raced).toMatchObject({ action: 'other', category: 'other', message: xml });
    expect(raced.fields).not.toHaveProperty(['Image']);
    // Without _COMM, an entry of root's with the identifier is Sysmon's; a record that carries
    // neither _COMM nor _UID is taken by its identifier.
    expect(parse(sysmonJournalEntry(xml, { _COMM: undefined })).action).toBe('process_start');
    expect(parse(sysmonJournalEntry(xml, { _COMM: undefined, _UID: undefined })).action).toBe(
      'process_start',
    );
  });

  it('keeps a message of the sysmon service that is not an event as an ordinary message', () => {
    const parsed = parse(
      sysmonJournalEntry('Sysmon v1.4.0 - Monitors system events', { _TRANSPORT: 'stdout' }),
    );
    expect(parsed).toMatchObject({ action: 'other', source: 'journald' });
  });

  it('rejects Sysmon XML the reader refuses', () => {
    // Cut before System ends. A cut after it is read up to the cut (S15-R01).
    const cut = sysmonXml(1, processCreate()).slice(0, 200);
    expect(rejection(sysmonJournalEntry(cut))).toBe('invalid Sysmon XML: unterminated');
    expect(rejection(sysmonJournalEntry(`<!DOCTYPE x>${sysmonXml(1, processCreate())}`))).toBe(
      'invalid Sysmon XML: DOCTYPE not allowed',
    );
  });
});

describe('journald: values, time and host', () => {
  it('decodes a MESSAGE journald holds as bytes (not printable UTF-8)', () => {
    const text = 'Failed password for root from 203.0.113.45 port 50122 ssh2\tx';
    const parsed = parse(journalEntry({ MESSAGE: [...Buffer.from(text, 'utf8')] }));
    expect(parsed).toMatchObject({ message: text, action: 'other' });
    const invalid = parse(journalEntry({ MESSAGE: [0x66, 0xff, 0x00, 0x67] }));
    expect(invalid.message).toBe('f��g');
  });

  it('takes the first value of a field the entry repeats', () => {
    const parsed = parse(
      journalEntry({
        MESSAGE: ['Failed password for root from 203.0.113.45 port 50122 ssh2', 'second'],
        SYSLOG_IDENTIFIER: ['sshd', 'other'],
      }),
    );
    expect(parsed).toMatchObject({ action: 'ssh_login', outcome: 'failure', user: 'root' });
  });

  it('says how to export a MESSAGE that journalctl left out', () => {
    expect(rejection(journalEntry({ MESSAGE: null }))).toBe(MESSAGE_OMITTED_REASON);
    expect(MESSAGE_OMITTED_REASON).toContain('--all');
  });

  it.each([
    [
      '_SOURCE_REALTIME_TIMESTAMP first',
      { _SOURCE_REALTIME_TIMESTAMP: '1792609392131204', __REALTIME_TIMESTAMP: '1792609399000000' },
      '2026-10-21T19:03:12.131Z',
    ],
    [
      '__REALTIME_TIMESTAMP next',
      { _SOURCE_REALTIME_TIMESTAMP: undefined, __REALTIME_TIMESTAMP: '1792609399000000' },
      '2026-10-21T19:03:19.000Z',
    ],
    [
      'SYSLOG_TIMESTAMP in the request time zone next',
      {
        _SOURCE_REALTIME_TIMESTAMP: undefined,
        __REALTIME_TIMESTAMP: undefined,
        SYSLOG_TIMESTAMP: 'Oct 21 14:03:12 ',
      },
      '2026-10-21T19:03:12.000Z',
    ],
    [
      'the receive time last',
      {
        _SOURCE_REALTIME_TIMESTAMP: undefined,
        __REALTIME_TIMESTAMP: undefined,
        SYSLOG_TIMESTAMP: undefined,
      },
      '2026-10-21T19:10:00.000Z',
    ],
    [
      'the next valid one after one that is not a time',
      { _SOURCE_REALTIME_TIMESTAMP: 'soon', __REALTIME_TIMESTAMP: '1792609399000000' },
      '2026-10-21T19:03:19.000Z',
    ],
  ])('takes the time from %s', (_label, fields, ts) => {
    expect(parse(journalEntry(fields)).ts).toBe(ts);
  });

  it('rejects an entry whose only times are not times', () => {
    expect(
      rejection(
        journalEntry({
          _SOURCE_REALTIME_TIMESTAMP: 'x',
          __REALTIME_TIMESTAMP: '12345678901234567890',
          SYSLOG_TIMESTAMP: 'Foo 99 99:99:99',
        }),
      ),
    ).toBe('invalid timestamp');
  });

  describe("the shipper's time of the record (`date`)", () => {
    /** An entry as Fluent Bit sends it: no journal time of its own, and the record's under `date`. */
    const shipped = (date: unknown, fields: Record<string, unknown> = {}) =>
      JSON.stringify({
        ...(JSON.parse(
          journalEntry({
            _SOURCE_REALTIME_TIMESTAMP: undefined,
            __REALTIME_TIMESTAMP: undefined,
            SYSLOG_TIMESTAMP: undefined,
            ...fields,
          }),
        ) as Record<string, unknown>),
        date,
      });

    it.each([
      ["Fluent Bit's iso8601, to the microsecond", '2026-10-21T19:03:12.131204Z', '.131Z'],
      ['iso8601 without a fraction', '2026-10-21T19:03:12Z', '.000Z'],
      ['iso8601 to the nanosecond', '2026-10-21T19:03:12.131204999Z', '.131Z'],
      ['seconds with a fraction (`double`)', 1792609392.131204, '.131Z'],
      ['whole seconds (`epoch`)', 1792609392, '.000Z'],
      ['milliseconds (`epoch_ms`)', 1792609392131, '.131Z'],
    ])('reads %s', (_label, date, fraction) => {
      expect(parse(shipped(date)).ts).toBe(`2026-10-21T19:03:12${fraction}`);
    });

    it("comes after journald's own times and before the syslog one and the receive time", () => {
      const date = '2026-10-21T19:03:12.131204Z';
      expect(parse(shipped(date, { _SOURCE_REALTIME_TIMESTAMP: '1792609300000000' })).ts).toBe(
        '2026-10-21T19:01:40.000Z',
      );
      expect(parse(shipped(date, { __REALTIME_TIMESTAMP: '1792609300000000' })).ts).toBe(
        '2026-10-21T19:01:40.000Z',
      );
      expect(parse(shipped(date, { SYSLOG_TIMESTAMP: 'Oct 21 14:00:00 ' })).ts).toBe(
        '2026-10-21T19:03:12.131Z',
      );
      // A journal time that is not one does not hide it.
      expect(parse(shipped(date, { __REALTIME_TIMESTAMP: 'soon' })).ts).toBe(
        '2026-10-21T19:03:12.131Z',
      );
    });

    it.each([
      ['a time without a zone', '2026-10-21T19:03:12'],
      ['a time with an offset', '2026-10-21T14:03:12-05:00'],
      ['a date alone', '2026-10-21'],
      ['a day the month does not have', '2026-02-31T19:03:12Z'],
      ['an hour the day does not have', '2026-10-21T25:03:12Z'],
      ['words', 'yesterday'],
      ['an empty text', ''],
      ['zero', 0],
      ['a negative number', -1792609392],
      ['a number of microseconds', 1792609392131204],
    ])(
      'takes %s for no time: the entry is rejected rather than given the receive time',
      (_l, date) => {
        expect(rejection(shipped(date))).toBe('invalid timestamp');
      },
    );

    it('falls back on the syslog time when `date` is not a time', () => {
      expect(parse(shipped('yesterday', { SYSLOG_TIMESTAMP: 'Oct 21 14:03:12 ' })).ts).toBe(
        '2026-10-21T19:03:12.000Z',
      );
    });

    it.each([
      ['an object', { $date: 1 }],
      ['a list', ['2026-10-21T19:03:12Z']],
      ['true', true],
    ])('refuses an entry whose `date` is %s', (_label, date) => {
      expect(rejection(shipped(date))).toBe('not a journald entry (a field of an unexpected type)');
    });

    it('keeps `date` out of the fields, like every key a sender chooses', () => {
      const event = parse(shipped('2026-10-21T19:03:12.131204Z'));
      expect(Object.keys(event.fields)).not.toContain('date');
    });
  });

  it("takes the host from _HOSTNAME, else the request's", () => {
    expect(parse(journalEntry({})).host).toBe('host01');
    expect(parse(journalEntry({ _HOSTNAME: undefined })).host).toBe('fallback-host');
    expect(parse(journalEntry({ _HOSTNAME: '   ' })).host).toBe('fallback-host');
  });

  it("reads Fluent Bit's systemd record, which has no cursor or __ fields", () => {
    const record = JSON.stringify({
      _TRANSPORT: 'syslog',
      PRIORITY: '6',
      SYSLOG_FACILITY: '4',
      SYSLOG_IDENTIFIER: 'sshd',
      SYSLOG_PID: '4123',
      MESSAGE: 'Failed password for root from 203.0.113.45 port 50122 ssh2',
      _PID: '4123',
      _COMM: 'sshd',
      _SOURCE_REALTIME_TIMESTAMP: '1792609392131204',
      _HOSTNAME: 'host01',
    });
    expect(parse(record)).toMatchObject({
      ts: '2026-10-21T19:03:12.131Z',
      host: 'host01',
      action: 'ssh_login',
      outcome: 'failure',
      srcIp: '203.0.113.45',
    });
  });

  it('gives other programs their service and the auth or syslog facility', () => {
    const cron = parse(
      journalEntry({
        SYSLOG_IDENTIFIER: 'CRON',
        SYSLOG_FACILITY: '10',
        MESSAGE: 'pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)',
        _COMM: 'cron',
      }),
    );
    expect(cron).toMatchObject({ action: 'session_opened', user: 'root' });
    expect(cron.logsources).toEqual([
      { product: 'linux', service: 'cron' },
      { product: 'linux', service: 'auth' },
    ]);
    const daemon = parse(
      journalEntry({
        SYSLOG_IDENTIFIER: 'systemd',
        SYSLOG_FACILITY: '3',
        MESSAGE: 'Started session-4.scope - Session 4 of User user01.',
        _COMM: 'systemd',
        _TRANSPORT: 'journal',
      }),
    );
    expect(daemon.logsources).toEqual([
      { product: 'linux', service: 'systemd' },
      { product: 'linux', service: 'syslog' },
    ]);
    // Without an identifier, journald's trusted _COMM names the program.
    const kernel = parse(
      journalEntry({
        SYSLOG_IDENTIFIER: undefined,
        SYSLOG_FACILITY: '0',
        MESSAGE: 'eth0: link up',
        _COMM: undefined,
        _TRANSPORT: 'kernel',
      }),
    );
    expect(kernel.logsources).toEqual([
      { product: 'linux' },
      { product: 'linux', service: 'syslog' },
    ]);
    for (const event of [cron, daemon, kernel]) {
      expect(logsourcesFor('journald', event.action, event.fields)).toEqual(event.logsources);
    }
  });

  it("gives crontab's messages the cron service, where SigmaHQ's cron rule reads them", () => {
    const replace = parse(
      journalEntry({
        SYSLOG_IDENTIFIER: 'crontab',
        SYSLOG_FACILITY: '9',
        MESSAGE: '(user01) REPLACE (user01)',
        _COMM: 'crontab',
      }),
    );
    expect(replace.logsources).toEqual([
      { product: 'linux', service: 'cron' },
      { product: 'linux', service: 'syslog' },
    ]);
  });

  it('is an object source: an NDJSON object reaches it whole', () => {
    expect(parserInputOf('journald')).toBe('object');
  });
});

describe('journald: entries it refuses', () => {
  it.each([
    ['text that is not JSON', 'Oct 21 14:03:12 host01 sshd[4123]: Failed password', 'invalid JSON'],
    ['an array', '["MESSAGE"]', 'not a JSON object'],
    [
      'an object without MESSAGE',
      '{"SYSLOG_IDENTIFIER":"sshd"}',
      'not a journald entry (no MESSAGE)',
    ],
    [
      'a MESSAGE that is a number',
      '{"MESSAGE":42}',
      'not a journald entry (a field of an unexpected type)',
    ],
    [
      'bytes out of range',
      '{"MESSAGE":[300]}',
      'not a journald entry (a field of an unexpected type)',
    ],
    [
      'an object for a value',
      '{"MESSAGE":{"a":1}}',
      'not a journald entry (a field of an unexpected type)',
    ],
  ])('refuses %s', (_label, line, reason) => {
    expect(rejection(line)).toBe(reason);
  });

  it('refuses an entry longer than the longest it reads, before parsing it', () => {
    const huge = journalEntry({ MESSAGE: 'a'.repeat(MAX_JOURNAL_ENTRY_LENGTH) });
    const started = performance.now();
    expect(rejection(huge)).toBe('line too long');
    expect(performance.now() - started).toBeLessThan(250);
  });

  it('reads an entry longer than a line, its message cut like every line (S15-R01)', () => {
    const long = journalEntry({
      MESSAGE: `Failed password for root from 203.0.113.45 ${'a'.repeat(MAX_LINE_LENGTH)}`,
    });
    expect(long.length).toBeGreaterThan(MAX_LINE_LENGTH);
    const started = performance.now();
    const parsed = parse(long);
    expect(performance.now() - started).toBeLessThan(250);
    expect(parsed.message).toHaveLength(8_192);
    expect(parsed.message.startsWith('Failed password for root from 203.0.113.45 a')).toBe(true);
  });

  it('copies none of the keys a sender chooses into the fields', () => {
    const entry = journalEntry({
      'event.action': 'forged',
      Image: '/usr/bin/forged',
      MY_FIELD: 'v',
    });
    const parsed = parse(entry.replace('{', '{"__proto__":{"polluted":true},'));
    expect(parsed.fields['event.action']).toBe('ssh_login');
    expect(parsed.fields).not.toHaveProperty(['Image']);
    expect(parsed.fields).not.toHaveProperty(['MY_FIELD']);
    expect(parsed.fields).not.toHaveProperty(['polluted']);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});
