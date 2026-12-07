/**
 * `sysmon_linux` parser (ARCHITECTURE §4.7): the syslog line Sysmon for Linux writes, its
 * XML, the Sigma fields of its event data, logsources by event ID, the parent that Sysmon
 * could not resolve (microsoft/SysmonForLinux#253) kept as logged, and hostile lines.
 * Samples are built from the documented format (`sysmon-linux-samples.ts`).
 */
import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor } from '../../src/db/logsources.js';
import { MAX_LINE_LENGTH } from '../../src/parsers/common.js';
import { parserInputOf } from '../../src/parsers/index.js';
import {
  NOT_SYSMON_LINE_REASON,
  OTHER_PROVIDER_REASON,
  parseSysmonLinux,
  sysmonLinuxKind,
  sysmonLinuxParts,
} from '../../src/parsers/sysmon-linux/index.js';
import type { IngestContext } from '../../src/pipeline/types.js';
import {
  CONFIG_CHANGE,
  EBPF_LOAD,
  ERROR_REPORT,
  FILE_CREATE,
  FILE_DELETE,
  JAVA_THREAD_CHILD,
  NETWORK_CONNECT,
  PROCESS_TERMINATE,
  processCreate,
  PROCESS_ACCESS,
  RAW_ACCESS_READ,
  STATE_CHANGE,
  syslogLine,
  sysmonXml,
  ZERO_GUID,
  type DataPairs,
} from './sysmon-linux-samples.js';

const ctx: IngestContext = {
  source: 'sysmon_linux',
  host: 'fallback-host',
  receivedAt: new Date('2026-10-21T19:10:00Z'),
  timezone: 'America/Lima',
};

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;

function parse(line: string, context: IngestContext = ctx): Event {
  const result = parseSysmonLinux(line, context);
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  normalizedEventSchema.parse({
    ...result.event,
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ingestedAt: '2026-10-21T19:10:00.000Z',
  });
  return result.event;
}

function rejection(line: string): string {
  const result = parseSysmonLinux(line, ctx);
  if (result.ok) throw new Error('expected a rejection');
  return result.reason;
}

const event = (eventId: number, data: DataPairs) => parse(syslogLine(sysmonXml(eventId, data)));

describe('sysmon_linux: the line and its envelope', () => {
  it('reads a process creation line as rsyslog writes it on Ubuntu 24.04', () => {
    const line = syslogLine(sysmonXml(1, processCreate()));
    const parsed = parse(line);
    expect(parsed).toMatchObject({
      ts: '2026-10-21T19:03:12.127Z',
      source: 'sysmon_linux',
      host: 'host01',
      category: 'process',
      action: 'process_start',
      outcome: 'success',
      user: 'user01',
      message: line,
      logsources: [
        { product: 'linux', category: 'process_creation' },
        { product: 'linux', service: 'sysmon' },
      ],
    });
    expect(parsed.fields).toMatchObject({
      // Event data under Sysmon's names, values as logged.
      Image: '/usr/bin/bash',
      CommandLine: 'bash -c whoami',
      CurrentDirectory: '/home/user01',
      User: 'user01',
      LogonId: '1001',
      ProcessId: '23210',
      ParentProcessId: '23207',
      ParentImage: '/usr/bin/python3.12',
      ParentCommandLine: 'python3 spawn.py',
      ParentUser: 'user01',
      IntegrityLevel: 'no level',
      // The envelope, as for Windows events.
      EventID: 1,
      Provider_Name: 'Linux-Sysmon',
      Channel: 'Linux-Sysmon/Operational',
      Computer: 'host01',
      'event.code': '1',
      'event.provider': 'Linux-Sysmon',
      // ECS-style keys.
      'event.action': 'process_start',
      'host.name': 'host01',
      'user.name': 'user01',
      'process.executable': '/usr/bin/bash',
      'process.name': 'bash',
      'process.pid': 23210,
      'process.command_line': 'bash -c whoami',
      'process.parent.executable': '/usr/bin/python3.12',
      'process.parent.name': 'python3.12',
      'process.parent.pid': 23207,
      'process.parent.command_line': 'python3 spawn.py',
    });
  });

  it.each([
    ['RFC 3164, as rsyslog writes it by default', 'Oct 21 14:03:12 host01 sysmon: '],
    ['RFC 3164 with a single-digit day', 'Oct  1 14:03:12 host01 sysmon: '],
    [
      'RFC 5424 with a priority, from a relay',
      '<14>1 2026-10-21T19:03:12.131Z host01 sysmon - - - ',
    ],
    ['RFC 3164 with a priority', '<14>Oct 21 14:03:12 host01 sysmon: '],
    ['no header: the XML alone', ''],
  ])('reads %s', (_label, prefix) => {
    const parsed = parse(`${prefix}${sysmonXml(1, processCreate())}`);
    expect(parsed.action).toBe('process_start');
    expect(parsed.ts).toBe('2026-10-21T19:03:12.127Z');
    expect(parsed.host).toBe('host01');
  });

  it("takes the time from UtcTime, else SystemTime, else the header's", () => {
    const withoutUtc = processCreate().filter(([name]) => name !== 'UtcTime');
    expect(parse(syslogLine(sysmonXml(1, withoutUtc))).ts).toBe('2026-10-21T19:03:12.131Z');
    const bare = sysmonXml(1, withoutUtc).replace(/<TimeCreated [^>]*\/>/, '');
    expect(parse(syslogLine(bare)).ts).toBe('2026-10-21T19:03:12.131Z');
    expect(rejection(bare)).toBe('missing timestamp');
    const broken = sysmonXml(1, processCreate({ UtcTime: 'yesterday' }), {
      systemTime: 'later',
    });
    expect(rejection(broken)).toBe('invalid timestamp');
    // A valid SystemTime still saves an event whose UtcTime is not a time.
    expect(parse(sysmonXml(1, processCreate({ UtcTime: 'yesterday' }))).ts).toBe(
      '2026-10-21T19:03:12.131Z',
    );
  });

  it("takes the host from Computer, else the header's, else the request's", () => {
    expect(parse(syslogLine(sysmonXml(1, processCreate()), undefined, 'other-name')).host).toBe(
      'host01',
    );
    const noComputer = sysmonXml(1, processCreate()).replace('<Computer>host01</Computer>', '');
    expect(parse(syslogLine(noComputer, undefined, 'header-host')).host).toBe('header-host');
    expect(parse(noComputer).host).toBe('fallback-host');
    const blank = sysmonXml(1, processCreate(), { computer: '  ' });
    expect(parse(blank).host).toBe('fallback-host');
  });

  it('is a line source: an NDJSON object gives it its message', () => {
    expect(parserInputOf('sysmon_linux')).toBe('line');
  });
});

describe('sysmon_linux: what each event ID is', () => {
  it.each([
    [1, processCreate(), 'process_start', 'process', ['process_creation']],
    [3, NETWORK_CONNECT, 'network_connection', 'network', ['network_connection']],
    [4, STATE_CHANGE, 'sysmon_state_change', 'configuration', ['sysmon_status']],
    [5, PROCESS_TERMINATE, 'process_end', 'process', ['process_termination']],
    [9, RAW_ACCESS_READ, 'raw_disk_read', 'file', ['raw_access_thread']],
    [10, PROCESS_ACCESS, 'process_access', 'process', ['process_access']],
    [11, FILE_CREATE, 'file_create', 'file', ['file_event']],
    [16, CONFIG_CHANGE, 'sysmon_config_change', 'configuration', ['sysmon_status']],
    [23, FILE_DELETE, 'file_delete', 'file', ['file_delete']],
    [100, EBPF_LOAD, 'ebpf_program_load', 'driver', []],
    [255, ERROR_REPORT, 'sysmon_error', 'configuration', ['sysmon_error']],
  ] as const)('event %i is %s', (eventId, data, action, category, categories) => {
    const parsed = event(eventId, data);
    expect(parsed.action).toBe(action);
    expect(parsed.category).toBe(category);
    expect(parsed.outcome).toBe(eventId === 255 ? 'failure' : 'success');
    expect(parsed.logsources).toEqual([
      ...categories.map((c) => ({ product: 'linux', category: c })),
      { product: 'linux', service: 'sysmon' },
    ]);
    // A stored event gets the same logsources back (db/logsources.ts).
    expect(logsourcesFor('sysmon_linux', parsed.action, parsed.fields)).toEqual(parsed.logsources);
  });

  it('gives an ID the taxonomy does not name only the Sysmon service', () => {
    const parsed = event(999, processCreate());
    expect(parsed).toMatchObject({ action: 'other', category: 'other', outcome: 'unknown' });
    expect(parsed.logsources).toEqual([{ product: 'linux', service: 'sysmon' }]);
    expect(logsourcesFor('sysmon_linux', 'other', parsed.fields)).toEqual(parsed.logsources);
  });

  it('keeps the network fields and takes the source address from SourceIp', () => {
    const parsed = event(3, NETWORK_CONNECT);
    expect(parsed).toMatchObject({ user: 'svc01', srcIp: '10.20.0.50', srcPort: 48122 });
    expect(parsed.fields).toMatchObject({
      Initiated: 'true',
      DestinationIp: '203.0.113.120',
      DestinationPort: '4444',
      'destination.ip': '203.0.113.120',
      'destination.port': 4444,
      'network.transport': 'tcp',
      'network.direction': 'egress',
      'process.name': 'bash',
    });
  });

  it('keeps the file fields', () => {
    expect(event(11, FILE_CREATE).fields).toMatchObject({
      TargetFilename: '/tmp/.cache-upd',
      'file.path': '/tmp/.cache-upd',
      'file.name': '.cache-upd',
      'process.executable': '/usr/bin/wget',
    });
    expect(event(23, FILE_DELETE).fields).toMatchObject({
      'file.path': '/tmp/.cache-upd',
      IsExecutable: 'false',
    });
  });
});

describe('sysmon_linux: a parent Sysmon could not resolve (microsoft/SysmonForLinux#253)', () => {
  it('parses the child of a Java thread with its parent fields empty, as logged', () => {
    const parsed = event(1, JAVA_THREAD_CHILD);
    expect(parsed).toMatchObject({ action: 'process_start', user: 'svc01' });
    expect(parsed.fields).toMatchObject({
      Image: '/usr/bin/dash',
      CommandLine: '/bin/sh -c id',
      ParentProcessGuid: ZERO_GUID,
      // The id of the thread that started the process, which Sysmon wrote as the parent's.
      ParentProcessId: '4121',
      ParentImage: '-',
      ParentCommandLine: '-',
      ParentUser: '-',
      'process.parent.pid': 4121,
    });
    // `-` is no value: the ECS-style parent keys are absent, not invented.
    for (const key of [
      'process.parent.executable',
      'process.parent.name',
      'process.parent.command_line',
    ]) {
      expect(parsed.fields).not.toHaveProperty([key]);
    }
  });
});

describe('sysmon_linux: the shared mapping of event data', () => {
  it('takes plain name/value pairs, so another reader of these events can use it', () => {
    const parts = sysmonLinuxParts({ eventId: 3 }, [
      ['Image', '/usr/bin/curl'],
      ['DestinationIp', '203.0.113.9'],
      ['DestinationPort', 443],
      ['Initiated', true],
      ['SourceIp', '10.20.0.50'],
      ['User', 'svc01'],
    ]);
    expect(parts.kind.action).toBe('network_connection');
    expect(parts.logsources[0]).toEqual({ product: 'linux', category: 'network_connection' });
    expect(parts).toMatchObject({ user: 'svc01', srcIp: '10.20.0.50' });
    expect(parts.fields).toMatchObject({
      DestinationPort: 443,
      Initiated: true,
      'destination.port': 443,
      'network.direction': 'egress',
      EventID: 3,
    });
    expect(parts.fields).not.toHaveProperty(['Provider_Name']);
  });

  it('keeps names that are not field names out, and the first value of a name', () => {
    const parts = sysmonLinuxParts({ eventId: 1, provider: 'Linux-Sysmon' }, [
      ['__proto__', 'polluted'],
      ['a.b', 'dotted'],
      ['@timestamp', 'x'],
      ['Image', '/usr/bin/id'],
      ['Image', '/usr/bin/second'],
      ['EventID', '999'],
      ['Provider_Name', 'Fake'],
    ]);
    expect(parts.fields).toMatchObject({
      Image: '/usr/bin/id',
      EventID: 1,
      Provider_Name: 'Linux-Sysmon',
    });
    expect(Object.keys(parts.fields)).not.toContain('a.b');
    expect(Object.keys(parts.fields)).not.toContain('@timestamp');
    expect(Object.prototype.hasOwnProperty.call(parts.fields, '__proto__')).toBe(false);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('keeps the category table in data: the shared Sysmon IDs and the Linux-only ones', () => {
    expect(sysmonLinuxKind(1).categories).toEqual(['process_creation']);
    expect(sysmonLinuxKind(100)).toMatchObject({ action: 'ebpf_program_load', categories: [] });
    expect(sysmonLinuxKind(12, 'CreateKey').categories).toEqual(['registry_add', 'registry_event']);
  });
});

describe('sysmon_linux: lines it refuses', () => {
  it('refuses a line of another program', () => {
    expect(
      rejection('Oct 21 14:03:12 host01 sshd[4123]: Failed password for root from 203.0.113.45'),
    ).toBe(NOT_SYSMON_LINE_REASON);
    expect(rejection(`Oct 21 14:03:12 host01 logger: ${sysmonXml(1, processCreate())}`)).toBe(
      NOT_SYSMON_LINE_REASON,
    );
  });

  it('refuses an event of another provider (a Windows Sysmon event is not one)', () => {
    const windows = sysmonXml(1, processCreate(), { provider: 'Microsoft-Windows-Sysmon' });
    expect(rejection(syslogLine(windows))).toBe(OTHER_PROVIDER_REASON);
  });

  it('refuses text from sysmon that is not an event, and XML the reader refuses', () => {
    expect(rejection('Oct 21 14:03:12 host01 sysmon: Sysmon started')).toBe(
      'not a Sysmon event (no <Event> element)',
    );
    // Cut before System ends. A cut after it is read up to the cut (S15-R01).
    const cut = syslogLine(sysmonXml(1, processCreate())).slice(0, 200);
    expect(rejection(cut)).toBe('invalid Sysmon XML: unterminated');
    const doctype = syslogLine(`<!DOCTYPE x [<!ENTITY a "b">]>${sysmonXml(1, processCreate())}`);
    expect(rejection(doctype)).toBe('invalid Sysmon XML: DOCTYPE not allowed');
  });

  it('reads no more of a line than the parsers read, and does not refuse it for its length', () => {
    // A megabyte that is not an event: cut at the length of a line, then refused as XML.
    const attributes = Array.from({ length: 150_000 }, (_, i) => `a${i}="b"`).join(' ');
    const huge = syslogLine(`<Event ${attributes}>`);
    expect(huge.length).toBeGreaterThan(MAX_LINE_LENGTH);
    const started = performance.now();
    expect(rejection(huge)).toBe('invalid Sysmon XML: too many attributes');
    expect(performance.now() - started).toBeLessThan(250);
  });

  it('reads the longest line it accepts, cutting message and fields to 8,192 characters', () => {
    const value = 'x'.repeat(60_000);
    const parsed = parse(syslogLine(sysmonXml(1, processCreate({ CommandLine: value }))));
    expect(parsed.message).toHaveLength(8_192);
    expect(parsed.fields.CommandLine).toHaveLength(8_192);
  });

  it('makes NUL characters and lone surrogates storable', () => {
    const parsed = event(1, processCreate({ CommandLine: 'a\u0000b\uD800c' }));
    expect(parsed.fields.CommandLine).toBe('a�b�c');
  });
});
