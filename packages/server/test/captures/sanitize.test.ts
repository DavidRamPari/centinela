/**
 * The capture sanitizer (S14, PLAN phase 1 rule 5): no raw user name, host name, domain,
 * SID, address, e-mail or SSH key fingerprint survives, the same value always gets the
 * same placeholder, and a sanitized record still parses into the same kind of event.
 */
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseSanitizeArgs, runSanitize } from '../../src/captures/cli.js';
import { Sanitizer, replaceWord, sanitizeLines } from '../../src/captures/sanitize.js';
import { windowsEventParser } from '../../src/parsers/windows/index.js';
import { journaldParser } from '../../src/parsers/journald.js';
import { linuxAuthParser } from '../../src/parsers/linux-auth.js';
import { sysmonLinuxParser } from '../../src/parsers/sysmon-linux/index.js';
import type { IngestContext } from '../../src/pipeline/types.js';
import {
  journalEntry,
  processCreate,
  syslogLine,
  sysmonJournalEntry,
  sysmonXml,
} from '../parsers/sysmon-linux-samples.js';

/** Fluent Bit's `winevtlog` record, as `pack.c` writes it. */
function winevtlog(eventId: number, data: Record<string, unknown>, message: string) {
  return JSON.stringify({
    ProviderName: 'Microsoft-Windows-Security-Auditing',
    ProviderGuid: '{54849625-5478-4994-A5BA-3E3B0328C30D}',
    Qualifiers: '',
    EventID: eventId,
    Version: 0,
    Level: 0,
    Task: 12544,
    Opcode: 0,
    Keywords: eventId === 4625 ? '0x8010000000000000' : '0x8020000000000000',
    TimeCreated: '2026-11-30 09:00:06 -0500',
    EventRecordID: 98213,
    ActivityID: '',
    RelatedActivityID: '',
    ProcessID: 652,
    ThreadID: 4120,
    Channel: 'Security',
    Computer: 'SRV-ANDES-01.andes.com.pe',
    UserID: 'ANDES\\jperez',
    Message: message,
    EventData: data,
  });
}

const RAW = [
  'Nov 30 09:00:01 ana-laptop sshd[811]: Failed password for invalid user mtorres from 190.237.12.34 port 40001 ssh2',
  '2026-11-30T09:00:02.123456-05:00 srv-andes-01 sudo:   jperez : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/jperez ; USER=root ; COMMAND=/bin/bash',
  '2026-11-30T09:00:03-05:00 srv-andes-01 sshd[900]: Accepted publickey for jperez from 2800:200:e840:1234::77 port 51000 ssh2: ED25519',
  '2026-11-30T09:00:03-05:00 srv-andes-01 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by jperez(uid=1000)',
  'Nov 30 09:00:04 srv-andes-01 dhcpd[77]: DHCPACK on 192.168.1.50 to 00:1a:2b:3c:4d:5e (ANA-LAPTOP) via eth0',
  '190.237.12.34 - mtorres [30/Nov/2026:09:00:04 -0500] "GET /admin HTTP/1.1" 401 12 "-" "curl/8.5.0"',
  JSON.stringify({
    message:
      'Nov 30 09:00:05 srv-andes-01 sshd[811]: Failed password for root from 181.65.1.2 port 4000 ssh2',
  }),
  winevtlog(
    4625,
    {
      SubjectUserSid: 'S-1-5-18',
      SubjectUserName: 'SRV-ANDES-01$',
      SubjectDomainName: 'ANDES',
      TargetUserSid: 'S-1-5-21-3623811015-3361044348-30300820-1013',
      TargetUserName: 'mtorres',
      TargetDomainName: 'ANDES',
      Status: '0xc000006d',
      LogonType: 3,
      WorkstationName: 'ANA-LAPTOP',
      IpAddress: '181.65.1.2',
      IpPort: '51234',
    },
    'An account failed to log on.\r\n\r\nAccount For Which Logon Failed:\r\n\tAccount Name:\t\tmtorres\r\n\tAccount Domain:\t\tANDES\r\n\tWorkstation Name:\tANA-LAPTOP\r\n\tSource Network Address:\t181.65.1.2',
  ),
  winevtlog(
    4732,
    {
      MemberName: 'CN=Maria Torres,OU=TI,DC=andes,DC=com,DC=pe',
      MemberSid: 'S-1-5-21-3623811015-3361044348-30300820-1107',
      TargetUserName: 'Administrators',
      TargetDomainName: 'Builtin',
      TargetSid: 'S-1-5-32-544',
      SubjectUserSid: 'S-1-5-21-3623811015-3361044348-30300820-500',
      SubjectUserName: 'jperez',
      SubjectDomainName: 'ANDES',
    },
    'A member was added to a security-enabled local group. Andes Retail S.A.C. — mail maria.torres@andes.com.pe from \\\\FS-ANDES\\share and C:\\Users\\jperez\\AppData\\x.exe',
  ),
  '2026-11-30T09:00:07-05:00 srv-andes-01 sshd[1]: Connection from 127.0.0.1 port 22 on ::1 and fe80::1ff:fe23:4567:890a%eth0',
];

/** Every raw value the lines above hold; none may survive. */
const RAW_VALUES = [
  'ana-laptop',
  'mtorres',
  '190.237.12.34',
  'srv-andes-01',
  'jperez',
  '2800:200:e840:1234::77',
  '192.168.1.50',
  '00:1a:2b:3c:4d:5e',
  '181.65.1.2',
  'andes',
  '3623811015',
  '3361044348',
  '30300820',
  'maria',
  'torres',
  'fs-andes',
  'fe80::1ff:fe23:4567:890a',
];

const sanitize = (lines: readonly string[]) => sanitizeLines(lines, { extra: ['Andes Retail'] });

describe('capture sanitizer', () => {
  it('leaves no raw user, host, domain, SID, address or e-mail', () => {
    const { lines } = sanitize(RAW);
    const text = lines.join('\n').toLowerCase();
    for (const value of RAW_VALUES) expect(text).not.toContain(value.toLowerCase());
  });

  it('gives a value the same placeholder in every line, field and format', () => {
    const { lines } = sanitize(RAW);
    expect(lines[0]).toBe(
      'Nov 30 09:00:01 host01 sshd[811]: Failed password for invalid user user01 from 203.0.113.1 port 40001 ssh2',
    );
    expect(lines[5]).toBe(
      '203.0.113.1 - user01 [30/Nov/2026:09:00:04 -0500] "GET /admin HTTP/1.1" 401 12 "-" "curl/8.5.0"',
    );
    const failed = JSON.parse(lines[7] ?? '') as {
      Computer: string;
      UserID: string;
      EventData: Record<string, unknown>;
      Message: string;
    };
    expect(failed.Computer).toBe('host02.corp01.example');
    expect(failed.EventData).toMatchObject({
      TargetUserName: 'user01',
      TargetDomainName: 'DOMAIN01',
      WorkstationName: 'host01',
      SubjectUserName: 'host02$',
      IpAddress: '203.0.113.2',
      TargetUserSid: 'S-1-5-21-1000000000-1000000000-1000000001-1013',
    });
    expect(failed.UserID).toBe('DOMAIN01\\user02');
    expect(failed.Message).toContain('Account Name:\t\tuser01\r\n');
    expect(failed.Message).toContain('Workstation Name:\thost01');
  });

  it('keeps names, SIDs and addresses that identify no one', () => {
    const { lines } = sanitize(RAW);
    expect(lines[1]).toContain('USER=root');
    expect(lines[3]).toContain('session opened for user root(uid=0) by user02(uid=1000)');
    const added = JSON.parse(lines[8] ?? '') as { EventData: Record<string, unknown> };
    expect(added.EventData).toMatchObject({
      TargetUserName: 'Administrators',
      TargetDomainName: 'Builtin',
      TargetSid: 'S-1-5-32-544',
      SubjectUserSid: 'S-1-5-21-1000000000-1000000000-1000000001-500',
      // `andes` is the NetBIOS domain too: one placeholder for one value.
      MemberName: 'CN=user03,OU=TI,DC=DOMAIN01,DC=com,DC=pe',
    });
    expect(lines[9]).toBe(
      '2026-11-30T09:00:07-05:00 host02 sshd[1]: Connection from 127.0.0.1 port 22 on ::1 and fe80::2%eth0',
    );
    expect(sanitize(RAW).lines[7]).toContain('"SubjectUserSid":"S-1-5-18"');
  });

  it('keeps the kind of every address: private stays private, public goes to a documentation range', () => {
    const { lines } = sanitize(RAW);
    expect(lines[4]).toBe(
      'Nov 30 09:00:04 host02 dhcpd[77]: DHCPACK on 10.10.0.1 to 00:00:5e:00:53:01 (host01) via eth0',
    );
    expect(lines[2]).toContain('from 2001:db8::1 port 51000');
  });

  it('replaces the SID of an Entra ID account, the same way each time', () => {
    const sid = 'S-1-12-1-3421785410-1247812349-2384756134-1092837465';
    const { lines } = sanitizeLines([
      winevtlog(
        4624,
        { TargetUserSid: sid, TargetUserName: 'mtorres', TargetDomainName: 'AzureAD' },
        `An account was successfully logged on.\r\n\tSecurity ID:\t\t${sid}`,
      ),
      `{"UserID":"${sid}"}`,
    ]);
    const text = lines.join('\n');
    for (const part of sid.split('-').slice(4)) expect(text).not.toContain(part);
    const placeholder = 'S-1-12-1-1000000000-1000000000-1000000000-1000000001';
    const logon = JSON.parse(lines[0] ?? '') as {
      Message: string;
      EventData: Record<string, unknown>;
    };
    expect(logon.EventData.TargetUserSid).toBe(placeholder);
    expect(logon.Message).toContain(`Security ID:\t\t${placeholder}`);
    expect(lines[1]).toBe(`{"UserID":"${placeholder}"}`);
  });

  it('replaces an address that ends a sentence or starts a reverse lookup name', () => {
    const { lines } = sanitizeLines([
      'Nov 30 09:00:01 host01 sshd[1]: Connection reset by 190.237.12.34.',
      JSON.stringify({
        EventID: 22,
        QueryName: '34.12.237.190.in-addr.arpa',
        QueryResults: 'type:  12 host01;',
      }),
      'agent 5.1.2.3.4 and 10.0.22621.1 are versions, not addresses',
    ]);
    const text = lines.join('\n');
    expect(text).not.toContain('190.237.12.34');
    expect(text).not.toContain('34.12.237.190');
    expect(lines[0]).toBe('Nov 30 09:00:01 host01 sshd[1]: Connection reset by 203.0.113.1.');
    expect(lines[1]).toContain('"QueryName":"203.0.113.2.in-addr.arpa"');
    expect(lines[2]).toBe('agent 5.1.2.3.4 and 10.0.22621.1 are versions, not addresses');
  });

  it('replaces e-mail addresses, UNC hosts, profile names and the extra words', () => {
    const { lines } = sanitize(RAW);
    const added = JSON.parse(lines[8] ?? '') as { Message: string };
    expect(added.Message).toBe(
      'A member was added to a security-enabled local group. redacted01 S.A.C. — mail person01@example.com from \\\\host03\\share and C:\\Users\\user02\\AppData\\x.exe',
    );
  });

  it('changes only string values in JSON: keys, numbers and layout stay', () => {
    const { lines } = sanitize(RAW);
    for (const [i, line] of lines.entries()) {
      const raw = RAW[i] ?? '';
      if (!raw.startsWith('{')) continue;
      const before = JSON.parse(raw) as Record<string, unknown>;
      const after = JSON.parse(line) as Record<string, unknown>;
      expect(Object.keys(after)).toEqual(Object.keys(before));
      expect(after.EventID).toBe(before.EventID);
      expect(after.ProcessID).toBe(before.ProcessID);
    }
  });

  it('is deterministic, and a second run changes nothing more', () => {
    const once = sanitize(RAW).lines;
    expect(sanitize(RAW).lines).toEqual(once);
    const twice = sanitizeLines(once).lines;
    expect(twice.join('\n').toLowerCase()).not.toContain('andes');
    for (const value of RAW_VALUES) expect(twice.join('\n').toLowerCase()).not.toContain(value);
  });

  it('keeps sanitized records readable by the parsers, with the placeholders as names', () => {
    const { lines } = sanitize(RAW);
    const ctx: IngestContext = {
      source: 'windows_event',
      host: 'unused',
      receivedAt: new Date('2026-11-30T15:00:00Z'),
      timezone: 'UTC',
    };
    const windows = windowsEventParser.parse(lines[7] ?? '', ctx);
    expect(windows.ok && windows.event).toMatchObject({
      host: 'host02.corp01.example',
      action: 'windows_logon',
      outcome: 'failure',
      user: 'user01',
      srcIp: '203.0.113.2',
    });
    const linux = linuxAuthParser.parse(lines[0] ?? '', { ...ctx, source: 'linux_auth' });
    expect(linux.ok && linux.event).toMatchObject({
      host: 'host01',
      outcome: 'failure',
      user: 'user01',
      srcIp: '203.0.113.1',
    });
  });

  describe('SSH key fingerprints (S14-R11)', () => {
    const KEY_A = 'nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8';
    const KEY_B = 'uH4bM1ab+Qz/2pLr9sT0vWxYzA1bC2dE3fG4hI5jK6l';
    const MD5_A = '16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48';
    const LINES = [
      `Nov 30 09:01:12 srv-andes-01 sshd[1300]: Accepted publickey for jperez from 190.237.12.34 port 52014 ssh2: ED25519 SHA256:${KEY_A}`,
      `Nov 30 09:05:40 srv-andes-01 sshd[1344]: Accepted publickey for mtorres from 190.237.12.35 port 52100 ssh2: RSA SHA256:${KEY_B}`,
      JSON.stringify({
        message: `Nov 30 09:07:02 srv-andes-01 sshd[1350]: Accepted publickey for jperez from 190.237.12.34 port 52200 ssh2: ED25519 SHA256:${KEY_A}`,
      }),
      // OpenSSH before 6.8, or with FingerprintHash md5: with the prefix and without it.
      `Nov 30 09:08:00 srv-andes-01 sshd[1360]: Accepted publickey for jperez from 190.237.12.34 port 52300 ssh2: RSA MD5:${MD5_A}`,
      `Nov 30 09:08:30 srv-andes-01 sshd[1361]: Found matching RSA key: ${MD5_A.toUpperCase()}`,
      // A certificate: its key ID is a name its owner chose, and the CA's key has one too.
      `Nov 30 09:09:00 srv-andes-01 sshd[1370]: Accepted publickey for deploy from 190.237.12.36 port 52400 ssh2: ED25519-CERT SHA256:${KEY_B} ID lucia@ventas-pc (serial 7) CA ED25519 SHA256:${KEY_A}`,
    ];
    const FIRST = `SHA256:fingerprint${'0'.repeat(31)}1`;
    const SECOND = `SHA256:fingerprint${'0'.repeat(31)}2`;
    const HEX = `${'00:'.repeat(14)}00:01`;

    it('replaces them, the same key with the same placeholder in every line and format', () => {
      const { lines, summary } = sanitizeLines(LINES);
      const text = lines.join('\n');
      for (const raw of [KEY_A, KEY_B, MD5_A, MD5_A.toUpperCase()]) expect(text).not.toContain(raw);
      expect(lines[0]).toBe(
        `Nov 30 09:01:12 host01 sshd[1300]: Accepted publickey for user01 from 203.0.113.1 port 52014 ssh2: ED25519 ${FIRST}`,
      );
      expect(lines[1]?.endsWith(`ssh2: RSA ${SECOND}`)).toBe(true);
      expect(lines[2]).toContain(`ssh2: ED25519 ${FIRST}`);
      expect(lines[3]?.endsWith(`ssh2: RSA MD5:${HEX}`)).toBe(true);
      expect(lines[4]?.endsWith(`Found matching RSA key: ${HEX}`)).toBe(true);
      expect(FIRST).toHaveLength('SHA256:'.length + 43);
      expect(HEX).toHaveLength(MD5_A.length);
      expect(summary.fingerprint).toBe(7);
    });

    it('replaces the key ID of a certificate, which its owner chose', () => {
      const { lines } = sanitizeLines(LINES);
      expect(lines[5]).toBe(
        `Nov 30 09:09:00 host01 sshd[1370]: Accepted publickey for user03 from 203.0.113.3 port 52400 ssh2: ED25519-CERT ${SECOND} ID user04@DOMAIN01 (serial 7) CA ED25519 ${FIRST}`,
      );
      expect(lines.join('\n').toLowerCase()).not.toMatch(/lucia|ventas/);
    });

    it('leaves what only looks like one: other lengths, other hashes, longer runs', () => {
      const kept = [
        'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
        'SHA256=9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08',
        `SHA256:${KEY_A}extra`,
        `SHA256:${KEY_A.slice(0, 42)}`,
        '00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00',
        '00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee',
      ];
      for (const line of kept) expect(sanitizeLines([line]).lines).toEqual([line]);
    });

    it('still reads as the same login, and a second run changes nothing', () => {
      const once = sanitizeLines(LINES).lines;
      expect(sanitizeLines(once).lines).toEqual(once);
      const event = linuxAuthParser.parse(once[0] ?? '', {
        source: 'linux_auth',
        host: 'unused',
        receivedAt: new Date('2026-11-30T15:00:00Z'),
        timezone: 'UTC',
      });
      expect(event.ok && event.event).toMatchObject({
        host: 'host01',
        outcome: 'success',
        user: 'user01',
        srcIp: '203.0.113.1',
      });
    });
  });

  describe('a name inside an address or a fingerprint', () => {
    // `ada`, `be` and `ab` are user names, and also what an address or a key is written with.
    const LINES = [
      'Nov 30 09:00:01 web-01 sshd[811]: Accepted password for ada from 2a01:db9:ada::7 port 40001 ssh2',
      'Nov 30 09:00:02 web-01 sshd[811]: Accepted password for be from 192.168.1.20 port 40002 ssh2',
      'Nov 30 09:00:03 web-01 dhcpd[9]: DHCPACK on 192.168.1.20 to be:a0:12:34:56:78 (be-laptop) via eth0',
      'Nov 30 09:00:04 web-01 sshd[811]: Accepted publickey for ab from 192.168.1.21 port 40003 ssh2: RSA SHA256:xx+ab/hbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E',
    ];

    it('does not split it: the whole address or key becomes one placeholder', () => {
      const { lines } = sanitizeLines(LINES);
      expect(lines).toEqual([
        'Nov 30 09:00:01 host01 sshd[811]: Accepted password for user01 from 2001:db8::1 port 40001 ssh2',
        'Nov 30 09:00:02 host01 sshd[811]: Accepted password for user02 from 10.10.0.1 port 40002 ssh2',
        'Nov 30 09:00:03 host01 dhcpd[9]: DHCPACK on 10.10.0.1 to 00:00:5e:00:53:01 (user02-laptop) via eth0',
        `Nov 30 09:00:04 host01 sshd[811]: Accepted publickey for user03 from 10.10.0.2 port 40003 ssh2: RSA SHA256:fingerprint${'0'.repeat(31)}1`,
      ]);
    });

    it('does not change a placeholder either, when a name is written like part of one', () => {
      // Users called `db8`, `person01` and `example`, next to the placeholders that hold them.
      const { lines } = sanitizeLines([
        'Nov 30 09:00:01 web-01 sshd[811]: Accepted password for db8 from 2a01:db9::7 port 40001 ssh2',
        'Nov 30 09:00:02 web-01 sshd[811]: Accepted password for person01 from 192.168.1.20 port 40002 ssh2',
        'Nov 30 09:00:03 web-01 sshd[811]: Accepted password for example from 192.168.1.20 port 40003 ssh2',
        'Nov 30 09:00:04 web-01 postfix[7]: from=<lucia@andes.com.pe> to=<db8@example.com> relay=2a01:db9::7',
      ]);
      expect(lines[0]).toContain('for user01 from 2001:db8::1 port');
      expect(lines[3]).toBe(
        'Nov 30 09:00:04 host01 postfix[7]: from=<person01@example.com> to=<db8@example.com> relay=2001:db8::1',
      );
    });

    it('takes an IPv6 address that ends in dotted numbers as one address', () => {
      expect(
        sanitizeLines(['relay 64:ff9b::190.237.12.34 mapped ::ffff:192.168.1.5 local ::1']).lines,
      ).toEqual(['relay 2001:db8::1 mapped ::ffff:10.10.0.1 local ::1']);
    });
  });

  it('counts what it replaced, never naming it', () => {
    const { summary } = sanitize(RAW);
    expect(summary.user).toBeGreaterThan(0);
    expect(summary.ipv4).toBeGreaterThan(0);
    expect(summary.sid).toBeGreaterThan(0);
    expect(JSON.stringify(summary)).not.toContain('mtorres');
  });

  it('stays linear on hostile lines', () => {
    const hostile = [
      `${'a'.repeat(60_000)}@`,
      `${'@a'.repeat(30_000)}`,
      `${'1:'.repeat(30_000)}`,
      `${'1.'.repeat(30_000)}`,
      `${'\\\\'.repeat(30_000)}`,
      `for user ${'x'.repeat(60_000)}`,
      // Long runs of what a pattern trims from the end, followed by something else.
      `${':'.repeat(60_000)}a`,
      `${'.'.repeat(60_000)}:0`,
      `for user ${'"'.repeat(60_000)}x`,
      `for user a${'\\'.repeat(60_000)}b\\x`,
      // What the fingerprint and certificate patterns start on, over and over.
      `${'SHA256:'.repeat(8_000)}`,
      `SHA256:${'A'.repeat(60_000)}`,
      `${'ab:'.repeat(20_000)}`,
      `MD5:${'ab:'.repeat(20_000)}zz`,
      `${'ID '.repeat(20_000)}(serial 1) CA `,
      `ID ${'x'.repeat(60_000)} (serial 1) CA `,
    ];
    const sanitizer = new Sanitizer();
    const started = performance.now();
    for (const line of hostile) sanitizer.learn(line);
    for (const line of hostile) sanitizer.sanitize(line);
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it('replaces whole words only, ignoring ASCII case, and never reads a name as a pattern', () => {
    expect(replaceWord('Ana ana banana ana.b ana_b', 'ana', 'X')).toBe('X X banana X.b ana_b');
    expect(replaceWord('a.b axb', 'a.b', 'X')).toBe('X axb');
    expect(replaceWord('(x+)+ y', '(x+)+', 'X')).toBe('X y');
    expect(replaceWord('ñana ana', 'ana', 'X')).toBe('ñana X');
  });
});

describe('capture sanitizer: Sysmon for Linux (S15)', () => {
  const xml = sysmonXml(
    1,
    processCreate({
      User: 'mtorres',
      ParentUser: 'jperez',
      CurrentDirectory: '/home/mtorres/proyecto',
      CommandLine: 'bash ./deploy.sh',
    }),
    { computer: 'srv-andes-02' },
  );
  const lines = [
    syslogLine(xml, undefined, 'srv-andes-02'),
    sysmonJournalEntry(xml, { _HOSTNAME: 'srv-andes-02' }),
  ];

  it("learns the names in Sysmon's Data elements and Computer, and none survives", () => {
    const { lines: out } = sanitize(lines);
    for (const line of out) {
      for (const raw of ['mtorres', 'jperez', 'srv-andes-02']) {
        expect(line.toLowerCase(), raw).not.toContain(raw);
      }
    }
    expect(out[0]).toContain('<Data Name="User">user');
    expect(out[0]).toContain('<Computer>host');
  });

  it('keeps the sanitized lines readable by the sysmon_linux and journald parsers', () => {
    const { lines: out } = sanitize(lines);
    const ctx: IngestContext = {
      source: 'sysmon_linux',
      host: 'h',
      receivedAt: new Date('2026-10-21T19:10:00Z'),
      timezone: 'UTC',
    };
    const fromSyslog = sysmonLinuxParser.parse(out[0] ?? '', ctx);
    const fromJournal = journaldParser.parse(out[1] ?? '', { ...ctx, source: 'journald' });
    for (const result of [fromSyslog, fromJournal]) {
      if (!result.ok) throw new Error(result.reason);
      expect(result.event.action).toBe('process_start');
      expect(result.event.user).toMatch(/^user\d+$/);
      expect(result.event.host).toMatch(/^host\d+$/);
    }
  });

  it('stays linear on hostile XML', () => {
    const hostile = [
      '<Data Name="User">'.repeat(6_000),
      `<Data Name="User">${'a'.repeat(60_000)}`,
      `${'<Computer>'.repeat(6_000)}x`,
      `<Data Name="${'U'.repeat(60_000)}">x</Data>`,
    ];
    const sanitizer = new Sanitizer();
    const started = performance.now();
    for (const line of hostile) sanitizer.learn(line);
    for (const line of hostile) sanitizer.sanitize(line);
    expect(performance.now() - started).toBeLessThan(2000);
  });
});

describe("capture sanitizer: names next to Sysmon's markup (S15-R03)", () => {
  const ctx: IngestContext = {
    source: 'sysmon_linux',
    host: 'h',
    receivedAt: new Date('2026-10-21T19:10:00Z'),
    timezone: 'UTC',
  };
  const line = (fields: Readonly<Record<string, string>>) =>
    syslogLine(
      sysmonXml(1, processCreate(fields), { computer: 'srv-andes-02' }),
      undefined,
      'srv-andes-02',
    );
  const readable = (text: string) => {
    const result = sysmonLinuxParser.parse(text, ctx);
    if (!result.ok) throw new Error(`${result.reason}: ${text.slice(-260)}`);
    return result.event;
  };

  it.each([
    [
      'the working directory is a home folder',
      { User: 'mtorres', CurrentDirectory: '/home/mtorres' },
    ],
    ['a command line ends in a home folder', { User: 'root', CommandLine: 'ls -la /home/jperez' }],
    [
      'a command line ends in a Windows profile',
      { User: 'root', CommandLine: 'cat C:\\Users\\jperez' },
    ],
    [
      'a command line ends in words an auth line has',
      { User: 'root', CommandLine: 'logger session opened for user jperez' },
    ],
    ['a value ends in a UNC path', { User: 'root', CommandLine: 'mount \\\\srv-lima-07\\' }],
  ])('keeps the XML whole when %s', (_label, fields) => {
    // The name was learned with the `<` of `</Data>` after it, which went with it.
    const { lines: out } = sanitize([line(fields)]);
    const event = readable(out[0] ?? '');
    expect(event.action).toBe('process_start');
    for (const raw of ['mtorres', 'jperez', 'srv-lima-07', 'srv-andes-02']) {
      expect(out[0]?.toLowerCase(), raw).not.toContain(raw);
    }
  });

  it('learns a name a path ends in, and replaces it where nothing else marks it', () => {
    const { lines: out } = sanitize([
      line({ User: 'root', CommandLine: 'ls -la /home/jperez' }),
      line({ User: 'root', CommandLine: 'chown -R jperez /srv/app' }),
    ]);
    // `jperez<` was the name learned, so the second line kept `jperez`.
    expect(out.join('\n')).not.toContain('jperez');
    const listed = String(readable(out[0] ?? '').fields.CommandLine);
    expect(listed).toMatch(/^ls -la \/home\/user\d+$/);
    const placeholder = listed.slice('ls -la /home/'.length);
    expect(readable(out[1] ?? '').fields.CommandLine).toBe(`chown -R ${placeholder} /srv/app`);
  });

  it('replaces a name the XML escapes, with the placeholder it has outside the XML', () => {
    const { lines: out } = sanitize([
      line({ User: 'r&d-ops', CurrentDirectory: '/home/r&d-ops', CommandLine: 'id' }),
      '2026-10-21T14:03:15.000000-05:00 srv-andes-02 sshd[4123]: Accepted password for r&d-ops from 192.168.1.50 port 50122 ssh2',
    ]);
    const text = out.join('\n');
    // The XML holds `r&amp;d-ops`, which the name learned from it did not match.
    expect(text).not.toContain('r&amp;d-ops');
    expect(text).not.toContain('r&d-ops');
    const event = readable(out[0] ?? '');
    expect(event.user).toMatch(/^user\d+$/);
    expect(event.fields.CurrentDirectory).toBe(`/home/${event.user ?? ''}`);
    expect(out[1]).toContain(`Accepted password for ${event.user ?? ''} from`);
  });

  it('does the same inside a journal entry and in an event that was cut', () => {
    const xml = sysmonXml(1, processCreate({ User: 'root', CommandLine: 'ls -la /home/jperez' }), {
      computer: 'srv-andes-02',
    });
    const cut = syslogLine(
      sysmonXml(
        1,
        processCreate({ User: 'root', CommandLine: 'tar czf /tmp/x.tgz /home/mtorres/secret' }),
      ),
    ).split('/secret')[0];
    const { lines: out } = sanitize([
      sysmonJournalEntry(xml, { _HOSTNAME: 'srv-andes-02' }),
      cut ?? '',
      line({ User: 'root', CommandLine: 'chown jperez:mtorres /srv/app' }),
    ]);
    const text = out.join('\n').toLowerCase();
    for (const raw of ['jperez', 'mtorres', 'srv-andes-02']) expect(text, raw).not.toContain(raw);
    const fromJournal = journaldParser.parse(out[0] ?? '', { ...ctx, source: 'journald' });
    if (!fromJournal.ok) throw new Error(fromJournal.reason);
    expect(fromJournal.event.fields.CommandLine).toMatch(/^ls -la \/home\/user\d+$/);
    expect(readable(out[1] ?? '').fields['log.flags']).toBe('truncated');
  });

  it('stays linear on XML with long values and no end tags', () => {
    const start = '<Event><System><EventID>1</EventID></System><EventData>';
    const hostile = [
      `${start}<Data Name="CommandLine">${'/home/a '.repeat(7_000)}`,
      `${start}${'<Data Name="A">/home/x'.repeat(2_500)}`,
      `${start}<Data Name="CommandLine">${'&amp;'.repeat(12_000)}</Data>`,
      `${'<Event '.repeat(9_000)}`,
      `<Event ${'a'.repeat(60_000)}`,
    ];
    const sanitizer = new Sanitizer();
    const started = performance.now();
    for (const text of hostile) sanitizer.learn(text);
    for (const text of hostile) sanitizer.sanitize(text);
    expect(performance.now() - started).toBeLessThan(2000);
  });
});

describe("capture sanitizer: the journal's identifiers (S15-R02)", () => {
  // machine-id(5): the machine ID "should be considered confidential, and must not be
  // exposed in untrusted environments". Every journal entry carries it, with the boot's.
  const MACHINE = '3b1e5f0a9c7d4e2f8a6b4c2d0e1f3a5b';
  const BOOT = '9f8e7d6c5b4a39281706f5e4d3c2b1a0';
  const SEQNUM = '6d0a7bd4a3c14c0d9d2a5b1e0f3c4a5b';
  const INVOCATION = '7c6b5a4938271605f4e3d2c1b0a99887';
  const STREAM = '0a1b2c3d4e5f60718293a4b5c6d7e8f9';
  // systemd's catalog id of "a unit started": the same on every machine, so it stays.
  const MESSAGE_ID = '39f53479d3a045ac8e11786248231fbf';
  const PLACEHOLDER = /^0{24}[0-9a-f]{8}$/;
  const cursor = (i: string) =>
    `s=${SEQNUM};i=${i};b=${BOOT};m=5e2d3c1f;t=62a1b2c3d4e5f;x=1a2b3c4d5e6f7081`;
  const entry = (i: string, extra: Readonly<Record<string, unknown>> = {}) =>
    journalEntry({
      __CURSOR: cursor(i),
      _BOOT_ID: BOOT,
      _MACHINE_ID: MACHINE,
      _SYSTEMD_INVOCATION_ID: INVOCATION,
      ...extra,
    });
  const lines = [
    entry('1a2f', { _STREAM_ID: STREAM }),
    entry('1a30', {
      SYSLOG_IDENTIFIER: 'systemd',
      _COMM: 'systemd',
      MESSAGE_ID,
      MESSAGE: `Journal file /var/log/journal/${MACHINE}/system.journal is used; machine ${MACHINE.toUpperCase()}.`,
    }),
    `2026-10-21T14:03:12.131204-05:00 srv-andes-02 systemd-journald[301]: Runtime Journal (/run/log/journal/${MACHINE}) is 8.0M`,
  ];

  it('leaves none of them: in their own fields, in the cursor, in a message or in a path', () => {
    const { lines: out } = sanitize(lines);
    const text = out.join('\n').toLowerCase();
    // Each of these survived the sanitizer.
    for (const raw of [MACHINE, BOOT, SEQNUM, INVOCATION, STREAM])
      expect(text, raw).not.toContain(raw);
    expect(text).toContain(MESSAGE_ID);
  });

  it('gives each one placeholder, the same wherever it appears, and keeps the cursor readable', () => {
    const { lines: out } = sanitize(lines);
    const first = JSON.parse(out[0] ?? '') as Record<string, string>;
    const second = JSON.parse(out[1] ?? '') as Record<string, string>;
    const machine = first._MACHINE_ID ?? '';
    const boot = first._BOOT_ID ?? '';
    expect(machine).toMatch(PLACEHOLDER);
    expect(boot).toMatch(PLACEHOLDER);
    expect(first._SYSTEMD_INVOCATION_ID).toMatch(PLACEHOLDER);
    expect(first._STREAM_ID).toMatch(PLACEHOLDER);
    expect(new Set([machine, boot, first._SYSTEMD_INVOCATION_ID, first._STREAM_ID]).size).toBe(4);
    expect(second._MACHINE_ID).toBe(machine);
    expect(second.MESSAGE).toBe(
      `Journal file /var/log/journal/${machine}/system.journal is used; machine ${machine}.`,
    );
    expect(out[2]).toContain(`(/run/log/journal/${machine})`);
    const [, seqnum = '', i = '', cursorBoot = ''] =
      /^s=([0-9a-f]{32});i=([0-9a-f]+);b=([0-9a-f]{32});m=5e2d3c1f;t=62a1b2c3d4e5f;x=1a2b3c4d5e6f7081$/.exec(
        first.__CURSOR ?? '',
      ) ?? [];
    expect(seqnum).toMatch(PLACEHOLDER);
    expect(i).toBe('1a2f');
    expect(cursorBoot).toBe(boot);
  });

  it('keeps the entries readable by the journald parser, and counts what it replaced', () => {
    const { lines: out, summary } = sanitize(lines);
    const parsed = journaldParser.parse(out[0] ?? '', {
      source: 'journald',
      host: 'h',
      receivedAt: new Date('2026-10-21T19:10:00Z'),
      timezone: 'UTC',
    });
    if (!parsed.ok) throw new Error(parsed.reason);
    expect(parsed.event.fields['journald.cursor']).toMatch(/^s=0{24}[0-9a-f]{8};i=1a2f;b=0{24}/);
    expect(summary.journalId).toBeGreaterThanOrEqual(9);
    expect(JSON.stringify(summary)).not.toContain(MACHINE);
  });

  it('leaves alone hex of that length that no journal field names: a hash, a longer run', () => {
    const md5 = '9e107d9d372bb6826bd81d3542a419d6';
    const { lines: out } = sanitize([
      entry('1a31', { MESSAGE: `Hashes: MD5=${md5} and ${MACHINE}ff and x${MACHINE}` }),
    ]);
    const message = (JSON.parse(out[0] ?? '') as Record<string, string>).MESSAGE ?? '';
    expect(message).toContain(`MD5=${md5}`);
    // Inside a longer run of hex digits or a word, it is not the id.
    expect(message).toContain(`${MACHINE}ff`);
    expect(message).toContain(`x${MACHINE}`);
  });

  it('takes the ids from Fluent Bit records with Strip_Underscores or Lowercase on', () => {
    const { lines: out } = sanitize([
      JSON.stringify({
        MACHINE_ID: MACHINE,
        BOOT_ID: BOOT,
        MESSAGE: 'x',
        HOSTNAME: 'srv-andes-02',
      }),
      JSON.stringify({ _machine_id: MACHINE, _boot_id: BOOT, message: `id ${MACHINE}` }),
    ]);
    const text = out.join('\n');
    expect(text).not.toContain(MACHINE);
    expect(text).not.toContain(BOOT);
  });
});

describe('npm run captures:sanitize', () => {
  let dir: string | undefined;
  afterEach(async () => {
    if (dir !== undefined) await rm(dir, { recursive: true, force: true });
    dir = undefined;
  });

  it('sanitizes the files of one capture together and reports counts only', async () => {
    dir = await mkdtemp(join(tmpdir(), 'centinela-captures-'));
    await writeFile(join(dir, 'auth.log'), `${RAW.slice(0, 2).join('\n')}\n`);
    await writeFile(join(dir, 'security.ndjson'), `${RAW[7] ?? ''}\n`);
    const args = parseSanitizeArgs([
      '--out-dir',
      'clean',
      '--extra',
      'Andes Retail',
      'auth.log',
      'security.ndjson',
    ]);
    if (args === 'help') throw new Error('help');
    const report = await runSanitize(args, dir);
    expect(report).toContain('Replaced: user ');
    expect(report.toLowerCase()).not.toContain('mtorres');
    const auth = await readFile(join(dir, 'clean', 'auth.log'), 'utf8');
    const security = await readFile(join(dir, 'clean', 'security.ndjson'), 'utf8');
    expect(auth.split('\n')[0]).toContain('invalid user user01 from 203.0.113.1');
    // One run: mtorres is user01 in both files.
    expect(security).toContain('"TargetUserName":"user01"');
    expect(`${auth}${security}`.toLowerCase()).not.toContain('andes');

    await expect(runSanitize(args, dir)).rejects.toThrow(/exists; pass --force/);
    await expect(runSanitize({ ...args, force: true }, dir)).resolves.toContain('Replaced');
    await expect(runSanitize({ ...args, outDir: '.' }, dir)).rejects.toThrow(/is a raw file/);
  });

  it('refuses a run without an output folder or files', () => {
    expect(() => parseSanitizeArgs(['raw.log'])).toThrow('--out-dir is required');
    expect(() => parseSanitizeArgs(['--out-dir', 'x'])).toThrow('name at least one raw file');
    expect(parseSanitizeArgs(['--help'])).toBe('help');
  });
});
