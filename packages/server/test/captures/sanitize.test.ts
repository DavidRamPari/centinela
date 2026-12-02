/**
 * The capture sanitizer (S14, PLAN phase 1 rule 5): no raw user name, host name, domain,
 * SID, address or e-mail survives, the same value always gets the same placeholder, and a
 * sanitized record still parses into the same kind of event.
 */
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseSanitizeArgs, runSanitize } from '../../src/captures/cli.js';
import { Sanitizer, replaceWord, sanitizeLines } from '../../src/captures/sanitize.js';
import { windowsEventParser } from '../../src/parsers/windows/index.js';
import { linuxAuthParser } from '../../src/parsers/linux-auth.js';
import type { IngestContext } from '../../src/pipeline/types.js';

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
