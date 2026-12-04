/**
 * The configuration is validated before anything listens: the example loads, and each
 * mistake stops the collector with its reason.
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { ConfigError, loadConfig, validateConfig } from '../src/config.js';
import { contains, parseNetwork } from '../src/networks.js';
import { tempDir, TOKEN } from './helpers.js';

const dir = tempDir();
afterAll(() => dir.remove());

const base = () => ({
  server: { url: 'https://centinela.example.internal' },
  listeners: [{ protocol: 'tcp', port: 5514, allow: ['10.20.0.0/16'] }],
  senders: [{ name: 'fw-01', match: '10.20.0.1', source: 'fortigate', host: 'fw-01' }],
  spool: { directory: 'spool' },
});

const env = { COLLECTOR_TOKEN: TOKEN };

function problem(value: unknown, environment: Record<string, string> = env): string {
  try {
    validateConfig(value, environment, dir.path);
  } catch (err) {
    if (err instanceof ConfigError) return err.message;
    throw err;
  }
  throw new Error('expected a configuration error');
}

describe('configuration', () => {
  it('loads the example shipped with the collector', () => {
    const { config, token } = loadConfig(
      join(import.meta.dirname, '..', 'collector.example.yml'),
      env,
    );
    expect(token).toBe(TOKEN);
    expect(config.listeners.map((l) => l.protocol)).toEqual(['tls']);
    expect(config.senders.map((s) => s.name)).toEqual(['fw-01', 'linux-servers']);
    // The firewall may only name itself; the servers, the names listed for them.
    expect(config.senders.map((s) => s.hosts)).toEqual([
      ['fw-01'],
      ['web-*', 'db-*', 'bastion-01'],
    ]);
  });

  it('loads the configuration docker compose mounts', () => {
    const { config } = loadConfig(join(import.meta.dirname, '..', 'collector.compose.yml'), env);
    expect(config.server).toMatchObject({ url: 'http://server:3000', allow_http: true });
    expect(config.listeners.map((l) => `${l.protocol}/${l.port}`)).toEqual([
      'tcp/5514',
      'udp/5514',
    ]);
    // For trying it on one machine: any host name, said in so many words.
    expect(config.senders.map((s) => s.hosts)).toEqual([['*']]);
  });

  it('fills the defaults and resolves paths against the file', () => {
    const { config } = validateConfig(base(), env, dir.path);
    expect(config.spool).toEqual({
      directory: join(dir.path, 'spool'),
      max_bytes: 100 * 1024 * 1024,
    });
    expect(config.limits.messages_per_second).toBe(1000);
    expect(config.senders[0]?.timezone).toBe('UTC');
  });

  const withSender = (extra: Record<string, unknown>) => ({
    ...base(),
    senders: [{ name: 'a', match: '10.20.0.1', source: 'syslog', host: 'Web-01', ...extra }],
  });

  it('lets a sender name only its own host unless it lists others (S16-R08)', () => {
    const hostsOf = (extra: Record<string, unknown>) =>
      validateConfig(withSender(extra), env, dir.path).config.senders[0]?.hosts;
    expect(hostsOf({})).toEqual(['web-01']);
    // Lower-cased as the server compares them, repeats dropped, the default replaced.
    expect(hostsOf({ hosts: ['DB-*', 'db-*', 'fw-01.example.org', '2001:db8::7'] })).toEqual([
      'db-*',
      'fw-01.example.org',
      '2001:db8::7',
    ]);
    // Any name has to be written.
    expect(hostsOf({ hosts: ['*'] })).toEqual(['*']);
  });

  it('reads the certificate names of a sender (S16-R08)', () => {
    const namesOf = (extra: Record<string, unknown>) =>
      validateConfig(withSender(extra), env, dir.path).config.senders[0]?.certificate_names;
    expect(namesOf({})).toBeUndefined();
    expect(
      namesOf({
        certificate_names: ['FW-01.Example.org', 'FGT60FTK00000001', '192.0.2.7', '2001:DB8::7'],
      }),
    ).toEqual(['fw-01.example.org', 'fgt60ftk00000001', '192.0.2.7', '2001:db8::7']);
    expect(namesOf({ certificate_names: ['*'] })).toEqual(['*']);
  });

  it.each([
    ['a regex', { hosts: ['web-(01|02)'] }, /senders\.0\.hosts\.0/],
    ['a star in the middle', { hosts: ['web-*-01'] }, /senders\.0\.hosts\.0/],
    ['a space', { hosts: ['web 01'] }, /senders\.0\.hosts\.0/],
    ['an empty pattern', { hosts: [''] }, /senders\.0\.hosts\.0/],
    ['an empty list', { hosts: [] }, /senders\.0\.hosts/],
    ['a pattern that is too long', { hosts: ['a'.repeat(257)] }, /senders\.0\.hosts\.0/],
    [
      'more patterns than an envelope takes',
      { hosts: Array.from({ length: 33 }, (_, i) => `h${i}`) },
      /senders\.0\.hosts/,
    ],
  ])('refuses hosts with %s', (_name, extra, reason) => {
    expect(problem(withSender(extra))).toMatch(reason);
  });

  it.each([
    ['a name that starts with a dot', ['.example.org']],
    ['a wildcard name', ['*.example.org']],
    ['"*" next to a name', ['*', 'fw-01']],
    ['a name with a space', ['fw 01']],
    ['a regex', ['fw-(01|02)']],
    ['an empty name', ['']],
    ['an empty list', []],
    ['a name that is too long', ['a'.repeat(254)]],
    ['too many names', Array.from({ length: 17 }, (_, i) => `fw-${i}`)],
    // Node takes a zone for part of an address; OpenSSL, which compares the names, throws.
    ['an address with a zone', ['fe80::1%eth0']],
  ])('refuses certificate names with %s', (_name, names) => {
    expect(problem(withSender({ certificate_names: names }))).toMatch(
      /senders\.0\.certificate_names/,
    );
  });

  it('reads the token from a file when the environment has none', () => {
    writeFileSync(join(dir.path, 'token'), `${TOKEN}\n`);
    const value = { ...base(), server: { url: 'https://c.example', token_file: 'token' } };
    expect(validateConfig(value, {}, dir.path).token).toBe(TOKEN);
  });

  it.each([
    ['http without allow_http', { server: { url: 'http://c.example' } }, /token in clear/],
    ['a scheme other than http', { server: { url: 'ftp://c.example' } }, /server\.url/],
    ['an unknown key', { extra: 1 }, /Unrecognized key/],
    [
      'a tls listener without its certificate',
      { listeners: [{ protocol: 'tls', port: 6514, allow: ['10.0.0.0/8'] }] },
      /cert_file and key_file/,
    ],
    [
      'certificates on a plain listener',
      { listeners: [{ protocol: 'tcp', port: 5514, allow: ['10.0.0.0/8'], cert_file: 'c.pem' }] },
      /only a tls listener/,
    ],
    [
      'a udp listener open to every address',
      { listeners: [{ protocol: 'udp', port: 514, allow: ['0.0.0.0/0'] }] },
      /may not allow every address/,
    ],
    [
      'a listener without allowed networks',
      { listeners: [{ protocol: 'tcp', port: 5514, allow: [] }] },
      /listeners\.0\.allow/,
    ],
    [
      'a network that is not one',
      { listeners: [{ protocol: 'tcp', port: 5514, allow: ['10.0.0.0/33'] }] },
      /not an address or a network/,
    ],
    [
      'two listeners on one port',
      {
        listeners: [
          { protocol: 'tcp', port: 5514, allow: ['10.0.0.0/8'] },
          { protocol: 'tcp', port: 5514, allow: ['10.0.0.0/8'] },
        ],
      },
      /two listeners/,
    ],
    [
      'a sender name that could be a path',
      { senders: [{ name: '../etc', match: '10.0.0.1', source: 'syslog', host: 'h' }] },
      /senders\.0\.name/,
    ],
    [
      'two senders with one name',
      {
        senders: [
          { name: 'a', match: '10.0.0.1', source: 'syslog', host: 'h' },
          { name: 'a', match: '10.0.0.2', source: 'syslog', host: 'h' },
        ],
      },
      /two senders named a/,
    ],
    [
      'a host the server would refuse',
      { senders: [{ name: 'a', match: '10.0.0.1', source: 'syslog', host: 'web 01' }] },
      /senders\.0\.host/,
    ],
    [
      'an unknown time zone',
      {
        senders: [
          { name: 'a', match: '10.0.0.1', source: 'syslog', host: 'h', timezone: 'Mars/Base' },
        ],
      },
      /unknown IANA time zone/,
    ],
    [
      'a source the collector does not forward to',
      { senders: [{ name: 'a', match: '10.0.0.1', source: 'linux_auth', host: 'h' }] },
      /senders\.0\.source/,
    ],
    [
      'a product on a fortigate sender',
      { senders: [{ name: 'a', match: '10.0.0.1', source: 'fortigate', product: 'x', host: 'h' }] },
      /takes no product/,
    ],
  ])('refuses %s', (_name, change, reason) => {
    expect(problem({ ...base(), ...change })).toMatch(reason);
  });

  it('refuses to start without a usable token', () => {
    expect(problem(base(), {})).toMatch(/no ingest token/);
    expect(problem(base(), { COLLECTOR_TOKEN: 'has spaces in it' })).toMatch(/printable/);
    expect(problem(base(), { COLLECTOR_TOKEN: 'short' })).toMatch(/printable/);
  });

  it('refuses YAML with repeated keys or alias bombs', () => {
    const file = join(dir.path, 'twice.yml');
    writeFileSync(file, 'server:\n  url: https://a.example\nserver:\n  url: https://b.example\n');
    expect(() => loadConfig(file, env)).toThrow(/not valid YAML/);
    const bomb = join(dir.path, 'bomb.yml');
    const lines = ['a: &a [x, x, x, x, x, x, x, x, x, x]'];
    for (let i = 0; i < 12; i += 1)
      lines.push(
        `${String.fromCharCode(98 + i)}: &${String.fromCharCode(98 + i)} [*${String.fromCharCode(97 + i)}, *${String.fromCharCode(97 + i)}]`,
      );
    writeFileSync(bomb, `${lines.join('\n')}\n`);
    expect(() => loadConfig(bomb, env)).toThrow(/not valid YAML/);
  });
});

describe('networks', () => {
  it('matches IPv4, IPv6 and IPv4-mapped IPv6 peers', () => {
    const v4 = parseNetwork('10.20.0.0/16');
    const v6 = parseNetwork('2001:db8::/32');
    if (v4 === undefined || v6 === undefined) throw new Error('networks did not parse');
    expect(contains(v4, '10.20.5.6')).toBe(true);
    expect(contains(v4, '::ffff:10.20.5.6')).toBe(true);
    expect(contains(v4, '10.21.0.1')).toBe(false);
    expect(contains(v6, '2001:db8::7')).toBe(true);
    expect(contains(v6, '10.20.5.6')).toBe(false);
    expect(contains(v4, 'not an address')).toBe(false);
  });

  it('reads a single address as a /32 or /128', () => {
    expect(parseNetwork('10.20.0.1')).toMatchObject({ prefix: 32 });
    expect(parseNetwork('::1')).toMatchObject({ prefix: 128 });
    expect(parseNetwork('example.com')).toBeUndefined();
  });
});
