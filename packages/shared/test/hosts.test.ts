/**
 * Host schemas, system alerts and the Fluent Bit setup commands (S14): what the hosts API
 * accepts, and the values the configuration file and the add-host screen share.
 */
import { describe, expect, it } from 'vitest';
import {
  ALERT_RULE_TYPES,
  RULE_TYPES,
  alertSchema,
  fluentBitCommands,
  hostCreateBodySchema,
  hostNameSchema,
  hostPatchBodySchema,
  isMonitorId,
  monitorMetaSchema,
  ruleMetaSchema,
} from '../src/index.js';
import { validAlert, validRule } from './fixtures.js';

const linux = {
  name: 'web-01',
  system: 'linux',
  sources: ['linux_auth', 'nginx_access'],
  serverUrl: 'https://siem.example.org',
} as const;

describe('host schemas', () => {
  it('take host names as the ingest endpoint does', () => {
    // Surrounding whitespace is trimmed, as the ingest endpoint does; inside, it is refused.
    expect(hostNameSchema.parse(' web-01.example.org\n')).toBe('web-01.example.org');
    for (const bad of ['', 'web 01', 'web\n01', 'a/b', '<b>', 'x'.repeat(256), 'ñandú']) {
      expect(hostNameSchema.safeParse(bad).success, bad).toBe(false);
    }
  });

  it('accept a Linux host with its sources and a Windows host with its channels', () => {
    expect(hostCreateBodySchema.parse(linux)).toEqual(linux);
    expect(
      hostCreateBodySchema.parse({
        name: 'ws-0187',
        system: 'windows',
        sources: ['windows_event'],
        channels: ['security', 'sysmon'],
        serverUrl: 'https://siem.example.org',
      }).channels,
    ).toEqual(['security', 'sysmon']);
  });

  it.each([
    ['a Windows source on Linux', { sources: ['windows_event'] }],
    [
      'a Linux source on Windows',
      { system: 'windows', sources: ['linux_auth'], channels: ['security'] },
    ],
    ['a source twice', { sources: ['linux_auth', 'linux_auth'] }],
    ['no source', { sources: [] }],
    ['channels on Linux', { channels: ['security'] }],
    ['Windows without channels', { system: 'windows', sources: ['windows_event'] }],
    ['an unknown channel', { system: 'windows', sources: ['windows_event'], channels: ['dns'] }],
    ['an unknown key', { token: 'cnt_x' }],
    ['a server address over 2,048 characters', { serverUrl: `https://${'a'.repeat(2048)}` }],
  ])('refuse %s', (_name, change) => {
    expect(hostCreateBodySchema.safeParse({ ...linux, ...change }).success).toBe(false);
  });

  it('take a limit from a minute to a year, or null, and a note up to 1,000 characters', () => {
    expect(hostPatchBodySchema.parse({ silentAfterSeconds: null })).toEqual({
      silentAfterSeconds: null,
    });
    expect(hostPatchBodySchema.parse({ silentAfterSeconds: 60, note: 'n'.repeat(1000) })).toEqual({
      silentAfterSeconds: 60,
      note: 'n'.repeat(1000),
    });
    for (const bad of [
      {},
      { silentAfterSeconds: 59 },
      { silentAfterSeconds: 31_536_001 },
      { note: 'n'.repeat(1001) },
      { other: 1 },
    ]) {
      expect(hostPatchBodySchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });
});

describe('system alerts', () => {
  it('are an alert rule type, never a rule type', () => {
    expect(ALERT_RULE_TYPES).toEqual(['sigma', 'correlation', 'system']);
    expect(RULE_TYPES).toEqual(['sigma', 'correlation']);
    expect(
      alertSchema.parse({ ...validAlert, ruleType: 'system', ruleId: 'centinela-host-silent' })
        .ruleType,
    ).toBe('system');
    expect(ruleMetaSchema.safeParse({ ...validRule, type: 'system' }).success).toBe(false);
  });

  it('name a monitor with a centinela- id, never a rule id', () => {
    expect(isMonitorId('centinela-host-silent')).toBe(true);
    expect(isMonitorId('6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f')).toBe(false);
    expect(isMonitorId('centinela-')).toBe(false);
    expect(isMonitorId('centinela-Host')).toBe(false);
    expect(
      monitorMetaSchema.safeParse({
        id: 'centinela-host-silent',
        level: 'medium',
        title: { en: 'x', es: 'x' },
        description: { en: 'x', es: '' },
        techniques: ['T1685'],
        tactics: [],
      }).success,
    ).toBe(false);
  });
});

describe('Fluent Bit setup commands', () => {
  it('use the paths the official packages install to, and well-known SIDs on Windows', () => {
    expect(fluentBitCommands('linux')).toEqual({
      folder: 'sudo mkdir -p /var/lib/fluent-bit/centinela',
      protect: 'sudo chown root:root fluent-bit.yaml && sudo chmod 600 fluent-bit.yaml',
      check: 'sudo /opt/fluent-bit/bin/fluent-bit --dry-run -c fluent-bit.yaml',
      run: 'sudo /opt/fluent-bit/bin/fluent-bit -c fluent-bit.yaml',
    });
    const windows = fluentBitCommands('windows');
    expect(windows.folder).toBe(
      'New-Item -ItemType Directory -Force "C:\\ProgramData\\fluent-bit\\centinela"',
    );
    expect(windows.protect).toContain('*S-1-5-32-544:F *S-1-5-18:F');
    expect(windows.check).toBe(
      '& "C:\\Program Files\\fluent-bit\\bin\\fluent-bit.exe" --dry-run -c fluent-bit.yaml',
    );
  });
});
