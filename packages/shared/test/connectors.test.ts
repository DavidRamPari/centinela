/**
 * Connector schemas (S17): what the connectors API accepts, and that a secret never comes
 * back in a message about it.
 */
import { describe, expect, it } from 'vitest';
import {
  AUDIT_ACTIONS,
  SOURCE_TYPES,
  connectorCreateBodySchema,
  connectorListSchema,
  connectorNameSchema,
  connectorPatchBodySchema,
  connectorSummarySchema,
  guidSchema,
  m365CredentialsSchema,
  m365SettingsSchema,
  mailDomainSchema,
  unreadableConnectorSchema,
} from '../src/index.js';

const TENANT = '00000000-0000-4000-8000-00000000aaaa';
const CLIENT = '00000000-0000-4000-8000-00000000bbbb';
const SECRET = 'Test~Secret.0123456789-abcdefghijklmnopq';

const settings = {
  tenantId: TENANT,
  clientId: CLIENT,
  contentTypes: ['Audit.AzureActiveDirectory', 'Audit.Exchange'],
  domains: ['example.org', 'example.onmicrosoft.com'],
};

describe('connector schemas', () => {
  it('add m365_audit as a source type and the connector audit actions', () => {
    expect(SOURCE_TYPES).toContain('m365_audit');
    expect(AUDIT_ACTIONS).toEqual(
      expect.arrayContaining(['connector.create', 'connector.update', 'connector.delete']),
    );
  });

  it('take names that can be a host name, in lower case', () => {
    expect(connectorNameSchema.parse(' m365-andes ')).toBe('m365-andes');
    for (const bad of ['', 'M365', '-m365', 'm 365', 'a/b', '<b>', 'x'.repeat(65), 'ñandú']) {
      expect(connectorNameSchema.safeParse(bad).success, bad).toBe(false);
    }
  });

  it('take GUIDs in any case and keep them lower-cased', () => {
    expect(guidSchema.parse('00000000-0000-4000-8000-00000000AAAA')).toBe(TENANT);
    for (const bad of ['', '00000000000040008000000000000000', `${TENANT}x`, `{${TENANT}}`]) {
      expect(guidSchema.safeParse(bad).success, bad).toBe(false);
    }
  });

  it('take mail domains label by label', () => {
    expect(mailDomainSchema.parse(' Example.ORG ')).toBe('example.org');
    expect(mailDomainSchema.parse('mail.example.co.uk')).toBe('mail.example.co.uk');
    for (const bad of ['example', '.example.org', 'example..org', '-a.org', 'a-.org', 'a b.org']) {
      expect(mailDomainSchema.safeParse(bad).success, bad).toBe(false);
    }
    // A long run that a nested pattern would backtrack on is refused at once.
    const started = performance.now();
    expect(mailDomainSchema.safeParse(`${'a-'.repeat(5000)}!.org`).success).toBe(false);
    expect(performance.now() - started).toBeLessThan(200);
  });

  it('fill the poll interval and drop repeated content types and domains', () => {
    const parsed = m365SettingsSchema.parse({
      ...settings,
      contentTypes: ['Audit.Exchange', 'Audit.Exchange'],
      domains: ['example.org', 'EXAMPLE.org'],
    });
    expect(parsed).toEqual({
      tenantId: TENANT,
      clientId: CLIENT,
      contentTypes: ['Audit.Exchange'],
      domains: ['example.org'],
      pollSeconds: 300,
    });
  });

  it('refuse settings Centinela does not know or cannot use', () => {
    const cases: Array<Record<string, unknown>> = [
      { ...settings, contentTypes: [] },
      { ...settings, contentTypes: ['DLP.All'] },
      { ...settings, domains: [] },
      { ...settings, pollSeconds: 30 },
      { ...settings, pollSeconds: 7200 },
      { ...settings, extra: true },
    ];
    for (const input of cases) expect(m365SettingsSchema.safeParse(input).success).toBe(false);
  });

  it('take an M365 connector with its secret, and nothing else', () => {
    const body = {
      kind: 'm365',
      name: 'm365-andes',
      settings,
      credentials: { clientSecret: SECRET },
    };
    expect(connectorCreateBodySchema.parse(body)).toMatchObject({ name: 'm365-andes' });
    expect(connectorCreateBodySchema.safeParse({ ...body, kind: 'gws' }).success).toBe(false);
    expect(connectorCreateBodySchema.safeParse({ ...body, extra: 1 }).success).toBe(false);
    expect(connectorPatchBodySchema.safeParse({}).success).toBe(false);
    expect(connectorPatchBodySchema.safeParse({ name: 'other' }).success).toBe(false);
    expect(connectorPatchBodySchema.parse({ enabled: false })).toEqual({ enabled: false });
  });

  it('never repeat a refused secret in their messages', () => {
    const secrets = [`${SECRET} with spaces`, `${SECRET}\u0000`, `${SECRET}é`, SECRET.repeat(40)];
    for (const clientSecret of secrets) {
      const result = m365CredentialsSchema.safeParse({ clientSecret });
      expect(result.success).toBe(false);
      expect(JSON.stringify(result.error?.issues)).not.toContain(SECRET);
    }
    const body = connectorCreateBodySchema.safeParse({
      kind: 'm365',
      name: 'BAD NAME',
      settings: { ...settings, tenantId: 'nope' },
      credentials: { clientSecret: `${SECRET} x` },
    });
    expect(JSON.stringify(body.error?.issues)).not.toContain(SECRET);
  });

  it('describe a connector without any credential field', () => {
    const summary = {
      id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
      kind: 'm365',
      name: 'm365-andes',
      enabled: true,
      settings: { ...settings, pollSeconds: 300 },
      status: 'waiting',
      lastRunAt: null,
      lastSuccessAt: null,
      nextRunAt: null,
      failures: 0,
      lastError: null,
      progress: [{ contentType: 'Audit.Exchange', readThrough: null }],
      contentLost: 0,
      eventsStored: 0,
      createdAt: '2026-12-07T10:00:00.000Z',
      updatedAt: '2026-12-07T10:00:00.000Z',
    };
    expect(connectorListSchema.parse({ items: [summary], available: true }).items).toHaveLength(1);
    expect(Object.keys(connectorSummarySchema.shape)).not.toEqual(
      expect.arrayContaining(['credentials']),
    );
    expect(
      connectorSummarySchema.safeParse({
        ...summary,
        lastError: { code: 'nope', message: '', at: summary.createdAt },
      }).success,
    ).toBe(false);
  });

  it('list a stored connector that cannot be read by what names it and nothing else (S17-R16)', () => {
    const unreadable = {
      id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e60',
      name: 'm365-viejo',
      kind: 'a-kind-of-a-later-version',
      updatedAt: '2026-12-07T10:00:00.000Z',
    };
    expect(
      connectorListSchema.parse({ items: [], unreadable: [unreadable], available: true }),
    ).toEqual({
      items: [],
      unreadable: [unreadable],
      available: true,
    });
    // An answer from before the field has none.
    expect(connectorListSchema.parse({ items: [], available: false }).unreadable).toEqual([]);
    expect(Object.keys(unreadableConnectorSchema.shape).sort()).toEqual([
      'id',
      'kind',
      'name',
      'updatedAt',
    ]);
    // What is stored for it does not come along, whatever the server sent.
    expect(
      unreadableConnectorSchema.parse({
        ...unreadable,
        settings: { tenantId: TENANT },
        credentials: SECRET,
      }),
    ).toEqual(unreadable);
    for (const bad of [
      { ...unreadable, id: 'x' },
      { ...unreadable, name: '' },
      { ...unreadable, name: 'n'.repeat(65) },
      { ...unreadable, kind: 'k'.repeat(65) },
      { ...unreadable, updatedAt: 'yesterday' },
    ]) {
      expect(unreadableConnectorSchema.safeParse(bad).success).toBe(false);
    }
  });
});
