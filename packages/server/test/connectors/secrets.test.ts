/**
 * Connector credentials at rest (S17-08): AES-256-GCM under a key derived from
 * `CONNECTOR_SECRET_KEY`, bound to its connector; nothing opens without the right key,
 * and no error repeats the secret.
 */
import { describe, expect, it } from 'vitest';
import {
  CredentialsError,
  credentialsKey,
  openCredentials,
  sealCredentials,
  type CredentialsBinding,
} from '../../src/connectors/secrets.js';

const SECRET = JSON.stringify({ clientSecret: 'Test~Secret.0123456789-abcdefghijklmnopq' });
const keyBytes = (seed: number) =>
  Buffer.from(Array.from({ length: 32 }, (_, i) => (seed + i * 13) % 256));
const KEY = credentialsKey(keyBytes(7));
const OTHER_KEY = credentialsKey(keyBytes(9));
const binding: CredentialsBinding = {
  tenantId: '00000000-0000-7000-8000-000000000001',
  connectorId: '01930f6e-8a4b-7c2d-9e1f-00000000c001',
  kind: 'm365',
};

function expectRefused(open: () => string) {
  let error: unknown;
  try {
    open();
  } catch (err) {
    error = err;
  }
  expect(error).toBeInstanceOf(CredentialsError);
  expect(String(error)).not.toContain('Test~Secret');
  expect(String(error)).toBe(
    'CredentialsError: the stored credentials cannot be read with this CONNECTOR_SECRET_KEY',
  );
}

describe('connector credentials', () => {
  it('seal and open again with the same key and connector', () => {
    const sealed = sealCredentials(KEY, SECRET, binding);
    expect(openCredentials(KEY, sealed, binding)).toBe(SECRET);
  });

  it('never hold the secret in clear, and seal it differently each time', () => {
    const a = sealCredentials(KEY, SECRET, binding);
    const b = sealCredentials(KEY, SECRET, binding);
    expect(a.equals(b)).toBe(false);
    expect(a.subarray(1, 13).equals(b.subarray(1, 13))).toBe(false);
    for (const sealed of [a, b]) {
      expect(sealed.includes(Buffer.from('Test~Secret'))).toBe(false);
      expect(sealed.toString('latin1')).not.toContain('clientSecret');
      expect(sealed[0]).toBe(1);
      expect(sealed.length).toBe(1 + 12 + 16 + Buffer.byteLength(SECRET));
    }
  });

  it('derive their key: the variable itself does not open them', () => {
    const raw = keyBytes(7);
    expect(KEY.equals(raw)).toBe(false);
    expectRefused(() => openCredentials(raw, sealCredentials(KEY, SECRET, binding), binding));
  });

  it('refuse another key, another connector, another kind or another organization', () => {
    const sealed = sealCredentials(KEY, SECRET, binding);
    expectRefused(() => openCredentials(OTHER_KEY, sealed, binding));
    expectRefused(() =>
      openCredentials(KEY, sealed, {
        ...binding,
        connectorId: '01930f6e-8a4b-7c2d-9e1f-00000000c002',
      }),
    );
    expectRefused(() => openCredentials(KEY, sealed, { ...binding, kind: 'gws' }));
    expectRefused(() =>
      openCredentials(KEY, sealed, {
        ...binding,
        tenantId: '00000000-0000-7000-8000-000000000002',
      }),
    );
  });

  it('refuse any changed byte, a cut copy and an unknown version', () => {
    const sealed = sealCredentials(KEY, SECRET, binding);
    for (const index of [0, 1, 12, 13, 28, 29, sealed.length - 1]) {
      const changed = Buffer.from(sealed);
      changed[index] = (changed[index] ?? 0) ^ 0x01;
      expectRefused(() => openCredentials(KEY, changed, binding));
    }
    for (const length of [0, 1, 29, sealed.length - 1]) {
      expectRefused(() => openCredentials(KEY, sealed.subarray(0, length), binding));
    }
  });
});
