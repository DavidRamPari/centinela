/**
 * Connector credentials at rest (S17-08): sealed with AES-256-GCM, authenticated encryption
 * from Node's own crypto, under a key derived from `CONNECTOR_SECRET_KEY`.
 *
 * - The key is not used directly: HKDF-SHA256 derives the one for credentials, so the
 *   variable can key something else later without two uses sharing one key.
 * - Each seal has a random 96-bit nonce and a 128-bit tag. The sealed bytes are
 *   `version (1) || nonce (12) || tag (16) || ciphertext`.
 * - The additional data binds the ciphertext to its row: organization, connector id and
 *   kind. Someone who can write the database cannot move one connector's secret to another
 *   connector, or to another kind, without the tag failing.
 * - Opening fails with `CredentialsError`, whose message says only that the credentials
 *   cannot be read with this key: never the plaintext, the key or the bytes.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

const VERSION = 1;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = 1 + NONCE_BYTES + TAG_BYTES;
const HKDF_INFO = 'centinela connector credentials v1';

/** What the sealed bytes belong to; part of the authenticated data. */
export interface CredentialsBinding {
  tenantId: string;
  connectorId: string;
  kind: string;
}

export class CredentialsError extends Error {
  constructor() {
    super('the stored credentials cannot be read with this CONNECTOR_SECRET_KEY');
    this.name = 'CredentialsError';
  }
}

/** The AES-256 key for credentials, derived from `CONNECTOR_SECRET_KEY`. */
export function credentialsKey(secretKey: Buffer): Buffer {
  return Buffer.from(hkdfSync('sha256', secretKey, Buffer.alloc(0), HKDF_INFO, 32));
}

function additionalData(binding: CredentialsBinding): Buffer {
  return Buffer.from(
    `centinela:connector:v${VERSION}:${binding.tenantId}:${binding.connectorId}:${binding.kind}`,
    'utf8',
  );
}

export function sealCredentials(
  key: Buffer,
  plaintext: string,
  binding: CredentialsBinding,
): Buffer {
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(additionalData(binding));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([Buffer.from([VERSION]), nonce, cipher.getAuthTag(), ciphertext]);
}

export function openCredentials(key: Buffer, sealed: Buffer, binding: CredentialsBinding): string {
  if (sealed.length <= HEADER_BYTES || sealed[0] !== VERSION) throw new CredentialsError();
  const nonce = sealed.subarray(1, 1 + NONCE_BYTES);
  const tag = sealed.subarray(1 + NONCE_BYTES, HEADER_BYTES);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(additionalData(binding));
    decipher.setAuthTag(tag);
    return Buffer.concat([
      decipher.update(sealed.subarray(HEADER_BYTES)),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    throw new CredentialsError();
  }
}
