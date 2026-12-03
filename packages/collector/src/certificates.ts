/**
 * Which sender a client certificate belongs to (ARCHITECTURE §2.4, S16-R08). A listener
 * with `client_ca_file` has already verified that the client CA signed the certificate;
 * that says the sender is one of the CA's, not which one. A sender's `certificate_names`
 * say which certificates are its own.
 *
 * A certificate carries a name when OpenSSL says so (`X509Certificate.checkHost` and
 * `checkIP`): the name equals one of its subject alternative names of type DNS, without
 * regard to ASCII case, or, when it has none of that type, its subject's common name
 * (RFC 6125); or the name is an address and equals one of its subject alternative names
 * of type IP. Devices also write their address as the common name, so an address is
 * looked for there too. A wildcard in a certificate stands for nothing here:
 * `*.example.org` is not the certificate of `fw-01.example.org`. The certificate's text is
 * never parsed or compiled by the collector, only compared by OpenSSL with names from the
 * configuration.
 */
import type { X509Certificate } from 'node:crypto';
import { isIP } from 'node:net';
import { ANY, type SenderConfig } from './config.js';

/** What a sender's `certificate_names` ask of a connection. */
export type CertificateRule =
  /** No names: the sender shows no certificate, and a listener with a client CA refuses it. */
  | { kind: 'none' }
  /** `['*']`: only on a listener with a client CA, with any certificate that CA signed. */
  | { kind: 'any' }
  /** Only on a listener with a client CA, with a certificate that carries one of the names. */
  | { kind: 'names'; names: readonly string[] };

export function certificateRuleOf(
  sender: Pick<SenderConfig, 'certificate_names'>,
): CertificateRule {
  const names = sender.certificate_names;
  if (names === undefined) return { kind: 'none' };
  return names.includes(ANY) ? { kind: 'any' } : { kind: 'names', names };
}

/**
 * Whether the certificate carries the name. `checkIP` and `checkHost` throw on a name
 * OpenSSL cannot read, such as an address with a zone (`fe80::1%eth0`), which `isIP`
 * takes. The configuration refuses those; a listener asks from a socket's handler, where a
 * throw would end the process, so here such a name is one no certificate carries (S16-R13).
 */
function carries(certificate: X509Certificate, name: string): boolean {
  try {
    return (
      (isIP(name) !== 0 && certificate.checkIP(name) !== undefined) ||
      certificate.checkHost(name, { subject: 'default', wildcards: false }) !== undefined
    );
  } catch {
    return false;
  }
}

/** Whether the certificate carries one of the names (each a DNS or common name, or an address). */
export function certificateCarries(
  certificate: X509Certificate,
  names: readonly string[],
): boolean {
  return names.some((name) => carries(certificate, name));
}
