/**
 * Mail forwarding in Exchange audit records (S17-09): the addresses an inbox rule or a
 * mailbox sends mail on to, and whether any of them is outside the organization.
 *
 * The parameters come from Exchange's own cmdlets, recorded with the values that were
 * typed (`Parameters` of the Exchange admin schema): `ForwardTo`, `ForwardAsAttachmentTo`
 * and `RedirectTo` of `New-InboxRule` and `Set-InboxRule`, and `ForwardingSmtpAddress` and
 * `ForwardingAddress` of `Set-Mailbox`. A value may name a recipient in several ways (a
 * name, an alias, a GUID or an email address, Microsoft's cmdlet reference) and hold
 * several, separated by commas; only email addresses can be placed inside or outside the
 * organization, so only they are read. A recipient named any other way is inside the
 * organization's directory, unless an administrator made it a contact for an outside
 * address first, which this cannot see (S17, known gaps).
 *
 * Whoever sets the forwarding chooses the address, so reading it fails closed (S17-R10):
 * a piece with an `@` that is not a plain address (letters outside ASCII, a final dot, two
 * `@`, an address literal) is still taken for an address, and it is outside unless its
 * domain, brought to its ASCII form, is one of the organization's. Read as nothing, such
 * an address would have passed for no forwarding at all.
 *
 * Nothing here is a regular expression over the whole value: it is split on separators
 * and each piece is checked on its own, so a hostile value costs time in proportion to
 * its length.
 */

import { domainToASCII } from 'node:url';
import { truncate } from '../common.js';

/** Parameters that send mail on to another recipient. */
export const FORWARDING_PARAMETERS: ReadonlySet<string> = new Set([
  'forwardto',
  'forwardasattachmentto',
  'redirectto',
  'forwardingsmtpaddress',
  'forwardingaddress',
]);

/** Most addresses read from one record. */
export const MAX_FORWARDING_ADDRESSES = 100;

const SEPARATORS = /[\s,;"'<>()[\]]+/;
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const LOCAL_PART = /^[a-z0-9!#$%&*+/=?^_`{|}~.-]{1,64}$/;

/** `user@example.org`, lower-cased, with an `smtp:` prefix removed; undefined otherwise. */
export function emailAddressOf(piece: string): string | undefined {
  const text = piece.replace(/^smtp:/i, '').toLowerCase();
  const at = text.lastIndexOf('@');
  if (at <= 0 || at !== text.indexOf('@')) return undefined;
  const local = text.slice(0, at);
  const domain = text.slice(at + 1);
  if (!LOCAL_PART.test(local) || domain.length > 253) return undefined;
  const labels = domain.split('.');
  if (labels.length < 2 || !labels.every((label) => DOMAIN_LABEL.test(label))) return undefined;
  return `${local}@${domain}`;
}

/** Longest address kept (RFC 5321: 64 for the local part, 255 for the domain, and the sign). */
export const MAX_ADDRESS_LENGTH = 320;

/**
 * What a piece with an `@` that is not a plain address is taken for: itself, lower-cased,
 * with an `smtp:` prefix and a final dot removed and its domain in ASCII form when it has
 * one (`exämple.net` becomes `xn--exmple-cua.net`). Undefined without an `@`, and for the
 * sign alone, which a display name can hold.
 */
export function looseAddressOf(piece: string): string | undefined {
  const text = piece.replace(/^smtp:/i, '').toLowerCase();
  const at = text.lastIndexOf('@');
  if (at < 0 || text.length < 2) return undefined;
  const typed = text.slice(at + 1).replace(/\.$/, '');
  const ascii = typed === '' ? '' : domainToASCII(typed);
  // Cut between two characters, never inside one: PostgreSQL refuses half a surrogate pair.
  return truncate(`${text.slice(0, at)}@${ascii === '' ? typed : ascii}`, MAX_ADDRESS_LENGTH);
}

/**
 * The addresses in the forwarding parameters of a record, in order, without repeats:
 * plain email addresses, and anything else with an `@` as `looseAddressOf` reads it.
 */
export function forwardingAddresses(
  parameters: ReadonlyArray<{ name: string; value: string | number | boolean }>,
): string[] {
  const found = new Set<string>();
  for (const { name, value } of parameters) {
    if (typeof value !== 'string' || !FORWARDING_PARAMETERS.has(name.toLowerCase())) continue;
    for (const piece of value.split(SEPARATORS)) {
      const address = emailAddressOf(piece) ?? looseAddressOf(piece);
      if (address !== undefined) found.add(address);
      if (found.size >= MAX_FORWARDING_ADDRESSES) return [...found];
    }
  }
  return [...found];
}

/** The domain of an address or a user principal name, lower-cased; undefined without one. */
export function domainOf(name: string | undefined): string | undefined {
  if (name === undefined) return undefined;
  const at = name.lastIndexOf('@');
  if (at <= 0 || at === name.length - 1) return undefined;
  return name.slice(at + 1).toLowerCase();
}

/** A domain is inside when it is one of `domains` or below one of them (`mail.example.org`). */
export function isInside(domain: string, domains: readonly string[]): boolean {
  return domains.some((own) => domain === own || domain.endsWith(`.${own}`));
}

/**
 * Whether any address is outside the organization: outside every domain the connector's
 * settings list, or, for a record that came without them, outside the domain of the user
 * who made the change. Undefined when there is no address or nothing to compare with.
 */
export function forwardsOutside(
  addresses: readonly string[],
  domains: readonly string[],
  actor: string | undefined,
): boolean | undefined {
  if (addresses.length === 0) return undefined;
  const own = domains.length > 0 ? domains : [domainOf(actor)].filter((d) => d !== undefined);
  if (own.length === 0) return undefined;
  return addresses.some((address) => {
    const domain = domainOf(address);
    // An address whose domain cannot be read is not known to be inside.
    return domain === undefined || !isInside(domain, own);
  });
}
