/**
 * What the `syslog` and `fortigate` parsers read (ARCHITECTURE §4.5): either a syslog
 * message as text, from a file or a shipper, or the envelope the collector wraps each
 * message in, one JSON object per line:
 *
 *   {"message":"<38>Oct 21 14:03:12 ...","product":"linux","transport":"udp",
 *    "peer":"10.0.4.7","received":"2026-10-21T14:03:12.481Z"}
 *
 * The envelope carries what only the collector knows: the product configured for the
 * sender, how the message arrived (`udp` can be forged, `mtls` is the only transport that
 * authenticates the sender), the sender's address and when the message was received, so a
 * message that waited in the collector's spool keeps its receive time. Other keys are
 * ignored, so a newer collector can add some.
 */
import { z } from 'zod';
import { MAX_LINE_LENGTH, normalizeIp, sanitizeLine } from '../common.js';
import { parseRfc3339Time } from '../time.js';

export const SYSLOG_TRANSPORTS = ['udp', 'tcp', 'tls', 'mtls'] as const;
export type SyslogTransport = (typeof SYSLOG_TRANSPORTS)[number];

/** A Sigma `product`: lower-case, as SigmaHQ writes them (`linux`, `fortigate`). */
export const PRODUCT_NAME = /^[a-z][a-z0-9_-]{0,31}$/;

const envelopeSchema = z.object({
  message: z.string().min(1),
  product: z.string().regex(PRODUCT_NAME).optional(),
  transport: z.enum(SYSLOG_TRANSPORTS).optional(),
  peer: z.string().max(64).optional(),
  received: z.string().max(40).optional(),
});

export interface SyslogMeta {
  product?: string;
  transport?: SyslogTransport;
  /** The sender's address as the collector saw it, normalized. */
  peer?: string;
  /** When the collector received the message. */
  received?: Date;
}

export interface SyslogInput {
  /** The syslog message, sanitized: no NUL, no lone surrogate, no trailing CR or LF. */
  text: string;
  meta: SyslogMeta;
}

/** Read one input line: an envelope when it starts with `{`, a syslog message otherwise. */
export function readSyslogInput(raw: string): SyslogInput | string {
  if (!raw.trimStart().startsWith('{')) {
    // A text line is cut like every other line (`sanitizeLine`); half an envelope is not JSON.
    const text = trimEnd(sanitizeLine(raw));
    return text.trim() === '' ? 'empty line' : { text, meta: {} };
  }
  if (raw.length > MAX_LINE_LENGTH) return 'line too long';
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return 'invalid JSON';
  }
  const parsed = envelopeSchema.safeParse(value);
  if (!parsed.success) return 'invalid syslog envelope';
  const { message, product, transport, peer, received } = parsed.data;
  const text = trimEnd(sanitizeLine(message));
  if (text.trim() === '') return 'empty line';
  const meta: SyslogMeta = {};
  if (product !== undefined) meta.product = product;
  if (transport !== undefined) meta.transport = transport;
  if (peer !== undefined) {
    const address = normalizeIp(peer);
    if (address === undefined) return 'invalid syslog envelope';
    meta.peer = address;
  }
  if (received !== undefined) {
    // Only a full timestamp with its offset: the collector writes `toISOString()`.
    const ms = /[Zz]$|[+-]\d{2}:\d{2}$/.test(received)
      ? parseRfc3339Time(received, 'UTC')
      : undefined;
    if (ms === undefined) return 'invalid syslog envelope';
    meta.received = new Date(ms);
  }
  return { text, meta };
}

/**
 * Senders end messages with LF, CRLF or NUL (the last is already U+FFFD). A loop, not a
 * regex: `[\r\n]+$` would rescan a long run of them in the middle of a line at every start.
 */
function trimEnd(text: string): string {
  let end = text.length;
  while (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code !== 0x0d && code !== 0x0a && code !== 0xfffd) break;
    end -= 1;
  }
  return end === text.length ? text : text.slice(0, end);
}
