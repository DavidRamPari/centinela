/**
 * What the collector accepts as one syslog message: UTF-8 text that starts with a priority
 * (`<0>` to `<191>`), as RFC 5424 and RFC 3164 both require. Invalid UTF-8 becomes U+FFFD;
 * the server sanitizes the rest. Anything else (binary noise, a TLS handshake sent to a
 * plain port, a stray line) is dropped and counted, never forwarded.
 */

const PRIORITY = /^<(\d{1,3})>/;
const decoder = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

/** The message as text, or undefined when it is not syslog. */
export function readMessage(bytes: Uint8Array): string | undefined {
  const text = decoder.decode(bytes);
  const pri = PRIORITY.exec(text);
  if (pri === null || Number(pri[1]) > 191) return undefined;
  let end = text.length;
  while (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code !== 0x0a && code !== 0x0d && code !== 0x00) break;
    end -= 1;
  }
  return end === text.length ? text : text.slice(0, end);
}
