/**
 * FortiGate's `key=value` pairs (FortiOS Log Message Reference, "Log message fields"):
 * strings are quoted (`devname="fw-01"`), addresses and numbers are not (`srcport=40772`).
 * Inside quotes a backslash escapes `"` and `\`; an unquoted value runs to the next space.
 *
 * One pass over the text, so the work is linear in its length. Keys that are not field
 * names are skipped, and so is a token without `=`. A key keeps its first value.
 */

/** At most this many pairs per line; a traffic log has about 60. */
export const MAX_PAIRS = 256;

/** A field name: a letter, then letters, digits, `_` or `-`. */
const KEY = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

export function readPairs(text: string): Map<string, string> {
  const pairs = new Map<string, string>();
  const n = text.length;
  let i = 0;
  let seen = 0;
  while (i < n && seen < MAX_PAIRS) {
    while (i < n && text[i] === ' ') i += 1;
    if (i >= n) break;
    const keyStart = i;
    while (i < n && text[i] !== '=' && text[i] !== ' ') i += 1;
    const key = text.slice(keyStart, i);
    if (i >= n || text[i] === ' ') continue;
    i += 1;
    let value: string;
    if (text[i] === '"') {
      i += 1;
      let start = i;
      value = '';
      while (i < n && text[i] !== '"') {
        const next = text[i + 1];
        if (text[i] === '\\' && (next === '"' || next === '\\')) {
          value += text.slice(start, i) + next;
          i += 2;
          start = i;
        } else {
          i += 1;
        }
      }
      value += text.slice(start, i);
      if (i < n) i += 1;
    } else {
      const start = i;
      while (i < n && text[i] !== ' ') i += 1;
      value = text.slice(start, i);
    }
    seen += 1;
    if (KEY.test(key) && !pairs.has(key)) pairs.set(key, value);
  }
  return pairs;
}
