/**
 * The line a record becomes for the `m365_audit` parser (ARCHITECTURE §4.7): the envelope
 * `{"m365": <record>, "domains": [...]}` with the organization's mail domains from the
 * connector's settings.
 *
 * A parser reads at most 65,536 characters of a line, and keeps at most 8,192 characters
 * of a value and 256 entries of a collection. A record longer than the line limit is
 * fitted first: strings past 8,192 characters and arrays past 256 entries are cut, and
 * nesting deeper than eight levels is dropped. That loses nothing the parser keeps; a
 * record still too long is rejected by the parser and counted in the connector's stream.
 *
 * A record can also be nested deeper than `JSON.stringify` can write: parsing takes any
 * depth, writing is recursive and throws once the stack is used up, at a few thousand
 * levels. Such a record is fitted too, so writing never throws: one record no line can
 * hold must not fail its blob on every run until Microsoft drops it (S17-R04).
 */
import { MAX_LINE_LENGTH } from '../../parsers/index.js';

const MAX_STRING = 8192;
const MAX_ENTRIES = 256;
const MAX_DEPTH = 8;

function fit(value: unknown, depth: number): unknown {
  if (typeof value === 'string')
    return value.length > MAX_STRING ? value.slice(0, MAX_STRING) : value;
  if (typeof value !== 'object' || value === null) return value;
  if (depth >= MAX_DEPTH) return null;
  if (Array.isArray(value))
    return value.slice(0, MAX_ENTRIES).map((entry) => fit(entry, depth + 1));
  // The first properties only, without listing the rest: an object can hold millions.
  const kept: Array<[string, unknown]> = [];
  const object = value as Record<string, unknown>;
  for (const key in object) {
    if (!Object.hasOwn(object, key)) continue;
    kept.push([key, fit(object[key], depth + 1)]);
    if (kept.length >= MAX_ENTRIES) break;
  }
  // `fromEntries` defines each key as its own property, `__proto__` included, as JSON.parse did.
  return Object.fromEntries(kept);
}

/** `JSON.stringify`, or undefined for a value nested too deep to write. */
function written(value: unknown): string | undefined {
  try {
    return JSON.stringify(value);
  } catch {
    return undefined;
  }
}

/** The record as JSON text; one nested too deep to write whole is written fitted. */
export function recordText(record: Record<string, unknown>): string {
  return written(record) ?? JSON.stringify(fit(record, 0));
}

export function envelopeLine(record: Record<string, unknown>, domains: readonly string[]): string {
  const line = written({ m365: record, domains });
  return line !== undefined && line.length <= MAX_LINE_LENGTH
    ? line
    : JSON.stringify({ m365: fit(record, 0), domains });
}
