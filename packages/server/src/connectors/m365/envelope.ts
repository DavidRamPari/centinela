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
  // `fromEntries` defines each key as its own property, `__proto__` included, as JSON.parse did.
  return Object.fromEntries(
    Object.entries(value)
      .slice(0, MAX_ENTRIES)
      .map(([key, entry]) => [key, fit(entry, depth + 1)]),
  );
}

export function envelopeLine(record: Record<string, unknown>, domains: readonly string[]): string {
  const line = JSON.stringify({ m365: record, domains });
  return line.length <= MAX_LINE_LENGTH ? line : JSON.stringify({ m365: fit(record, 0), domains });
}
