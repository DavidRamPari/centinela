/**
 * Records Microsoft's feed holds more than once (S17-R15). Its troubleshooting page says
 * the feed can repeat an audit record, by design, so that none is lost, and that the
 * reader removes the repeats. A repeat is not only a row too many: a count reaches its
 * threshold with half the events.
 *
 * A record is known by its `Id`, which the schema gives as a GUID that is unique to the
 * record. An id that is not a GUID is not one Microsoft documents, so such a record is
 * never taken for a repeat and is stored as it comes.
 */
import type { AuditRecordJson } from './run.js';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** What a record is known by: its `Id` in lower case, or undefined when it is not a GUID. */
export function recordKey(record: AuditRecordJson): string | undefined {
  const id = record['Id'];
  if (typeof id !== 'string') return undefined;
  const key = id.trim().toLowerCase();
  return GUID.test(key) ? key : undefined;
}

/** The keys of a chunk's records, each once. */
export function recordKeys(records: readonly AuditRecordJson[]): string[] {
  const keys = new Set<string>();
  for (const record of records) {
    const key = recordKey(record);
    if (key !== undefined) keys.add(key);
  }
  return [...keys];
}

export interface WithoutRepeats {
  /** The records to store, in the order they came. */
  records: AuditRecordJson[];
  /** Their keys, each once: what to remember once they are stored. */
  keys: string[];
  /** Records left out: stored before (`known`) or earlier in this chunk. */
  repeats: number;
}

/** A chunk without the records already stored and without its own repeats. */
export function withoutRepeats(
  records: readonly AuditRecordJson[],
  known: ReadonlySet<string>,
): WithoutRepeats {
  const kept: AuditRecordJson[] = [];
  const keys = new Set<string>();
  for (const record of records) {
    const key = recordKey(record);
    if (key !== undefined) {
      if (known.has(key) || keys.has(key)) continue;
      keys.add(key);
    }
    kept.push(record);
  }
  return { records: kept, keys: [...keys], repeats: records.length - kept.length };
}
