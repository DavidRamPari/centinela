/**
 * One run of a Microsoft 365 connector (S17-04, S17-05): make sure the subscriptions are
 * on, then for each content type finish the blob in progress, list what was made
 * available since the last run and store every blob not stored yet.
 *
 * The position, per content type:
 * - `listedTo`: content made available before this time was listed and stored. The next
 *   run lists again from an hour earlier (`OVERLAP_MS`), in case a blob is listed late;
 * - `done`: the blobs of that last hour already stored, which the overlap skips;
 * - `current`: the blob being stored and how many of its records are stored already; and,
 *   for a blob whose answer could not be read as records, since when (`unreadableSince`).
 *
 * Records of a blob are put in one fixed order, by `CreationTime` and then `Id`, and
 * stored in chunks of at most one pipeline batch. Each chunk's events and the position
 * that counts them are written in one transaction (`ingestChunk`), so a restart at any
 * point resumes after the last chunk stored and never stores a record twice: the order
 * does not depend on the order Microsoft returns a blob's records in, only on which
 * records it holds. A run that fails keeps what it stored; the next one goes on from the
 * position. The position is read from the database at the start of every run, never kept
 * in memory between runs, so a commit whose answer was lost cannot mislead it.
 *
 * The feed itself can hold a record twice, in one blob or in two (S17-R15). `ingestChunk`
 * leaves out the records it stored before, by their `Id`, and says how many: the position
 * counts them as read, like the others.
 */
import {
  M365_CONTENT_TYPES,
  m365ContentTypeSchema,
  type M365ContentType,
  type M365Settings,
} from '@centinela/shared';
import { z } from 'zod';
import { SourceError } from '../http.js';
import {
  ContentLostError,
  ContentUnreadableError,
  type ContentBlob,
  type M365Client,
} from './client.js';
import { recordText } from './envelope.js';

export type AuditRecordJson = Record<string, unknown>;

/** A new connector reads the last day. */
export const INITIAL_LOOKBACK_MS = 24 * 60 * 60_000;
/** Each run lists the last hour again, for blobs listed after their `contentCreated`. */
export const OVERLAP_MS = 60 * 60_000;
/** The API keeps content for seven days; a run never asks further back than this. */
export const RETENTION_MS = 7 * 24 * 60 * 60_000 - 10 * 60_000;
/** A listing covers at most 24 hours (the reference's limit). */
export const WINDOW_MS = 24 * 60 * 60_000;
/** Records per ingest call: one batch of the pipeline, so one transaction. */
export const CHUNK_RECORDS = 1000;
/**
 * How long a blob that answers `200` with something that is not records is asked for
 * again before it is passed and counted as lost (S17-R07). Long enough for a proxy's page
 * or a bad deployment to go away; while it lasts, the runs fail on that blob and say why.
 */
export const UNREADABLE_GIVE_UP_MS = 60 * 60_000;
/** Blobs remembered as stored, at most; enough for the busiest hour of a large tenant. */
export const MAX_DONE = 20_000;

const blobRefSchema = z.object({
  id: z.string().min(1).max(512),
  created: z.iso.datetime(),
});

const typePositionSchema = z.object({
  listedTo: z.iso.datetime().nullable(),
  done: z.array(blobRefSchema).max(MAX_DONE),
  current: blobRefSchema
    .extend({
      uri: z.string().min(1).max(4096),
      stored: z.number().int().nonnegative(),
      /** Since when its answers cannot be read as records; absent while they can. */
      unreadableSince: z.iso.datetime().optional(),
    })
    .nullable(),
});
export type TypePosition = z.infer<typeof typePositionSchema>;

export const m365PositionSchema = z.object({
  version: z.literal(1),
  types: z.partialRecord(m365ContentTypeSchema, typePositionSchema),
  /** Blobs and periods passed over because they could not be read (S17-05). */
  lost: z.number().int().nonnegative(),
});
export type M365Position = z.infer<typeof m365PositionSchema>;

export function emptyPosition(): M365Position {
  return { version: 1, types: {}, lost: 0 };
}

/** A stored position, checked; `null` (never ran) gives an empty one. */
export function readPosition(stored: unknown): M365Position {
  if (stored === null || stored === undefined) return emptyPosition();
  const parsed = m365PositionSchema.safeParse(stored);
  if (!parsed.success) {
    // Starting over would store up to a day of records a second time: say so instead.
    throw new SourceError(
      'internal',
      'the stored position cannot be read; remove the connector and add it again',
    );
  }
  return parsed.data;
}

/** Content types in the order runs read them, whatever order the settings list. */
function contentTypesOf(settings: M365Settings): M365ContentType[] {
  return M365_CONTENT_TYPES.filter((type) => settings.contentTypes.includes(type));
}

export interface RunStats {
  blobs: number;
  records: number;
  /** Blobs or periods passed over in this run. */
  lost: number;
  /** Array entries of a blob that were not records: not objects, or without a time or an id. */
  skippedEntries: number;
  /** Records the feed held more than once: read, and stored the first time only. */
  repeats: number;
}

export interface M365RunContext {
  settings: M365Settings;
  position: M365Position;
  client: M365Client;
  now: () => Date;
  /**
   * Store the records' events and write `position` in the same transaction. Records stored
   * before are left out; the answer says how many of these were.
   */
  ingestChunk(
    records: readonly AuditRecordJson[],
    position: M365Position,
  ): Promise<{ repeats: number }>;
  /** Write `position` alone (nothing to store with it). */
  savePosition(position: M365Position): Promise<void>;
  /** A period expired before it could be read (logged by the scheduler). */
  onGap?(contentType: M365ContentType, from: Date, to: Date): void;
}

/**
 * Whether an entry of a blob can be a record at all: the common schema's `CreationTime`
 * and `Id`, as text. The parser refuses anything else, so an entry without them is counted
 * and left out before the records are ordered and sent on.
 */
export function isRecord(entry: AuditRecordJson): boolean {
  return typeof entry['CreationTime'] === 'string' && typeof entry['Id'] === 'string';
}

const compareText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * A total order on records: `CreationTime`, `Id`, then their text, which is only written
 * for records that share both (Microsoft's feed can hold the same record twice).
 */
export function inStoringOrder(records: readonly AuditRecordJson[]): AuditRecordJson[] {
  const key = (record: AuditRecordJson, name: string): string => {
    const value = record[name];
    return typeof value === 'string' ? value : '';
  };
  return [...records].sort(
    (a, b) =>
      compareText(key(a, 'CreationTime'), key(b, 'CreationTime')) ||
      compareText(key(a, 'Id'), key(b, 'Id')) ||
      compareText(recordText(a), recordText(b)),
  );
}

/** Whole seconds: the listing takes `YYYY-MM-DDTHH:MM:SS`. */
function floorSecond(ms: number): Date {
  return new Date(Math.floor(ms / 1000) * 1000);
}

function compareBlobs(a: ContentBlob, b: ContentBlob): number {
  return a.created < b.created
    ? -1
    : a.created > b.created
      ? 1
      : a.id < b.id
        ? -1
        : a.id > b.id
          ? 1
          : 0;
}

export async function runM365(ctx: M365RunContext): Promise<RunStats> {
  const stats: RunStats = { blobs: 0, records: 0, lost: 0, skippedEntries: 0, repeats: 0 };
  let position: M365Position = ctx.position;
  const types = contentTypesOf(ctx.settings);

  const enabled = new Set(await ctx.client.enabledSubscriptions());
  for (const type of types) {
    if (!enabled.has(type)) await ctx.client.startSubscription(type);
  }

  const withType = (type: M365ContentType, typePosition: TypePosition): M365Position => ({
    ...position,
    types: { ...position.types, [type]: typePosition },
  });

  /** Store one blob from `current.stored` on; returns the type's position after it. */
  async function storeBlob(
    type: M365ContentType,
    start: TypePosition,
    blob: ContentBlob & { stored: number; unreadableSince?: string | undefined },
  ): Promise<TypePosition> {
    let typePosition = start;
    const finished = (state: TypePosition): TypePosition => ({
      ...state,
      done: [...state.done, { id: blob.id, created: blob.created }].slice(-MAX_DONE),
      current: null,
    });
    let records: AuditRecordJson[];
    try {
      const fetched = await ctx.client.fetchContent(blob.uri);
      records = inStoringOrder(fetched.records.filter(isRecord));
      stats.skippedEntries += fetched.skipped + (fetched.records.length - records.length);
    } catch (err) {
      if (err instanceof ContentUnreadableError) {
        // Maybe the blob, maybe a moment's answer in its place: ask again, run after run,
        // and pass it only once it stayed that way for `UNREADABLE_GIVE_UP_MS`.
        const at = ctx.now();
        const since = blob.unreadableSince ?? at.toISOString();
        if (at.getTime() - Date.parse(since) < UNREADABLE_GIVE_UP_MS) {
          if (blob.unreadableSince === undefined) {
            typePosition = {
              ...typePosition,
              current: {
                id: blob.id,
                created: blob.created,
                uri: blob.uri,
                stored: blob.stored,
                unreadableSince: since,
              },
            };
            position = withType(type, typePosition);
            await ctx.savePosition(position);
          }
          throw err;
        }
      } else if (!(err instanceof ContentLostError)) {
        throw err;
      }
      typePosition = finished(typePosition);
      stats.lost += 1;
      position = { ...withType(type, typePosition), lost: position.lost + 1 };
      await ctx.savePosition(position);
      return typePosition;
    }
    if (blob.stored >= records.length) {
      typePosition = finished(typePosition);
      position = withType(type, typePosition);
      await ctx.savePosition(position);
      stats.blobs += 1;
      return typePosition;
    }
    for (let offset = blob.stored; offset < records.length; offset += CHUNK_RECORDS) {
      const chunk = records.slice(offset, offset + CHUNK_RECORDS);
      const stored = offset + chunk.length;
      const next: TypePosition =
        stored >= records.length
          ? finished(typePosition)
          : {
              ...typePosition,
              current: { id: blob.id, created: blob.created, uri: blob.uri, stored },
            };
      const nextPosition = withType(type, next);
      const { repeats } = await ctx.ingestChunk(chunk, nextPosition);
      typePosition = next;
      position = nextPosition;
      stats.records += chunk.length;
      stats.repeats += repeats;
    }
    stats.blobs += 1;
    return typePosition;
  }

  for (const type of types) {
    let typePosition: TypePosition = position.types[type] ?? {
      listedTo: null,
      done: [],
      current: null,
    };
    if (typePosition.current !== null) {
      typePosition = await storeBlob(type, typePosition, typePosition.current);
    }

    // Content is listed by the time on Microsoft's clock, and `listedTo` says that what
    // was made available before it has been listed. A listing that ended at this
    // machine's "now" while its clock ran ahead claimed content that did not exist yet:
    // more than the overlap ahead, every run read nothing and said all was well, and a
    // clock that jumped ahead once left a gap that was never read (S17-R02). So a listing
    // ends at Microsoft's own time, as its last answer gave it, and never after this
    // machine's: a wrong `Date` can then only hold reading back. Microsoft's clock also
    // says what it still keeps. Without a `Date`, this machine's clock is all there is.
    const local = ctx.now().getTime();
    const theirs = ctx.client.serverNow()?.getTime() ?? local;
    const now = Math.min(local, theirs);
    const end = floorSecond(now);
    const oldest = theirs - RETENTION_MS;
    let from: number;
    if (typePosition.listedTo === null) {
      from = now - INITIAL_LOOKBACK_MS;
    } else {
      const listedTo = Date.parse(typePosition.listedTo);
      if (listedTo < oldest) {
        // Down for longer than Microsoft keeps content: what was made available between
        // then and the oldest content still kept cannot be read any more.
        ctx.onGap?.(type, new Date(listedTo), new Date(oldest));
        stats.lost += 1;
        position = { ...position, lost: position.lost + 1 };
      }
      from = Math.max(listedTo - OVERLAP_MS, oldest);
    }

    for (let windowStart = floorSecond(from); windowStart < end;) {
      const windowEnd = new Date(Math.min(windowStart.getTime() + WINDOW_MS, end.getTime()));
      const blobs = await ctx.client.listContent(type, windowStart, windowEnd);
      // A listing can name the same content twice: on two pages, when content arrives
      // while they are read, or, in an answer that is wrong, with two times or under two
      // ids. Each id and each address is read once, at its earliest time (S17-R06).
      const ids = new Set(typePosition.done.map((ref) => ref.id));
      const addresses = new Set<string>();
      const pending: ContentBlob[] = [];
      for (const blob of [...blobs].sort(compareBlobs)) {
        if (ids.has(blob.id) || addresses.has(blob.uri)) continue;
        ids.add(blob.id);
        addresses.add(blob.uri);
        pending.push(blob);
      }
      for (const blob of pending) {
        typePosition = await storeBlob(type, typePosition, { ...blob, stored: 0 });
      }
      const keepFrom = windowEnd.getTime() - OVERLAP_MS;
      typePosition = {
        ...typePosition,
        listedTo: windowEnd.toISOString(),
        done: typePosition.done.filter((ref) => Date.parse(ref.created) >= keepFrom),
      };
      position = withType(type, typePosition);
      await ctx.savePosition(position);
      windowStart = windowEnd;
    }
  }
  return stats;
}
