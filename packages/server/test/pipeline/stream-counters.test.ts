/**
 * S16-R15: adding a call's counts to its stream is the last step of an ingest call, after
 * every event is stored and handed to the reorder buffer. A failure there used to fail
 * the call, so a shipper sent the batch again and its events were stored and evaluated
 * twice. The call now answers with its summary, and `onBackgroundError` hears of the
 * failure. `test/ingest/stream-counters.test.ts` shows it through the ingest API on
 * PostgreSQL.
 */
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createPipeline, type BackgroundWork } from '../../src/pipeline/index.js';
import { createMemoryAlertSink } from '../../src/pipeline/memory-sink.js';
import type {
  EventStore,
  IngestContext,
  StreamCounts,
  StreamRegistry,
} from '../../src/pipeline/types.js';
import { actionDetector, ctx, fakeParser } from './fakes.js';

/** What pg throws when an update cannot extend its file. */
const DISK_FULL = Object.assign(new Error('could not extend file: No space left on device'), {
  code: '53100',
  severity: 'ERROR',
});

function setup(streams: StreamRegistry, reorder?: { windowMs: number; idleMs: number }) {
  const stored: NormalizedEvent[] = [];
  const eventStore: EventStore = {
    insertMany(events) {
      stored.push(...events);
      return Promise.resolve();
    },
  };
  const { detector, seen } = actionDetector();
  const alertSink = createMemoryAlertSink();
  const background: Array<[unknown, BackgroundWork]> = [];
  const pipeline = createPipeline({
    parsers: new Map([['linux_auth', fakeParser()]]),
    eventStore,
    detector,
    alertSink,
    streams,
    ...(reorder === undefined ? {} : { reorder }),
    onBackgroundError: (err, work) => background.push([err, work]),
  });
  return { pipeline, stored, seen, alertSink, background };
}

/** A registry whose first `failures` records fail; the rest are kept. */
function failingCounters(failures: number) {
  const recorded: StreamCounts[] = [];
  let calls = 0;
  const streams: StreamRegistry = {
    resolve: () => Promise.resolve('stream-1'),
    record: (_id, counts) => {
      calls += 1;
      if (calls <= failures) return Promise.reject(DISK_FULL);
      recorded.push(counts);
      return Promise.resolve();
    },
  };
  return { streams, recorded };
}

describe("a failure to write a stream's counters (S16-R15)", () => {
  it('answers the call with its summary; each event is stored and evaluated once', async () => {
    const { streams } = failingCounters(1);
    const { pipeline, stored, seen, alertSink, background } = setup(streams);
    // This call used to be rejected here, after its events were stored and evaluated.
    await expect(
      pipeline.ingest(
        ['2026-10-21T03:00:00Z alice alert', 'garbage', '2026-10-21T03:00:01Z bob login'],
        ctx,
      ),
    ).resolves.toMatchObject({ accepted: 2, rejected: 1, alertsCreated: 1, pending: 0 });
    expect(stored.map((event) => event.user)).toEqual(['alice', 'bob']);
    expect(seen.map((event) => event.user)).toEqual(['alice', 'bob']);
    expect(alertSink.list()).toHaveLength(1);
    expect(background).toEqual([[DISK_FULL, 'stream-counters']]);
  });

  it('with ack=stored, leaves the events to the buffer, and the next call counts again', async () => {
    const { streams, recorded } = failingCounters(1);
    const { pipeline, stored, seen, background } = setup(streams, {
      windowMs: Number.POSITIVE_INFINITY,
      idleMs: Number.POSITIVE_INFINITY,
    });
    const storedAck: IngestContext = { ...ctx, ack: 'stored' };
    await expect(
      pipeline.ingest(['2026-10-21T03:00:00Z alice alert'], storedAck),
    ).resolves.toMatchObject({ accepted: 1, pending: 1 });
    await expect(
      pipeline.ingest(['2026-10-21T03:00:05Z carol login'], storedAck),
    ).resolves.toMatchObject({ accepted: 1, pending: 1 });
    // The stream lacks the first call's numbers, as it lacks those of a failed call.
    expect(recorded).toEqual([
      {
        accepted: 1,
        rejected: 0,
        late: 0,
        lastEventTs: new Date('2026-10-21T03:00:05Z'),
        at: ctx.receivedAt,
      },
    ]);
    await pipeline.drain();
    expect(stored.map((event) => event.user)).toEqual(['alice', 'carol']);
    expect(seen.map((event) => event.user)).toEqual(['alice', 'carol']);
    expect(background.map(([, work]) => work)).toEqual(['stream-counters']);
  });

  it('still fails a call whose stream cannot be found, before it stores anything', async () => {
    const lost = new Error('Connection terminated unexpectedly');
    const { pipeline, stored, seen, background } = setup({
      resolve: () => Promise.reject(lost),
      record: () => Promise.resolve(),
    });
    await expect(pipeline.ingest(['2026-10-21T03:00:00Z alice alert'], ctx)).rejects.toBe(lost);
    expect(stored).toEqual([]);
    expect(seen).toEqual([]);
    expect(background).toEqual([]);
  });
});
