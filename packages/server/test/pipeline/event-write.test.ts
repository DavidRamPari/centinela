/**
 * Events the database refuses (S16-R09): the store keeps the rest of the batch and returns
 * the refused ones. The pipeline rejects their lines with a reason, counts each once, and
 * never evaluates them; an error that is not about the data still fails the call.
 * `test/db/events-write.test.ts` shows the store on PostgreSQL and
 * `test/ingest/refused-events.test.ts` the whole path through the ingest API.
 */
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createPipeline } from '../../src/pipeline/index.js';
import { createMemoryAlertSink } from '../../src/pipeline/memory-sink.js';
import { eventRefusedReason, type EventWriteFailure } from '../../src/pipeline/orchestrator.js';
import type {
  EventStore,
  IngestContext,
  StreamCounts,
  StreamRegistry,
} from '../../src/pipeline/types.js';
import { actionDetector, ctx, fakeParser } from './fakes.js';

/** What pg throws when an index cannot hold a value. */
const TOO_LARGE = Object.assign(new Error('index row size 3824 exceeds btree maximum 2704'), {
  code: '54000',
  severity: 'ERROR',
});
const REASON = 'refused by the database: program limit exceeded (SQLSTATE 54000)';

/** A store that keeps every event but those of the user `poison`, which it refuses. */
function refusingStore(error: unknown = TOO_LARGE) {
  const kept: NormalizedEvent[] = [];
  const store: EventStore = {
    insertMany(events) {
      const refused = events.filter((event) => event.user === 'poison');
      kept.push(...events.filter((event) => event.user !== 'poison'));
      return Promise.resolve(refused.map((event) => ({ id: event.id, error })));
    },
  };
  return { store, kept };
}

function testPipeline(batchSize = 1000) {
  const { store, kept } = refusingStore();
  const { detector, seen } = actionDetector();
  const alertSink = createMemoryAlertSink();
  const failures: EventWriteFailure[] = [];
  const counts: StreamCounts[] = [];
  const streams: StreamRegistry = {
    resolve: () => Promise.resolve('stream-1'),
    record: (_id, c) => {
      counts.push(c);
      return Promise.resolve();
    },
  };
  const pipeline = createPipeline({
    parsers: new Map([['linux_auth', fakeParser()]]),
    eventStore: store,
    detector,
    alertSink,
    streams,
    batchSize,
    onEventWriteError: (failure) => failures.push(failure),
  });
  return { pipeline, kept, seen, alertSink, failures, counts };
}

describe('events the database refuses (S16-R09)', () => {
  it('rejects their lines, stores the rest of the batch and evaluates only what was stored', async () => {
    const { pipeline, kept, seen, alertSink, failures } = testPipeline();
    const summary = await pipeline.ingest(
      [
        '2026-10-21T03:00:00Z alice alert',
        'garbage',
        '2026-10-21T03:00:01Z poison alert',
        '2026-10-21T03:00:02Z bob alert',
      ],
      ctx,
    );
    expect(summary).toMatchObject({
      accepted: 2,
      rejected: 2,
      rejections: [
        { line: 2, reason: 'not a test line' },
        { line: 3, reason: REASON },
      ],
      alertsCreated: 2,
    });
    expect(kept.map((event) => event.user)).toEqual(['alice', 'bob']);
    // Its action would have raised an alert: a refused event never reaches detection.
    expect(seen.map((event) => event.user)).toEqual(['alice', 'bob']);
    expect(alertSink.list().flatMap((alert) => alert.entities.users)).toEqual(['alice', 'bob']);
    expect(failures).toEqual([{ error: TOO_LARGE, refused: [{ line: 3, reason: REASON }] }]);
  });

  it('counts each refused event once, in the summary and in its stream', async () => {
    const { pipeline, counts } = testPipeline(2);
    // The refused event is the newest: the stream's last signal is the newest stored one.
    const summary = await pipeline.ingest(
      [
        '2026-10-21T03:00:00Z alice login',
        '2026-10-21T03:00:09Z poison login',
        '2026-10-21T03:00:03Z poison login',
        '2026-10-21T03:00:04Z bob login',
        '2026-10-21T03:00:05Z poison login',
      ],
      ctx,
    );
    expect(summary).toMatchObject({ accepted: 2, rejected: 3, pending: 0 });
    expect(summary.rejections.map((rejection) => rejection.line)).toEqual([2, 3, 5]);
    expect(counts).toEqual([
      {
        accepted: 2,
        rejected: 3,
        late: 0,
        lastEventTs: new Date('2026-10-21T03:00:04Z'),
        at: ctx.receivedAt,
      },
    ]);
  });

  it('keeps the rejections of a batch in line order, the first twenty', async () => {
    const { pipeline } = testPipeline();
    const summary = await pipeline.ingest(
      [
        '2026-10-21T03:00:00Z poison login',
        ...Array.from({ length: 25 }, () => 'garbage'),
        '2026-10-21T03:00:01Z poison login',
      ],
      ctx,
    );
    expect(summary).toMatchObject({ accepted: 0, rejected: 27 });
    expect(summary.rejections).toHaveLength(20);
    expect(summary.rejections[0]).toEqual({ line: 1, reason: REASON });
    expect(summary.rejections[1]).toEqual({ line: 2, reason: 'not a test line' });
  });

  it('answers a call for stored events with what waits, without the refused ones', async () => {
    const { store } = refusingStore();
    const { detector, seen } = actionDetector();
    const pipeline = createPipeline({
      parsers: new Map([['linux_auth', fakeParser()]]),
      eventStore: store,
      detector,
      reorder: { windowMs: Number.POSITIVE_INFINITY, idleMs: Number.POSITIVE_INFINITY },
    });
    const stored: IngestContext = { ...ctx, ack: 'stored' };
    const summary = await pipeline.ingest(
      ['2026-10-21T03:00:00Z alice alert', '2026-10-21T03:00:01Z poison alert'],
      stored,
    );
    expect(summary).toMatchObject({ accepted: 1, rejected: 1, pending: 1 });
    expect(pipeline.stats().buffered).toBe(1);
    await pipeline.drain();
    expect(seen.map((event) => event.user)).toEqual(['alice']);
  });

  it('goes on with the next batch and the next call after a batch that was refused whole', async () => {
    const { pipeline, kept, seen } = testPipeline(2);
    const summary = await pipeline.ingest(
      [
        '2026-10-21T03:00:00Z poison login',
        '2026-10-21T03:00:01Z poison login',
        '2026-10-21T03:00:02Z carol login',
      ],
      ctx,
    );
    expect(summary).toMatchObject({ accepted: 1, rejected: 2 });
    await expect(pipeline.ingest(['2026-10-21T03:00:03Z dave login'], ctx)).resolves.toMatchObject({
      accepted: 1,
      rejected: 0,
    });
    expect(kept.map((event) => event.user)).toEqual(['carol', 'dave']);
    expect(seen.map((event) => event.user)).toEqual(['carol', 'dave']);
  });

  it('does not fail a call whose events are stored when telling of the refusal throws (S16-R17)', async () => {
    const { store, kept } = refusingStore();
    const { detector, seen } = actionDetector();
    const gone = new Error('the log is gone');
    const background: Array<[unknown, string]> = [];
    const pipeline = createPipeline({
      parsers: new Map([['linux_auth', fakeParser()]]),
      eventStore: store,
      detector,
      onEventWriteError: () => {
        throw gone;
      },
      onBackgroundError: (err, work) => background.push([err, work]),
    });
    // The call used to fail here, after the store: alice was stored, never handed to the
    // reorder buffer, and so never evaluated, by this call or by any later one.
    await expect(
      pipeline.ingest(
        ['2026-10-21T03:00:00Z alice alert', '2026-10-21T03:00:01Z poison alert'],
        ctx,
      ),
    ).resolves.toMatchObject({ accepted: 1, rejected: 1, alertsCreated: 1 });
    expect(kept.map((event) => event.user)).toEqual(['alice']);
    expect(seen.map((event) => event.user)).toEqual(['alice']);
    expect(background).toEqual([[gone, 'event-refusal-report']]);
  });

  it('still fails the call when the store fails for anything else, and stores nothing of it', async () => {
    const lost = new Error('Connection terminated unexpectedly');
    const { detector, seen } = actionDetector();
    const pipeline = createPipeline({
      parsers: new Map([['linux_auth', fakeParser()]]),
      eventStore: { insertMany: () => Promise.reject(lost) },
      detector,
    });
    await expect(pipeline.ingest(['2026-10-21T03:00:00Z alice alert'], ctx)).rejects.toBe(lost);
    expect(seen).toEqual([]);
    expect(pipeline.stats().buffered).toBe(0);
  });
});

describe('the reason a refused event is rejected with', () => {
  it.each([
    [{ code: '22P02', severity: 'ERROR' }, 'data exception (SQLSTATE 22P02)'],
    [{ code: '23505', severity: 'ERROR' }, 'integrity constraint violation (SQLSTATE 23505)'],
    [{ code: '54000', severity: 'ERROR' }, 'program limit exceeded (SQLSTATE 54000)'],
  ])('names the class of %o', (error, expected) => {
    expect(eventRefusedReason(error)).toBe(`refused by the database: ${expected}`);
  });

  it('never repeats what PostgreSQL says, which can quote the event', () => {
    const quoted = Object.assign(
      new Error('invalid input syntax for type inet: "<script>alert(1)</script>"'),
      { code: '22P02', severity: 'ERROR', detail: 'Failing row contains (secret).' },
    );
    expect(eventRefusedReason(quoted)).toBe(
      'refused by the database: data exception (SQLSTATE 22P02)',
    );
    // A store that is not PostgreSQL, or an error without a known class.
    expect(eventRefusedReason(new Error('boom'))).toBe('refused by the database');
    expect(eventRefusedReason({ code: "x'; --", severity: 'ERROR' })).toBe(
      'refused by the database',
    );
  });
});
