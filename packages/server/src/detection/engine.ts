/**
 * The detector (ARCHITECTURE §2.3, §5–§7): routes each event to the Sigma rules for its
 * logsources, emits a candidate per match (except for building blocks), feeds matches to
 * the correlations that reference the rule, and feeds correlation firings to the
 * correlations that chain on them. Everything is driven by event time; the same events in
 * the same order always produce the same candidates in the same order. The engine never
 * reads a clock: the pipeline passes each event's detection time (ARCHITECTURE §6.2), which
 * is the event's own time unless that lies in the future.
 */
import type { NormalizedEvent, RuleMeta } from '@centinela/shared';
import type { AlertCandidate, Detector } from '../pipeline/types.js';
import { correlationCandidate, eventRef, sigmaCandidate } from './candidates.js';
import { CorrelationState, type CorrelationMatch } from './correlation/state.js';
import { EventView, MEMO_UNKNOWN } from './event-view.js';
import { correlationFingerprint, engineSnapshotSchema, type EngineSnapshot } from './snapshot.js';
import { buildRulePlan, selectRules, type RulePlan } from './prefilter.js';
import type { RuleSet } from './rules/ruleset.js';
import type { CompiledCorrelation, CompiledSigmaRule } from './types.js';

/** Expired correlation groups are swept each time event time advances this much. */
export const SWEEP_INTERVAL_MS = 60_000;

export interface DetectionEngine extends Detector {
  readonly ruleSet: RuleSet;
  /** Every rule with its current `enabled` flag, in path order. */
  rules(): RuleMeta[];
  /** Enable or disable a rule by id; false when the id is unknown. */
  setRuleEnabled(id: string, enabled: boolean): boolean;
  /** Newest event time seen (epoch ms), or null before the first event. */
  readonly watermark: number | null;
  /** The correlation windows and the watermark as plain data (ARCHITECTURE §6.3). */
  snapshot(): EngineSnapshot;
  /**
   * Replace the correlation state with a snapshot. State saved for a rule that no longer
   * exists, or whose correlation block changed, is dropped. Throws on a malformed snapshot
   * and then leaves the engine as it was.
   */
  restore(snapshot: unknown): { restored: number; dropped: number };
}

export interface EngineOptions {
  /** Skip rules whose required literals did not match (default true; see `prefilter.ts`). */
  prefilter?: boolean;
}

export function createEngine(ruleSet: RuleSet, options: EngineOptions = {}): DetectionEngine {
  const prefilter = options.prefilter ?? true;
  /** Plans per routed rule list (the router returns the same array for the same shape). */
  const plans = new WeakMap<readonly CompiledSigmaRule[], RulePlan>();
  const rulesFor = (view: EventView, routed: readonly CompiledSigmaRule[]) => {
    if (!prefilter) return routed;
    let plan = plans.get(routed);
    if (!plan) {
      plan = buildRulePlan(routed, ruleSet.literals);
      plans.set(routed, plan);
    }
    return selectRules(plan, view, ruleSet.literals);
  };
  const states = new Map<CompiledCorrelation, CorrelationState>(
    ruleSet.correlations.map((rule) => [rule, new CorrelationState(rule)]),
  );
  const disabled = new Set<string>();
  let watermark: number | null = null;
  let lastSweep = Number.NEGATIVE_INFINITY;

  const isEnabled = (meta: RuleMeta) => disabled.size === 0 || !disabled.has(meta.id.toLowerCase());
  // One memo for every event, cleared before each: its size grows with the whole rule set,
  // and allocating it per event cost more than evaluating the rules of a web request.
  const memo = ruleSet.memoSlots > 0 ? new Int8Array(ruleSet.memoSlots) : null;

  function advance(time: number): void {
    if (watermark === null || time > watermark) watermark = time;
    if (watermark - lastSweep >= SWEEP_INTERVAL_MS) {
      lastSweep = watermark;
      for (const state of states.values()) state.evict(watermark);
    }
  }

  function deliver(
    consumers: readonly CompiledCorrelation[],
    match: CorrelationMatch,
    out: AlertCandidate[],
  ): void {
    for (const correlation of consumers) {
      if (!isEnabled(correlation.meta)) continue;
      const firing = states.get(correlation)?.add(match, watermark ?? match.time);
      if (!firing) continue;
      out.push(correlationCandidate(firing));
      if (correlation.consumers.length > 0) {
        deliver(
          correlation.consumers,
          {
            ruleId: correlation.meta.id,
            time: firing.time,
            value: (field) => firing.groupValues.get(field),
            events: firing.events,
          },
          out,
        );
      }
    }
  }

  return {
    ruleSet,
    get watermark() {
      return watermark;
    },

    process(event: NormalizedEvent, detectionTime?: number): AlertCandidate[] {
      const own = Date.parse(event.ts);
      const time = detectionTime ?? own;
      if (Number.isNaN(time)) return [];
      advance(time);
      memo?.fill(MEMO_UNKNOWN);
      const view = new EventView(event, memo ?? 0);
      const ref = eventRef(event, time, time === own ? event.ts : new Date(time).toISOString());
      const out: AlertCandidate[] = [];
      for (const rule of rulesFor(view, ruleSet.router.route(event.logsources))) {
        if (!isEnabled(rule.meta) || !rule.detection.matches(view)) continue;
        if (!rule.meta.buildingBlock) out.push(sigmaCandidate(rule, event, view, ref));
        if (rule.consumers.length > 0) {
          deliver(
            rule.consumers,
            { ruleId: rule.meta.id, time, value: (field) => view.text(field), events: [ref] },
            out,
          );
        }
      }
      return out;
    },

    flush(at: Date): AlertCandidate[] {
      const time = at.getTime();
      if (!Number.isNaN(time)) {
        if (watermark === null || time > watermark) watermark = time;
        lastSweep = watermark;
        for (const state of states.values()) state.evict(watermark);
      }
      // Conditions are evaluated on every match, so nothing is ever pending.
      return [];
    },

    snapshot(): EngineSnapshot {
      return {
        watermark,
        lastSweep: Number.isFinite(lastSweep) ? lastSweep : null,
        correlations: [...states.values()]
          .filter((state) => state.groupCount > 0)
          .map((state) => ({
            id: state.rule.meta.id,
            fingerprint: correlationFingerprint(state.rule),
            groups: state.export(),
          })),
      };
    },

    restore(snapshot: unknown) {
      const saved = engineSnapshotSchema.parse(snapshot);
      const byId = new Map([...states.values()].map((state) => [state.rule.meta.id, state]));
      for (const state of states.values()) state.clear();
      let restored = 0;
      let dropped = 0;
      for (const correlation of saved.correlations) {
        const state = byId.get(correlation.id);
        if (state && correlationFingerprint(state.rule) === correlation.fingerprint) {
          state.import(correlation.groups);
          restored += 1;
        } else {
          dropped += 1;
        }
      }
      watermark = saved.watermark;
      lastSweep = saved.lastSweep ?? Number.NEGATIVE_INFINITY;
      return { restored, dropped };
    },

    rules() {
      return ruleSet.rules.map((record) => ({ ...record.meta, enabled: isEnabled(record.meta) }));
    },

    setRuleEnabled(id, enabled) {
      const record = ruleSet.rule(id);
      if (!record) return false;
      const key = record.meta.id.toLowerCase();
      if (enabled) {
        disabled.delete(key);
      } else {
        disabled.add(key);
        if (record.compiled?.kind === 'correlation') states.get(record.compiled)?.clear();
      }
      return true;
    },
  };
}
