/**
 * SigmaHQ regression samples (ARCHITECTURE §4.4): Windows events that must match their
 * rule. Each file is `<rule folder>/<rule name>/<rule id>.json` below
 * `rules/sigma/regression/windows/`, next to an `info.yml`, and holds one or more
 * pretty-printed objects in the nested shape.
 *
 * A sample is evaluated through the `windows_event` parser, as an event sent to
 * Centinela would be: the rule must route to the event's logsources and match its fields.
 * S2's evaluation, with `Event.EventData` as the field view, is kept for the process
 * creation samples (`evaluateRegressionSampleDirect`): the golden tests check that both
 * reach the same verdict. The golden tests, `npm run rules:report` and `npm run bench`
 * use this module.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { FieldValue, LogSource } from '@centinela/shared';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { windowsEventParser } from '../parsers/windows/index.js';
import { EventView, MAX_MATCH_LENGTH } from './event-view.js';
import { parseConcatenatedJson } from './json-stream.js';
import type { RuleSet } from './rules/ruleset.js';

/** Below `rules/`: the regression samples, then the S5 folder of process creation. */
export const REGRESSION_ROOT = 'sigma/regression';
export const REGRESSION_DIR = 'sigma/regression/windows/process_creation';
export const PROCESS_CREATION_FOLDER = 'sigma/windows/process_creation';
export const PROCESS_CREATION: LogSource = { product: 'windows', category: 'process_creation' };

/** Fixed ingest context: samples carry their own time and host. */
const SAMPLE_CONTEXT = {
  source: 'windows_event',
  host: 'unknown',
  receivedAt: new Date('2026-10-26T00:00:00Z'),
  timezone: 'UTC',
} as const;

export interface RegressionSample {
  /** Repository-relative path of the JSON file. */
  path: string;
  /** Folder of the rule, below `rules/` (`sigma/windows/registry/registry_set`). */
  folder: string;
  /** Rule file name without `.yml` (the sample folder's name). */
  ruleName: string;
  ruleId: string;
  /** Position of the object in the file (0-based). */
  index: number;
  /** The event as the file holds it. */
  object: unknown;
  /** `Event.EventData` (S2's field view). */
  fields: Record<string, FieldValue>;
}

export interface RegressionResult {
  sample: RegressionSample;
  passed: boolean;
  /** Why the sample failed; null when it passed. */
  reason: string | null;
}

const sampleSchema = z.object({
  Event: z.object({ EventData: z.record(z.string(), z.unknown()).nullish() }),
});

function toFields(data: Record<string, unknown>): Record<string, FieldValue> {
  const fields: Record<string, FieldValue> = {};
  for (const [key, value] of Object.entries(data)) {
    if (
      value === null ||
      typeof value === 'string' ||
      typeof value === 'number' ||
      typeof value === 'boolean'
    ) {
      fields[key] = value;
    } else {
      fields[key] = JSON.stringify(value);
    }
  }
  return fields;
}

const byName = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function directories(path: string): string[] {
  try {
    return readdirSync(path, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort(byName);
  } catch {
    return [];
  }
}

/** Sample folders (those holding an `info.yml`) below `relDir`, in path order. */
function sampleFolders(rulesDir: string, relDir: string, out: string[]): void {
  const absolute = join(rulesDir, relDir);
  let files: string[];
  try {
    files = readdirSync(absolute);
  } catch {
    return;
  }
  if (files.includes('info.yml')) {
    out.push(relDir);
    return;
  }
  for (const name of directories(absolute)) sampleFolders(rulesDir, `${relDir}/${name}`, out);
}

/** `sigma/regression/windows/registry/registry_set/<rule>` → `sigma/windows/registry/registry_set`. */
export function ruleFolderOf(sampleDir: string): string {
  const parts = sampleDir.split('/');
  return ['sigma', ...parts.slice(2, -1)].join('/');
}

/**
 * Every regression sample below `rules/sigma/regression/windows/`, or only those of one
 * rule folder (`sigma/windows/process_creation`).
 */
export function readRegressionSamples(rulesDir: string, folder?: string): RegressionSample[] {
  const dirs: string[] = [];
  sampleFolders(rulesDir, `${REGRESSION_ROOT}/windows`, dirs);
  const samples: RegressionSample[] = [];
  for (const dir of dirs) {
    const ruleFolder = ruleFolderOf(dir);
    if (folder !== undefined && ruleFolder !== folder) continue;
    const ruleName = dir.slice(dir.lastIndexOf('/') + 1);
    const files = readdirSync(join(rulesDir, dir))
      .filter((f) => f.endsWith('.json'))
      .sort(byName);
    for (const file of files) {
      const path = `rules/${dir}/${file}`;
      const objects = parseConcatenatedJson(readFileSync(join(rulesDir, dir, file), 'utf8'));
      objects.forEach((object, index) => {
        const parsed = sampleSchema.parse(object);
        samples.push({
          path,
          folder: ruleFolder,
          ruleName,
          ruleId: file.slice(0, -'.json'.length),
          index,
          object,
          fields: toFields(parsed.Event.EventData ?? {}),
        });
      });
    }
  }
  return samples;
}

type Fail = (reason: string) => RegressionResult;

function compiledRule(ruleSet: RuleSet, sample: RegressionSample, fail: Fail) {
  const record = ruleSet.rule(sample.ruleId);
  if (!record) return fail('rule not loaded');
  if (!record.meta.supported)
    return fail(`rule unsupported: ${record.meta.unsupportedReason ?? ''}`);
  const rule = record.compiled;
  if (rule?.kind !== 'sigma') return fail('not a Sigma rule');
  return rule;
}

function verdict(
  ruleSet: RuleSet,
  sample: RegressionSample,
  rule: Exclude<ReturnType<typeof compiledRule>, RegressionResult>,
  view: EventView,
): RegressionResult {
  if (rule.detection.matches(view)) return { sample, passed: true, reason: null };
  const selections = rule.detection
    .explain(view)
    .map(({ name, matched }) => `${name}=${matched}`)
    .join(', ');
  return { sample, passed: false, reason: `condition false (${selections})` };
}

const describeLogsource = (logsource: LogSource) =>
  Object.entries(logsource)
    .map(([key, value]) => `${key}: ${value}`)
    .join(', ');

/** Through the `windows_event` parser, as an event sent to Centinela. */
export function evaluateRegressionSample(
  ruleSet: RuleSet,
  sample: RegressionSample,
): RegressionResult {
  const fail: Fail = (reason) => ({ sample, passed: false, reason });
  const rule = compiledRule(ruleSet, sample, fail);
  if ('passed' in rule) return rule;
  const parsed = windowsEventParser.parse(JSON.stringify(sample.object), SAMPLE_CONTEXT);
  if (!parsed.ok) return fail(`rejected by the parser: ${parsed.reason}`);
  const { event } = parsed;
  if (!ruleSet.router.route(event.logsources).includes(rule)) {
    return fail(
      `logsource does not apply to the event (${event.logsources.map(describeLogsource).join('; ')})`,
    );
  }
  return verdict(ruleSet, sample, rule, new EventView(event, ruleSet.memoSlots));
}

/** S2: `Event.EventData` as the field view, routed as a process creation event. */
export function evaluateRegressionSampleDirect(
  ruleSet: RuleSet,
  sample: RegressionSample,
): RegressionResult {
  const fail: Fail = (reason) => ({ sample, passed: false, reason });
  const rule = compiledRule(ruleSet, sample, fail);
  if ('passed' in rule) return rule;
  if (!ruleSet.router.route([PROCESS_CREATION]).includes(rule)) {
    return fail('logsource does not apply to windows/process_creation');
  }
  const message = JSON.stringify(sample.fields).slice(0, MAX_MATCH_LENGTH);
  const view = new EventView({ message, fields: sample.fields }, ruleSet.memoSlots);
  return verdict(ruleSet, sample, rule, view);
}

export interface EvaluateOptions {
  /** Only this rule folder (`sigma/windows/process_creation`). */
  folder?: string;
  /** S2's evaluation instead of the parser's. */
  direct?: boolean;
}

export function evaluateRegression(
  ruleSet: RuleSet,
  rulesDir: string,
  options: EvaluateOptions = {},
): RegressionResult[] {
  const evaluate = options.direct ? evaluateRegressionSampleDirect : evaluateRegressionSample;
  return readRegressionSamples(rulesDir, options.folder).map((sample) => evaluate(ruleSet, sample));
}

const infoSchema = z.object({
  regression_tests_info: z
    .array(z.object({ match_count: z.number().int().min(0).optional() }))
    .optional(),
});

/**
 * Matches SigmaHQ expects from a sample file: the largest `match_count` in its folder's
 * `info.yml`, or 1. Files holding several events may include context events (a parent
 * process, say) that are not supposed to match. `samplePath` is the repository-relative
 * path of the JSON file.
 */
export function readExpectedMatches(rulesDir: string, samplePath: string): number {
  const dir = samplePath.replace(/^rules\//, '').replace(/\/[^/]+$/, '');
  try {
    const text = readFileSync(join(rulesDir, dir, 'info.yml'), 'utf8');
    const info = infoSchema.parse(parseYaml(text));
    const counts = (info.regression_tests_info ?? []).map((t) => t.match_count ?? 0);
    return Math.max(1, ...counts);
  } catch {
    return 1;
  }
}

export interface RegressionFileResult {
  path: string;
  folder: string;
  ruleName: string;
  events: number;
  matched: number;
  expected: number;
  passed: boolean;
}

/** Per-file view: a file passes when at least its expected number of events match. */
export function summarizeRegressionFiles(
  results: readonly RegressionResult[],
  rulesDir: string,
): RegressionFileResult[] {
  const files = new Map<string, RegressionFileResult>();
  for (const { sample, passed } of results) {
    let file = files.get(sample.path);
    if (!file) {
      file = {
        path: sample.path,
        folder: sample.folder,
        ruleName: sample.ruleName,
        events: 0,
        matched: 0,
        expected: readExpectedMatches(rulesDir, sample.path),
        passed: false,
      };
      files.set(sample.path, file);
    }
    file.events += 1;
    if (passed) file.matched += 1;
  }
  for (const file of files.values()) {
    file.passed = file.matched >= Math.min(file.expected, file.events);
  }
  return [...files.values()];
}

export interface RegressionFolderResult {
  folder: string;
  files: number;
  filesPassed: number;
  events: number;
  eventsMatched: number;
}

/** Per rule folder, in path order. */
export function summarizeRegressionFolders(
  files: readonly RegressionFileResult[],
): RegressionFolderResult[] {
  const folders = new Map<string, RegressionFolderResult>();
  for (const file of files) {
    let entry = folders.get(file.folder);
    if (!entry) {
      entry = { folder: file.folder, files: 0, filesPassed: 0, events: 0, eventsMatched: 0 };
      folders.set(file.folder, entry);
    }
    entry.files += 1;
    if (file.passed) entry.filesPassed += 1;
    entry.events += file.events;
    entry.eventsMatched += file.matched;
  }
  return [...folders.values()].sort((a, b) => byName(a.folder, b.folder));
}
