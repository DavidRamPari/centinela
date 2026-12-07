/**
 * The vendored Linux rules that read the parent process (S15, `docs/DETECTION.md`).
 *
 * Sysmon for Linux logs a process started by a thread other than its parent's first with
 * that thread's id as `ParentProcessId`, finds no process for it, and writes `-` for
 * `ParentImage` and `ParentCommandLine` (microsoft/SysmonForLinux#253). Every child of a
 * Java service is such a process. A rule that reads those fields is then affected in one
 * of two ways, which the condition decides:
 *
 * - in a selection the condition needs (not negated), the rule cannot match the process;
 * - in a filter (negated), the filter cannot exclude the process, so the rule can alert on
 *   what its authors meant to leave out.
 *
 * Fields are compared without regard to ASCII case, as the engine finds them (§5.3).
 */
import type { Level } from '@centinela/shared';
import { UnsupportedRuleError } from './errors.js';
import { asciiLower } from './event-view.js';
import type { RuleSet } from './rules/ruleset.js';
import { parseRuleYaml } from './rules/ruleset.js';
import { parseCondition, type ConditionNode } from './sigma/condition.js';
import { splitDetectionKey } from './sigma/modifiers.js';

export const PARENT_FIELDS = ['ParentImage', 'ParentCommandLine'] as const;
const PARENT_FIELD_KEYS: ReadonlyMap<string, string> = new Map(
  PARENT_FIELDS.map((field) => [asciiLower(field), field]),
);

export interface ParentFieldUse {
  /** Repository-relative path of the rule file. */
  path: string;
  title: string;
  level: Level;
  /** The parent fields it reads, as `PARENT_FIELDS` names them. */
  fields: string[];
  /** A selection the condition needs reads them: the rule cannot match such a process. */
  inSelection: boolean;
  /** A negated selection (a filter) reads them: it cannot exclude such a process. */
  inFilter: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The parent fields a selection names: in a map, or in the maps of a list. */
function parentFieldsOf(selection: unknown): Set<string> {
  const found = new Set<string>();
  const maps = Array.isArray(selection) ? selection.filter(isRecord) : [selection];
  for (const map of maps) {
    if (!isRecord(map)) continue;
    for (const key of Object.keys(map)) {
      const { field } = splitDetectionKey(key);
      const name = field === null ? undefined : PARENT_FIELD_KEYS.get(asciiLower(field));
      if (name !== undefined) found.add(name);
    }
  }
  return found;
}

/** For each identifier, whether the condition uses it as written (true) or negated (false). */
function polarities(node: ConditionNode, positive: boolean, out: Map<string, Set<boolean>>) {
  switch (node.op) {
    case 'ref': {
      const set = out.get(node.name) ?? new Set<boolean>();
      set.add(positive);
      out.set(node.name, set);
      return;
    }
    case 'not':
      polarities(node.arg, !positive, out);
      return;
    case 'and':
    case 'or':
      for (const arg of node.args) polarities(arg, positive, out);
      return;
  }
}

/** The use of parent fields in one rule document, or null when it reads none. */
export function parentFieldUse(
  doc: unknown,
): Pick<ParentFieldUse, 'fields' | 'inSelection' | 'inFilter'> | null {
  if (!isRecord(doc) || !isRecord(doc['detection'])) return null;
  const detection = doc['detection'];
  const identifiers = Object.keys(detection).filter((key) => key !== 'condition');
  const byIdentifier = new Map(identifiers.map((name) => [name, parentFieldsOf(detection[name])]));
  const fields = new Set<string>();
  for (const used of byIdentifier.values()) for (const field of used) fields.add(field);
  if (fields.size === 0) return null;

  const raw = detection['condition'];
  const texts = (Array.isArray(raw) ? raw : [raw]).filter(
    (c): c is string => typeof c === 'string',
  );
  const uses = new Map<string, Set<boolean>>();
  try {
    for (const text of texts) polarities(parseCondition(text, identifiers), true, uses);
  } catch (error) {
    if (error instanceof UnsupportedRuleError) return null;
    throw error;
  }
  let inSelection = false;
  let inFilter = false;
  for (const [name, used] of byIdentifier) {
    if (used.size === 0) continue;
    const polarity = uses.get(name);
    if (polarity?.has(true) === true) inSelection = true;
    if (polarity?.has(false) === true) inFilter = true;
  }
  return {
    fields: PARENT_FIELDS.filter((field) => fields.has(field)),
    inSelection,
    inFilter,
  };
}

/** The SigmaHQ rules for `product: linux` that read the parent process, in path order. */
export function parentFieldUses(ruleSet: RuleSet): ParentFieldUse[] {
  const uses: ParentFieldUse[] = [];
  for (const { meta, source } of ruleSet.rules) {
    if (meta.origin !== 'sigmahq' || asciiLower(meta.logsource?.product ?? '') !== 'linux') {
      continue;
    }
    const parsed = parseRuleYaml(source);
    if ('error' in parsed) continue;
    const use = parentFieldUse(parsed.doc);
    if (use !== null) uses.push({ path: meta.path, title: meta.title, level: meta.level, ...use });
  }
  return uses.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}
