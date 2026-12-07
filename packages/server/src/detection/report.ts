/**
 * The rule loading report (`npm run rules:report`, `docs/rules-report.md`): loaded,
 * supported and skipped rules by folder and reason, the correlation rules, and the result
 * of the SigmaHQ regression samples. Pure: the same rule set gives the same text (no
 * timestamps), so the committed report only changes when the rules or the engine do.
 */
import type { RuleMeta } from '@centinela/shared';
import { parentFieldUses, type ParentFieldUse } from './parent-fields.js';
import type {
  RegressionFileResult,
  RegressionFolderResult,
  RegressionResult,
} from './regression.js';
import type { RuleSet } from './rules/ruleset.js';

export interface FolderStats {
  folder: string;
  files: number;
  loaded: number;
  supported: number;
  unsupported: number;
  errors: number;
}

export interface ReportInput {
  ruleSet: RuleSet;
  sigmaCommit: string | null;
  regression: readonly RegressionResult[];
  regressionFiles: readonly RegressionFileResult[];
  regressionFolders: readonly RegressionFolderResult[];
}

/** Folders that group several vendored folders, one level deeper (S13). */
const GROUPING_FOLDERS = new Set([
  'sigma/windows/builtin',
  'sigma/windows/file',
  'sigma/windows/powershell',
  'sigma/windows/registry',
]);

/**
 * The folder a rule is counted in: `rules/sigma/linux/builtin/sshd/x.yml` →
 * `sigma/linux/builtin` (three levels), one more below the Windows folders that group
 * others (`sigma/windows/registry/registry_set`, `sigma/windows/builtin/security`).
 */
export function folderOf(path: string): string {
  const parts = path
    .replace(/^rules\//, '')
    .split('/')
    .slice(0, -1);
  const depth = GROUPING_FOLDERS.has(parts.slice(0, 3).join('/')) ? 4 : 3;
  return parts.slice(0, depth).join('/') || '.';
}

/** `modifier:unknown (foo)` → `modifier:unknown`. */
export function reasonCode(reason: string): string {
  const index = reason.indexOf(' (');
  return index === -1 ? reason : reason.slice(0, index);
}

const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function percent(part: number, total: number): string {
  return total === 0 ? 'n/a' : `${((part / total) * 100).toFixed(2)}%`;
}

/** Markdown table cell: no pipes or line breaks from rule text. */
function cell(text: string): string {
  return text.replaceAll('\\', '\\\\').replaceAll('|', '\\|').replace(/\s+/g, ' ').trim();
}

export function folderStats(ruleSet: RuleSet): FolderStats[] {
  const stats = new Map<string, FolderStats>();
  const get = (folder: string) => {
    let entry = stats.get(folder);
    if (!entry) {
      entry = { folder, files: 0, loaded: 0, supported: 0, unsupported: 0, errors: 0 };
      stats.set(folder, entry);
    }
    return entry;
  };
  for (const { meta } of ruleSet.rules) {
    const entry = get(folderOf(meta.path));
    entry.files += 1;
    entry.loaded += 1;
    if (meta.supported) entry.supported += 1;
    else entry.unsupported += 1;
  }
  for (const error of ruleSet.errors) {
    const entry = get(folderOf(error.path));
    entry.files += 1;
    entry.errors += 1;
  }
  return [...stats.values()].sort((a, b) => compare(a.folder, b.folder));
}

export function sigmaHqCompileRate(ruleSet: RuleSet): { supported: number; total: number } {
  const sigmahq = ruleSet.rules.filter((r) => r.meta.origin === 'sigmahq');
  const errors = ruleSet.errors.filter((e) => e.path.startsWith('rules/sigma/')).length;
  return {
    supported: sigmahq.filter((r) => r.meta.supported).length,
    total: sigmahq.length + errors,
  };
}

/** `N (S in a selection, F only in a filter)` for the parent-field section and the console. */
function parentFieldCounts(uses: readonly ParentFieldUse[]): string {
  const selection = uses.filter((u) => u.inSelection).length;
  const filterOnly = uses.filter((u) => u.inFilter && !u.inSelection).length;
  return `${uses.length} (${selection} in a selection, ${filterOnly} only in a filter)`;
}

/** Short text summary for the console. */
export function reportSummary(input: ReportInput): string {
  const { ruleSet, regression, regressionFiles, regressionFolders } = input;
  const lines: string[] = [];
  const rate = sigmaHqCompileRate(ruleSet);
  for (const s of folderStats(ruleSet)) {
    lines.push(
      `${s.folder.padEnd(32)} ${String(s.files).padStart(5)} files  ${String(s.supported).padStart(5)} supported  ${String(s.unsupported).padStart(3)} unsupported  ${String(s.errors).padStart(3)} errors`,
    );
  }
  const unsupported = ruleSet.rules.filter((r) => !r.meta.supported);
  lines.push(
    `SigmaHQ rules compiled: ${rate.supported}/${rate.total} (${percent(rate.supported, rate.total)})`,
    `Unsupported rules: ${unsupported.length}; load errors: ${ruleSet.errors.length}`,
    `Correlation rules: ${ruleSet.correlations.length} supported`,
    `Linux rules reading the parent process (SysmonForLinux#253): ${parentFieldCounts(parentFieldUses(ruleSet))}`,
    `Regression samples: ${regression.filter((r) => r.passed).length}/${regression.length} events matched (${percent(regression.filter((r) => r.passed).length, regression.length)}); ${regressionFiles.filter((f) => f.passed).length}/${regressionFiles.length} files`,
    ...regressionFolders.map(
      (f) =>
        `  ${f.folder.padEnd(40)} ${String(f.filesPassed).padStart(4)}/${String(f.files).padEnd(4)} files (${percent(f.filesPassed, f.files)})  ${f.eventsMatched}/${f.events} events`,
    ),
  );
  return lines.join('\n');
}

function correlationRow(meta: RuleMeta, ruleSet: RuleSet): string {
  const compiled = ruleSet.rule(meta.id)?.compiled;
  if (compiled?.kind !== 'correlation') return '';
  const refs = compiled.refs.map((id) => ruleSet.rule(id)?.meta.name ?? id).join(', ');
  const conditions = [
    compiled.gt === null ? null : `gt ${compiled.gt}`,
    compiled.gte === null ? null : `gte ${compiled.gte}`,
    compiled.valueField === null ? null : `field ${compiled.valueField}`,
  ].filter((c) => c !== null);
  const minutes = compiled.timespanMs / 60_000;
  const span = Number.isInteger(minutes) ? `${minutes}m` : `${compiled.timespanMs / 1000}s`;
  return `| \`${cell(meta.name ?? meta.id)}\` | ${compiled.type} | ${cell(refs)} | ${cell(compiled.groupBy.join(', ')) || '—'} | ${span} | ${cell(conditions.join(', ')) || '—'} | ${compiled.generate} | ${meta.level} |`;
}

export function buildRulesReport(input: ReportInput): string {
  const { ruleSet, sigmaCommit, regression, regressionFiles, regressionFolders } = input;
  const out: string[] = [];
  const rate = sigmaHqCompileRate(ruleSet);
  const stats = folderStats(ruleSet);
  const total = stats.reduce(
    (acc, s) => ({
      files: acc.files + s.files,
      loaded: acc.loaded + s.loaded,
      supported: acc.supported + s.supported,
      unsupported: acc.unsupported + s.unsupported,
      errors: acc.errors + s.errors,
    }),
    { files: 0, loaded: 0, supported: 0, unsupported: 0, errors: 0 },
  );

  out.push(
    '# Rules report',
    '',
    'Generated by `npm run rules:report` from the rules in `rules/`. Do not edit by hand; re-run the command after changing rules or the engine.',
    '',
    `- SigmaHQ commit: ${sigmaCommit === null ? 'unknown' : `\`${sigmaCommit}\``}`,
    `- SigmaHQ rules compiled: **${rate.supported} of ${rate.total} (${percent(rate.supported, rate.total)})**`,
    `- Regression samples matched: **${regression.filter((r) => r.passed).length} of ${regression.length} events (${percent(regression.filter((r) => r.passed).length, regression.length)})**, ${regressionFiles.filter((f) => f.passed).length} of ${regressionFiles.length} files`,
    '',
    '## Rules by folder',
    '',
    '| Folder | Files | Loaded | Supported | Unsupported | Load errors |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
    ...stats.map(
      (s) =>
        `| \`${s.folder}\` | ${s.files} | ${s.loaded} | ${s.supported} | ${s.unsupported} | ${s.errors} |`,
    ),
    `| **Total** | **${total.files}** | **${total.loaded}** | **${total.supported}** | **${total.unsupported}** | **${total.errors}** |`,
    '',
  );

  const unsupported = ruleSet.rules
    .filter((r) => !r.meta.supported)
    .map((r) => r.meta)
    .sort((a, b) => compare(a.path, b.path));
  const byReason = new Map<string, number>();
  for (const meta of unsupported) {
    const code = reasonCode(meta.unsupportedReason ?? 'unknown');
    byReason.set(code, (byReason.get(code) ?? 0) + 1);
  }
  out.push('## Skipped rules by reason', '');
  if (byReason.size === 0 && ruleSet.errors.length === 0) {
    out.push('None: every rule loaded and compiled.', '');
  } else {
    out.push('| Reason | Rules |', '| --- | ---: |');
    for (const [code, count] of [...byReason].sort((a, b) => compare(a[0], b[0]))) {
      out.push(`| \`${code}\` | ${count} |`);
    }
    const errorCodes = new Map<string, number>();
    for (const error of ruleSet.errors) {
      const code = reasonCode(error.reason);
      errorCodes.set(code, (errorCodes.get(code) ?? 0) + 1);
    }
    for (const [code, count] of [...errorCodes].sort((a, b) => compare(a[0], b[0]))) {
      out.push(`| \`${code}\` (load error) | ${count} |`);
    }
    out.push('');
  }

  out.push('## Unsupported rules', '');
  if (unsupported.length === 0) out.push('None.', '');
  else {
    out.push('| Rule | Title | Reason |', '| --- | --- | --- |');
    for (const meta of unsupported) {
      out.push(
        `| \`${cell(meta.path)}\` | ${cell(meta.title)} | \`${cell(meta.unsupportedReason ?? '')}\` |`,
      );
    }
    out.push('');
  }

  out.push('## Load errors', '');
  if (ruleSet.errors.length === 0) out.push('None.', '');
  else {
    out.push('| File | Reason |', '| --- | --- |');
    for (const error of [...ruleSet.errors].sort((a, b) => compare(a.path, b.path))) {
      out.push(`| \`${cell(error.path)}\` | \`${cell(error.reason)}\` |`);
    }
    out.push('');
  }

  const parentUses = parentFieldUses(ruleSet);
  out.push(
    '## Linux rules that read the parent process',
    '',
    "Sysmon for Linux logs a process started by a thread other than its parent's first with `-` in `ParentImage` and `ParentCommandLine` (microsoft/SysmonForLinux#253), and every child of a Java service is started that way ([DETECTION.md](DETECTION.md#sysmon-for-linux-and-the-parent-process)). These vendored rules read those fields: where a selection the condition needs reads them, the rule cannot match such a process; where only a filter does, the filter cannot exclude it.",
    '',
    `- Rules: ${parentFieldCounts(parentUses)}`,
    '',
  );
  if (parentUses.length === 0) out.push('None.', '');
  else {
    out.push('| Rule | Title | Level | Fields | Read in |', '| --- | --- | --- | --- | --- |');
    for (const use of parentUses) {
      const where = [use.inSelection ? 'selection' : null, use.inFilter ? 'filter' : null]
        .filter((w) => w !== null)
        .join(', ');
      out.push(
        `| \`${cell(use.path.replace(/^rules\//, ''))}\` | ${cell(use.title)} | ${use.level} | ${use.fields.map((f) => `\`${f}\``).join(', ')} | ${where} |`,
      );
    }
    out.push('');
  }

  const centinela = ruleSet.rules
    .filter((r) => r.meta.origin === 'centinela')
    .map((r) => r.meta)
    .sort((a, b) => compare(a.path, b.path));
  out.push(
    "## Centinela's rules",
    '',
    '| Name | Type | Level | Techniques | Building block | Supported |',
    '| --- | --- | --- | --- | --- | --- |',
    ...centinela.map(
      (m) =>
        `| \`${cell(m.name ?? m.id)}\` | ${m.type} | ${m.level} | ${m.techniques.join(', ') || '—'} | ${m.buildingBlock ? 'yes' : 'no'} | ${m.supported ? 'yes' : `no (\`${cell(m.unsupportedReason ?? '')}\`)`} |`,
    ),
    '',
    '### Correlations',
    '',
    '| Name | Type | Rules | Group-by | Timespan | Condition | `generate` | Level |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
    ...ruleSet.correlations.map((c) => correlationRow(c.meta, ruleSet)),
    '',
  );

  const failures = regression.filter((r) => !r.passed);
  const eventsMatched = regression.length - failures.length;
  const filesPassed = regressionFiles.filter((f) => f.passed).length;
  out.push(
    '## SigmaHQ regression samples',
    '',
    "Every event in `rules/sigma/regression/windows/**` sent through the `windows_event` parser and evaluated against its rule: the rule must apply to the event's logsources and match its fields. A file passes when at least the number of events its `info.yml` expects (`match_count`, default 1) match; some files hold context events that are not meant to match. The process creation samples also pass S2's evaluation with `Event.EventData` as the field view, with the same verdict (the golden tests).",
    '',
    `- Events: ${eventsMatched} of ${regression.length} matched (${percent(eventsMatched, regression.length)})`,
    `- Files: ${filesPassed} of ${regressionFiles.length} passed (${percent(filesPassed, regressionFiles.length)})`,
    '',
    '### By folder',
    '',
    '| Folder | Files | Files passed | Rate | Events | Events matched |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
    ...regressionFolders.map(
      (f) =>
        `| \`${f.folder}\` | ${f.files} | ${f.filesPassed} | ${percent(f.filesPassed, f.files)} | ${f.events} | ${f.eventsMatched} |`,
    ),
    '',
    '### Events that did not match',
    '',
  );
  if (failures.length === 0) out.push('None.', '');
  else {
    const expectedOf = new Map(regressionFiles.map((f) => [f.path, f]));
    out.push('| Sample | Event | File passes | Reason |', '| --- | ---: | --- | --- |');
    for (const { sample, reason } of failures) {
      const file = expectedOf.get(sample.path);
      const filePasses = file
        ? `${file.passed ? 'yes' : 'no'} (${file.matched}/${file.events} matched, ${file.expected} expected)`
        : '—';
      out.push(
        `| \`${cell(sample.path.replace('rules/sigma/regression/windows/', ''))}\` | ${sample.index} | ${filePasses} | ${cell(reason ?? '')} |`,
      );
    }
    out.push('');
  }
  return out.join('\n');
}
