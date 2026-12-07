/**
 * The vendored Linux rules that read the parent process (S15): where a condition reads
 * `ParentImage` or `ParentCommandLine` decides how Sysmon for Linux's unresolved parents
 * (microsoft/SysmonForLinux#253) affect a rule, and `npm run rules:report` lists them.
 * The engine side: the child of a Java thread does not fire the rule written for it.
 */
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { parentFieldUse, parentFieldUses } from '../../src/detection/parent-fields.js';
import { buildRulesReport } from '../../src/detection/report.js';
import { parseSysmonLinux } from '../../src/parsers/sysmon-linux/index.js';
import { repoRoot } from '../../src/paths.js';
import {
  JAVA_CHILD_RESOLVED,
  JAVA_THREAD_CHILD,
  syslogLine,
  sysmonXml,
  type DataPairs,
} from '../parsers/sysmon-linux-samples.js';

const rulesDir = join(repoRoot, 'rules');
const ruleSet = loadRuleSet(rulesDir);

const rule = (detection: Record<string, unknown>) => ({
  title: 't',
  logsource: { product: 'linux', category: 'process_creation' },
  detection,
});

describe('parentFieldUse', () => {
  it.each([
    [
      'a selection',
      { selection: { 'ParentImage|endswith': '/java', CommandLine: 'x' }, condition: 'selection' },
      { fields: ['ParentImage'], inSelection: true, inFilter: false },
    ],
    [
      'a filter',
      {
        selection: { Image: '/x' },
        filter_main: { 'ParentCommandLine|contains': 'y' },
        condition: 'selection and not 1 of filter_*',
      },
      { fields: ['ParentCommandLine'], inSelection: false, inFilter: true },
    ],
    [
      'both, in a list of maps, without regard to ASCII case',
      {
        selection: [{ Image: '/x' }, { 'parentimage|startswith': '/tmp/' }],
        filter: { PARENTCOMMANDLINE: 'z' },
        condition: ['selection and not filter'],
      },
      { fields: ['ParentImage', 'ParentCommandLine'], inSelection: true, inFilter: true },
    ],
    [
      'a double negation, which needs it',
      { sel: { ParentImage: '/usr/bin/java' }, condition: 'not (not sel)' },
      { fields: ['ParentImage'], inSelection: true, inFilter: false },
    ],
    [
      'a quantifier over every selection',
      {
        selection_a: { ParentImage: '/a' },
        selection_b: { Image: '/b' },
        condition: 'all of selection_*',
      },
      { fields: ['ParentImage'], inSelection: true, inFilter: false },
    ],
  ])('finds the parent fields in %s', (_label, detection, expected) => {
    expect(parentFieldUse(rule(detection))).toEqual(expected);
  });

  it.each([
    ['keywords only', { keywords: ['ParentImage'], condition: 'keywords' }],
    ['other fields', { selection: { Image: '/x', ParentProcessId: 1 }, condition: 'selection' }],
    ['a condition it cannot parse', { selection: { ParentImage: '/x' }, condition: 'selection |' }],
    ['no detection', {}],
  ])('finds none in %s', (_label, detection) => {
    expect(parentFieldUse(rule(detection))).toBeNull();
  });
});

describe('the vendored Linux rules', () => {
  const uses = parentFieldUses(ruleSet);
  const name = (path: string) =>
    path
      .split('/')
      .pop()
      ?.replace(/\.yml$/, '') ?? path;

  it('lists the rules that read the parent process and how', () => {
    expect(uses.map((u) => [name(u.path), u.inSelection, u.inFilter])).toEqual([
      ['proc_creation_lnx_celery_worker_shell_spawn', true, false],
      ['proc_creation_lnx_chmod_targeting_sensitive_directories', false, true],
      ['proc_creation_lnx_git_shell_execution', true, false],
      ['proc_creation_lnx_remote_access_tools_teamviewer_incoming_connection', true, false],
      ['proc_creation_lnx_rsync_shell_spawn', true, false],
      ['proc_creation_lnx_services_stop_and_disable', false, true],
      ['proc_creation_lnx_susp_interactive_bash', true, false],
      ['proc_creation_lnx_susp_java_children', true, false],
      ['proc_creation_lnx_susp_script_interpretor_spawn_credential_scanner', true, false],
      ['proc_creation_lnx_susp_shell_child_process_from_parent_tmp_folder', true, false],
      ['proc_creation_lnx_system_network_connections_discovery', false, true],
      ['proc_creation_lnx_webshell_detection', true, true],
    ]);
    expect(uses.every((u) => u.path.startsWith('rules/sigma/linux/process_creation/'))).toBe(true);
  });

  it('puts them in the rules report', () => {
    const report = buildRulesReport({
      ruleSet,
      sigmaCommit: null,
      regression: [],
      regressionFiles: [],
      regressionFolders: [],
    });
    expect(report).toContain('## Linux rules that read the parent process');
    expect(report).toContain('- Rules: 12 (9 in a selection, 3 only in a filter)');
    expect(report).toContain(
      '| `sigma/linux/process_creation/proc_creation_lnx_susp_java_children.yml` | Suspicious Java Children Processes | high | `ParentImage` | selection |',
    );
  });
});

describe('a child of a Java thread through the engine', () => {
  function firing(data: DataPairs): string[] {
    const parsed = parseSysmonLinux(syslogLine(sysmonXml(1, data)), {
      source: 'sysmon_linux',
      host: 'unknown',
      receivedAt: new Date('2026-10-21T19:10:00Z'),
      timezone: 'UTC',
    });
    if (!parsed.ok) throw new Error(parsed.reason);
    const event: NormalizedEvent = {
      ...parsed.event,
      id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
      ingestedAt: '2026-10-21T19:10:00.000Z',
    };
    const detector = createDetector({ rulesDir });
    return detector.process(event).map((c) => ruleSet.rule(c.rule.id)?.meta.path ?? c.rule.id);
  }
  const JAVA_RULE = 'rules/sigma/linux/process_creation/proc_creation_lnx_susp_java_children.yml';

  it('as Sysmon for Linux logs it, does not fire the rule for children of Java', () => {
    expect(firing(JAVA_THREAD_CHILD)).not.toContain(JAVA_RULE);
  });

  it('as a fixed Sysmon would log it, does', () => {
    expect(firing(JAVA_CHILD_RESOLVED)).toContain(JAVA_RULE);
  });
});
