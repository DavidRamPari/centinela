/**
 * SigmaHQ's regression samples through the `windows_event` parser, by rule folder (S13):
 * every folder vendored with samples must pass 95% of its files, every rule in the
 * Windows folders must compile, and the committed report must say the same.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadRuleSet } from '../../src/detection/index.js';
import {
  evaluateRegression,
  PROCESS_CREATION_FOLDER,
  summarizeRegressionFiles,
  summarizeRegressionFolders,
} from '../../src/detection/regression.js';
import { folderOf } from '../../src/detection/report.js';
import { repoRoot } from '../../src/paths.js';

const rulesDir = join(repoRoot, 'rules');
const ruleSet = loadRuleSet(rulesDir);
const results = evaluateRegression(ruleSet, rulesDir);
const files = summarizeRegressionFiles(results, rulesDir);
const folders = summarizeRegressionFolders(files);

/** Folders vendored in S13 that come with samples (rules/sigma/README.md). */
const S13_FOLDERS = [
  'sigma/windows/builtin',
  'sigma/windows/builtin/appxdeployment_server',
  'sigma/windows/builtin/bits_client',
  'sigma/windows/builtin/firewall_as',
  'sigma/windows/builtin/security',
  'sigma/windows/builtin/taskscheduler',
  'sigma/windows/builtin/windefend',
  'sigma/windows/builtin/wmi',
  'sigma/windows/create_stream_hash',
  'sigma/windows/dns_query',
  'sigma/windows/file/file_event',
  'sigma/windows/image_load',
  'sigma/windows/network_connection',
  'sigma/windows/pipe_created',
  'sigma/windows/powershell/powershell_script',
  'sigma/windows/process_access',
  'sigma/windows/registry/registry_delete',
  'sigma/windows/registry/registry_event',
  'sigma/windows/registry/registry_set',
  'sigma/windows/sysmon',
  'sigma/windows/wmi_event',
];

describe('golden: SigmaHQ regression samples through the windows_event parser', () => {
  it('reads the samples of every vendored folder', () => {
    expect(folders.map((f) => f.folder)).toEqual([...S13_FOLDERS, PROCESS_CREATION_FOLDER].sort());
    expect(files).toHaveLength(441);
  });

  it.each(S13_FOLDERS)('%s: at least 95% of its sample files pass', (folder) => {
    const entry = folders.find((f) => f.folder === folder);
    expect(entry?.files).toBeGreaterThan(0);
    const failing = files.filter((f) => f.folder === folder && !f.passed);
    expect(
      (entry?.filesPassed ?? 0) / (entry?.files ?? 1),
      failing.map((f) => f.path).join(', '),
    ).toBeGreaterThanOrEqual(0.95);
  });

  it('keeps every process creation sample file passing, as S5 did', () => {
    expect(files.filter((f) => f.folder === PROCESS_CREATION_FOLDER && !f.passed)).toEqual([]);
  });

  it('explains each miss; none is a parser rejection or a logsource the event lacks', () => {
    for (const failure of results.filter((r) => !r.passed)) {
      expect(failure.reason, failure.sample.path).toMatch(/^condition false/);
    }
  });
});

describe('vendored Windows rules', () => {
  it('every rule in the Windows folders loads and compiles', () => {
    const windows = ruleSet.rules.filter((r) => r.meta.path.startsWith('rules/sigma/windows/'));
    expect(windows).toHaveLength(2371);
    expect(windows.filter((r) => !r.meta.supported).map((r) => r.meta.path)).toEqual([]);
    expect(ruleSet.errors.filter((e) => e.path.startsWith('rules/sigma/'))).toEqual([]);
  });

  it('counts the folders that group others one level deeper', () => {
    expect(folderOf('rules/sigma/windows/registry/registry_set/x.yml')).toBe(
      'sigma/windows/registry/registry_set',
    );
    expect(folderOf('rules/sigma/windows/builtin/security/account_management/x.yml')).toBe(
      'sigma/windows/builtin/security',
    );
    expect(folderOf('rules/sigma/windows/builtin/x.yml')).toBe('sigma/windows/builtin');
    expect(folderOf('rules/sigma/linux/builtin/sshd/x.yml')).toBe('sigma/linux/builtin');
  });

  it('the committed docs/rules-report.md shows these results', () => {
    const report = readFileSync(join(repoRoot, 'docs', 'rules-report.md'), 'utf8');
    for (const folder of folders) {
      expect(report).toContain(
        `| \`${folder.folder}\` | ${folder.files} | ${folder.filesPassed} |`,
      );
    }
  });
});
