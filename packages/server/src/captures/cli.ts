/**
 * `npm run captures:sanitize -- --out-dir <folder> [--extra <word>]... <raw file>...`
 *
 * Sanitizes the raw files of one capture together (`sanitize.ts`), so a user or host keeps
 * one placeholder across all of them, and writes each under its own name in the output
 * folder. It prints how many values of each kind it replaced, never the values. It never
 * writes over an input and, without `--force`, over an existing file.
 */
import { existsSync } from 'node:fs';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { SANITIZED_KINDS, Sanitizer } from './sanitize.js';

export const USAGE = `Usage: npm run captures:sanitize -- --out-dir <folder> [--extra <word>]... [--force] <raw file>...

Replaces user names, host names, domains, SIDs, IP and MAC addresses, e-mail addresses, SSH
key fingerprints, the journal's machine and boot identifiers and the names in profile paths
with placeholders, the same placeholder for the same value in every file of the run, and
writes each file under its own name in <folder>.

  --out-dir <folder>  where the sanitized files go (created if missing)
  --extra <word>      also replace this word wherever it appears (a company, a full name);
                      repeat it for several words
  --force             write over files already in <folder>

Read every file before you commit it: names in free text are found only when you pass
them with --extra. See scripts/captures/README.md.
`;

/** Captures are small samples; a larger file is a mistake, not a capture. */
export const MAX_CAPTURE_BYTES = 20 * 1024 * 1024;

const argsSchema = z.object({
  outDir: z.string().trim().min(1, '--out-dir is required'),
  extra: z.array(z.string().trim().min(1).max(200)).max(100),
  force: z.boolean(),
  files: z.array(z.string().min(1)).min(1, 'name at least one raw file'),
});
export type SanitizeCliArgs = z.infer<typeof argsSchema>;

export function parseSanitizeArgs(argv: readonly string[]): SanitizeCliArgs | 'help' {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      'out-dir': { type: 'string' },
      extra: { type: 'string', multiple: true },
      force: { type: 'boolean', default: false },
      help: { type: 'boolean', default: false },
    },
  });
  if (values.help) return 'help';
  const parsed = argsSchema.safeParse({
    outDir: values['out-dir'] ?? '',
    extra: values.extra ?? [],
    force: values.force,
    files: positionals,
  });
  if (!parsed.success) {
    throw new Error(parsed.error.issues.map((issue) => issue.message).join('\n'));
  }
  return parsed.data;
}

/** Lines of a file, without the newline that ends the last one. */
function linesOf(text: string): string[] {
  const lines = text.split(/\r?\n/);
  if (lines.at(-1) === '') lines.pop();
  return lines;
}

export async function runSanitize(args: SanitizeCliArgs, cwd: string): Promise<string> {
  const inputs = args.files.map((file) => resolve(cwd, file));
  const outDir = resolve(cwd, args.outDir);
  const outputs = inputs.map((input) => join(outDir, basename(input)));
  if (new Set(outputs).size !== outputs.length) {
    throw new Error('two raw files have the same name; rename one');
  }
  for (const [i, output] of outputs.entries()) {
    if (inputs.includes(output))
      throw new Error(`${output} is a raw file: choose another --out-dir`);
    if (!args.force && existsSync(output)) {
      throw new Error(`${output} exists; pass --force to write over it`);
    }
    const input = inputs[i] ?? '';
    const info = await stat(input);
    if (!info.isFile()) throw new Error(`${input} is not a file`);
    if (info.size > MAX_CAPTURE_BYTES)
      throw new Error(`${input} is over 20 MB: keep captures small`);
  }

  const texts = await Promise.all(inputs.map((input) => readFile(input, 'utf8')));
  const files = texts.map(linesOf);
  const sanitizer = new Sanitizer({ extra: args.extra });
  for (const lines of files) for (const line of lines) sanitizer.learn(line);
  await mkdir(outDir, { recursive: true });
  const report: string[] = [];
  for (const [i, lines] of files.entries()) {
    const output = outputs[i] ?? '';
    const clean = lines.map((line) => sanitizer.sanitize(line));
    await writeFile(output, clean.length === 0 ? '' : `${clean.join('\n')}\n`, { mode: 0o644 });
    report.push(`${output}: ${clean.length} lines`);
  }
  const summary = sanitizer.summary();
  report.push(
    'Replaced: ' + SANITIZED_KINDS.map((kind) => `${kind} ${summary[kind]}`).join(', '),
    'Read the files before committing them (scripts/captures/README.md).',
  );
  return `${report.join('\n')}\n`;
}

async function main(argv: string[]): Promise<number> {
  let args: SanitizeCliArgs | 'help';
  try {
    args = parseSanitizeArgs(argv);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n\n${USAGE}`);
    return 2;
  }
  if (args === 'help') {
    process.stdout.write(USAGE);
    return 0;
  }
  try {
    process.stdout.write(await runSanitize(args, process.env.INIT_CWD ?? process.cwd()));
    return 0;
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// Run only as a command, not when the tests import this module.
if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename)) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err: unknown) => {
      process.stderr.write(`${String(err)}\n`);
      process.exitCode = 1;
    },
  );
}
