/** Helpers of the hosts page's forms, apart from the components (S14). */
import { SAME_EVENTS_SOURCES, type ShipperSystem, type SourceType } from '@centinela/shared';

/**
 * What prints a machine's name as its logs carry it. A host's token sends for that exact
 * name only (S14-R08), so the form shows how to read it. On Windows it comes from an
 * event, since a computer in a domain writes its full name there; on Linux syslog writes
 * the short name unless it was set to keep full ones.
 */
export const HOST_NAME_COMMANDS: Readonly<Record<ShipperSystem, string>> = {
  linux: 'hostname -s',
  windows: '(Get-WinEvent -LogName System -MaxEvents 1).MachineName',
};

/**
 * The command for the sources chosen. The journal names the machine as the machine names
 * itself (`_HOSTNAME`), which is the full name where one was set; the auth log has the
 * short one.
 */
export function hostNameCommand(system: ShipperSystem, sources: readonly SourceType[]): string {
  return system === 'linux' && sources.includes('journald')
    ? 'hostname'
    : HOST_NAME_COMMANDS[system];
}

/**
 * The sources after one was ticked or cleared. Two that carry the same events (the auth
 * log and the journal) are one or the other: ticking one clears the other, since a host
 * that sent both would have every sign-in stored and counted twice.
 */
export function withSource(
  sources: readonly SourceType[],
  source: SourceType,
  checked: boolean,
): SourceType[] {
  if (!checked) return sources.filter((item) => item !== source);
  const same = SAME_EVENTS_SOURCES.flatMap(([a, b]) =>
    a === source ? [b] : b === source ? [a] : [],
  );
  return [...sources.filter((item) => item !== source && !same.includes(item)), source];
}

/** Limits offered in the drawer, in seconds; `none` is a host that comes and goes. */
export const LIMIT_OPTIONS = [
  '3600',
  '21600',
  '43200',
  '86400',
  '259200',
  '604800',
  'none',
] as const;
type LimitOption = (typeof LIMIT_OPTIONS)[number];

export function limitValue(seconds: number | null): string {
  return seconds === null ? 'none' : String(seconds);
}

export function isOffered(value: string): value is LimitOption {
  return (LIMIT_OPTIONS as readonly string[]).includes(value);
}

const LOCAL_HOSTS: ReadonlySet<string> = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * The server's rule for the address, checked here first so the mistake is explained in
 * the analyst's language: https, or plain http to this same machine; no user, password,
 * query or fragment. The server checks it again, with the characters it allows.
 */
export function acceptableServerUrl(text: string): boolean {
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return false;
  }
  const secure =
    url.protocol === 'https:' || (url.protocol === 'http:' && LOCAL_HOSTS.has(url.hostname));
  return secure && url.username === '' && url.password === '' && !url.search && !url.hash;
}
