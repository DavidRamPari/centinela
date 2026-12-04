/** Helpers of the hosts page's forms, apart from the components (S14). */
import type { ShipperSystem } from '@centinela/shared';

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
