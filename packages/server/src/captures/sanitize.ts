/**
 * Capture sanitizer (S14, PLAN phase 1 rule 5): turns what a shipper really sent into a
 * sample that can be committed to a public repository. User names, host names, domains,
 * SIDs, IP and MAC addresses, e-mail addresses and the names in paths under a user's
 * profile become placeholders. The same value always becomes the same placeholder within
 * a run (`ana` is `user01` on every line and every host), so what the events say about
 * each other survives: one user signing in on two hosts, a brute force from one address.
 *
 * Two passes over all the lines of a run:
 *
 * 1. `learn` finds names where formats put them: JSON keys such as `TargetUserName`,
 *    `Computer` or `TargetDomainName`, `DOMAIN\user` and `user@domain` values, the host
 *    of a syslog header, `for <user> from` and the like in authentication lines, the
 *    remote user of an access log, and profile paths (`C:\Users\<name>`, `/home/<name>`).
 * 2. `sanitize` replaces every occurrence of what was learned, wherever it is (a user name
 *    inside a command line or a rendered message), then every address, SID, MAC address
 *    and e-mail address found by its shape. In a JSON line only string values change:
 *    keys, numbers and the layout stay as the shipper wrote them.
 *
 * Learned values are searched as plain text, never compiled as a regex, and the patterns
 * here are linear. Well-known names that identify nobody (`root`, `SYSTEM`, `NT
 * AUTHORITY`, loopback addresses, well-known SIDs) are kept, because rules match them.
 * What no format marks (a person's name in a free-text message) cannot be found by shape:
 * pass it with `extra`, and read the result before committing it (scripts/captures).
 */
import { isIPv4, isIPv6 } from 'node:net';

export const SANITIZED_KINDS = [
  'user',
  'host',
  'domain',
  'dnsDomain',
  'sid',
  'ipv4',
  'ipv6',
  'mac',
  'email',
  'extra',
] as const;
export type SanitizedKind = (typeof SANITIZED_KINDS)[number];

export interface SanitizerOptions {
  /** Words to replace wherever they appear: a company, a person's full name. */
  extra?: readonly string[];
}

const pad = (n: number) => String(n).padStart(2, '0');

/** Names that identify no one; rules match them, so they stay. Compared in ASCII lower case. */
const KEPT_NAMES: ReadonlySet<string> = new Set([
  '',
  '-',
  '.',
  'root',
  'admin',
  'administrator',
  'administrador',
  'guest',
  'invitado',
  'system',
  'local service',
  'network service',
  'anonymous logon',
  'nt authority',
  'nt service',
  'builtin',
  'workgroup',
  'window manager',
  'font driver host',
  'defaultaccount',
  'wdagutilityaccount',
  'localhost',
  'localhost.localdomain',
  'localdomain',
  'nobody',
  'daemon',
  'www-data',
  'nginx',
  'apache',
  'sshd',
  'unknown',
  'n/a',
  'null',
  'none',
  // Built-in groups, which group events name where a user name would be.
  'administrators',
  'administradores',
  'users',
  'usuarios',
  'guests',
  'invitados',
  'power users',
  'backup operators',
  'remote desktop users',
  'usuarios de escritorio remoto',
  'remote management users',
  'event log readers',
  'domain admins',
  'admins. del dominio',
  'domain users',
  'usuarios del dominio',
  'enterprise admins',
  'schema admins',
  'account operators',
  'server operators',
  'print operators',
]);

/** DNS labels too common to identify anyone, never replaced on their own. */
const GENERIC_LABELS: ReadonlySet<string> = new Set([
  'corp',
  'local',
  'lan',
  'internal',
  'intranet',
  'ad',
  'domain',
  'home',
  'office',
  'net',
  'com',
  'org',
  'edu',
  'gov',
  'gob',
  'co',
  'www',
  'mail',
  'example',
]);

/** JSON keys whose values are user names, in ASCII lower case without `.` or `_`. */
const USER_KEYS: ReadonlySet<string> = new Set([
  'user',
  'username',
  'userid',
  'targetusername',
  'subjectusername',
  'targetoutboundusername',
  'oldtargetusername',
  'newtargetusername',
  'accountname',
  'samaccountname',
  'parentuser',
  'sourceuser',
  'targetuser',
  'clientusername',
  'logonuser',
  'ruser',
  'logname',
  'remoteuser',
]);

/** JSON keys whose values are host names. */
const HOST_KEYS: ReadonlySet<string> = new Set([
  'host',
  'hostname',
  'computer',
  'computername',
  'machinename',
  'workstation',
  'workstationname',
  'sourcehostname',
  'destinationhostname',
  'clientname',
  'targetservername',
  'devname',
  'rhost',
]);

/** JSON keys whose values are domains (NetBIOS or DNS). */
const DOMAIN_KEYS: ReadonlySet<string> = new Set([
  'domain',
  'domainname',
  'targetdomainname',
  'subjectdomainname',
  'userdomain',
  'accountdomain',
  'targetuserdomain',
]);

/** JSON keys whose values are distinguished names (`CN=Ana Torres,OU=IT,DC=corp,DC=pe`). */
const DN_KEYS: ReadonlySet<string> = new Set([
  'membername',
  'objectdn',
  'distinguishedname',
  'subjectdn',
  'targetdn',
]);

/** Authentication lines: the user after these words (sshd, PAM, sudo, su, useradd, ...). */
const USER_AFTER: readonly RegExp[] = [
  /\bfor invalid user (\S+)/g,
  /\bInvalid user (\S+) from\b/g,
  /\b(?:Accepted|Failed) \S+ for (\S+) from\b/g,
  /\bfor user ([^\s(]+)/g,
  /\bauthenticating user (\S+)/g,
  /\b(?:user|ruser|logname|USER|name)=([^\s,;]+)/g,
  /\bby ([^\s(]+)\(uid=/g,
  /\bsudo(?:\[\d+\])?:\s+(\S+) :/g,
  /\bpassword changed for (\S+)/g,
  /\b(?:new user|delete user|add|removed) '([^']+)'/g,
];

/** `Mmm dd hh:mm:ss host ` or an RFC 3339 time and its host, after an optional `<PRI>`. */
const SYSLOG_HEADER =
  /^(?:<\d{1,3}>(?:1 )?)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?) (\S+) /;

/** An access log line: `address ident user [time] "request" ...`; the user is the third. */
const ACCESS_LOG = /^\S+ \S+ (\S+) \[[^\]]{1,64}\] "/;

/** `C:\Users\<name>` (backslashes doubled or not, as in JSON text) and Unix home folders. */
const PROFILE_PATHS: readonly RegExp[] = [
  /[A-Za-z]:\\+Users\\+([^\\"/\s]+)/gi,
  /\/(?:home|Users)\/([^/"\\\s]+)/g,
];
const KEPT_PROFILES: ReadonlySet<string> = new Set([
  'public',
  'default',
  'all users',
  'default user',
]);

/**
 * `\\host\share` in a UNC path, also with JSON's doubled backslashes. Only the first
 * backslash of a run can start a match, so a long run is read once, not once per backslash.
 */
const UNC_HOST = /(?<!\\)\\{2,}([A-Za-z0-9][A-Za-z0-9._-]{0,62})\\/g;

const SID = /\bS-1-5-21-(\d{1,10})-(\d{1,10})-(\d{1,10})((?:-\d{1,10})?)\b/g;
/** An Entra ID (Azure AD) account: its four numbers are the account's object id. */
const ENTRA_SID = /\bS-1-12-1-(\d{1,10})-(\d{1,10})-(\d{1,10})-(\d{1,10})\b/g;
/**
 * Four numbers, not inside a longer dotted number (a version such as `5.1.2.3.4`). A dot
 * may follow when no digit does: the end of a sentence, or a reverse lookup name
 * (`34.12.237.190.in-addr.arpa`).
 */
const IPV4 = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\.?\d)/g;
const MAC =
  /(?<![0-9A-Fa-f:-])[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}(?![0-9A-Fa-f:-])/g;
/** Runs of the characters an IPv6 address is written with; each run is checked by `isIPv6`. */
const HEX_COLON_RUN = /[0-9A-Fa-f:.]+/g;
const EMAIL_LOCAL_CHARACTER = /[A-Za-z0-9._%+-]/;
const EMAIL_DOMAIN_CHARACTER = /[A-Za-z0-9.-]/;
const EMAIL_DOMAIN = /^[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$/;
/** A JSON string literal; the alternatives are disjoint, so matching is linear. */
const JSON_STRING = /"(?:[^"\\]|\\.)*"/g;

/**
 * `text` without the run of `characters` that ends it. A loop from the end: a pattern such
 * as `/[.:]+$/` retries from every position of a long run that does not reach the end,
 * which is quadratic.
 */
function trimEnd(text: string, characters: string): string {
  let end = text.length;
  while (end > 0 && characters.includes(text.charAt(end - 1))) end -= 1;
  return text.slice(0, end);
}

/** A to Z lower-cased and nothing else, so indexes never move. */
function asciiLower(text: string): string {
  return text.replace(/[A-Z]+/g, (run) => run.toLowerCase());
}

const keyOf = (key: string) => asciiLower(key).replace(/[._]/g, '');

const WORD_CHARACTER = /[\p{L}\p{N}_]/u;

function isWordCharacter(char: string | undefined): boolean {
  return char !== undefined && WORD_CHARACTER.test(char);
}

/**
 * Replace each whole-word occurrence of `needle` (ASCII case ignored) in `text`. Plain text
 * search: the needle comes from the capture and is never compiled as a regex.
 */
export function replaceWord(text: string, needle: string, replacement: string): string {
  if (needle === '') return text;
  const haystack = asciiLower(text);
  const lowered = asciiLower(needle);
  let out = '';
  let from = 0;
  let at = haystack.indexOf(lowered);
  while (at !== -1) {
    const end = at + lowered.length;
    if (!isWordCharacter(text[at - 1]) && !isWordCharacter(text[end])) {
      out += text.slice(from, at) + replacement;
      from = end;
      at = haystack.indexOf(lowered, end);
    } else {
      at = haystack.indexOf(lowered, at + 1);
    }
  }
  return out + text.slice(from);
}

/** IPv4 placeholders keep the kind of address, which rules and filters look at. */
function ipv4Kind(octets: readonly number[]): 'keep' | 'private' | 'public' {
  const [a = 0, b = 0] = octets;
  if (a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254)) return 'keep';
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
  return 'public';
}

/** The documentation ranges of RFC 5737, then the benchmarking range of RFC 2544. */
const PUBLIC_RANGES = ['203.0.113', '198.51.100', '192.0.2'];

/** Placeholders in order of first sight, ASCII case ignored. */
class Mapping {
  private readonly values = new Map<string, string>();
  constructor(private readonly placeholder: (n: number) => string) {}

  get size(): number {
    return this.values.size;
  }

  of(value: string): string {
    const key = asciiLower(value);
    let placeholder = this.values.get(key);
    if (placeholder === undefined) {
      placeholder = this.placeholder(this.values.size + 1);
      this.values.set(key, placeholder);
    }
    return placeholder;
  }

  has(value: string): boolean {
    return this.values.has(asciiLower(value));
  }

  entries(): Array<[string, string]> {
    return [...this.values.entries()];
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Deep enough for every shipper's record; anything deeper is learned from as text only. */
const MAX_DEPTH = 16;

interface Learned {
  value: string;
  placeholder: string;
  kind: SanitizedKind;
}

export class Sanitizer {
  private readonly users = new Mapping((n) => `user${pad(n)}`);
  private readonly hosts = new Mapping((n) => `host${pad(n)}`);
  private readonly domains = new Mapping((n) => `DOMAIN${pad(n)}`);
  private readonly dnsDomains = new Mapping((n) => `corp${pad(n)}.example`);
  private readonly labels = new Mapping((n) => `org${pad(n)}`);
  private readonly extras = new Mapping((n) => `redacted${pad(n)}`);
  private readonly sids = new Map<string, string>();
  private readonly entraSids = new Map<string, string>();
  private readonly ipv4 = new Map<string, string>();
  private readonly ipv6 = new Map<string, string>();
  private readonly macs = new Map<string, string>();
  private readonly emails = new Map<string, string>();
  private readonly counts = new Map<SanitizedKind, number>();
  private sorted: Learned[] | undefined;

  constructor(options: SanitizerOptions = {}) {
    for (const word of options.extra ?? []) {
      const trimmed = word.trim();
      if (trimmed !== '') this.extras.of(trimmed);
    }
  }

  /** First pass: learn the names a line carries. */
  learn(line: string): void {
    this.sorted = undefined;
    const record = jsonObject(line);
    if (record === undefined) this.learnText(line);
    else this.learnJson(record, 0);
  }

  /**
   * Second pass: the line with every learned name and every address replaced. In a JSON
   * line each string value is decoded first, so an escape (`\tana`) cannot hide a name,
   * and written back with JSON's escapes; keys and numbers stay exactly as they were.
   */
  sanitize(line: string): string {
    if (jsonObject(line) === undefined) return this.sanitizeText(line);
    return line.replace(JSON_STRING, (literal: string, offset: number) => {
      if (isKey(line, offset + literal.length)) return literal;
      const value = JSON.parse(literal) as string;
      const clean = this.sanitizeText(value);
      return clean === value ? literal : JSON.stringify(clean);
    });
  }

  /** Replacements of each kind made so far: counts only, never values. */
  summary(): Record<SanitizedKind, number> {
    return Object.fromEntries(
      SANITIZED_KINDS.map((kind) => [kind, this.counts.get(kind) ?? 0]),
    ) as Record<SanitizedKind, number>;
  }

  private count(kind: SanitizedKind): void {
    this.counts.set(kind, (this.counts.get(kind) ?? 0) + 1);
  }

  /** Everything learned, longest first across kinds: `ana-pc` goes before `ana`. */
  private learned(): Learned[] {
    if (this.sorted) return this.sorted;
    const all: Learned[] = [];
    const add = (mapping: Mapping, kind: SanitizedKind) => {
      for (const [value, placeholder] of mapping.entries()) all.push({ value, placeholder, kind });
    };
    add(this.extras, 'extra');
    add(this.dnsDomains, 'dnsDomain');
    add(this.hosts, 'host');
    add(this.users, 'user');
    add(this.domains, 'domain');
    add(this.labels, 'dnsDomain');
    // Stable: values of the same length keep the order above.
    all.sort((a, b) => b.value.length - a.value.length);
    this.sorted = all;
    return all;
  }

  private sanitizeText(text: string): string {
    let out = text;
    for (const { value, placeholder, kind } of this.learned()) {
      const next = replaceWord(out, value, placeholder);
      if (next !== out) this.count(kind);
      out = next;
    }
    out = this.replaceSids(out);
    out = this.replaceEmails(out);
    out = this.replaceMacs(out);
    out = this.replaceIpv4(out);
    return this.replaceIpv6(out);
  }

  /** Names by the key that holds them, and in every string as in a text line. */
  private learnJson(value: unknown, depth: number): void {
    if (depth > MAX_DEPTH) return;
    if (typeof value === 'string') {
      this.learnText(value);
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) this.learnJson(item, depth + 1);
      return;
    }
    if (!isRecord(value)) return;
    for (const [key, item] of Object.entries(value)) {
      if (typeof item === 'string') {
        const k = keyOf(key);
        if (USER_KEYS.has(k) || k.endsWith('username') || k.endsWith('accountname')) {
          this.learnAccount(item);
        } else if (HOST_KEYS.has(k)) {
          this.learnHost(item);
        } else if (DOMAIN_KEYS.has(k)) {
          this.learnDomain(item);
        } else if (DN_KEYS.has(k)) {
          this.learnDistinguishedName(item);
        }
      }
      this.learnJson(item, depth + 1);
    }
  }

  private learnText(line: string): void {
    const header = SYSLOG_HEADER.exec(line);
    if (header?.[1] !== undefined) this.learnHost(header[1]);
    const access = ACCESS_LOG.exec(line);
    if (access?.[1] !== undefined) this.learnAccount(access[1]);
    for (const pattern of USER_AFTER) {
      for (const match of line.matchAll(pattern)) {
        if (match[1] !== undefined) this.learnAccount(trimEnd(match[1], `"',`));
      }
    }
    for (const pattern of PROFILE_PATHS) {
      for (const match of line.matchAll(pattern)) {
        const name = match[1];
        if (name !== undefined && !KEPT_PROFILES.has(asciiLower(name))) this.learnUser(name);
      }
    }
    for (const match of line.matchAll(UNC_HOST)) {
      if (match[1] !== undefined) this.learnHost(match[1]);
    }
  }

  /** `DOMAIN\user`, `user@domain`, a SID or a plain name. */
  private learnAccount(value: string): void {
    const text = value.trim();
    if (text.startsWith('S-1-')) return;
    const slash = text.lastIndexOf('\\');
    if (slash !== -1) {
      this.learnDomain(trimEnd(text.slice(0, slash), '\\'));
      this.learnUser(text.slice(slash + 1));
      return;
    }
    const at = text.indexOf('@');
    if (at > 0 && at === text.lastIndexOf('@')) {
      this.learnUser(text.slice(0, at));
      this.learnDnsDomain(text.slice(at + 1));
      return;
    }
    this.learnUser(text);
  }

  private learnUser(value: string): void {
    const name = value.trim();
    if (KEPT_NAMES.has(asciiLower(name)) || isIPv4(name) || isIPv6(name)) return;
    // A machine account (`PC-07$`) is its host's name.
    if (name.endsWith('$')) {
      this.learnHost(name.slice(0, -1));
      return;
    }
    this.users.of(name);
  }

  private learnHost(value: string): void {
    const name = value.trim().replace(/\.$/, '');
    if (KEPT_NAMES.has(asciiLower(name)) || isIPv4(name) || isIPv6(name)) return;
    const dot = name.indexOf('.');
    if (dot > 0) {
      this.hosts.of(name.slice(0, dot));
      this.learnDnsDomain(name.slice(dot + 1));
      return;
    }
    this.hosts.of(name);
  }

  private learnDomain(value: string): void {
    const name = value.trim();
    if (KEPT_NAMES.has(asciiLower(name))) return;
    if (name.includes('.')) {
      this.learnDnsDomain(name);
      return;
    }
    // A workstation's own name is the domain of its local accounts (`PC-07\ana`).
    if (!this.hosts.has(name)) this.domains.of(name);
  }

  /** `corp.andes.pe` as a whole, and its labels that could name someone (`andes`). */
  private learnDnsDomain(value: string): void {
    const labels = value
      .trim()
      .replace(/\.$/, '')
      .split('.')
      .filter((label) => label !== '');
    if (labels.length === 0) return;
    if (labels.length === 1) {
      this.learnDomain(labels[0] ?? '');
      return;
    }
    const name = labels.join('.');
    if (KEPT_NAMES.has(asciiLower(name)) || asciiLower(name).endsWith('example')) return;
    this.dnsDomains.of(name);
    // The last label is a country or `com`: it names no one.
    for (const label of labels.slice(0, -1)) {
      if (!GENERIC_LABELS.has(asciiLower(label)) && !KEPT_NAMES.has(asciiLower(label))) {
        this.labels.of(label);
      }
    }
  }

  private learnDistinguishedName(value: string): void {
    const dc: string[] = [];
    for (const part of value.split(/(?<!\\),/)) {
      const cut = part.indexOf('=');
      if (cut === -1) continue;
      const type = asciiLower(part.slice(0, cut).trim());
      const text = part.slice(cut + 1).trim();
      if (type === 'cn') this.learnUser(text.replaceAll('\\,', ','));
      if (type === 'dc') dc.push(text);
    }
    if (dc.length >= 2) this.learnDnsDomain(dc.join('.'));
  }

  private replaceSids(text: string): string {
    const domains = text.replace(
      SID,
      (sid: string, a: string, b: string, c: string, rid: string) => {
        const key = `${a}-${b}-${c}`;
        let placeholder = this.sids.get(key);
        if (placeholder === undefined) {
          placeholder = `S-1-5-21-1000000000-1000000000-${1000000001 + this.sids.size}`;
          this.sids.set(key, placeholder);
        }
        this.count('sid');
        return sid === placeholder + rid ? sid : `${placeholder}${rid}`;
      },
    );
    return domains.replace(ENTRA_SID, (_sid: string, ...parts: string[]) => {
      const key = parts.slice(0, 4).join('-');
      let placeholder = this.entraSids.get(key);
      if (placeholder === undefined) {
        const n = 1000000001 + this.entraSids.size;
        placeholder = `S-1-12-1-1000000000-1000000000-1000000000-${n}`;
        this.entraSids.set(key, placeholder);
      }
      this.count('sid');
      return placeholder;
    });
  }

  /** Scans around each `@`: no pattern can backtrack over a long run of characters. */
  private replaceEmails(text: string): string {
    let out = '';
    let from = 0;
    let at = text.indexOf('@');
    while (at !== -1) {
      let start = at;
      while (start > from && EMAIL_LOCAL_CHARACTER.test(text[start - 1] ?? '')) start -= 1;
      let end = at + 1;
      while (end < text.length && EMAIL_DOMAIN_CHARACTER.test(text[end] ?? '')) end += 1;
      while (end > at + 1 && text[end - 1] === '.') end -= 1;
      const local = text.slice(start, at);
      const domain = text.slice(at + 1, end);
      if (
        local.length >= 1 &&
        local.length <= 64 &&
        EMAIL_DOMAIN.test(domain) &&
        !asciiLower(domain).endsWith('example.com')
      ) {
        const key = asciiLower(`${local}@${domain}`);
        let placeholder = this.emails.get(key);
        if (placeholder === undefined) {
          placeholder = `person${pad(this.emails.size + 1)}@example.com`;
          this.emails.set(key, placeholder);
        }
        this.count('email');
        out += text.slice(from, start) + placeholder;
        from = end;
      }
      at = text.indexOf('@', Math.max(at + 1, from));
    }
    return out + text.slice(from);
  }

  private replaceMacs(text: string): string {
    return text.replace(MAC, (mac: string, separator: string) => {
      const key = asciiLower(mac.replaceAll(separator, ':'));
      if (key.startsWith('00:00:5e:00:53:')) return mac;
      let placeholder = this.macs.get(key);
      if (placeholder === undefined) {
        const n = (this.macs.size + 1) % 256;
        placeholder = `00:00:5e:00:53:${n.toString(16).padStart(2, '0')}`;
        this.macs.set(key, placeholder);
      }
      this.count('mac');
      return placeholder.replaceAll(':', separator);
    });
  }

  private replaceIpv4(text: string): string {
    return text.replace(IPV4, (ip: string, ...groups: unknown[]) => {
      const octets = groups.slice(0, 4).map(Number);
      if (octets.some((octet) => octet > 255)) return ip;
      const kind = ipv4Kind(octets);
      if (kind === 'keep' || [...this.ipv4.values()].includes(ip)) return ip;
      let placeholder = this.ipv4.get(ip);
      if (placeholder === undefined) {
        placeholder = this.nextIpv4(kind);
        this.ipv4.set(ip, placeholder);
      }
      this.count('ipv4');
      return placeholder;
    });
  }

  private replaceIpv6(text: string): string {
    return text.replace(HEX_COLON_RUN, (run: string) => {
      if (!run.includes(':')) return run;
      // A sentence may end right after the address: `from 2001:db8::7.`
      const candidate = isIPv6(run) ? run : trimEnd(run, '.:');
      const rest = run.slice(candidate.length);
      if (!isIPv6(candidate)) return run;
      const lower = asciiLower(candidate);
      if (
        lower === '::' ||
        lower === '::1' ||
        lower.startsWith('::ffff:') ||
        lower.startsWith('2001:db8:')
      ) {
        return run;
      }
      let placeholder = this.ipv6.get(lower);
      if (placeholder === undefined) {
        const n = (this.ipv6.size + 1).toString(16);
        const prefix = lower.startsWith('fe80')
          ? 'fe80::'
          : /^f[cd]/.test(lower)
            ? 'fd00::'
            : '2001:db8::';
        placeholder = `${prefix}${n}`;
        this.ipv6.set(lower, placeholder);
      }
      this.count('ipv6');
      return placeholder + rest;
    });
  }

  private nextIpv4(kind: 'private' | 'public'): string {
    const used = [...this.ipv4.values()].filter(
      (ip) => ip.startsWith('10.') === (kind === 'private'),
    ).length;
    if (kind === 'private') return `10.10.${Math.floor(used / 254) % 256}.${(used % 254) + 1}`;
    const range = PUBLIC_RANGES[Math.floor(used / 254)];
    if (range !== undefined) return `${range}.${(used % 254) + 1}`;
    const rest = used - PUBLIC_RANGES.length * 254;
    return `198.18.${Math.floor(rest / 254) % 256}.${(rest % 254) + 1}`;
  }
}

/** The line's JSON object, or undefined when it is not one. */
function jsonObject(line: string): Record<string, unknown> | undefined {
  const trimmed = line.trim();
  if (!trimmed.startsWith('{')) return undefined;
  try {
    const value: unknown = JSON.parse(trimmed);
    return isRecord(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Whether the JSON string literal that ends at `end` is a key (`:` follows it). */
function isKey(line: string, end: number): boolean {
  let i = end;
  while (i < line.length && (line[i] === ' ' || line[i] === '\t')) i += 1;
  return line[i] === ':';
}

/** Sanitize the lines of one run: learn from all of them first, then replace. */
export function sanitizeLines(
  lines: readonly string[],
  options: SanitizerOptions = {},
): { lines: string[]; summary: Record<SanitizedKind, number> } {
  const sanitizer = new Sanitizer(options);
  for (const line of lines) sanitizer.learn(line);
  const out = lines.map((line) => sanitizer.sanitize(line));
  return { lines: out, summary: sanitizer.summary() };
}
