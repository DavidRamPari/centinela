/**
 * The Fluent Bit configuration of a host (S14, ARCHITECTURE §2.5): one pure function from
 * validated options to the text of `fluent-bit.yaml`, so a snapshot test covers every
 * combination of system and sources.
 *
 * - Linux: `tail` of the auth log and the web access logs, the raw line under `message`
 *   (what a `line` source reads from an NDJSON object, §9); or, in place of the auth log,
 *   the systemd journal with the `systemd` input, each entry as journald names its fields,
 *   which the `journald` parser reads (§4.8). The journal's own time of an entry is not
 *   among its fields: Fluent Bit carries it as the record's time, so the output for the
 *   journal writes it under `date`, where the parser looks for it. A `grep` filter leaves
 *   out the entries Fluent Bit itself wrote (`JOURNAL_OWN_ENTRIES`).
 * - Windows: `winevtlog` of the Security and Sysmon channels, with the event data as a map
 *   of named fields (`event_data_as_map`), which the `windows_event` parser reads (§4.4).
 * - One `http` output per source, since a request carries one source: NDJSON with gzip,
 *   `ack=stored`, the host's token, TLS checking the certificate and the name it was
 *   issued for, unlimited retries (Fluent Bit waits out `429` and `503`), and a
 *   filesystem buffer that survives restarts.
 *
 * Nothing a user typed reaches the file unchecked: the host name and the server address
 * are checked against allowlists of characters first, and every value is written as a
 * double-quoted YAML scalar, so no value can start a new key or a new list item.
 */
import {
  FLUENT_BIT_INSTALL_URL,
  FLUENT_BIT_LINUX_PROGRAM,
  FLUENT_BIT_STATE_DIR,
  SHIPPER_SOURCES,
  fluentBitCommands,
  sameEventsMessage,
  sourcesWithSameEvents,
  type ShipperConfig,
  type ShipperSystem,
  type SourceType,
  type WindowsChannel,
} from '@centinela/shared';

export interface FluentBitOptions {
  system: ShipperSystem;
  sources: readonly SourceType[];
  /** Windows only. */
  channels?: readonly WindowsChannel[] | undefined;
  host: string;
  serverUrl: string;
  token: string;
}

export class ShipperConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ShipperConfigError';
  }
}

/** The ingest endpoint's rule for `host`. */
const HOST_NAME = /^[A-Za-z0-9._-]{1,255}$/;
/** A DNS name or an IPv4 address; IPv6 literals are written in brackets. */
const SERVER_HOST =
  /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const IPV6_LITERAL = /^\[[0-9A-Fa-f:.]{2,45}\]$/;
/** A path prefix in front of `/api`, as a reverse proxy may add. */
const PATH_PREFIX = /^(?:\/[A-Za-z0-9._~-]{1,64}){0,8}\/?$/;
/** Ingest tokens are `cnt_` and base64url; the environment token may be any printable. */
const TOKEN = /^[\x21-\x7e]{8,512}$/;
const LOCAL_HOSTS: ReadonlySet<string> = new Set(['localhost', '127.0.0.1', '[::1]']);
/** `hostCreateBodySchema`'s limit. */
const MAX_SERVER_URL_LENGTH = 2048;
const WHITESPACE = /\s/u;

/** Whitespace of any kind, `\` or a control character (C0, DEL or C1). */
function hasUnsafeCharacter(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || char === '\\' || WHITESPACE.test(char)) {
      return true;
    }
  }
  return false;
}

export interface ServerTarget {
  host: string;
  port: number;
  tls: boolean;
  prefix: string;
}

/**
 * Where Fluent Bit sends. HTTPS always, except to this machine itself (a local trial):
 * the configuration carries the token, which must never cross a network in clear.
 */
export function parseServerUrl(text: string): ServerTarget {
  const trimmed = text.trim();
  // The URL parser would quietly drop tabs and line breaks and read `\` as `/`: refuse
  // them instead, so what the analyst typed is what the file says.
  if (trimmed.length > MAX_SERVER_URL_LENGTH || hasUnsafeCharacter(trimmed)) {
    throw new ShipperConfigError(
      'the server address may not contain spaces, "\\" or control characters',
    );
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new ShipperConfigError('the server address is not a URL');
  }
  if (url.username !== '' || url.password !== '') {
    throw new ShipperConfigError('the server address must not carry a user or a password');
  }
  if (url.search !== '' || url.hash !== '') {
    throw new ShipperConfigError('the server address must not carry a query or a fragment');
  }
  const host = url.hostname;
  if (!SERVER_HOST.test(host) && !IPV6_LITERAL.test(host)) {
    throw new ShipperConfigError('the server host may contain letters, digits, "." and "-"');
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOCAL_HOSTS.has(host))) {
    throw new ShipperConfigError('use https: the configuration carries the token');
  }
  const prefix = url.pathname === '/' ? '' : url.pathname.replace(/\/$/, '');
  if (!PATH_PREFIX.test(url.pathname)) {
    throw new ShipperConfigError(
      'the server path may contain letters, digits, ".", "_", "~" and "-"',
    );
  }
  const tls = url.protocol === 'https:';
  const port = url.port === '' ? (tls ? 443 : 80) : Number(url.port);
  if (port === 0) throw new ShipperConfigError('the server port must be 1 to 65535');
  return { host: host.startsWith('[') ? host.slice(1, -1) : host, port, tls, prefix };
}

/** A double-quoted YAML scalar: JSON's string syntax is valid YAML. */
const q = (value: string | number) => JSON.stringify(String(value));

interface LinuxInput {
  source: SourceType;
  paths: string[];
}

/** Where each source's log lives, on Debian and Ubuntu first, then Red Hat and its family. */
const LINUX_PATHS: Readonly<Partial<Record<SourceType, string[]>>> = {
  linux_auth: ['/var/log/auth.log', '/var/log/secure'],
  nginx_access: ['/var/log/nginx/access.log'],
  apache_access: ['/var/log/apache2/access.log', '/var/log/httpd/access_log'],
};

const WINDOWS_CHANNEL_NAMES: Readonly<Record<WindowsChannel, string>> = {
  security: 'Security',
  sysmon: 'Microsoft-Windows-Sysmon/Operational',
};

/**
 * Disk each output may fill while Centinela cannot be reached; past it Fluent Bit drops
 * the oldest chunks, so an outage never fills the host's disk.
 */
const BUFFER_LIMIT = '500M';

/** The steps at the top of the file. Every value in them is fixed or already checked. */
function header(system: ShipperSystem, host: string): string[] {
  const commands = fluentBitCommands(system);
  return [
    `# Fluent Bit configuration for ${host}, made by Centinela.`,
    `# It holds the host's ingest token: keep it readable only by administrators:`,
    `#    ${commands.protect}`,
    `# 1. Install Fluent Bit from its official page and verify the download as it says:`,
    `#    ${FLUENT_BIT_INSTALL_URL}`,
    `# 2. Create the folder where it keeps its place and its buffer:`,
    `#    ${commands.folder}`,
    `# 3. Check this file: ${commands.check}`,
    system === 'windows'
      ? `# 4. Run it with -c fluent-bit.yaml as an administrator or as a service: the Security log needs it.`
      : `# 4. Run it with -c fluent-bit.yaml as root, or point its service to this file.`,
  ];
}

function checkOptions(options: FluentBitOptions): ServerTarget {
  if (!HOST_NAME.test(options.host)) {
    throw new ShipperConfigError('the host name may contain letters, digits, ".", "_" and "-"');
  }
  if (!TOKEN.test(options.token)) throw new ShipperConfigError('the token is not a token');
  const allowed = SHIPPER_SOURCES[options.system];
  if (options.sources.length === 0) throw new ShipperConfigError('choose at least one source');
  for (const source of options.sources) {
    if (!allowed.includes(source)) {
      throw new ShipperConfigError(`${source} is not read on ${options.system}`);
    }
  }
  const same = sourcesWithSameEvents(options.sources);
  if (same !== undefined) throw new ShipperConfigError(sameEventsMessage(same));
  if (options.system === 'windows' && (options.channels ?? []).length === 0) {
    throw new ShipperConfigError('choose at least one Windows channel');
  }
  return parseServerUrl(options.serverUrl);
}

/**
 * The key the journal's output writes each record's time under (`journald` parser, §4.8).
 * No journal field can have this name: journald takes upper-case letters, digits and `_`.
 */
export const JOURNAL_TIME_KEY = 'date';

/**
 * The rule of the `grep` filter that keeps Fluent Bit's own messages out of what the
 * journal sends (S14b-R01). Its `http` output writes a line for every delivery (the
 * status, then the answer's body) and for every one that failed, and run as a service it
 * writes them to the journal, which this file reads: sent like any other entry, each
 * delivery would make the next one, every flush for as long as the host runs, and while
 * Centinela cannot be reached every failed try would add to what waits to be sent.
 *
 * Its entries are known by the program journald saw write them, `_EXE`: a name journald
 * reads from the kernel and no sender can set, unlike `SYSLOG_IDENTIFIER`, so the rule
 * hides only what that program writes about itself (what sudo or systemd log about it
 * has their `_EXE`). The rule is `KEY REGEX`. The path holds letters, `/` and `-`, so it
 * is its own expression, and `^` goes first for two reasons: the same path under another
 * folder (`/home/…/opt/fluent-bit/bin/fluent-bit`) is another program, and Fluent Bit
 * reads an expression that begins with `/` as `/expression/options` (`src/flb_regex.c`).
 * A Fluent Bit installed somewhere else is not matched: its messages are sent, and the
 * rule needs its path.
 */
export const JOURNAL_OWN_ENTRIES = `_EXE ^${FLUENT_BIT_LINUX_PROGRAM}`;

function output(target: ServerTarget, options: FluentBitOptions, source: SourceType): string[] {
  const uri = `${target.prefix}/api/ingest?source=${source}&host=${options.host}&ack=stored`;
  return [
    `    - name: http`,
    `      match: ${q(`centinela.${source}`)}`,
    `      host: ${q(target.host)}`,
    `      port: ${target.port}`,
    `      uri: ${q(uri)}`,
    `      format: json_lines`,
    // A line or a Windows event carries its own time. A journal entry's is the record's.
    ...(source === 'journald'
      ? [`      json_date_key: ${q(JOURNAL_TIME_KEY)}`, `      json_date_format: iso8601`]
      : [`      json_date_key: false`]),
    `      compress: gzip`,
    `      header: ${q(`Authorization Bearer ${options.token}`)}`,
    `      tls: ${target.tls ? 'on' : 'off'}`,
    // `tls.verify` checks the certificate's chain only; Fluent Bit checks that it was issued
    // for `host` only with `tls.verify_hostname`, off by default.
    ...(target.tls ? [`      tls.verify: on`, `      tls.verify_hostname: on`] : []),
    `      retry_limit: no_limits`,
    `      storage.total_limit_size: ${q(BUFFER_LIMIT)}`,
  ];
}

/** The configuration text and its file name. Throws `ShipperConfigError` for bad options. */
export function fluentBitConfig(options: FluentBitOptions): ShipperConfig {
  const target = checkOptions(options);
  const windows = options.system === 'windows';
  const state = FLUENT_BIT_STATE_DIR[options.system];
  const sources = [...new Set(options.sources)].sort();
  const lines: string[] = [
    ...header(options.system, options.host),
    `service:`,
    `  flush: 5`,
    `  log_level: info`,
    `  storage.path: ${q(state)}`,
    `pipeline:`,
    `  inputs:`,
  ];
  if (windows) {
    const channels = [...new Set(options.channels ?? [])]
      .sort()
      .map((channel) => WINDOWS_CHANNEL_NAMES[channel]);
    lines.push(
      `    - name: winevtlog`,
      `      tag: ${q('centinela.windows_event')}`,
      `      channels: ${q(channels.join(','))}`,
      `      interval_sec: 1`,
      `      db: ${q(`${state}\\winevtlog.sqlite`)}`,
      `      event_data_as_map: on`,
      `      string_inserts: off`,
      `      read_existing_events: off`,
      `      storage.type: filesystem`,
    );
  } else {
    const inputs: LinuxInput[] = sources.map((source) => ({
      source,
      paths: LINUX_PATHS[source] ?? [],
    }));
    for (const input of inputs) {
      if (input.source === 'journald') {
        lines.push(
          `    - name: systemd`,
          `      tag: ${q('centinela.journald')}`,
          `      db: ${q(`${state}/journald.db`)}`,
          // From now on: without it the first start sends the whole journal the host keeps.
          `      read_from_tail: on`,
          // The parser reads journald's own field names (`_PID`, `MESSAGE`).
          `      lowercase: off`,
          `      strip_underscores: off`,
          `      storage.type: filesystem`,
        );
        continue;
      }
      lines.push(
        `    - name: tail`,
        `      tag: ${q(`centinela.${input.source}`)}`,
        `      path: ${q(input.paths.join(','))}`,
        `      key: message`,
        `      db: ${q(`${state}/${input.source}.db`)}`,
        `      skip_long_lines: on`,
        `      storage.type: filesystem`,
      );
    }
  }
  if (sources.includes('journald')) {
    lines.push(
      `  filters:`,
      `    - name: grep`,
      `      match: ${q('centinela.journald')}`,
      `      exclude: ${q(JOURNAL_OWN_ENTRIES)}`,
    );
  }
  lines.push(`  outputs:`);
  for (const source of sources) lines.push(...output(target, options, source));
  return { filename: 'fluent-bit.yaml', text: `${lines.join('\n')}\n` };
}
