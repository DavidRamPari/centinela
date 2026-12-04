/**
 * `fortigate` parser (ARCHITECTURE §4.6): FortiGate logs sent over syslog in FortiOS's
 * default format, `<189>date=2026-10-21 time=14:03:12 devname="fw-01" devid="FGT60F..."
 * eventtime=... tz="-0500" logid="0000000013" type="traffic" subtype="forward" ...`, also
 * behind an RFC 5424 or RFC 3164 header added by a relay, in the collector's envelope or as
 * text. The `csv` and `cef` formats are refused with a reason.
 *
 * Every pair becomes a field under FortiOS's own name, which is what SigmaHQ's FortiGate
 * rules test (`action`, `cfgpath`). Time: `eventtime` (epoch in seconds, milliseconds,
 * microseconds or nanoseconds, by its length), else `date` and `time` with `tz`, else the
 * header, else the receive time. Host: `devname`, else the header's, else the request's;
 * a name the message gives outside the hosts its sender may name (the envelope's `hosts`)
 * rejects it (S16-R08).
 *
 * | Log | action | category | outcome |
 * | --- | --- | --- | --- |
 * | `traffic` | `firewall_traffic` | network | `success` when allowed, `failure` when denied |
 * | `event`, admin login (32001, 32002) | `admin_login` | authentication | `status` |
 * | `event`, admin logout (32003) | `admin_logout` | session | success |
 * | `event`, SSL VPN login failed (`ssl-login-fail`) | `vpn_login` | authentication | failure |
 * | `event`, VPN tunnel up or down | `vpn_tunnel_up`, `vpn_tunnel_down` | session | success |
 * | `event` with `cfgpath` (44546, 44547) | `config_change` | configuration | success |
 * | any other `event` | `firewall_event` | other | unknown |
 * | `utm` | `utm_<subtype>` (`utm_ips`, `utm_virus`, ...) | network | unknown |
 *
 * Logsources: `{product: fortigate, service: <type>}`, the shape SigmaHQ's FortiGate rules
 * use (`service: event`); a line without a known type gets `{product: fortigate}`.
 */
import type { EventCategory, FieldValue, LogSource, Outcome } from '@centinela/shared';
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import { buildEvent, normalizeIp, parsePort, reject } from '../common.js';
import {
  HOST_NOT_ALLOWED_FOR_SENDER_REASON,
  readSyslogHeader,
  readSyslogInput,
  senderMayName,
  syslogFields,
} from '../syslog/index.js';
import { parseRfc3339Time } from '../time.js';
import { readPairs } from './pairs.js';

const PRODUCT = 'fortigate';
const LOG_TYPES: ReadonlySet<string> = new Set(['traffic', 'event', 'utm']);

/** Logsources of a FortiGate event by its `type`. Exported for `db/logsources.ts`. */
export function fortigateLogsources(type: string | undefined): LogSource[] {
  const service = type?.toLowerCase();
  return service !== undefined && LOG_TYPES.has(service)
    ? [{ product: PRODUCT, service }]
    : [{ product: PRODUCT }];
}

interface Kind {
  action: string;
  category: EventCategory;
  outcome: Outcome;
}

const ALLOWED: ReadonlySet<string> = new Set([
  'accept',
  'close',
  'timeout',
  'client-rst',
  'server-rst',
  'start',
]);
const DENIED: ReadonlySet<string> = new Set(['deny', 'block', 'blocked', 'drop', 'dropped']);

/** IANA protocol numbers FortiOS writes in `proto`. */
const PROTOCOLS: ReadonlyMap<string, string> = new Map([
  ['1', 'icmp'],
  ['6', 'tcp'],
  ['17', 'udp'],
  ['58', 'ipv6-icmp'],
]);

const lower = (value: string | undefined) => value?.toLowerCase();

/** The last five digits of `logid` name the message: `0100032002` is 32002. */
const messageId = (logid: string | undefined) =>
  logid !== undefined && /^\d{10}$/.test(logid) ? logid.slice(-5) : undefined;

export function classifyFortigate(pairs: ReadonlyMap<string, string>): Kind {
  const type = lower(pairs.get('type'));
  const action = lower(pairs.get('action'));
  if (type === 'traffic') {
    const outcome: Outcome =
      action !== undefined && DENIED.has(action)
        ? 'failure'
        : action !== undefined && ALLOWED.has(action)
          ? 'success'
          : 'unknown';
    return { action: 'firewall_traffic', category: 'network', outcome };
  }
  if (type === 'utm') {
    const subtype = (lower(pairs.get('subtype')) ?? '').replace(/[^a-z0-9]+/g, '_').slice(0, 32);
    return {
      action: subtype === '' ? 'utm' : `utm_${subtype}`,
      category: 'network',
      outcome: 'unknown',
    };
  }
  if (type === 'event') {
    const id = messageId(pairs.get('logid'));
    if (id === '32001' || id === '32002') {
      const status = lower(pairs.get('status'));
      const outcome: Outcome =
        status === 'success' ? 'success' : status === 'failed' ? 'failure' : 'unknown';
      return { action: 'admin_login', category: 'authentication', outcome };
    }
    if (id === '32003') return { action: 'admin_logout', category: 'session', outcome: 'success' };
    if (action === 'ssl-login-fail') {
      return { action: 'vpn_login', category: 'authentication', outcome: 'failure' };
    }
    if (action === 'tunnel-up') {
      return { action: 'vpn_tunnel_up', category: 'session', outcome: 'success' };
    }
    if (action === 'tunnel-down') {
      return { action: 'vpn_tunnel_down', category: 'session', outcome: 'success' };
    }
    if (pairs.has('cfgpath')) {
      return { action: 'config_change', category: 'configuration', outcome: 'success' };
    }
  }
  return { action: 'firewall_event', category: 'other', outcome: 'unknown' };
}

/** `eventtime` in seconds, milliseconds, microseconds or nanoseconds, by its length. */
export function eventTimeMs(text: string | undefined): number | undefined {
  if (text === undefined || !/^\d{9,19}$/.test(text)) return undefined;
  const value = BigInt(text);
  const ms =
    text.length <= 10
      ? value * 1000n
      : text.length <= 13
        ? value
        : text.length <= 16
          ? value / 1000n
          : value / 1_000_000n;
  const result = Number(ms);
  return result >= Date.UTC(2000, 0, 1) && result < Date.UTC(2100, 0, 1) ? result : undefined;
}

/** `date=2026-10-21 time=14:03:12 tz="-0500"`; without `tz`, the wall time in `zone`. */
export function headerTimeMs(
  date: string | undefined,
  time: string | undefined,
  tz: string | undefined,
  zone: string,
): number | undefined {
  if (date === undefined || time === undefined) return undefined;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}:\d{2}$/.test(time)) return undefined;
  const offset =
    tz !== undefined && /^[+-]\d{4}$/.test(tz) ? `${tz.slice(0, 3)}:${tz.slice(3)}` : '';
  return parseRfc3339Time(`${date}T${time}${offset}`, zone);
}

const DEVICE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;
/** `ui="https(10.0.1.20)"`: the address in parentheses. */
const UI_ADDRESS = /\(([0-9A-Fa-f.:]{2,64})\)$/;

const present = (value: string | undefined) =>
  value === undefined || value === '' || value === 'N/A' ? undefined : value;

export function parseFortigate(raw: string, ctx: IngestContext): ParseResult {
  const input = readSyslogInput(raw);
  if (typeof input === 'string') return reject(input);
  const { text, meta } = input;
  const reference = meta.received ?? ctx.receivedAt;
  const header = readSyslogHeader(text, {
    zone: ctx.timezone,
    reference,
    defaultYear: ctx.defaultYear,
  });
  if (typeof header === 'string') return reject(header);
  const body = header.msg.trimStart();
  if (body.startsWith('CEF:'))
    return reject('FortiGate CEF format is not supported; use the default format');
  if (/^date=\d{4}-\d{2}-\d{2},/.test(body)) {
    return reject('FortiGate CSV format is not supported; use the default format');
  }
  const pairs = readPairs(body);
  if (!pairs.has('logid') && !pairs.has('type')) return reject('not a FortiGate log line');

  const ts =
    eventTimeMs(pairs.get('eventtime')) ??
    headerTimeMs(pairs.get('date'), pairs.get('time'), pairs.get('tz'), ctx.timezone) ??
    (header.invalidTime === true ? undefined : header.ts) ??
    reference.getTime();

  const devname = present(pairs.get('devname'));
  /** The host the message itself names: its device name, else its header's. */
  const named = devname !== undefined && DEVICE_NAME.test(devname) ? devname : header.hostname;
  if (named !== undefined && !senderMayName(meta, named)) {
    return reject(HOST_NOT_ALLOWED_FOR_SENDER_REASON);
  }
  const host = named ?? ctx.host;
  const kind = classifyFortigate(pairs);
  const type = lower(pairs.get('type'));
  const vpn = kind.action.startsWith('vpn_');
  const srcRaw = present(pairs.get(vpn ? 'remip' : 'srcip')) ?? present(pairs.get('srcip'));
  const uiAddress = UI_ADDRESS.exec(pairs.get('ui') ?? '')?.[1];
  const srcIp =
    (srcRaw === undefined ? undefined : normalizeIp(srcRaw)) ??
    (uiAddress === undefined ? undefined : normalizeIp(uiAddress));
  const dstRaw = present(pairs.get('dstip'));
  const user =
    present(pairs.get('user')) ??
    (type === 'traffic' ? present(pairs.get('unauthuser')) : undefined);

  const fields: Record<string, FieldValue | undefined> = {};
  for (const [key, value] of pairs) fields[key] = value;
  Object.assign(fields, {
    'observer.vendor': 'Fortinet',
    'observer.product': 'FortiGate',
    'observer.name': devname,
    'observer.serial_number': present(pairs.get('devid')),
    'destination.ip': dstRaw === undefined ? undefined : normalizeIp(dstRaw),
    'destination.port': parsePort(pairs.get('dstport')),
    'network.transport': PROTOCOLS.get(pairs.get('proto') ?? ''),
    ...syslogFields(header, meta),
    'syslog.product': undefined,
  });

  return buildEvent({
    ts,
    source: 'fortigate',
    host,
    logsources: fortigateLogsources(type),
    category: kind.category,
    action: kind.action,
    outcome: kind.outcome,
    user,
    srcIp,
    srcPort: parsePort(pairs.get('srcport')),
    message: text,
    fields,
  });
}

export const fortigateParser: Parser = {
  source: 'fortigate',
  input: 'object',
  parse: parseFortigate,
};
