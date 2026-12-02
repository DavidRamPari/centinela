/**
 * Windows event data → the field view rules match against (ARCHITECTURE §3.1, §4.4).
 * Event data keys become Sigma fields as Windows names them (`Image`, `CommandLine`,
 * `TargetUserName`, ...); ECS-style keys (`process.*`, `user.*`, `source.*`, ...) are
 * added next to them for Centinela's own rules and the dashboard.
 */
import type { FieldValue } from '@centinela/shared';
import { sanitizeLine } from '../common.js';
import type { EventDataRecord } from './schema.js';

/**
 * Event data keys kept as fields: a letter followed by letters, digits or underscores, as
 * Windows field names are once their spaces are removed (`New Value` → `NewValue`, see
 * `fieldName`). Anything else (dotted ECS-style keys from shippers, `@timestamp`,
 * `#attributes`, `__proto__`) is left out of the field view, so data can never overwrite
 * the ECS-style keys the parser sets. The raw line keeps everything.
 */
const FIELD_NAME = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;

/** At most this many event data fields per event (Sysmon events have about 25). */
export const MAX_DATA_FIELDS = 256;

/**
 * The field name of an event data key, or undefined when it is not one. Some providers
 * name their data with spaces (Windows Defender's `Threat Name`, `New Value`); SigmaHQ's
 * rules and regression tests drop the spaces (`ThreatName`, `NewValue`).
 */
export function fieldName(key: string): string | undefined {
  const name = key.includes(' ') ? key.replaceAll(' ', '') : key;
  return FIELD_NAME.test(name) ? name : undefined;
}

/**
 * A JSON value as a field value: scalars as they are, objects and arrays as JSON text.
 * A value nested too deeply to serialize again (thousands of levels, only ever hostile)
 * becomes an empty string; the raw line still holds it.
 */
function toFieldValue(value: unknown): FieldValue {
  if (typeof value === 'string') return sanitizeLine(value);
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) return value;
  try {
    return sanitizeLine(JSON.stringify(value) ?? '');
  } catch {
    return '';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Winlogbeat names the element that held `user_data` (`LogFileCleared`) in `xml_name`. */
const USER_DATA_SKIP: ReadonlySet<string> = new Set(['xml_name']);

/** Collects data fields: the first value of a name wins, at most `MAX_DATA_FIELDS`. */
class FieldCollector {
  readonly fields: Record<string, FieldValue> = {};
  private count = 0;

  /** False once the collector is full. */
  add(key: string, value: unknown): boolean {
    if (this.count >= MAX_DATA_FIELDS) return false;
    if (value === undefined) return true;
    const name = fieldName(key);
    if (name === undefined || Object.hasOwn(this.fields, name)) return true;
    this.fields[name] = toFieldValue(value);
    this.count += 1;
    return true;
  }

  addAll(data: Readonly<Record<string, unknown>>): boolean {
    for (const [key, value] of Object.entries(data)) {
      if (!this.add(key, value)) return false;
    }
    return true;
  }
}

/**
 * The field view of an event's data. `EventData` keys come first. `UserData` holds one
 * element named after the event (`LogFileCleared`); its children are the event's data,
 * so they are added as if they were `EventData` keys, as SigmaHQ's rules expect
 * (`Channel` of event 104 is the log that was cleared). Winlogbeat's `user_data` is
 * already flat.
 */
export function dataFields(
  eventData: EventDataRecord | null | undefined,
  userData?: EventDataRecord | null,
): Record<string, FieldValue> {
  const collector = new FieldCollector();
  if (eventData && !collector.addAll(eventData)) return collector.fields;
  if (userData) {
    for (const [key, value] of Object.entries(userData)) {
      // `#attributes` and other keys that are not names are neither elements nor data.
      if (fieldName(key) === undefined) continue;
      const more = isRecord(value)
        ? collector.addAll(value)
        : USER_DATA_SKIP.has(key) || collector.add(key, value);
      if (!more) break;
    }
  }
  return collector.fields;
}

/** A field's text, or undefined when it is absent, null, empty or `-`. */
export function textOf(
  fields: Readonly<Record<string, FieldValue>>,
  key: string,
): string | undefined {
  const value = fields[key];
  if (value === undefined || value === null) return undefined;
  const text = typeof value === 'string' ? value.trim() : String(value);
  return text === '' || text === '-' ? undefined : text;
}

/** Last component of a Windows (or POSIX) path: `C:\Windows\System32\cmd.exe` → `cmd.exe`. */
export function baseName(path: string): string {
  const cut = Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/'));
  return cut === -1 ? path : path.slice(cut + 1);
}

/** `DOMAIN\name` → `{ name, domain }`; a name without a domain has none. */
export function splitAccount(account: string): { name: string; domain?: string } {
  const cut = account.lastIndexOf('\\');
  if (cut === -1) return { name: account };
  const name = account.slice(cut + 1);
  const domain = account.slice(0, cut);
  return domain === '' ? { name } : { name, domain };
}

/**
 * Non-negative integer from a number or a decimal digit string (Sysmon's process ids,
 * ports) or a `0x` hexadecimal string (the Security log's process ids, `0x1a2c`).
 */
export function integerOf(
  fields: Readonly<Record<string, FieldValue>>,
  key: string,
): number | undefined {
  const value = fields[key];
  if (typeof value === 'number')
    return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
  if (typeof value !== 'string') return undefined;
  const text = value.trim();
  if (/^\d{1,15}$/.test(text)) return Number(text);
  if (/^0x[0-9a-f]{1,12}$/i.test(text)) return Number.parseInt(text.slice(2), 16);
  return undefined;
}

/** Sysmon writes booleans as `true`/`false` strings; JSON exports sometimes as booleans. */
export function booleanOf(
  fields: Readonly<Record<string, FieldValue>>,
  key: string,
): boolean | undefined {
  const value = fields[key];
  if (typeof value === 'boolean') return value;
  if (typeof value !== 'string') return undefined;
  const text = value.trim().toLowerCase();
  return text === 'true' ? true : text === 'false' ? false : undefined;
}
