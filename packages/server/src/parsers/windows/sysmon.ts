/**
 * Sysmon events (provider `Microsoft-Windows-Sysmon`, ARCHITECTURE §4.4): every event ID
 * the taxonomy of the Sigma specification gives a category, with its `action`, `category`
 * and `outcome`. Event ID 12 is two categories at once; its `EventType` tells which, as
 * pySigma's Sysmon pipeline and SigmaHQ's test configuration read it.
 *
 * | Event ID | action                     | category      | Sigma categories                   |
 * | -------- | -------------------------- | ------------- | ---------------------------------- |
 * | 1        | `process_start`            | process       | `process_creation`                 |
 * | 2        | `file_time_change`         | file          | `file_change`                      |
 * | 3        | `network_connection`       | network       | `network_connection`               |
 * | 4        | `sysmon_state_change`      | configuration | `sysmon_status`                    |
 * | 5        | `process_end`              | process       | `process_termination`              |
 * | 6        | `driver_load`              | driver        | `driver_load`                      |
 * | 7        | `image_load`               | library       | `image_load`                       |
 * | 8        | `remote_thread_create`     | process       | `create_remote_thread`             |
 * | 9        | `raw_disk_read`            | file          | `raw_access_thread`                |
 * | 10       | `process_access`           | process       | `process_access`                   |
 * | 11       | `file_create`              | file          | `file_event`                       |
 * | 12       | `registry_key_create`      | registry      | `registry_add`, `registry_event`   |
 * | 12       | `registry_key_delete`, `registry_value_delete` | registry | `registry_delete`, `registry_event` |
 * | 13       | `registry_value_set`       | registry      | `registry_set`, `registry_event`   |
 * | 14       | `registry_key_rename`      | registry      | `registry_rename`, `registry_event` |
 * | 15       | `file_stream_create`       | file          | `create_stream_hash`               |
 * | 16       | `sysmon_config_change`     | configuration | `sysmon_status`                    |
 * | 17, 18   | `pipe_create`, `pipe_connect` | file       | `pipe_created`                     |
 * | 19–21    | `wmi_filter_register`, `wmi_consumer_register`, `wmi_binding_register` | configuration | `wmi_event` |
 * | 22       | `dns_query`                | network       | `dns_query`                        |
 * | 23       | `file_delete`              | file          | `file_delete`                      |
 * | 24       | `clipboard_change`         | other         | `clipboard_capture`                |
 * | 25       | `process_tampering`        | process       | `process_tampering`                |
 * | 26       | `file_delete_detected`     | file          | `file_delete_detected`             |
 * | 27, 28   | `file_block_executable`, `file_block_shredding` | file (failure) | same names |
 * | 29       | `file_executable_detected` | file          | `file_executable_detected`         |
 * | 255      | `sysmon_error`             | configuration (failure) | `sysmon_error`           |
 *
 * Every Sysmon event also has the logsource `{product: windows, service: sysmon}`.
 */
import type { EventCategory, FieldValue, Outcome } from '@centinela/shared';
import { normalizeIp, parsePort } from '../common.js';
import { asciiLower } from './channels.js';
import { baseName, booleanOf, integerOf, textOf } from './fields.js';

export interface WindowsKind {
  action: string;
  category: EventCategory;
  outcome: Outcome;
  /** Sigma `category` values of the event's logsources, primary first. */
  categories: readonly string[];
}

const kind = (
  action: string,
  category: EventCategory,
  categories: readonly string[],
  outcome: Outcome = 'success',
): WindowsKind => ({ action, category, outcome, categories });

const SYSMON: Readonly<Record<number, WindowsKind>> = {
  1: kind('process_start', 'process', ['process_creation']),
  2: kind('file_time_change', 'file', ['file_change']),
  3: kind('network_connection', 'network', ['network_connection']),
  4: kind('sysmon_state_change', 'configuration', ['sysmon_status']),
  5: kind('process_end', 'process', ['process_termination']),
  6: kind('driver_load', 'driver', ['driver_load']),
  7: kind('image_load', 'library', ['image_load']),
  8: kind('remote_thread_create', 'process', ['create_remote_thread']),
  9: kind('raw_disk_read', 'file', ['raw_access_thread']),
  10: kind('process_access', 'process', ['process_access']),
  11: kind('file_create', 'file', ['file_event']),
  12: kind('registry_change', 'registry', ['registry_event']),
  13: kind('registry_value_set', 'registry', ['registry_set', 'registry_event']),
  14: kind('registry_key_rename', 'registry', ['registry_rename', 'registry_event']),
  15: kind('file_stream_create', 'file', ['create_stream_hash']),
  16: kind('sysmon_config_change', 'configuration', ['sysmon_status']),
  17: kind('pipe_create', 'file', ['pipe_created']),
  18: kind('pipe_connect', 'file', ['pipe_created']),
  19: kind('wmi_filter_register', 'configuration', ['wmi_event']),
  20: kind('wmi_consumer_register', 'configuration', ['wmi_event']),
  21: kind('wmi_binding_register', 'configuration', ['wmi_event']),
  22: kind('dns_query', 'network', ['dns_query']),
  23: kind('file_delete', 'file', ['file_delete']),
  24: kind('clipboard_change', 'other', ['clipboard_capture']),
  25: kind('process_tampering', 'process', ['process_tampering']),
  26: kind('file_delete_detected', 'file', ['file_delete_detected']),
  27: kind('file_block_executable', 'file', ['file_block_executable'], 'failure'),
  28: kind('file_block_shredding', 'file', ['file_block_shredding'], 'failure'),
  29: kind('file_executable_detected', 'file', ['file_executable_detected']),
  255: kind('sysmon_error', 'configuration', ['sysmon_error'], 'failure'),
};

/**
 * Event ID 12 by `EventType` (compared without regard to ASCII case, as Sigma does). A
 * `Map`, because the key is the event's own text: `constructor` must find nothing.
 */
const REGISTRY_OBJECT: ReadonlyMap<string, WindowsKind> = new Map([
  ['createkey', kind('registry_key_create', 'registry', ['registry_add', 'registry_event'])],
  ['deletekey', kind('registry_key_delete', 'registry', ['registry_delete', 'registry_event'])],
  ['deletevalue', kind('registry_value_delete', 'registry', ['registry_delete', 'registry_event'])],
]);

/** A Sysmon event ID that the taxonomy does not name. */
export const SYSMON_OTHER: WindowsKind = kind('other', 'other', [], 'unknown');

/** Event IDs with a Sigma category, for tests and documentation. */
export const SYSMON_EVENT_IDS: readonly number[] = Object.keys(SYSMON).map(Number);

export function sysmonKind(eventId: number, eventType: string | undefined): WindowsKind {
  if (eventId === 12 && eventType !== undefined) {
    const subtype = REGISTRY_OBJECT.get(asciiLower(eventType.trim()));
    if (subtype !== undefined) return subtype;
  }
  return SYSMON[eventId] ?? SYSMON_OTHER;
}

const FILE_ACTIONS = new Set([
  'file_time_change',
  'file_create',
  'file_stream_create',
  'file_delete',
  'file_delete_detected',
  'file_block_executable',
  'file_block_shredding',
  'file_executable_detected',
]);

/** ECS-style keys for the process, network, file, registry and DNS parts of the event. */
export function sysmonEcsFields(
  action: string,
  fields: Readonly<Record<string, FieldValue>>,
): Record<string, FieldValue | undefined> {
  const image = textOf(fields, 'Image');
  const ecs: Record<string, FieldValue | undefined> = {
    'process.executable': image,
    'process.name': image === undefined ? undefined : baseName(image),
    'process.pid': integerOf(fields, 'ProcessId'),
  };
  if (action === 'process_start') {
    const parentImage = textOf(fields, 'ParentImage');
    Object.assign(ecs, {
      'process.command_line': textOf(fields, 'CommandLine'),
      'process.parent.executable': parentImage,
      'process.parent.name': parentImage === undefined ? undefined : baseName(parentImage),
      'process.parent.pid': integerOf(fields, 'ParentProcessId'),
      'process.parent.command_line': textOf(fields, 'ParentCommandLine'),
    });
  } else if (action === 'network_connection') {
    const destination = textOf(fields, 'DestinationIp');
    const initiated = booleanOf(fields, 'Initiated');
    Object.assign(ecs, {
      'destination.ip': destination === undefined ? undefined : normalizeIp(destination),
      'destination.port': parsePort(textOf(fields, 'DestinationPort')),
      'destination.domain': textOf(fields, 'DestinationHostname'),
      'network.transport': textOf(fields, 'Protocol')?.toLowerCase(),
      'network.direction': initiated === undefined ? undefined : initiated ? 'egress' : 'ingress',
    });
  } else if (FILE_ACTIONS.has(action)) {
    const target = textOf(fields, 'TargetFilename');
    Object.assign(ecs, {
      'file.path': target,
      'file.name': target === undefined ? undefined : baseName(target),
    });
  } else if (action === 'image_load') {
    const loaded = textOf(fields, 'ImageLoaded');
    Object.assign(ecs, {
      'dll.path': loaded,
      'dll.name': loaded === undefined ? undefined : baseName(loaded),
    });
  } else if (action.startsWith('registry_')) {
    ecs['registry.path'] = textOf(fields, 'TargetObject');
  } else if (action === 'dns_query') {
    ecs['dns.question.name'] = textOf(fields, 'QueryName');
  }
  return ecs;
}
