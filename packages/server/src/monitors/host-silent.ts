/**
 * `centinela-host-silent` (S14, ARCHITECTURE §7.1): one alert when a host has sent nothing
 * for longer than its limit (a day unless stated; never for a host stated to come and go).
 *
 * A host that stops sending may be off, or its shipper may have been stopped by someone who
 * does not want to be seen, which ATT&CK calls disabling or modifying tools (T1685). The
 * alert's first sighting is the host's last signal and its dedup key names the host, so
 * the silence of one host is one alert. Its last sighting is the run that raised it, so
 * once the host is back and goes quiet again, the new silence starts after that and
 * raises again: a new alert, or one more count on the old one when it is still open and
 * the host was back for less than the suppression window (the sink's rule, §7).
 */
import type { MonitorMeta } from '@centinela/shared';
import { loadAttackIndexSync } from '@centinela/shared/node';
import type { HostState } from '../db/hosts.js';
import type { AlertCandidate, AlertRuleInfo } from '../pipeline/types.js';

const TECHNIQUES = ['T1685'];

export const HOST_SILENT: MonitorMeta = {
  id: 'centinela-host-silent',
  level: 'medium',
  title: {
    en: 'A host stopped sending events',
    es: 'Un host dejó de enviar eventos',
  },
  description: {
    en: 'Centinela has received nothing from this host for longer than its limit. The machine may be off or disconnected, or someone may have stopped or reconfigured its log shipper to hide what they do. Check that the host is up and its shipper running; if the silence is expected (a laptop that comes and goes), set the host to have no limit.',
    es: 'Centinela no ha recibido nada de este host durante más tiempo que su límite. La máquina puede estar apagada o desconectada, o alguien pudo detener o cambiar su agente de envío de logs para ocultar lo que hace. Revisa que el host esté encendido y su agente funcionando; si el silencio es normal (una laptop que va y viene), quítale el límite al host.',
  },
  techniques: TECHNIQUES,
  // From ATT&CK, as rule tactics are: never trusted from a tag alone.
  tactics: loadAttackIndexSync().tacticsFor(TECHNIQUES),
};

export function hostSilentDedupKey(host: string): string {
  return `${HOST_SILENT.id}|${host}`;
}

export function monitorRuleInfo(meta: MonitorMeta): AlertRuleInfo {
  return {
    id: meta.id,
    title: meta.title.en,
    type: 'system',
    level: meta.level,
    techniques: [...meta.techniques],
    tactics: [...meta.tactics],
    author: 'Centinela',
    url: null,
    license: 'MIT',
  };
}

/**
 * Candidates for the silent hosts that have no alert for their current silence yet.
 * `lastRaised` maps a dedup key to when an alert last took it (its newest `lastSeen`): a
 * silence that began before then already has its alert.
 */
export function silentHostCandidates(
  hosts: readonly HostState[],
  lastRaised: ReadonlyMap<string, Date>,
  now: Date,
): AlertCandidate[] {
  const candidates: AlertCandidate[] = [];
  for (const host of hosts) {
    if (host.status !== 'silent' || host.lastSeenAt === null) continue;
    const key = hostSilentDedupKey(host.name);
    const raised = lastRaised.get(key);
    if (raised !== undefined && raised.getTime() >= Date.parse(host.lastSeenAt)) continue;
    candidates.push({
      rule: monitorRuleInfo(HOST_SILENT),
      dedupKey: key,
      groupKey: host.name,
      eventIds: [],
      firstSeen: host.lastSeenAt,
      lastSeen: now.toISOString(),
      host: host.name,
      entities: { ips: [], users: [], hosts: [host.name] },
    });
  }
  return candidates;
}
