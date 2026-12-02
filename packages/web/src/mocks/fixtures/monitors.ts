/**
 * Centinela's monitors as the server describes them in an alert's detail (S14,
 * `packages/server/src/monitors`). The mock keeps a copy; the server is the source.
 */
import type { MonitorMeta } from '@centinela/shared';

export const MOCK_MONITORS: readonly MonitorMeta[] = [
  {
    id: 'centinela-host-silent',
    level: 'medium',
    title: { en: 'A host stopped sending events', es: 'Un host dejó de enviar eventos' },
    description: {
      en: 'Centinela has received nothing from this host for longer than its limit. The machine may be off or disconnected, or someone may have stopped or reconfigured its log shipper to hide what they do. Check that the host is up and its shipper running; if the silence is expected (a laptop that comes and goes), set the host to have no limit.',
      es: 'Centinela no ha recibido nada de este host durante más tiempo que su límite. La máquina puede estar apagada o desconectada, o alguien pudo detener o cambiar su agente de envío de logs para ocultar lo que hace. Revisa que el host esté encendido y su agente funcionando; si el silencio es normal (una laptop que va y viene), quítale el límite al host.',
    },
    techniques: ['T1685'],
    tactics: ['defense-impairment'],
  },
];

export function mockMonitor(id: string): MonitorMeta | null {
  return MOCK_MONITORS.find((monitor) => monitor.id === id) ?? null;
}
