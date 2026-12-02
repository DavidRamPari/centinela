/**
 * The hosts (S14): each with its status, what it sends, when Centinela last heard from it,
 * how far behind its events arrive, its events of the last 24 hours, the lines refused
 * and how long it may stay quiet. A row opens a drawer to change the limit or the note.
 * Notes are typed by analysts and host names come from the network: both render as text.
 */
import { MAX_HOST_NOTE_LENGTH, type HostStatus, type HostSummary } from '@centinela/shared';
import { Pencil } from 'lucide-react';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { Drawer } from '../../components/ui/Drawer';
import { SelectField, TextArea } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { StatusLine, type StatusTone } from '../../components/ui/StatusLine';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { LIMIT_OPTIONS, isOffered, limitValue } from './form';
import { useUpdateHost } from './hooks';

const TONES: Readonly<Record<HostStatus, StatusTone>> = {
  ok: 'ok',
  silent: 'warn',
  waiting: 'pending',
};

export function HostStatusLine({ status }: { status: HostStatus }) {
  const { t } = useTranslation();
  return <StatusLine tone={TONES[status]}>{t(`hosts.status.${status}`)}</StatusLine>;
}

export function HostsTable({ hosts }: { hosts: HostSummary[] | undefined }) {
  const { t } = useTranslation();
  const format = useFormat();
  const [editing, setEditing] = useState<HostSummary | null>(null);

  const limitText = (seconds: number | null) => {
    if (seconds === null) return t('hosts.noLimit');
    const value = limitValue(seconds);
    return isOffered(value) ? t(`hosts.limits.${value}`) : format.span(seconds * 1000);
  };

  const columns: Array<Column<HostSummary>> = [
    {
      id: 'name',
      header: t('hosts.columns.name'),
      cell: (host) => <span className="font-semibold break-all">{host.name}</span>,
    },
    {
      id: 'status',
      header: t('hosts.columns.status'),
      cell: (host) => <HostStatusLine status={host.status} />,
    },
    {
      id: 'sources',
      header: t('hosts.columns.sources'),
      cell: (host) =>
        host.sources.length === 0 ? (
          <span className="text-muted">{t('hosts.noSources')}</span>
        ) : (
          host.sources.map((source) => t(`sources.${source}`)).join(', ')
        ),
    },
    {
      id: 'lastSignal',
      header: t('hosts.columns.lastSignal'),
      cell: (host) =>
        host.lastSeenAt ? (
          <time dateTime={host.lastSeenAt} title={format.dateTime(host.lastSeenAt)}>
            {format.relative(host.lastSeenAt)}
          </time>
        ) : (
          <span className="text-muted">{t('hosts.never')}</span>
        ),
    },
    {
      id: 'lag',
      header: t('hosts.columns.lag'),
      cell: (host) =>
        host.lagSeconds === null ? (
          <span className="text-muted">{t('common.none')}</span>
        ) : (
          format.span(Math.max(0, host.lagSeconds) * 1000)
        ),
    },
    {
      id: 'events',
      header: t('hosts.columns.events'),
      className: 'text-right tabular-nums',
      headerClassName: 'text-right',
      cell: (host) => format.number(host.eventsLast24h),
    },
    {
      id: 'rejected',
      header: t('hosts.columns.rejected'),
      className: 'text-right tabular-nums',
      headerClassName: 'text-right',
      cell: (host) => format.number(host.linesRejected),
    },
    {
      id: 'limit',
      header: t('hosts.columns.limit'),
      cell: (host) => limitText(host.silentAfterSeconds),
    },
    {
      id: 'note',
      header: t('hosts.columns.note'),
      cell: (host) =>
        host.note ? (
          <span className="break-words">{host.note}</span>
        ) : (
          <span className="text-muted">{t('common.none')}</span>
        ),
    },
    {
      id: 'actions',
      header: <span className="sr-only">{t('hosts.columns.actions')}</span>,
      cell: (host) => (
        <Button
          size="sm"
          variant="quiet"
          icon={Pencil}
          aria-label={t('hosts.changeHost', { host: host.name })}
          onClick={() => setEditing(host)}
        >
          {t('hosts.change')}
        </Button>
      ),
    },
  ];

  return (
    <div className="flex flex-col gap-3">
      {hosts === undefined ? (
        <TableSkeleton label={t('hosts.loading')} columns={columns} rows={6} />
      ) : (
        <DataTable
          caption={t('hosts.table')}
          columns={columns}
          rows={hosts}
          getRowId={(host) => host.name}
          rowLabel={(host) => `${host.name}, ${t(`hosts.status.${host.status}`)}`}
          onOpen={setEditing}
        />
      )}
      <p className="max-w-prose text-small text-muted">
        {t('hosts.lagHint')} {t('hosts.rejectedHint')}
      </p>
      {editing ? <EditHostDrawer host={editing} onClose={() => setEditing(null)} /> : null}
    </div>
  );
}

function EditHostDrawer({ host, onClose }: { host: HostSummary; onClose: () => void }) {
  const { t } = useTranslation();
  const format = useFormat();
  const update = useUpdateHost();
  const flight = useSingleFlight();
  const current = limitValue(host.silentAfterSeconds);
  const [limit, setLimit] = useState(current);
  const [note, setNote] = useState(host.note ?? '');
  const limitHintId = useId();

  const options = [
    ...LIMIT_OPTIONS.map((value) => ({ value, label: t(`hosts.limits.${value}`) })),
    // A limit set through the API that the list does not offer stays selectable.
    ...(isOffered(current) || host.silentAfterSeconds === null
      ? []
      : [
          {
            value: current,
            label: t('hosts.other', { span: format.span(host.silentAfterSeconds * 1000) }),
          },
        ]),
  ];

  function submit(event: FormEvent) {
    event.preventDefault();
    const trimmed = note.trim();
    flight.run(() =>
      update.mutateAsync(
        {
          name: host.name,
          body: {
            silentAfterSeconds: limit === 'none' ? null : Number(limit),
            note: trimmed === '' ? null : trimmed,
          },
        },
        { onSuccess: onClose },
      ),
    );
  }

  return (
    <Drawer title={t('hosts.changeHost', { host: host.name })} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-5" noValidate>
        <div className="flex flex-col gap-1.5">
          <SelectField
            label={t('hosts.limitLabel')}
            value={limit}
            onChange={(event) => setLimit(event.target.value)}
            options={options}
            aria-describedby={limitHintId}
            className="max-w-sm"
          />
          <p id={limitHintId} className="text-small text-muted">
            {t('hosts.limitHint')}
          </p>
        </div>
        <TextArea
          label={t('hosts.noteLabel')}
          value={note}
          onChange={(event) => setNote(event.target.value)}
          maxLength={MAX_HOST_NOTE_LENGTH}
          rows={4}
        />
        <div className="flex gap-2">
          <Button type="submit" variant="primary" loading={flight.busy}>
            {flight.busy ? t('hosts.saving') : t('hosts.save')}
          </Button>
          <Button variant="quiet" onClick={onClose}>
            {t('hosts.cancel')}
          </Button>
        </div>
        {update.isError ? <ErrorState error={update.error} /> : null}
      </form>
    </Drawer>
  );
}
