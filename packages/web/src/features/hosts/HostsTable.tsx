/**
 * The hosts (S14): each with its status, what it sends, when Centinela last heard from it,
 * how far behind its events arrive, its events of the last 24 hours, the lines refused
 * and how long it may stay quiet. Columns hide by the room the table has, the name and the
 * status last; a row opens a drawer that shows every value, hidden or not, and changes the
 * limit or the note. Notes are typed by analysts and host names come from the network:
 * both render as text.
 */
import { MAX_HOST_NOTE_LENGTH, type HostStatus, type HostSummary } from '@centinela/shared';
import { Pencil } from 'lucide-react';
import { useId, useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { Drawer } from '../../components/ui/Drawer';
import { SelectField, TextArea } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { StatusLine, type StatusTone } from '../../components/ui/StatusLine';
import { Truncate } from '../../components/ui/Truncate';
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
  const sourcesText = (host: HostSummary) =>
    host.sources.length === 0 ? (
      <span className="text-muted">{t('hosts.noSources')}</span>
    ) : (
      host.sources.map((source) => t(`sources.${source}`)).join(', ')
    );
  const lastSignal = (host: HostSummary) =>
    host.lastSeenAt ? (
      <time dateTime={host.lastSeenAt} title={format.dateTime(host.lastSeenAt)}>
        {format.relative(host.lastSeenAt)}
      </time>
    ) : (
      <span className="text-muted">{t('hosts.never')}</span>
    );
  const lagText = (host: HostSummary) =>
    host.lagSeconds === null ? (
      <span className="text-muted">{t('common.none')}</span>
    ) : (
      format.span(Math.max(0, host.lagSeconds) * 1000)
    );
  /** What the table shows about a host, for the drawer: narrow tables hide some of it. */
  const facts = (host: HostSummary) => [
    { term: t('hosts.columns.status'), value: <HostStatusLine status={host.status} /> },
    { term: t('hosts.columns.sources'), value: sourcesText(host) },
    { term: t('hosts.columns.lastSignal'), value: lastSignal(host) },
    { term: t('hosts.columns.lag'), value: lagText(host) },
    { term: t('hosts.columns.events'), value: format.number(host.eventsLast24h) },
    { term: t('hosts.columns.rejected'), value: format.number(host.linesRejected) },
  ];

  // Columns hide by the room the table has (its container, in rem of 14 px): the widths
  // were measured with the longer Spanish texts, so the last column, the button, is never
  // cut off. What a narrow table hides is in the drawer.
  const columns: Array<Column<HostSummary>> = [
    {
      id: 'name',
      header: t('hosts.columns.name'),
      // Wide enough for a usual name on one line; a very long one wraps inside its cell.
      cell: (host) => (
        <span className="block max-w-[18rem] min-w-[8rem] font-semibold [overflow-wrap:anywhere]">
          {host.name}
        </span>
      ),
    },
    {
      id: 'status',
      header: t('hosts.columns.status'),
      cell: (host) => <HostStatusLine status={host.status} />,
      className: 'min-w-[7rem]',
    },
    {
      id: 'sources',
      header: t('hosts.columns.sources'),
      cell: (host) => <span className="block min-w-[8rem]">{sourcesText(host)}</span>,
      className: 'hidden @4xl:table-cell',
    },
    {
      id: 'lastSignal',
      header: t('hosts.columns.lastSignal'),
      cell: (host) => lastSignal(host),
      className: 'whitespace-nowrap',
    },
    {
      id: 'lag',
      header: t('hosts.columns.lag'),
      cell: (host) => lagText(host),
      className: 'hidden @[70rem]:table-cell whitespace-nowrap',
    },
    {
      id: 'events',
      header: t('hosts.columns.events'),
      className: 'text-right tabular-nums',
      cell: (host) => format.number(host.eventsLast24h),
    },
    {
      id: 'rejected',
      header: t('hosts.columns.rejected'),
      className: 'hidden @[65rem]:table-cell text-right tabular-nums',
      cell: (host) => format.number(host.linesRejected),
    },
    {
      id: 'limit',
      header: t('hosts.columns.limit'),
      cell: (host) => limitText(host.silentAfterSeconds),
      className: 'hidden @5xl:table-cell whitespace-nowrap',
    },
    {
      id: 'note',
      header: t('hosts.columns.note'),
      cell: (host) =>
        host.note ? (
          <Truncate text={host.note} className="max-w-[16rem]" />
        ) : (
          <span className="text-muted">{t('common.none')}</span>
        ),
      className: 'hidden @[88rem]:table-cell',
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
      className: 'w-px whitespace-nowrap',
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
      {editing ? (
        <EditHostDrawer host={editing} facts={facts(editing)} onClose={() => setEditing(null)} />
      ) : null}
    </div>
  );
}

function EditHostDrawer({
  host,
  facts,
  onClose,
}: {
  host: HostSummary;
  facts: ReadonlyArray<{ term: string; value: ReactNode }>;
  onClose: () => void;
}) {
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
      <DescriptionList items={facts} className="mb-6 border-b border-line pb-6" />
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
