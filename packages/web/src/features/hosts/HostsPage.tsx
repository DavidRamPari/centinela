/** Hosts (S14): every machine that sends events, and adding one with Fluent Bit. */
import { Server } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { AddHostSection } from './AddHost';
import { HostsTable } from './HostsTable';
import { useHosts } from './hooks';

export default function HostsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('hosts.title'));
  const hosts = useHosts();

  return (
    <section>
      <PageHeader title={t('hosts.title')} description={t('hosts.description')} />
      <div className="flex flex-col gap-12">
        <Section framed>
          {hosts.data === undefined ? (
            hosts.isError ? (
              <ErrorState error={hosts.error} onRetry={() => hosts.refetch()} />
            ) : (
              <HostsTable hosts={undefined} />
            )
          ) : (
            <>
              {hosts.isRefetchError ? (
                <RefreshFailed error={hosts.error} onRetry={() => hosts.refetch()} />
              ) : null}
              {hosts.data.items.length === 0 ? (
                <EmptyState
                  compact
                  icon={Server}
                  title={t('hosts.empty')}
                  description={t('hosts.emptyHint')}
                />
              ) : (
                <HostsTable hosts={hosts.data.items} />
              )}
            </>
          )}
        </Section>
        <AddHostSection />
      </div>
    </section>
  );
}
