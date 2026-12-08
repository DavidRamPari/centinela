/**
 * Connectors (S17): sources Centinela reads by itself, starting with Microsoft 365's audit
 * log. Experimental: built against Microsoft's documented format, not yet a real tenant.
 * Without CONNECTOR_SECRET_KEY on the server the page says what to do and offers no form.
 */
import { PlugZap } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge } from '../../components/ui/Badges';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { EmptyState, ErrorState, LoadingState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { AddConnectorSection } from './AddConnector';
import { ConnectorList } from './ConnectorList';
import { useConnectors } from './hooks';

/** The command the notice shows: 32 random bytes in base64, the key's format. */
export const KEY_COMMAND = 'openssl rand -base64 32';

function KeyMissing() {
  const { t } = useTranslation();
  return (
    <Section
      title={t('connectors.keyMissing.title')}
      description={t('connectors.keyMissing.description')}
    >
      <CodeBlock
        text={KEY_COMMAND}
        label={t('connectors.keyMissing.command')}
        className="max-w-xl"
      />
      <p className="max-w-prose text-muted">{t('connectors.keyMissing.restart')}</p>
    </Section>
  );
}

export default function ConnectorsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('connectors.title'));
  const connectors = useConnectors();
  const data = connectors.data;

  return (
    <section>
      <PageHeader
        eyebrow={<Badge>{t('connectors.experimental')}</Badge>}
        title={t('connectors.title')}
        description={t('connectors.description')}
      />
      <div className="flex flex-col gap-12">
        {data?.available === false ? <KeyMissing /> : null}
        <Section framed title={t('connectors.listTitle')}>
          {data === undefined ? (
            connectors.isError ? (
              <ErrorState error={connectors.error} onRetry={() => connectors.refetch()} />
            ) : (
              <LoadingState label={t('connectors.loading')} />
            )
          ) : (
            <>
              {connectors.isRefetchError ? (
                <RefreshFailed error={connectors.error} onRetry={() => connectors.refetch()} />
              ) : null}
              {data.items.length === 0 && data.unreadable.length === 0 ? (
                <EmptyState
                  compact
                  icon={PlugZap}
                  title={t('connectors.empty')}
                  description={t(data.available ? 'connectors.emptyHint' : 'connectors.emptyOff')}
                />
              ) : (
                <ConnectorList
                  connectors={data.items}
                  unreadable={data.unreadable}
                  available={data.available}
                />
              )}
            </>
          )}
        </Section>
        {data?.available === true ? <AddConnectorSection /> : null}
      </div>
    </section>
  );
}
