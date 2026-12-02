/**
 * The monitor behind a system alert (S14): Centinela watching its own inputs, not a rule
 * matching events. Its title and description come from the server in both languages.
 */
import type { Alert, MonitorMeta } from '@centinela/shared';
import { clsx } from 'clsx';
import { Server } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { Section } from '../../components/ui/Section';
import { isLanguage } from '../../i18n';
import { LicenseValue } from './RulePanel';

const LINK = 'text-link underline decoration-line-strong underline-offset-3 hover:decoration-link';

export function MonitorPanel({ alert, monitor }: { alert: Alert; monitor: MonitorMeta | null }) {
  const { t, i18n } = useTranslation();
  const language = isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
  return (
    <Section title={t('alertDetail.monitor.title')} divider>
      {monitor === null ? <p className="text-muted">{t('alertDetail.monitor.missing')}</p> : null}
      <DescriptionList
        items={[
          { term: t('rules.fields.name'), value: monitor?.title[language] ?? alert.ruleTitle },
          { term: t('rules.fields.type'), value: t(`ruleTypes.${alert.ruleType}`) },
          { term: t('rules.fields.author'), value: alert.author ?? t('common.none') },
          { term: t('rules.fields.license'), value: <LicenseValue license={alert.license} /> },
        ]}
      />
    </Section>
  );
}

/** What to do next for a host that went quiet: look at it on the hosts page. */
export function MonitorNext() {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-3">
      <p className="text-fg">{t('alertDetail.monitor.hostsHint')}</p>
      <Link to="/hosts" className={clsx('flex w-fit items-center gap-2', LINK)}>
        <Server aria-hidden="true" strokeWidth={1.75} className="size-4" />
        {t('alertDetail.monitor.hostsLink')}
      </Link>
    </div>
  );
}
