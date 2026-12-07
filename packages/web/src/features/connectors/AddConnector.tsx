/**
 * Add a Microsoft 365 connector (S17): what to register in Microsoft Entra first, then the
 * tenant, the application and its client secret, what to read, the organization's mail
 * domains (a forwarding address outside them is outside the organization) and how often to
 * poll. The secret is a password field: it is sent once and cleared from the page, never
 * shown back, and the answer never carries it.
 */
import {
  M365_CONTENT_TYPES,
  M365_DEFAULT_CONTENT_TYPES,
  M365_DEFAULT_POLL_SECONDS,
  connectorCreateBodySchema,
  type ConnectorSummary,
  type M365ContentType,
} from '@centinela/shared';
import { Plus, PlugZap } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { Checkbox, SelectField, TextArea, TextField } from '../../components/ui/Fields';
import { Section } from '../../components/ui/Section';
import { ErrorState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { oneTimeSecret, useCreateConnector } from './hooks';

/** Turn auditing on (Microsoft 365 Business plans start with it off), then check it. */
const AUDIT_COMMANDS = [
  'Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true',
  'Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled',
].join('\n');

const POLL_CHOICES = [60, 300, 900, 3600] as const;

type Field = 'name' | 'tenantId' | 'clientId' | 'clientSecret' | 'contentTypes' | 'domains';

/** Domains typed one per line, or separated by commas or spaces. */
function domainList(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((domain) => domain.trim())
    .filter((domain) => domain !== '');
}

export function AddConnectorSection() {
  const { t } = useTranslation();
  const [added, setAdded] = useState<ConnectorSummary | null>(null);
  return (
    <Section
      title={t('connectors.add.title')}
      description={t('connectors.add.description')}
      divider
    >
      <SetupSteps />
      {added ? (
        <div role="status" className="flex flex-col gap-2 border-l-2 border-accent-edge py-1 pl-4">
          <p className="flex items-center gap-2 font-semibold text-fg">
            <PlugZap aria-hidden="true" strokeWidth={1.75} className="size-5 text-accent-text" />
            {t('connectors.add.added', { name: added.name })}
          </p>
          <p className="max-w-prose text-muted">{t('connectors.add.addedHint')}</p>
          <div>
            <Button variant="quiet" onClick={() => setAdded(null)}>
              {t('connectors.add.another')}
            </Button>
          </div>
        </div>
      ) : (
        <AddConnectorForm onAdded={setAdded} />
      )}
    </Section>
  );
}

function SetupSteps() {
  const { t } = useTranslation();
  return (
    <section aria-labelledby="connector-steps" className="flex flex-col gap-3">
      <h3 id="connector-steps" className="text-lead font-semibold text-fg">
        {t('connectors.steps.title')}
      </h3>
      <ol className="flex max-w-prose list-decimal flex-col gap-3 pl-5 marker:text-muted">
        <li>{t('connectors.steps.register')}</li>
        <li>{t('connectors.steps.permission')}</li>
        <li>{t('connectors.steps.secret')}</li>
        <li className="flex flex-col gap-1.5">
          <span>{t('connectors.steps.audit')}</span>
          <CodeBlock text={AUDIT_COMMANDS} label={t('connectors.steps.auditCommands')} />
        </li>
        <li>{t('connectors.steps.wait')}</li>
      </ol>
    </section>
  );
}

function AddConnectorForm({ onAdded }: { onAdded: (added: ConnectorSummary) => void }) {
  const { t } = useTranslation();
  const create = useCreateConnector();
  const flight = useSingleFlight();
  const [name, setName] = useState('');
  const [tenantId, setTenantId] = useState('');
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [contentTypes, setContentTypes] = useState<M365ContentType[]>([
    ...M365_DEFAULT_CONTENT_TYPES,
  ]);
  const [domains, setDomains] = useState('');
  const [pollSeconds, setPollSeconds] = useState<number>(M365_DEFAULT_POLL_SECONDS);
  const [invalid, setInvalid] = useState<Field | null>(null);

  function toggle(type: M365ContentType, checked: boolean) {
    setContentTypes(
      checked
        ? M365_CONTENT_TYPES.filter((value) => value === type || contentTypes.includes(value))
        : contentTypes.filter((value) => value !== type),
    );
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const body = connectorCreateBodySchema.safeParse({
      kind: 'm365',
      name,
      settings: { tenantId, clientId, contentTypes, domains: domainList(domains), pollSeconds },
      credentials: { clientSecret },
    });
    if (!body.success) {
      const path = body.error.issues[0]?.path ?? [];
      const field =
        path[0] === 'credentials' ? 'clientSecret' : path[0] === 'settings' ? path[1] : path[0];
      // A secret that cannot be one is cleared; a good one waits for the other fields.
      if (field === 'clientSecret') setClientSecret('');
      setInvalid(
        field === 'name' ||
          field === 'tenantId' ||
          field === 'clientId' ||
          field === 'clientSecret' ||
          field === 'domains'
          ? field
          : 'contentTypes',
      );
      return;
    }
    // The secret leaves the page's state as it leaves for the server, whatever the answer;
    // what the mutation keeps of it is a holder that is empty once it was sent.
    setClientSecret('');
    setInvalid(null);
    const { credentials, ...rest } = body.data;
    const value = { body: rest, secret: oneTimeSecret(credentials.clientSecret) };
    flight.run(() =>
      create.mutateAsync(value, {
        onSuccess: (added) => {
          setName('');
          setTenantId('');
          setClientId('');
          setDomains('');
          onAdded(added);
        },
      }),
    );
  }

  const guid = {
    spellCheck: false,
    autoCapitalize: 'none',
    autoComplete: 'off',
    maxLength: 36,
    className: 'max-w-md',
  } as const;

  return (
    <form onSubmit={submit} className="flex flex-col gap-5" noValidate>
      <TextField
        label={t('connectors.add.name')}
        hint={t('connectors.add.nameHint')}
        value={name}
        onChange={(event) => setName(event.target.value)}
        maxLength={64}
        spellCheck={false}
        autoCapitalize="none"
        autoComplete="off"
        className="max-w-md"
        aria-invalid={invalid === 'name' || undefined}
      />
      <TextField
        label={t('connectors.add.tenantId')}
        value={tenantId}
        onChange={(event) => setTenantId(event.target.value)}
        aria-invalid={invalid === 'tenantId' || undefined}
        {...guid}
      />
      <TextField
        label={t('connectors.add.clientId')}
        value={clientId}
        onChange={(event) => setClientId(event.target.value)}
        aria-invalid={invalid === 'clientId' || undefined}
        {...guid}
      />
      <TextField
        label={t('connectors.add.clientSecret')}
        hint={t('connectors.add.clientSecretHint')}
        type="password"
        value={clientSecret}
        onChange={(event) => setClientSecret(event.target.value)}
        autoComplete="new-password"
        spellCheck={false}
        className="max-w-md"
        aria-invalid={invalid === 'clientSecret' || undefined}
      />
      <fieldset className="flex flex-col gap-2">
        <legend className="mb-1 font-semibold text-fg">{t('connectors.add.contentTypes')}</legend>
        <div className="flex flex-col gap-2">
          {M365_CONTENT_TYPES.map((type) => (
            <Checkbox
              key={type}
              label={t(`connectors.contentTypes.${type}`)}
              checked={contentTypes.includes(type)}
              onChange={(event) => toggle(type, event.target.checked)}
            />
          ))}
        </div>
      </fieldset>
      <TextArea
        label={t('connectors.add.domains')}
        hint={t('connectors.add.domainsHint')}
        value={domains}
        onChange={(event) => setDomains(event.target.value)}
        rows={3}
        spellCheck={false}
        autoCapitalize="none"
        className="max-w-md"
        aria-invalid={invalid === 'domains' || undefined}
      />
      <SelectField
        label={t('connectors.add.poll')}
        value={String(pollSeconds)}
        onChange={(event) => setPollSeconds(Number(event.target.value))}
        options={POLL_CHOICES.map((seconds) => ({
          value: String(seconds),
          label: t(`connectors.add.pollChoices.${seconds}`),
        }))}
        className="max-w-xs"
      />
      {invalid === null ? null : (
        <p role="alert" className="font-semibold text-danger">
          {t(`connectors.add.invalid.${invalid}`)}
        </p>
      )}
      <div>
        <Button type="submit" variant="primary" icon={Plus} loading={flight.busy}>
          {flight.busy ? t('connectors.add.adding') : t('connectors.add.submit')}
        </Button>
      </div>
      {create.error ? <ErrorState error={create.error} /> : null}
    </form>
  );
}
