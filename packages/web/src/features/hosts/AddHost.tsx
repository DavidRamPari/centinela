/**
 * Add a host (S14): its system, what to collect, its name as its logs carry it, and
 * Centinela's address as the host reaches it. The name is asked last of the three because
 * it depends on the other two: a Windows event, the auth log and the journal can each name
 * the same machine differently (S14b-R03). The answer is a token scoped to that exact
 * name and those sources and the Fluent Bit configuration that uses it, shown once, with
 * the steps to install Fluent Bit from its official page and verify it. Centinela never
 * downloads or runs an installer.
 */
import {
  FLUENT_BIT_INSTALL_URL,
  SHIPPER_SOURCES,
  WINDOWS_CHANNELS,
  fluentBitCommands,
  hostCreateBodySchema,
  type HostCreated,
  type ShipperSystem,
  type SourceType,
  type WindowsChannel,
} from '@centinela/shared';
import { Download, Plus, Server } from 'lucide-react';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyTextButton } from '../../components/ui/CopyButton';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { Checkbox, Segmented, TextField } from '../../components/ui/Fields';
import { Section } from '../../components/ui/Section';
import { ErrorState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { acceptableServerUrl, hostNameCommand, withSource } from './form';
import { useCreateHost } from './hooks';

type Invalid = 'name' | 'sources' | 'serverUrl';

/** The dashboard's own origin is the usual answer: hosts reach Centinela where analysts do. */
function defaultServerUrl(): string {
  return typeof window === 'undefined' ? '' : window.location.origin;
}

export function AddHostSection() {
  const { t } = useTranslation();
  const [created, setCreated] = useState<HostCreated | null>(null);
  const [system, setSystem] = useState<ShipperSystem>('linux');
  return (
    <Section title={t('hosts.add.title')} description={t('hosts.add.description')} divider>
      {created ? (
        <HostReady created={created} system={system} onDone={() => setCreated(null)} />
      ) : (
        <AddHostForm
          onCreated={(result, chosen) => {
            setSystem(chosen);
            setCreated(result);
          }}
        />
      )}
    </Section>
  );
}

function AddHostForm({
  onCreated,
}: {
  onCreated: (created: HostCreated, system: ShipperSystem) => void;
}) {
  const { t } = useTranslation();
  const create = useCreateHost();
  const flight = useSingleFlight();
  const [name, setName] = useState('');
  const [system, setSystem] = useState<ShipperSystem>('linux');
  const [sources, setSources] = useState<SourceType[]>(['linux_auth']);
  const [channels, setChannels] = useState<WindowsChannel[]>([...WINDOWS_CHANNELS]);
  const [serverUrl, setServerUrl] = useState(defaultServerUrl);
  const [invalid, setInvalid] = useState<Invalid | null>(null);
  const sourcesHintId = useId();

  function chooseSystem(next: ShipperSystem) {
    setSystem(next);
    setSources(next === 'windows' ? ['windows_event'] : ['linux_auth']);
  }

  function toggle<T extends string>(list: T[], value: T, checked: boolean): T[] {
    return checked ? [...list, value] : list.filter((item) => item !== value);
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const body = hostCreateBodySchema.safeParse({
      name,
      system,
      sources,
      ...(system === 'windows' ? { channels } : {}),
      serverUrl,
    });
    if (!body.success) {
      const path = body.error.issues[0]?.path[0];
      setInvalid(path === 'name' ? 'name' : path === 'serverUrl' ? 'serverUrl' : 'sources');
      return;
    }
    if (!acceptableServerUrl(body.data.serverUrl)) {
      setInvalid('serverUrl');
      return;
    }
    setInvalid(null);
    const value = body.data;
    flight.run(() =>
      create.mutateAsync(value, {
        onSuccess: (result) => {
          setName('');
          onCreated(result, value.system);
        },
      }),
    );
  }

  const serverError = create.error;
  return (
    <form onSubmit={submit} className="flex flex-col gap-5" noValidate>
      <Segmented
        label={t('hosts.add.system')}
        options={(['linux', 'windows'] as const).map((value) => ({
          value,
          label: t(`hosts.add.systems.${value}`),
        }))}
        value={system}
        onChange={chooseSystem}
      />
      {system === 'linux' ? (
        // Ticking the journal clears the auth log and the other way round, which nothing
        // announces: the hint that says so is read with the group, not only printed under it.
        <fieldset className="flex flex-col gap-2" aria-describedby={sourcesHintId}>
          <legend className="mb-1 font-semibold text-fg">{t('hosts.add.sources')}</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {SHIPPER_SOURCES.linux.map((source) => (
              <Checkbox
                key={source}
                label={t(`sources.${source}`)}
                checked={sources.includes(source)}
                onChange={(event) => setSources(withSource(sources, source, event.target.checked))}
              />
            ))}
          </div>
          <p id={sourcesHintId} className="max-w-prose text-small text-muted">
            {t('hosts.add.sourcesHint')}
          </p>
        </fieldset>
      ) : (
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-1 font-semibold text-fg">{t('hosts.add.channels')}</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {WINDOWS_CHANNELS.map((channel) => (
              <Checkbox
                key={channel}
                label={t(`hosts.add.channelNames.${channel}`)}
                checked={channels.includes(channel)}
                onChange={(event) => setChannels(toggle(channels, channel, event.target.checked))}
              />
            ))}
          </div>
        </fieldset>
      )}
      {/* The name comes after the system and what to collect: the command under it, and
          the name it prints, depend on both (S14b-R03). */}
      <div className="flex max-w-xl flex-col gap-1.5">
        <TextField
          label={t('hosts.add.name')}
          hint={t(`hosts.add.nameHints.${system}`)}
          value={name}
          onChange={(event) => setName(event.target.value)}
          maxLength={255}
          spellCheck={false}
          autoCapitalize="none"
          autoComplete="off"
          aria-invalid={invalid === 'name' || undefined}
        />
        <p className="text-small text-muted">{t(`hosts.add.nameCommands.${system}`)}</p>
        <CodeBlock text={hostNameCommand(system, sources)} />
      </div>
      <TextField
        label={t('hosts.add.serverUrl')}
        hint={t('hosts.add.serverUrlHint')}
        value={serverUrl}
        onChange={(event) => setServerUrl(event.target.value)}
        maxLength={2048}
        spellCheck={false}
        autoCapitalize="none"
        inputMode="url"
        className="max-w-xl"
        aria-invalid={invalid === 'serverUrl' || undefined}
      />
      {invalid === null ? null : (
        <p role="alert" className="font-semibold text-danger">
          {invalid === 'name'
            ? t('hosts.add.nameInvalid')
            : invalid === 'serverUrl'
              ? t('hosts.add.serverUrlInvalid')
              : t('hosts.add.sourcesInvalid')}
        </p>
      )}
      <div>
        <Button type="submit" variant="primary" icon={Plus} loading={flight.busy}>
          {flight.busy ? t('hosts.add.creating') : t('hosts.add.submit')}
        </Button>
      </div>
      {serverError ? <ErrorState error={serverError} /> : null}
    </form>
  );
}

/**
 * Offer the configuration as a file: a link to an object URL, released once the browser
 * has started the download (released at once, some browsers cancel it).
 */
function download(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/yaml' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

function HostReady({
  created,
  system,
  onDone,
}: {
  created: HostCreated;
  system: ShipperSystem;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const host = created.host.name;
  const commands = fluentBitCommands(system);
  return (
    <div className="flex flex-col gap-6">
      <div role="status" className="flex flex-col gap-3 border-l-2 border-accent-edge py-1 pl-4">
        <p className="flex items-center gap-2 font-semibold text-fg">
          <Server aria-hidden="true" strokeWidth={1.75} className="size-5 text-accent-text" />
          {t('hosts.ready.title', { host })}
        </p>
        <p className="max-w-prose text-muted">{t('hosts.ready.warning')}</p>
      </div>
      <CodeBlock
        text={created.config.text}
        label={t('hosts.ready.config', { host })}
        className="max-h-[24rem]"
      />
      <div className="flex flex-wrap gap-2">
        <Button
          variant="primary"
          icon={Download}
          onClick={() => download(created.config.filename, created.config.text)}
        >
          {t('hosts.ready.download')}
        </Button>
        <CopyTextButton value={created.config.text} label={t('hosts.ready.copy')} />
        <Button variant="quiet" onClick={onDone}>
          {t('hosts.ready.done')}
        </Button>
      </div>
      <section aria-labelledby="host-steps" className="flex flex-col gap-3">
        <h3 id="host-steps" className="text-lead font-semibold text-fg">
          {t('hosts.ready.stepsTitle', { host })}
        </h3>
        <ol className="flex max-w-prose list-decimal flex-col gap-4 pl-5 marker:text-muted">
          <li className="flex flex-col gap-1.5">
            <span>{t('hosts.ready.install')}</span>
            <ExternalLink href={FLUENT_BIT_INSTALL_URL}>
              {t('hosts.ready.installLink')}
            </ExternalLink>
            <span className="text-muted">
              {system === 'windows' ? t('hosts.ready.verifyWindows') : t('hosts.ready.verifyLinux')}
            </span>
          </li>
          <li className="flex flex-col gap-1.5">
            <span>{t('hosts.ready.folder')}</span>
            <CodeBlock text={commands.folder} />
          </li>
          <li className="flex flex-col gap-1.5">
            <span>{t('hosts.ready.protect')}</span>
            <CodeBlock text={commands.protect} />
          </li>
          <li className="flex flex-col gap-1.5">
            <span>{t('hosts.ready.check')}</span>
            <CodeBlock text={`${commands.check}\n${commands.run}`} />
            <span className="text-muted">
              {system === 'windows' ? t('hosts.ready.runWindows') : t('hosts.ready.runLinux')}
            </span>
          </li>
          <li className="flex flex-col gap-1.5">
            <span>{t('hosts.ready.arrive')}</span>
            <span className="text-muted">{t('hosts.ready.arriveRefused')}</span>
          </li>
        </ol>
      </section>
    </div>
  );
}
