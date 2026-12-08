/**
 * The hosts page (S14): the list with each host's status, changing a limit or a note,
 * adding a host with its one-time configuration, and system alerts shown with their
 * monitor. Notes render as text; the add-host flow works from the keyboard.
 */
import { FLUENT_BIT_INSTALL_URL } from '@centinela/shared';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { hostNameCommand, withSource } from '../src/features/hosts/form';
import { mockHosts } from '../src/features/hosts/mocks';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';
import { server } from './setup';

/** Bodies of the requests sent to `path` with `method`. */
function captureBodies(method: string, path: string) {
  const bodies: unknown[] = [];
  server.events.on('request:start', ({ request }) => {
    if (request.method === method && new URL(request.url).pathname === path) {
      void request
        .clone()
        .json()
        .then((body: unknown) => bodies.push(body));
    }
  });
  return bodies;
}

async function hostsTable() {
  return screen.findByRole('table', { name: 'Hosts, by name' });
}

function rowOf(table: HTMLElement, name: string): HTMLElement {
  const cell = within(table).getByText(name);
  const row = cell.closest('tr');
  if (!row) throw new Error(`no row for ${name}`);
  return row;
}

describe('hosts page', () => {
  it('lists each host with its status, what it sends, its last signal and its limit', async () => {
    const { container } = renderApp({ path: '/hosts', language: 'en' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Hosts' })).toBeInTheDocument();
    const table = await hostsTable();
    expect(within(rowOf(table, 'db-02')).getByText('Silent')).toBeInTheDocument();
    expect(within(rowOf(table, 'web-01')).getByText('Sending')).toBeInTheDocument();
    expect(
      within(rowOf(table, 'web-01')).getByText('Linux auth.log, nginx access log'),
    ).toBeInTheDocument();
    expect(within(rowOf(table, 'web-01')).getByText('1 hour')).toBeInTheDocument();
    expect(within(rowOf(table, 'laptop-07')).getByText('No limit')).toBeInTheDocument();
    const waiting = rowOf(table, 'new-host-01');
    expect(within(waiting).getByText('Waiting for its first event')).toBeInTheDocument();
    expect(within(waiting).getByText('Never')).toBeInTheDocument();
    // An analyst's note is text, never markup.
    expect(
      within(rowOf(table, 'db-02')).getByText(`Standby database ${HOSTILE.script}`),
    ).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();
  });

  it('is in Spanish too', async () => {
    renderApp({ path: '/hosts', language: 'es' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Hosts' })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Hosts, por nombre' });
    expect(within(rowOf(table, 'db-02')).getByText('Sin señal')).toBeInTheDocument();
    expect(within(rowOf(table, 'laptop-07')).getByText('Sin límite')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Agregar un host' })).toBeInTheDocument();
    expect(
      screen.getByText(/Exactamente como la máquina se nombra en sus logs/),
    ).toBeInTheDocument();
  });

  it('changes a limit and a note from the drawer', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('PATCH', '/api/hosts/web-01');
    renderApp({ path: '/hosts', language: 'en' });
    const table = await hostsTable();
    await user.click(within(rowOf(table, 'web-01')).getByRole('button', { name: 'Change web-01' }));
    const dialog = await screen.findByRole('dialog', { name: 'Change web-01' });
    // The drawer shows every value of the row: a narrow table hides some of its columns.
    for (const [term, value] of [
      ['Status', 'Sending'],
      ['Sends', 'Linux auth.log, nginx access log'],
      ['Lag', '12s'],
      ['Events, 24 h', '8,450'],
      ['Refused', '0'],
    ] as const) {
      const row = within(dialog).getByText(term, { selector: 'dt' }).parentElement;
      if (!row) throw new Error(`no ${term} in the drawer`);
      expect(within(row).getByText(value)).toBeInTheDocument();
    }
    await user.selectOptions(
      within(dialog).getByLabelText('Alert when it sends nothing for'),
      'Never: it comes and goes',
    );
    await user.type(within(dialog).getByLabelText('Note'), '  Load balancer pool  ');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(bodies).toEqual([{ silentAfterSeconds: null, note: 'Load balancer pool' }]);
    expect(mockHosts().find((h) => h.name === 'web-01')).toMatchObject({
      silentAfterSeconds: null,
      note: 'Load balancer pool',
    });
    expect(
      await within(rowOf(await hostsTable(), 'web-01')).findByText('No limit'),
    ).toBeInTheDocument();
  });

  it('adds a Linux host and shows its configuration once, with the official install page', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await user.type(await screen.findByLabelText('Host name'), 'web-03');
    // The token sends for this exact name, so the form says how to read it (S14-R08).
    expect(screen.getByLabelText('Host name')).toHaveAccessibleDescription(
      /Exactly as the machine names itself in its logs/,
    );
    expect(screen.getByText('hostname -s')).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: 'nginx access log' }));
    await user.click(
      screen.getByRole('button', { name: 'Create the token and the configuration' }),
    );

    expect(await screen.findByText('web-03 is ready to send')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'web-03',
      system: 'linux',
      sources: ['linux_auth', 'nginx_access'],
      serverUrl: window.location.origin,
    });
    const config = screen.getByLabelText('Fluent Bit configuration for web-03');
    expect(config.textContent).toMatch(/Authorization Bearer cnt_mock[0-9a-f]+/);
    expect(config.textContent).toContain('source=nginx_access&host=web-03&ack=stored');
    const install = screen.getByRole('link', { name: /Fluent Bit installation page/ });
    expect(install).toHaveAttribute('href', FLUENT_BIT_INSTALL_URL);
    expect(install).toHaveAttribute('target', '_blank');
    expect(screen.getByText(/signing key has the fingerprint the page shows/)).toBeInTheDocument();
    expect(screen.getByText('sudo mkdir -p /var/lib/fluent-bit/centinela')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download fluent-bit.yaml' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy the configuration' })).toBeInTheDocument();
    expect(screen.getByText(/the machine uses another name in its logs/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Done' }));
    expect(screen.queryByText('web-03 is ready to send')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Host name')).toHaveValue('');
    expect(within(await hostsTable()).getByText('web-03')).toBeInTheDocument();
  });

  it('adds a Linux host that sends its journal: the journal or auth.log, never both', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await user.type(await screen.findByLabelText('Host name'), 'app-01');
    const authLog = screen.getByRole('checkbox', { name: 'Linux auth.log' });
    const journal = screen.getByRole('checkbox', { name: 'journald (systemd journal)' });
    expect(authLog).toBeChecked();
    expect(journal).not.toBeChecked();
    expect(
      screen.getByText(/a host that sent both would have every sign-in stored and counted twice/),
    ).toBeInTheDocument();

    // Ticking one clears the other, and the other sources stay as they were.
    await user.click(screen.getByRole('checkbox', { name: 'Apache access log' }));
    await user.click(journal);
    expect(journal).toBeChecked();
    expect(authLog).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'Apache access log' })).toBeChecked();
    // The journal names the machine as the machine names itself.
    expect(screen.getByText('hostname')).toBeInTheDocument();
    expect(screen.queryByText('hostname -s')).not.toBeInTheDocument();
    await user.click(authLog);
    expect(authLog).toBeChecked();
    expect(journal).not.toBeChecked();
    expect(screen.getByText('hostname -s')).toBeInTheDocument();
    await user.click(journal);

    await user.click(
      screen.getByRole('button', { name: 'Create the token and the configuration' }),
    );
    expect(await screen.findByText('app-01 is ready to send')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'app-01',
      system: 'linux',
      sources: ['apache_access', 'journald'],
      serverUrl: window.location.origin,
    });
    const config = screen.getByLabelText('Fluent Bit configuration for app-01');
    expect(config.textContent).toContain('source=journald&host=app-01&ack=stored');
  });

  it('says in Spanish why the journal and auth.log are one or the other', async () => {
    renderApp({ path: '/hosts', language: 'es' });
    expect(
      await screen.findByRole('checkbox', { name: 'journald (diario de systemd)' }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/tendría cada inicio de sesión guardado y contado dos veces/),
    ).toBeInTheDocument();
    // Read with the group, not only printed under it (S14b-R02).
    expect(screen.getByRole('group', { name: 'Qué recolectar' })).toHaveAccessibleDescription(
      /Elige uno de los dos/,
    );
  });

  it('chooses the journal from the keyboard alone, told beforehand that it clears auth.log (S14b-R02)', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await user.type(await screen.findByLabelText('Host name'), 'app-02');
    // Ticking one box clears another, which nothing announces: the sentence that says so
    // is the group's description, so a screen reader reads it on entering the group.
    const group = screen.getByRole('group', { name: 'What to collect' });
    expect(group).toHaveAccessibleDescription(/Choose one of the two/);
    const authLog = within(group).getByRole('checkbox', { name: 'Linux auth.log' });
    const journal = within(group).getByRole('checkbox', { name: 'journald (systemd journal)' });
    authLog.focus();
    await user.tab();
    expect(journal).toHaveFocus();
    await user.keyboard(' ');
    expect(journal).toBeChecked();
    expect(authLog).not.toBeChecked();
    // Back to the auth log, and the journal is cleared in turn; focus stays where it was.
    await user.tab({ shift: true });
    expect(authLog).toHaveFocus();
    await user.keyboard(' ');
    expect(authLog).toBeChecked();
    expect(journal).not.toBeChecked();
    expect(authLog).toHaveFocus();
    await user.tab();
    await user.keyboard(' ');
    screen.getByLabelText(/Centinela's address/).focus();
    await user.keyboard('{Enter}');

    expect(await screen.findByText('app-02 is ready to send')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'app-02',
      system: 'linux',
      sources: ['journald'],
      serverUrl: window.location.origin,
    });
  });

  it('asks what to collect before the name, whose command depends on it (S14b-R03)', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    const name = await screen.findByLabelText('Host name');
    const group = screen.getByRole('group', { name: 'What to collect' });
    // On the page the boxes come before the name, and so they do from the keyboard.
    expect(group.compareDocumentPosition(name) & Node.DOCUMENT_POSITION_FOLLOWING).not.toBe(0);
    screen.getByRole('button', { name: 'Windows' }).focus();
    await user.tab();
    expect(within(group).getByRole('checkbox', { name: 'Linux auth.log' })).toHaveFocus();
    await user.tab();
    expect(
      within(group).getByRole('checkbox', { name: 'journald (systemd journal)' }),
    ).toHaveFocus();
    await user.keyboard(' ');
    await user.tab();
    await user.tab();
    expect(within(group).getByRole('checkbox', { name: 'Apache access log' })).toHaveFocus();
    await user.tab();
    expect(name).toHaveFocus();
    // So the command read when the name is typed is already the journal's: where the
    // machine has a full name, `hostname -s` would print one every journal entry is
    // refused under.
    expect(screen.getByText('hostname')).toBeInTheDocument();
    expect(screen.queryByText('hostname -s')).not.toBeInTheDocument();
    await user.keyboard('app-01.corp.example');
    await user.keyboard('{Enter}');

    expect(await screen.findByText('app-01.corp.example is ready to send')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      name: 'app-01.corp.example',
      system: 'linux',
      sources: ['journald'],
      serverUrl: window.location.origin,
    });
  });

  it('adds a Windows host with the channels chosen, from the keyboard alone', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await screen.findByLabelText('Host name');
    // Choose Windows first: how a machine names itself depends on its system.
    screen.getByRole('button', { name: 'Linux' }).focus();
    await user.tab();
    expect(screen.getByRole('button', { name: 'Windows' })).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(screen.getByRole('button', { name: 'Windows' })).toHaveAttribute('aria-pressed', 'true');
    // What to collect comes next (S14b-R03): past the Security log, then untick Sysmon.
    await user.tab();
    expect(screen.getByRole('checkbox', { name: 'Security log' })).toHaveFocus();
    await user.tab();
    expect(screen.getByRole('checkbox', { name: 'Sysmon (installed separately)' })).toHaveFocus();
    await user.keyboard(' ');
    // Then the name: the full one its events carry, and the form shows how to read it.
    await user.tab();
    const name = screen.getByLabelText('Host name');
    expect(name).toHaveFocus();
    expect(name).toHaveAccessibleDescription(/in a domain, the full name, such as pc-07/);
    expect(
      screen.getByText('(Get-WinEvent -LogName System -MaxEvents 1).MachineName'),
    ).toBeInTheDocument();
    expect(screen.queryByText('hostname -s')).not.toBeInTheDocument();
    await user.keyboard('ws-0190.corp.example');
    screen.getByLabelText(/Centinela's address/).focus();
    await user.keyboard('{Enter}');

    expect(await screen.findByText('ws-0190.corp.example is ready to send')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({
      name: 'ws-0190.corp.example',
      system: 'windows',
      sources: ['windows_event'],
      channels: ['security'],
    });
    expect(screen.getByText(/compare what Get-FileHash prints/)).toBeInTheDocument();
  });

  it.each([
    ['a host name with a space', 'web 03', undefined, 'Use letters, digits'],
    ['a host name with markup', HOSTILE.img, undefined, 'Use letters, digits'],
    ['a server over plain http', 'web-03', 'http://siem.example.org', 'Use an https address'],
    ['a server with a password', 'web-03', 'https://a:b@siem.example.org', 'Use an https address'],
  ])('refuses %s before sending anything', async (_case, hostName, serverUrl, message) => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', '/api/hosts');
    renderApp({ path: '/hosts', language: 'en' });
    await user.type(await screen.findByLabelText('Host name'), hostName);
    if (serverUrl !== undefined) {
      const address = screen.getByLabelText(/Centinela's address/);
      await user.clear(address);
      await user.type(address, serverUrl);
    }
    await user.click(
      screen.getByRole('button', { name: 'Create the token and the configuration' }),
    );
    expect((await screen.findByRole('alert')).textContent).toContain(message);
    expect(bodies).toEqual([]);
  });
});

describe('the add-host form: what to collect', () => {
  it('keeps the auth log and the journal apart, whichever is ticked last', () => {
    expect(withSource(['linux_auth', 'nginx_access'], 'journald', true)).toEqual([
      'nginx_access',
      'journald',
    ]);
    expect(withSource(['journald', 'apache_access'], 'linux_auth', true)).toEqual([
      'apache_access',
      'linux_auth',
    ]);
    // Other sources are ticked and cleared on their own.
    expect(withSource(['journald'], 'nginx_access', true)).toEqual(['journald', 'nginx_access']);
    expect(withSource(['journald', 'nginx_access'], 'nginx_access', false)).toEqual(['journald']);
    expect(withSource(['journald'], 'journald', false)).toEqual([]);
    // Ticking what is ticked changes nothing but its place.
    expect(withSource(['linux_auth', 'nginx_access'], 'linux_auth', true)).toEqual([
      'nginx_access',
      'linux_auth',
    ]);
  });

  it('shows the command that prints the name the chosen sources carry', () => {
    expect(hostNameCommand('linux', ['linux_auth'])).toBe('hostname -s');
    expect(hostNameCommand('linux', ['nginx_access', 'journald'])).toBe('hostname');
    expect(hostNameCommand('windows', ['windows_event'])).toBe(
      '(Get-WinEvent -LogName System -MaxEvents 1).MachineName',
    );
  });
});

describe('system alerts', () => {
  function silentAlert() {
    const alert = mockDb().alerts.find((a) => a.ruleType === 'system');
    if (!alert) throw new Error('fixture missing');
    return alert;
  }

  it('shows the monitor in the page language, and the hosts page as the next step', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `/alerts/${silentAlert().id}`, language: 'es' });
    expect(
      await screen.findByText(/Centinela no ha recibido nada de este host/),
    ).toBeInTheDocument();
    expect(screen.getAllByText('Monitor de Centinela').length).toBeGreaterThan(0);
    expect(screen.getByText('Un host dejó de enviar eventos')).toBeInTheDocument();
    expect(screen.getByText(/no hay eventos que mostrar/)).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Playbook' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: 'Abrir la página de hosts' }));
    expect(router.state.location.pathname).toBe('/hosts');
  });
});
