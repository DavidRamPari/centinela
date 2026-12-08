/**
 * The connectors page (S17): each connector with its state, last run and last error; adding
 * a Microsoft 365 connector whose secret is sent once and never shown; testing, turning
 * off, replacing the secret and removing one; the page without CONNECTOR_SECRET_KEY on the
 * server; a stored connector the server cannot read, which can only be removed (S17-R16).
 * Server text renders as text, and the add form works from the keyboard.
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import {
  mockConnectors,
  setConnectorsAvailable,
  setUnreadableConnectors,
} from '../src/features/connectors/mocks';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { renderApp } from './render';
import { server } from './setup';

const TENANT = '00000000-0000-4000-8000-00000000cccc';
const CLIENT = '00000000-0000-4000-8000-00000000dddd';
const SECRET = 'Typed~Secret.0123456789-abcdefghijklmnop';

/** Bodies of the requests sent to `path` with `method`. */
function captureBodies(method: string, path: RegExp) {
  const bodies: unknown[] = [];
  server.events.on('request:start', ({ request }) => {
    if (request.method === method && path.test(new URL(request.url).pathname)) {
      void request
        .clone()
        .text()
        .then((text) => bodies.push(text === '' ? undefined : (JSON.parse(text) as unknown)));
    }
  });
  return bodies;
}

/**
 * Nothing the page keeps holds the secret once it was sent (S17-R11): not the query cache,
 * and not the mutation cache, which keeps the variables of every mutation for as long as
 * the page shows its result and five minutes more.
 */
function expectSecretNotKept(queryClient: ReturnType<typeof renderApp>['queryClient']) {
  const mutations = queryClient.getMutationCache().getAll();
  expect(mutations.length).toBeGreaterThan(0);
  for (const mutation of mutations) {
    expect(JSON.stringify(mutation.state)).not.toContain(SECRET);
    // What stands in for it there is empty by now.
    const held = (mutation.state.variables as { secret?: { take(): string } } | undefined)?.secret;
    if (held !== undefined) expect(held.take()).toBe('');
  }
  for (const query of queryClient.getQueryCache().getAll()) {
    expect(JSON.stringify(query.state.data ?? null)).not.toContain(SECRET);
  }
}

async function connector(name: string): Promise<HTMLElement> {
  return screen.findByRole('article', { name });
}

async function fillForm(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByLabelText('Name'), 'm365-lima');
  await user.type(screen.getByLabelText('Directory (tenant) ID'), TENANT);
  await user.type(screen.getByLabelText('Application (client) ID'), CLIENT);
  await user.type(screen.getByLabelText('Client secret'), SECRET);
  await user.type(
    screen.getByLabelText("The organization's mail domains"),
    'example.org\nexample.onmicrosoft.com',
  );
}

describe('connectors page', () => {
  it('lists each connector with its state, what it read and its last error, as text', async () => {
    const { container } = renderApp({ path: '/connectors', language: 'en' });
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Connectors' }),
    ).toBeInTheDocument();
    expect(screen.getByText('Experimental')).toBeInTheDocument();
    const ok = await connector('m365-andes');
    expect(within(ok).getByText('Reading')).toBeInTheDocument();
    expect(within(ok).getByText('Microsoft 365')).toBeInTheDocument();
    expect(within(ok).getByText('18,420')).toBeInTheDocument();
    expect(within(ok).getByText(/Entra ID: sign-ins and directory changes:/)).toBeInTheDocument();
    expect(within(ok).getByText('example.org, example.onmicrosoft.com')).toBeInTheDocument();

    const failing = await connector('m365-sucursal');
    expect(within(failing).getByText('Failing')).toBeInTheDocument();
    expect(within(failing).getByText('The last 6 runs failed')).toBeInTheDocument();
    expect(
      within(failing).getByText(/Microsoft refused the application's credentials/),
    ).toBeInTheDocument();
    // The server's own words, as text: markup in them stays text.
    expect(
      within(failing).getByText(
        `token request refused (HTTP 401) invalid_client (AADSTS7000215) ${HOSTILE.script}`,
      ),
    ).toBeInTheDocument();
    expect(
      within(failing).getByText(/1 piece of content Microsoft no longer had/),
    ).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();
  });

  it('is in Spanish too', async () => {
    renderApp({ path: '/connectors', language: 'es' });
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Conectores' }),
    ).toBeInTheDocument();
    const failing = await connector('m365-sucursal');
    expect(within(failing).getByText('Con fallas')).toBeInTheDocument();
    expect(within(failing).getByText('Las últimas 6 ejecuciones fallaron')).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Agregar un conector de Microsoft 365' }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText('Id. de directorio (inquilino)')).toBeInTheDocument();
  });

  it('adds a connector: the secret is sent once, cleared at once and never shown', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', /^\/api\/connectors$/);
    const { container, queryClient } = renderApp({ path: '/connectors', language: 'en' });
    await fillForm(user);
    const secret = screen.getByLabelText('Client secret');
    expect(secret).toHaveAttribute('type', 'password');
    expect(secret).toHaveAttribute('autocomplete', 'new-password');
    await user.click(screen.getByRole('button', { name: 'Add connector' }));

    expect(await screen.findByText('Connector m365-lima added')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      kind: 'm365',
      name: 'm365-lima',
      settings: {
        tenantId: TENANT,
        clientId: CLIENT,
        contentTypes: ['Audit.AzureActiveDirectory', 'Audit.Exchange'],
        domains: ['example.org', 'example.onmicrosoft.com'],
        pollSeconds: 300,
      },
      credentials: { clientSecret: SECRET },
    });
    const added = await connector('m365-lima');
    expect(within(added).getByText('Waiting for its first run')).toBeInTheDocument();
    // Nowhere on the page, in any field or text.
    expect(container.innerHTML).not.toContain(SECRET);
    for (const input of container.querySelectorAll('input, textarea')) {
      expect((input as HTMLInputElement).value).not.toContain(SECRET);
    }
    expectSecretNotKept(queryClient);
    await user.click(screen.getByRole('button', { name: 'Add another' }));
    expect(screen.getByLabelText('Client secret')).toHaveValue('');
    expect(screen.getByLabelText('Name')).toHaveValue('');
  });

  interface Change {
    name?: string;
    tenant?: string;
    secret?: string;
    domains?: string;
  }
  const refusals: Array<[string, Change, string]> = [
    ['a name with markup', { name: HOSTILE.img }, 'The name holds lower-case letters'],
    ['a tenant that is not a GUID', { tenant: 'contoso' }, 'The tenant ID is a GUID'],
    ['a secret with a space', { secret: 'two words' }, 'Paste the client secret'],
    ['no domain', { domains: '' }, 'List at least one domain'],
  ];

  it.each(refusals)('refuses %s before sending anything', async (_case, change, message) => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', /^\/api\/connectors$/);
    renderApp({ path: '/connectors', language: 'en' });
    await user.type(await screen.findByLabelText('Name'), change.name ?? 'm365-x');
    await user.type(screen.getByLabelText('Directory (tenant) ID'), change.tenant ?? TENANT);
    await user.type(screen.getByLabelText('Application (client) ID'), CLIENT);
    await user.type(screen.getByLabelText('Client secret'), change.secret ?? SECRET);
    const domains = change.domains ?? 'example.org';
    if (domains !== '')
      await user.type(screen.getByLabelText("The organization's mail domains"), domains);
    await user.click(screen.getByRole('button', { name: 'Add connector' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(message);
    expect(bodies).toEqual([]);
    // A secret that cannot be one is cleared; a good one waits for the other fields.
    expect(screen.getByLabelText('Client secret')).toHaveValue(
      change.secret === undefined ? SECRET : '',
    );
  });

  it('tests a connector and says what Microsoft answered', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/connectors', language: 'en' });
    const ok = await connector('m365-andes');
    await user.click(within(ok).getByRole('button', { name: 'Test m365-andes' }));
    expect(await within(ok).findByText('Microsoft accepted the credentials.')).toBeInTheDocument();
    expect(
      within(ok).getByText(
        'Subscriptions on: Entra ID: sign-ins and directory changes, Exchange: mailboxes and inbox rules.',
      ),
    ).toBeInTheDocument();
    const failing = await connector('m365-sucursal');
    await user.click(within(failing).getByRole('button', { name: 'Test m365-sucursal' }));
    expect(await within(failing).findByText('The test failed')).toBeInTheDocument();
  });

  it('turns a connector off and replaces its secret without ever showing one', async () => {
    const user = userEvent.setup();
    const patches = captureBodies('PATCH', /^\/api\/connectors\//);
    const { container, queryClient } = renderApp({ path: '/connectors', language: 'en' });
    const card = await connector('m365-sucursal');
    await user.click(within(card).getByRole('button', { name: 'Turn off m365-sucursal' }));
    expect(await within(card).findByText('Turned off')).toBeInTheDocument();
    expect(within(card).getByRole('button', { name: 'Turn on m365-sucursal' })).toBeInTheDocument();

    await user.click(
      within(card).getByRole('button', { name: 'Replace the secret of m365-sucursal' }),
    );
    const field = within(card).getByLabelText('New client secret');
    expect(field).toHaveAttribute('type', 'password');
    await user.type(field, SECRET);
    await user.click(within(card).getByRole('button', { name: 'Save secret' }));
    await waitFor(() =>
      expect(within(card).queryByLabelText('New client secret')).not.toBeInTheDocument(),
    );
    await waitFor(() => expect(patches).toHaveLength(2));
    expect(patches).toEqual([{ enabled: false }, { credentials: { clientSecret: SECRET } }]);
    expect(container.innerHTML).not.toContain(SECRET);
    expectSecretNotKept(queryClient);
  });

  it('removes a connector after asking', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/connectors', language: 'en' });
    const card = await connector('m365-sucursal');
    await user.click(within(card).getByRole('button', { name: 'Remove m365-sucursal' }));
    expect(within(card).getByText(/the events it stored stay/)).toBeInTheDocument();
    await user.click(
      within(card).getAllByRole('button', { name: 'Remove m365-sucursal' })[1] as HTMLElement,
    );
    await waitFor(() =>
      expect(screen.queryByRole('article', { name: 'm365-sucursal' })).not.toBeInTheDocument(),
    );
    expect(mockConnectors().map((c) => c.name)).toEqual(['m365-andes']);
  });

  describe('a stored connector the server cannot read (S17-R16)', () => {
    const stale = {
      id: '01930f6e-8a4b-7c2d-9e1f-0000000000aa',
      name: 'm365-viejo',
      kind: 'm365',
      updatedAt: '2026-12-01T09:00:00.000Z',
    };

    it('is listed after the others with why it does not run, and can only be removed', async () => {
      setUnreadableConnectors([stale]);
      const user = userEvent.setup();
      renderApp({ path: '/connectors', language: 'en' });
      const card = await connector('m365-viejo');
      expect(within(card).getByText('Microsoft 365')).toBeInTheDocument();
      expect(within(card).getByText('Cannot be read')).toBeInTheDocument();
      expect(
        within(card).getByText(/cannot read what is stored for this connector, so it does not run/),
      ).toBeInTheDocument();
      // One thing to do with it.
      expect(
        within(card)
          .getAllByRole('button')
          .map((button) => button.textContent),
      ).toEqual(['Remove']);
      // The connectors that can be read are all there, before it.
      expect(
        screen.getAllByRole('article').map((a) => a.getAttribute('aria-labelledby')),
      ).toHaveLength(3);
      expect(await connector('m365-andes')).toBeInTheDocument();

      await user.click(within(card).getByRole('button', { name: 'Remove m365-viejo' }));
      expect(
        within(card).getByText(/^Remove m365-viejo\? Centinela stops reading it/),
      ).toBeInTheDocument();
      await user.click(
        within(card).getAllByRole('button', { name: 'Remove m365-viejo' })[1] as HTMLElement,
      );
      await waitFor(() =>
        expect(screen.queryByRole('article', { name: 'm365-viejo' })).not.toBeInTheDocument(),
      );
      expect(mockConnectors().map((c) => c.name)).toEqual(['m365-andes', 'm365-sucursal']);
    });

    it('is in Spanish too', async () => {
      setUnreadableConnectors([stale]);
      renderApp({ path: '/connectors', language: 'es' });
      const card = await connector('m365-viejo');
      expect(within(card).getByText('No se puede leer')).toBeInTheDocument();
      expect(
        within(card).getByText(/no puede leer lo que hay guardado de este conector/),
      ).toBeInTheDocument();
      expect(within(card).getByRole('button', { name: 'Eliminar m365-viejo' })).toBeInTheDocument();
    });

    it('shows a kind this version has no word for as the text that is stored', async () => {
      setUnreadableConnectors([
        { ...stale, kind: HOSTILE.script },
        { ...stale, id: '01930f6e-8a4b-7c2d-9e1f-0000000000ab', name: 'otro', kind: '__proto__' },
      ]);
      renderApp({ path: '/connectors', language: 'en' });
      const card = await connector('m365-viejo');
      expect(within(card).getByText(HOSTILE.script)).toBeInTheDocument();
      expect(card.querySelector('script')).toBeNull();
      expect(within(await connector('otro')).getByText('__proto__')).toBeInTheDocument();
    });

    it('is the whole list when no connector can be read', async () => {
      server.use(
        http.get('/api/connectors', () =>
          HttpResponse.json({ items: [], unreadable: [stale], available: true }),
        ),
      );
      renderApp({ path: '/connectors', language: 'en' });
      expect(await connector('m365-viejo')).toBeInTheDocument();
      expect(screen.queryByText('No connectors yet')).not.toBeInTheDocument();
    });

    it('reads the list of a server that names no such connectors', async () => {
      server.use(
        http.get('/api/connectors', () => HttpResponse.json({ items: [], available: true })),
      );
      renderApp({ path: '/connectors', language: 'en' });
      expect(await screen.findByText('No connectors yet')).toBeInTheDocument();
    });
  });

  it('adds a connector from the keyboard alone', async () => {
    const user = userEvent.setup();
    const bodies = captureBodies('POST', /^\/api\/connectors$/);
    renderApp({ path: '/connectors', language: 'en' });
    const name = await screen.findByLabelText('Name');
    name.focus();
    await user.keyboard('m365-keys');
    await user.tab();
    expect(screen.getByLabelText('Directory (tenant) ID')).toHaveFocus();
    await user.keyboard(TENANT);
    await user.tab();
    await user.keyboard(CLIENT);
    await user.tab();
    expect(screen.getByLabelText('Client secret')).toHaveFocus();
    await user.keyboard(SECRET);
    // Leave Entra ID and Exchange ticked, add SharePoint.
    await user.tab();
    await user.tab();
    await user.tab();
    expect(screen.getByRole('checkbox', { name: 'SharePoint and OneDrive' })).toHaveFocus();
    await user.keyboard(' ');
    await user.tab();
    await user.tab();
    expect(screen.getByLabelText("The organization's mail domains")).toHaveFocus();
    await user.keyboard('example.org');
    await user.tab();
    await user.tab();
    expect(screen.getByRole('button', { name: 'Add connector' })).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(await screen.findByText('Connector m365-keys added')).toBeInTheDocument();
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({
      name: 'm365-keys',
      settings: {
        contentTypes: ['Audit.AzureActiveDirectory', 'Audit.Exchange', 'Audit.SharePoint'],
      },
    });
  });

  it('without CONNECTOR_SECRET_KEY says what to do and offers no form', async () => {
    setConnectorsAvailable(false);
    renderApp({ path: '/connectors', language: 'en' });
    expect(
      await screen.findByRole('heading', { name: 'Connectors are off on this server' }),
    ).toBeInTheDocument();
    expect(screen.getByText('openssl rand -base64 32')).toBeInTheDocument();
    const card = await connector('m365-andes');
    expect(within(card).getByText('Cannot run on this server')).toBeInTheDocument();
    expect(within(card).getByRole('button', { name: 'Test m365-andes' })).toBeDisabled();
    expect(
      screen.queryByRole('heading', { name: 'Add a Microsoft 365 connector' }),
    ).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Client secret')).not.toBeInTheDocument();
  });
});
