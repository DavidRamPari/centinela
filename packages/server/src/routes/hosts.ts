/**
 * Hosts (S14, ARCHITECTURE §8.3, §9), behind the dashboard session (and CSRF for changes):
 *
 * - `GET /api/hosts`: every host Centinela knows, added by an analyst or seen sending,
 *   with its sources, last signal, lag, events of the last 24 hours and status.
 * - `PATCH /api/hosts/:name` `{ silentAfterSeconds?, note? }`: state how long the host may
 *   stay quiet (null: it comes and goes and is never silent) or a note.
 * - `POST /api/hosts` `{ name, system, sources, channels?, serverUrl }`: add a host. It
 *   is declared, gets an ingest token scoped to that exact name and to those sources, and
 *   the answer carries the Fluent Bit configuration with the token's secret, shown once.
 *
 * Hosts are wall-clock state (when a machine last sent), so these routes read the clock;
 * detection never does.
 */
import {
  MAX_TOKEN_LABEL_LENGTH,
  hostCreateBodySchema,
  hostNameParamsSchema,
  hostPatchBodySchema,
  type HostCreated,
  type HostList,
  type HostSummary,
} from '@centinela/shared';
import { Router } from 'express';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { MAX_ACTIVE_TOKENS, createToken } from '../auth/ingest-tokens.js';
import { declareHost, getHost, listHosts, updateHost } from '../db/hosts.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';
import { ShipperConfigError, fluentBitConfig, parseServerUrl } from '../shippers/fluent-bit.js';

/** The label of a host's token: the host's name, cut to the label's maximum length. */
export function hostTokenLabel(name: string): string {
  const label = `host ${name}`;
  return label.length <= MAX_TOKEN_LABEL_LENGTH
    ? label
    : `${label.slice(0, MAX_TOKEN_LABEL_LENGTH - 1)}…`;
}

/**
 * The hosts a host's token may send for: its own name and no other, lower-cased as token
 * scopes are (S14-R08). The scope applies to the host each event names, so the name an
 * analyst adds must be the one the machine writes: a Windows computer in a domain writes
 * its full name (`pc-07.corp.example`) in every event, and a token for `pc-07` refuses
 * them. A wider scope (`pc-07.*`) let one host's token write for another host whose name
 * extends it (`web` for `web.dmz`).
 */
export function hostTokenScope(name: string): string[] {
  return [name.replace(/[A-Z]+/g, (run) => run.toLowerCase())];
}

function invalidBody(path: string, message: string): HttpError {
  return new HttpError(400, 'Invalid body', [{ path, message }]);
}

export function createHostsRouter({ pool }: AppDeps): Router {
  const router = Router();

  router.get('/hosts', async (_req, res) => {
    const response: HostList = { items: await listHosts(pool, new Date()) };
    res.json(response);
  });

  router.patch('/hosts/:name', async (req, res) => {
    const { name } = validate(hostNameParamsSchema, req.params, 'path');
    const body = validate(hostPatchBodySchema, req.body, 'body');
    const actor = authOf(res).session.username;
    const now = new Date();
    const host = await withTransaction(pool, async (client): Promise<HostSummary | undefined> => {
      // Only a host Centinela knows can be changed: a PATCH does not add hosts.
      if ((await getHost(client, name, now)) === undefined) return undefined;
      await updateHost(client, name, body);
      await recordAudit(client, {
        actor,
        action: 'host.update',
        target: name,
        ip: clientIp(req),
        details: {
          ...(body.silentAfterSeconds === undefined
            ? {}
            : { silentAfterSeconds: body.silentAfterSeconds }),
          ...(body.note === undefined ? {} : { note: body.note }),
        },
      });
      return getHost(client, name, now);
    });
    if (host === undefined) throw new HttpError(404, 'Host not found');
    res.json(host);
  });

  router.post('/hosts', async (req, res) => {
    const body = validate(hostCreateBodySchema, req.body, 'body');
    // Checked before anything is stored, so a bad address leaves no token behind.
    try {
      parseServerUrl(body.serverUrl);
    } catch (err) {
      if (err instanceof ShipperConfigError) throw invalidBody('serverUrl', err.message);
      throw err;
    }
    const actor = authOf(res).session.username;
    const ip = clientIp(req);
    const now = new Date();
    const result = await withTransaction(pool, async (client) => {
      const label = hostTokenLabel(body.name);
      const hosts = hostTokenScope(body.name);
      const created = await createToken(client, {
        label,
        createdBy: actor,
        sources: body.sources,
        hosts,
      });
      // A refused token commits nothing: the host is declared only with its token.
      if (!created.ok) return created;
      await declareHost(client, body.name);
      await recordAudit(client, {
        actor,
        action: 'host.create',
        target: body.name,
        ip,
        details: {
          system: body.system,
          sources: body.sources,
          ...(body.channels === undefined ? {} : { channels: body.channels }),
          token: created.token.id,
        },
      });
      await recordAudit(client, {
        actor,
        action: 'token.create',
        target: created.token.id,
        ip,
        details: { label, prefix: created.token.prefix, sources: body.sources, hosts },
      });
      const config = fluentBitConfig({
        system: body.system,
        sources: body.sources,
        channels: body.channels,
        host: body.name,
        serverUrl: body.serverUrl,
        token: created.secret,
      });
      const host = await getHost(client, body.name, now);
      if (host === undefined) throw new Error('a declared host is missing from the hosts');
      return { ...created, config, host };
    });
    if (!result.ok) {
      throw new HttpError(409, `At most ${MAX_ACTIVE_TOKENS} active tokens; revoke one first`);
    }
    const response: HostCreated = {
      host: result.host,
      token: result.token,
      secret: result.secret,
      config: result.config,
    };
    res.status(201).json(response);
  });

  return router;
}
