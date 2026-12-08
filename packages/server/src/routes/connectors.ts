/**
 * Connectors (S17, ARCHITECTURE §9), behind the dashboard session (and CSRF for changes):
 *
 * - `GET /api/connectors`: every connector with its state, last run and last error, and
 *   whether connectors can run on this server (`available`). A stored connector this
 *   version cannot read is listed apart (`unreadable`), with what names it: it can be
 *   removed, and nothing else (S17-R16).
 * - `POST /api/connectors`: add one. Its credentials are sealed before they are stored.
 * - `PATCH /api/connectors/:id`: turn it on or off, change what it reads, or replace its
 *   secret. Any change makes it due at once.
 * - `DELETE /api/connectors/:id`: remove it; the events it stored stay.
 * - `POST /api/connectors/:id/test`: ask Microsoft for a token and the subscriptions with
 *   the stored credentials, and say what happened. It changes nothing.
 *
 * Credentials are write-only: no answer, log line, error or audit row carries them. The
 * audit log records that a secret was replaced, never the secret.
 */
import {
  MAX_CONNECTORS,
  connectorCreateBodySchema,
  connectorPatchBodySchema,
  uuidParamsSchema,
  type ConnectorList,
  type ConnectorSummary,
  type M365Settings,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { Router } from 'express';
import { v7 as uuidv7 } from 'uuid';
import { recordAudit, type JsonValue } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { TestInProgressError, toSummary } from '../connectors/index.js';
import {
  ConnectorUnreadableError,
  connectorIdentity,
  connectorNameTaken,
  countConnectors,
  deleteConnector,
  eventsStoredByName,
  getConnector,
  insertConnector,
  listConnectors,
  updateConnector,
  type Queryable,
  type StoredConnector,
} from '../connectors/store.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';

const KEY_MISSING = 'Connectors are off on this server: set CONNECTOR_SECRET_KEY and restart';
/**
 * A connector's position belongs to its tenant's feed: pointed at another tenant it would
 * start from the old tenant's place and skip the new one's last day (S17-12).
 */
const TENANT_FIXED =
  'The tenant of a connector cannot change; add another connector for the other tenant';

/** A change or a test of a connector whose row this version cannot read (S17-R16). */
const UNREADABLE =
  'This version of Centinela cannot read this connector as it is stored; remove it and add it again';

/** The connector to change or test: `undefined` when there is none, 409 when unreadable. */
async function readableConnector(pool: Pool, id: string): Promise<StoredConnector | undefined> {
  try {
    return await getConnector(pool, id);
  } catch (err) {
    if (err instanceof ConnectorUnreadableError) throw new HttpError(409, UNREADABLE);
    throw err;
  }
}

/** What the audit log keeps of settings: all of them, since none is secret. */
function settingsDetails(settings: M365Settings): Record<string, JsonValue> {
  return {
    tenantId: settings.tenantId,
    clientId: settings.clientId,
    contentTypes: settings.contentTypes,
    domains: settings.domains,
    pollSeconds: settings.pollSeconds,
  };
}

/** A unique key PostgreSQL refused: the name was taken by a request that ran at the same time. */
function isUniqueViolation(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: unknown }).code === '23505';
}

export function createConnectorsRouter({ pool, connectors }: AppDeps): Router {
  const router = Router();
  const available = connectors?.available ?? false;

  async function summaryOf(db: Queryable, connector: StoredConnector): Promise<ConnectorSummary> {
    const stored = await eventsStoredByName(db);
    return toSummary(connector, { available, eventsStored: stored.get(connector.name) ?? 0 });
  }

  router.get('/connectors', async (_req, res) => {
    const [rows, stored] = await Promise.all([listConnectors(pool), eventsStoredByName(pool)]);
    const response: ConnectorList = {
      items: rows.connectors.map((connector) =>
        toSummary(connector, { available, eventsStored: stored.get(connector.name) ?? 0 }),
      ),
      unreadable: rows.unreadable.map((row) => ({
        id: row.id,
        name: row.name,
        kind: row.kind.slice(0, 64),
        updatedAt: row.updatedAt.toISOString(),
      })),
      available,
    };
    res.json(response);
  });

  router.post('/connectors', async (req, res) => {
    const body = validate(connectorCreateBodySchema, req.body, 'body');
    if (connectors === undefined || !connectors.available) throw new HttpError(503, KEY_MISSING);
    const actor = authOf(res).session.username;
    const ip = clientIp(req);
    const now = new Date();
    const id = uuidv7();
    const credentials = connectors.seal({ id, kind: body.kind }, body.credentials);
    let created: StoredConnector | 'full' | 'taken' | undefined;
    try {
      created = await withTransaction(pool, async (client) => {
        if ((await countConnectors(client)) >= MAX_CONNECTORS) return 'full' as const;
        if (await connectorNameTaken(client, body.name)) return 'taken' as const;
        await insertConnector(client, {
          id,
          kind: body.kind,
          name: body.name,
          settings: body.settings,
          credentials,
          at: now,
        });
        await recordAudit(client, {
          actor,
          action: 'connector.create',
          target: id,
          ip,
          details: { kind: body.kind, name: body.name, settings: settingsDetails(body.settings) },
        });
        return getConnector(client, id);
      });
    } catch (err) {
      if (!isUniqueViolation(err)) throw err;
      created = 'taken';
    }
    if (created === 'full') {
      throw new HttpError(409, `At most ${MAX_CONNECTORS} connectors; remove one first`);
    }
    if (created === 'taken') throw new HttpError(409, 'A connector with this name exists');
    if (created === undefined) throw new Error('a connector just added is missing');
    res.status(201).json(await summaryOf(pool, created));
  });

  router.patch('/connectors/:id', async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const body = validate(connectorPatchBodySchema, req.body, 'body');
    if (body.credentials !== undefined && (connectors === undefined || !connectors.available)) {
      throw new HttpError(503, KEY_MISSING);
    }
    const existing = await readableConnector(pool, id);
    if (existing === undefined) throw new HttpError(404, 'Connector not found');
    if (body.settings !== undefined && body.settings.tenantId !== existing.settings.tenantId) {
      throw new HttpError(409, TENANT_FIXED);
    }
    const sealed =
      body.credentials === undefined || connectors === undefined
        ? undefined
        : connectors.seal({ id, kind: existing.kind }, body.credentials);
    const actor = authOf(res).session.username;
    const updated = await withTransaction(pool, async (client) => {
      const found = await updateConnector(client, id, {
        ...(body.enabled === undefined ? {} : { enabled: body.enabled }),
        ...(body.settings === undefined ? {} : { settings: body.settings }),
        ...(sealed === undefined ? {} : { credentials: sealed }),
        at: new Date(),
      });
      if (!found) return undefined;
      await recordAudit(client, {
        actor,
        action: 'connector.update',
        target: id,
        ip: clientIp(req),
        details: {
          name: existing.name,
          ...(body.enabled === undefined ? {} : { enabled: body.enabled }),
          ...(body.settings === undefined ? {} : { settings: settingsDetails(body.settings) }),
          ...(sealed === undefined ? {} : { credentials: 'replaced' }),
        },
      });
      return getConnector(client, id);
    });
    if (updated === undefined) throw new HttpError(404, 'Connector not found');
    res.json(await summaryOf(pool, updated));
  });

  router.delete('/connectors/:id', async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const actor = authOf(res).session.username;
    const removed = await withTransaction(pool, async (client) => {
      // By what names it, not through its settings: a row that cannot be read can still
      // be removed (S17-R16).
      const existing = await connectorIdentity(client, id);
      if (existing === undefined || !(await deleteConnector(client, id))) return false;
      await recordAudit(client, {
        actor,
        action: 'connector.delete',
        target: id,
        ip: clientIp(req),
        details: { kind: existing.kind.slice(0, 64), name: existing.name },
      });
      return true;
    });
    if (!removed) throw new HttpError(404, 'Connector not found');
    res.status(204).end();
  });

  router.post('/connectors/:id/test', async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    if (connectors === undefined || !connectors.available) throw new HttpError(503, KEY_MISSING);
    const connector = await readableConnector(pool, id);
    if (connector === undefined) throw new HttpError(404, 'Connector not found');
    try {
      res.json(await connectors.test(connector));
    } catch (err) {
      if (err instanceof TestInProgressError) {
        throw new HttpError(409, 'A test of this connector is already running');
      }
      throw err;
    }
  });

  return router;
}
