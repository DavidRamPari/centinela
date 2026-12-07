/** Connectors (S17) over the typed client. Credentials go out once and never come back. */
import {
  connectorListSchema,
  connectorSummarySchema,
  connectorTestResultSchema,
  type ConnectorCreateBody,
  type ConnectorPatchBody,
} from '@centinela/shared';
import { z } from 'zod';
import { apiRequest } from '../../api/client';

const enc = encodeURIComponent;

export const connectorsApi = {
  list: (signal?: AbortSignal) => apiRequest('/connectors', connectorListSchema, { signal }),
  create: (body: ConnectorCreateBody) =>
    apiRequest('/connectors', connectorSummarySchema, { method: 'POST', json: body }),
  update: (id: string, body: ConnectorPatchBody) =>
    apiRequest(`/connectors/${enc(id)}`, connectorSummarySchema, { method: 'PATCH', json: body }),
  remove: (id: string) => apiRequest(`/connectors/${enc(id)}`, z.undefined(), { method: 'DELETE' }),
  test: (id: string) =>
    apiRequest(`/connectors/${enc(id)}/test`, connectorTestResultSchema, { method: 'POST' }),
};
