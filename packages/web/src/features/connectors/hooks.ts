/** TanStack Query hooks for the connectors page (S17). */
import type { ConnectorCreateBody, ConnectorPatchBody } from '@centinela/shared';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { connectorsApi } from './api';

export const connectorKeys = { list: ['connectors', 'list'] as const };

/** Runs happen on the server's clock; half a minute old is old enough to look again. */
export const CONNECTORS_REFRESH_MS = 30_000;

export function useConnectors() {
  return useQuery({
    queryKey: connectorKeys.list,
    queryFn: ({ signal }) => connectorsApi.list(signal),
    refetchInterval: CONNECTORS_REFRESH_MS,
  });
}

/** Connector changes show up in the audit log too. */
function useInvalidate() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: connectorKeys.list }),
      queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
    ]);
}

/**
 * A secret on its way to the server, read once. TanStack Query keeps a mutation's variables
 * in its cache for as long as the page shows the mutation's result, and five minutes more:
 * a client secret among them would outlive the form it was typed in, though the form
 * clears it as it sends it (S17-R11). The variables carry this holder instead, which is
 * empty once the request was built.
 */
export interface OneTimeSecret {
  /** The secret, the first time; the empty string after that. */
  take(): string;
}

export function oneTimeSecret(value: string): OneTimeSecret {
  let held = value;
  return {
    take() {
      const taken = held;
      held = '';
      return taken;
    },
  };
}

export function useCreateConnector() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({
      body,
      secret,
    }: {
      body: Omit<ConnectorCreateBody, 'credentials'>;
      secret: OneTimeSecret;
    }) => connectorsApi.create({ ...body, credentials: { clientSecret: secret.take() } }),
    onSuccess: invalidate,
  });
}

export function useUpdateConnector() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({
      id,
      body,
      secret,
    }: {
      id: string;
      body: Omit<ConnectorPatchBody, 'credentials'>;
      /** A new client secret, sent with the change. */
      secret?: OneTimeSecret;
    }) =>
      connectorsApi.update(
        id,
        secret === undefined ? body : { ...body, credentials: { clientSecret: secret.take() } },
      ),
    onSuccess: invalidate,
  });
}

export function useRemoveConnector() {
  const invalidate = useInvalidate();
  return useMutation({ mutationFn: connectorsApi.remove, onSuccess: invalidate });
}

/** A test changes nothing on the server: nothing to refresh. */
export function useTestConnector() {
  return useMutation({ mutationFn: connectorsApi.test });
}
