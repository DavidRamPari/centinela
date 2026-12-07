/** TanStack Query hooks for the connectors page (S17). */
import type { ConnectorPatchBody } from '@centinela/shared';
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

export function useCreateConnector() {
  const invalidate = useInvalidate();
  return useMutation({ mutationFn: connectorsApi.create, onSuccess: invalidate });
}

export function useUpdateConnector() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: ConnectorPatchBody }) =>
      connectorsApi.update(id, body),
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
