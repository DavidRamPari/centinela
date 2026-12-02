/** TanStack Query hooks for the hosts page. */
import type { HostPatchBody } from '@centinela/shared';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { authKeys } from '../auth/hooks';
import { hostsApi } from './api';

export const hostKeys = { list: ['hosts', 'list'] as const };

/** The hosts are wall-clock state: a minute old is old enough to look again. */
export const HOSTS_REFRESH_MS = 60_000;

export function useHosts() {
  return useQuery({
    queryKey: hostKeys.list,
    queryFn: ({ signal }) => hostsApi.list(signal),
    refetchInterval: HOSTS_REFRESH_MS,
  });
}

/** Host changes show up in the audit log; a new host also adds a token. */
function useInvalidate() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: hostKeys.list }),
      queryClient.invalidateQueries({ queryKey: authKeys.tokens }),
      queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
    ]);
}

export function useUpdateHost() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ name, body }: { name: string; body: HostPatchBody }) =>
      hostsApi.update(name, body),
    onSuccess: invalidate,
  });
}

export function useCreateHost() {
  const invalidate = useInvalidate();
  return useMutation({ mutationFn: hostsApi.create, onSuccess: invalidate });
}
