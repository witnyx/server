import {
  MutationCache,
  QueryCache,
  QueryClient,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { ApiFailure, api, done, ok, signOut, SignedOut, type Schemas } from "@/api/client";

/** The `state` filter of `GET /api/v1/findings`; the server's default is `open`. */
export type FindingState = "open" | "closed" | "all";

export type FindingsFilter = { service?: string; state?: FindingState };

/**
 * One key family per endpoint, so that a change invalidates exactly what it changed. The person is `["me"]`;
 * the instance's settings, `["instance"]`, hold no tenant data and stay; every other key holds tenant data and is
 * dropped when the page shows "signed out".
 */
export const queryKeys = {
  me: ["me"] as const,
  instance: ["instance"] as const,
  services: ["services"] as const,
  service: (serviceId: string) => ["service", serviceId] as const,
  timeline: (serviceId: string) => ["timeline", serviceId] as const,
  findings: (filter: FindingsFilter) => ["findings", filter.service ?? null, filter.state ?? "open"] as const,
  finding: (findingId: string) => ["finding", findingId] as const,
  keys: (serviceId: string) => ["keys", serviceId] as const,
  exportAvailability: ["exportAvailability"] as const,
  signUp: ["signUp"] as const,
};

/**
 * The query client of the web app. A SignedOut from any query or change shows "signed out" (ruling 19). Error
 * answers are not retried; a request that never got an answer is retried once.
 */
export function createQueryClient(): QueryClient {
  const queryClient: QueryClient = new QueryClient({
    queryCache: new QueryCache({
      onError: (error) => {
        if (error instanceof SignedOut) {
          showSignedOut(queryClient);
        }
      },
    }),
    mutationCache: new MutationCache({
      onError: (error) => {
        if (error instanceof SignedOut) {
          showSignedOut(queryClient);
        }
      },
    }),
    defaultOptions: {
      queries: {
        retry: (failures, error) => failures < 1 && !(error instanceof SignedOut) && !(error instanceof ApiFailure),
      },
      mutations: { retry: false },
    },
  });
  return queryClient;
}

/**
 * The person becomes null, so the shell shows "signed out", and nothing read for the session stays in memory, except
 * the instance's settings, which hold no tenant data.
 */
export function showSignedOut(queryClient: QueryClient): void {
  queryClient.setQueryData<Schemas["MeView"] | null>(queryKeys.me, null);
  queryClient.removeQueries({
    predicate: (query) => query.queryKey[0] !== queryKeys.me[0] && query.queryKey[0] !== queryKeys.instance[0],
  });
}

/**
 * `GET /api/v1/instance` (plan M9b, ruling M9b-5): the operator's contact and whether the legal pages exist. It needs
 * no session. Until it answers, or if it fails, the page uses the empty values: no contact, no legal pages, not a demo. It is
 * asked once and never retried.
 */
export function useInstance(): Schemas["InstanceView"] {
  const instance = useQuery({
    queryKey: queryKeys.instance,
    queryFn: () => ok(api.GET("/api/v1/instance")),
    staleTime: Infinity,
    retry: false,
  });
  return instance.data ?? { operatorContact: null, legalPages: false, demo: false };
}

/** `GET /api/v1/me`: the signed-in person and their tenant, or null when signed out (a 401). */
export function useMe() {
  return useQuery({
    queryKey: queryKeys.me,
    queryFn: async (): Promise<Schemas["MeView"] | null> => {
      try {
        return await ok(api.GET("/api/v1/me"));
      } catch (error) {
        if (error instanceof SignedOut) {
          return null;
        }
        throw error;
      }
    },
    staleTime: Infinity,
  });
}

/** `GET /api/v1/services`: the tenant's services, ordered by name. */
export function useServices() {
  return useQuery({
    queryKey: queryKeys.services,
    queryFn: () => ok(api.GET("/api/v1/services")),
  });
}

/** `GET /api/v1/services/{serviceId}`: one service, with its alert switch (`on`, `off` or `all-services`). */
export function useService(serviceId: string) {
  return useQuery({
    queryKey: queryKeys.service(serviceId),
    queryFn: () => ok(api.GET("/api/v1/services/{serviceId}", { params: { path: { serviceId } } })),
  });
}

/**
 * `GET /api/v1/services/{serviceId}/timeline`, newest first, 50 events a page. `fetchNextPage()` asks for the
 * page before the last one's `nextBefore`; `hasNextPage` is false once `nextBefore` is null.
 */
export function useTimeline(serviceId: string) {
  return useInfiniteQuery({
    queryKey: queryKeys.timeline(serviceId),
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) =>
      ok(
        api.GET("/api/v1/services/{serviceId}/timeline", {
          params: { path: { serviceId }, query: pageParam === null ? {} : { before: pageParam } },
        }),
      ),
    getNextPageParam: (page) => page.nextBefore,
  });
}

/** `GET /api/v1/findings`: newest opened first; `state` defaults to `open`, `service` to every service. */
export function useFindings(filter: FindingsFilter = {}) {
  const state = filter.state ?? "open";
  return useQuery({
    queryKey: queryKeys.findings(filter),
    queryFn: () =>
      ok(
        api.GET("/api/v1/findings", {
          params: { query: filter.service === undefined ? { state } : { service: filter.service, state } },
        }),
      ),
  });
}

/** `GET /api/v1/findings/{findingId}`: the finding, its events (oldest first), known-when and response times. */
export function useFinding(findingId: string) {
  return useQuery({
    queryKey: queryKeys.finding(findingId),
    queryFn: () => ok(api.GET("/api/v1/findings/{findingId}", { params: { path: { findingId } } })),
  });
}

/** `GET /api/v1/services/{serviceId}/keys`: the service's upload keys, newest first, revoked ones included. */
export function useKeys(serviceId: string) {
  return useQuery({
    queryKey: queryKeys.keys(serviceId),
    queryFn: () => ok(api.GET("/api/v1/services/{serviceId}/keys", { params: { path: { serviceId } } })),
  });
}

/** `GET /api/v1/exports/availability`: whether this instance offers exports (A17). */
export function useExportAvailability() {
  return useQuery({
    queryKey: queryKeys.exportAvailability,
    queryFn: () => ok(api.GET("/api/v1/exports/availability")),
    staleTime: Infinity,
  });
}

/** `POST /api/v1/services`: adds a service; a taken name is an ApiFailure with code `name_taken` (409). */
export function useAddService() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (service: Schemas["NewService"]) => ok(api.POST("/api/v1/services", { body: service })),
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.services }),
  });
}

/** `PUT` (true) or `DELETE` (false) `/api/v1/services/{serviceId}/alert-subscription`: the person's own alerts. */
export function useAlertSubscription(serviceId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (on: boolean) => {
      const path = { params: { path: { serviceId } } };
      return done(
        on
          ? api.PUT("/api/v1/services/{serviceId}/alert-subscription", path)
          : api.DELETE("/api/v1/services/{serviceId}/alert-subscription", path),
      );
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.service(serviceId) }),
  });
}

/**
 * `PUT` (true) or `DELETE` (false) `/api/v1/summary-subscription`: the person's own monthly summary (plan C5B2,
 * ruling 11). `GET /api/v1/me` says whether it is on, so the person is read again afterwards.
 */
export function useSummarySubscription() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (on: boolean) =>
      done(on ? api.PUT("/api/v1/summary-subscription") : api.DELETE("/api/v1/summary-subscription")),
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.me }),
  });
}

/**
 * `POST /api/v1/services/{serviceId}/keys`: the answer's `key` exists only here (ruling 15). It stays in this
 * mutation's state, which is dropped as soon as no component shows it (`gcTime: 0`), and is never stored.
 */
export function useCreateKey(serviceId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => ok(api.POST("/api/v1/services/{serviceId}/keys", { params: { path: { serviceId } } })),
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.keys(serviceId) }),
    gcTime: 0,
  });
}

/** `DELETE /api/v1/services/{serviceId}/keys/{prefix}`; a key already revoked or gone is `not_found` (404). */
export function useRevokeKey(serviceId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (prefix: string) =>
      done(api.DELETE("/api/v1/services/{serviceId}/keys/{prefix}", { params: { path: { serviceId, prefix } } })),
    onSettled: () => queryClient.invalidateQueries({ queryKey: queryKeys.keys(serviceId) }),
  });
}

/**
 * `GET /api/v1/signup`: the two documents of the sign-up the sign-in offered (plan M7), or null when the session holds
 * none (a 401): it ended, or never began. Read once; a changed version is read again after the server says so.
 */
export function useSignUpTerms() {
  return useQuery({
    queryKey: queryKeys.signUp,
    queryFn: async (): Promise<Schemas["SignUpTerms"] | null> => {
      try {
        return await ok(api.GET("/api/v1/signup"));
      } catch (error) {
        if (error instanceof SignedOut) {
          return null;
        }
        throw error;
      }
    },
    staleTime: Infinity,
  });
}

/**
 * `POST /api/v1/signup`: makes the workspace (plan M7). The answer is the signed-in person, as `GET /api/v1/me` gives
 * it, so the shell shows the signed-in pages at once. A refusal is an ApiFailure: `beta_full`, `sign_in_again` or
 * `versions_changed` (409), or `bad_request` (400); a 401 is SignedOut.
 */
export function useSignUp() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (workspace: Schemas["NewWorkspace"]) => ok(api.POST("/api/v1/signup", { body: workspace })),
    onSuccess: (me) => {
      queryClient.setQueryData<Schemas["MeView"] | null>(queryKeys.me, me);
      queryClient.removeQueries({ queryKey: queryKeys.signUp });
    },
  });
}

/** `POST /logout`; on success the page shows "signed out". */
export function useSignOut() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: signOut,
    onSuccess: () => showSignedOut(queryClient),
  });
}
