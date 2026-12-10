import type { QueryClient } from "@tanstack/react-query";
import { createMemoryHistory } from "@tanstack/react-router";
import { render, type RenderResult } from "@testing-library/react";
import userEvent, { type UserEvent } from "@testing-library/user-event";
import { vi } from "vitest";
import { createQueryClient } from "@/api/queries";
import { App, type AppRouter, createAppRouter } from "@/app";
import type { FetchStub } from "@/test/http";

export type RenderedRoute = RenderResult & {
  /** The router, on a memory history that starts at the path. */
  router: AppRouter;
  /** A fresh query client, made the way main.tsx makes it. */
  queryClient: QueryClient;
  /** Every request the page sent, in order (copies, so their bodies can still be read). */
  requests: Request[];
  user: UserEvent;
};

/**
 * Renders the whole web app (the shell and the real route tree) at `path`, with a fresh query client. Every
 * request goes to `fetch` instead of the network: `fetch` is stubbed globally, and the stub is undone after the
 * test. Find what the page shows with `await screen.findBy...`, by role and accessible name.
 */
export function renderRoute(path: string, options: { fetch: FetchStub }): RenderedRoute {
  const requests: Request[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init);
      requests.push(request.clone());
      return options.fetch(request);
    }),
  );
  const queryClient = createQueryClient();
  const router = createAppRouter(queryClient, createMemoryHistory({ initialEntries: [path] }));
  const user = userEvent.setup();
  const result = render(<App router={router} queryClient={queryClient} />);
  return { ...result, router, queryClient, requests, user };
}
