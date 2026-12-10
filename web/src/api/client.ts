import createClient, { type Middleware } from "openapi-fetch";
import type { components, paths } from "@/api/schema";

/** The answer records of `/api/v1`, generated from web/openapi.json into schema.d.ts. */
export type Schemas = components["schemas"];

/** The session has ended, or never began: the API answered 401. The shell then shows "signed out". */
export class SignedOut extends Error {
  constructor() {
    super("signed out");
    this.name = "SignedOut";
  }
}

/**
 * Any other error answer. `code` and `message` are the server's fixed text (ruling 12), never outside text, so a
 * page may show the message. An answer that is not the API's error shape becomes `internal`.
 */
export class ApiFailure extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiFailure";
    this.status = status;
    this.code = code;
  }
}

const CSRF_COOKIE = "__Host-XSRF-TOKEN";
const CSRF_HEADER = "X-XSRF-TOKEN";

/** The CSRF token from the cookie the server sets on every answer (ruling 5), or null before the first answer. */
export function csrfToken(): string | null {
  for (const part of document.cookie.split(";")) {
    const separator = part.indexOf("=");
    if (separator > 0 && part.slice(0, separator).trim() === CSRF_COOKIE) {
      return part.slice(separator + 1).trim();
    }
  }
  return null;
}

/** Adds the CSRF token to every change, and turns a 401 into SignedOut wherever it comes from. */
const session: Middleware = {
  onRequest({ request }) {
    if (request.method !== "GET") {
      const token = csrfToken();
      if (token !== null) {
        request.headers.set(CSRF_HEADER, token);
      }
    }
    return request;
  },
  onResponse({ response }) {
    if (response.status === 401) {
      throw new SignedOut();
    }
    return response;
  },
};

/**
 * The client for `/api/v1`, typed by schema.d.ts. Requests go to this page's own origin with its cookies. The base
 * is the page's origin rather than a relative path, because a `Request` needs an absolute address outside a
 * browser (the tests). `fetch` is looked up on each call, so a test's `vi.stubGlobal("fetch", ...)` reaches it.
 */
export const api = createClient<paths>({
  baseUrl: globalThis.location.origin,
  credentials: "same-origin",
  fetch: (request) => globalThis.fetch(request),
});
api.use(session);

type Answer<T> = { data?: T; error?: unknown; response: Response };

/** The data of a successful answer; any other answer becomes an ApiFailure (a 401 is SignedOut already). */
export async function ok<T>(answer: Promise<Answer<T>>): Promise<T> {
  const { data, error, response } = await answer;
  if (!response.ok) {
    throw failure(response.status, error);
  }
  return data as T;
}

/** For the answers without a body (204): succeeds or throws, like `ok`. */
export async function done(answer: Promise<Answer<unknown>>): Promise<void> {
  const { error, response } = await answer;
  if (!response.ok) {
    throw failure(response.status, error);
  }
}

function failure(status: number, body: unknown): ApiFailure {
  if (typeof body === "object" && body !== null && "error" in body) {
    const error: unknown = body.error;
    if (typeof error === "object" && error !== null && "code" in error && "message" in error) {
      const { code, message } = error;
      if (typeof code === "string" && typeof message === "string") {
        return new ApiFailure(status, code, message);
      }
    }
  }
  return new ApiFailure(status, "internal", "The service gave an unexpected answer.");
}

/**
 * Signs out (ruling 10): `POST /logout` with the CSRF header ends the session and clears both cookies. The
 * provider's own session is left alone.
 */
export async function signOut(): Promise<void> {
  const headers = new Headers();
  const token = csrfToken();
  if (token !== null) {
    headers.set(CSRF_HEADER, token);
  }
  const response = await globalThis.fetch(
    new Request(new URL("/logout", globalThis.location.origin), {
      method: "POST",
      headers,
      credentials: "same-origin",
    }),
  );
  if (!response.ok) {
    const body: unknown = await response.json().catch(() => null);
    throw failure(response.status, body);
  }
}
