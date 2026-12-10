import type { Schemas } from "@/api/client";

/** What a test's stub `fetch` does with one request. */
export type FetchStub = (request: Request) => Response | Promise<Response>;

/** A canned answer, or a function of the request (to read its body, query or headers). */
export type Answer = Response | ((request: Request) => Response | Promise<Response>);

/** A JSON answer, as the API writes it. */
export function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** The API's error answer (ruling 12). */
export function apiError(status: number, code: string, message: string): Response {
  return json(status, { error: { code, message } });
}

/** The answer to any `/api/v1` request without a signed-in session. */
export function unauthenticated(): Response {
  return apiError(401, "unauthenticated", "Sign in first.");
}

/** A 204 answer, as alert switches, key revocations and `POST /logout` give. */
export function noContent(): Response {
  return new Response(null, { status: 204 });
}

/**
 * A stub `fetch` from answers keyed by method and path, such as `"GET /api/v1/me"` (the query is not part of the
 * key). A canned `Response` is cloned for each request, so it may be asked for again. A request with no answer
 * gets `404 not_found`.
 */
export function stubApi(answers: Record<string, Answer>): FetchStub {
  return async (request) => {
    const answer = answers[`${request.method} ${new URL(request.url).pathname}`];
    if (answer === undefined) {
      return apiError(404, "not_found", "Not found.");
    }
    return answer instanceof Response ? answer.clone() : answer(request);
  };
}

/** Sets the CSRF cookie as the server does (ruling 5). */
export function csrfCookie(token: string): void {
  document.cookie = `__Host-XSRF-TOKEN=${token}; Path=/; Secure; SameSite=Lax`;
}

/** A signed-in person, for `GET /api/v1/me`. */
export const signedIn: Schemas["MeView"] = {
  identity: "6f1d2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b",
  displayName: "Ada Lovelace",
  tenant: { id: "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e", name: "Acme Analytics" },
  monthlySummary: false,
};
