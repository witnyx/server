import { describe, expect, it, vi } from "vitest";
import { ApiFailure, api, csrfToken, done, ok, SignedOut } from "@/api/client";
import { apiError, csrfCookie, json, noContent, unauthenticated, type FetchStub } from "@/test/http";

const service = {
  id: "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d",
  name: "billing",
  createdAt: "2026-11-18T09:00:00.000Z",
  openFindings: 0,
  environments: [],
};

/** Answers every request with `answer` and keeps the requests; vite.config.ts undoes the stub after each test. */
function stubFetch(answer: FetchStub): Request[] {
  const requests: Request[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (request: Request) => {
      requests.push(request);
      return answer(request);
    }),
  );
  return requests;
}

function only(requests: Request[]): Request {
  expect(requests).toHaveLength(1);
  return requests[0] as Request;
}

describe("the API client", () => {
  it("sends the CSRF token from the cookie on a change", async () => {
    csrfCookie("token-2");
    const requests = stubFetch(() => json(201, service));

    const created = await ok(api.POST("/api/v1/services", { body: { name: "billing" } }));

    expect(created.name).toBe("billing");
    const request = only(requests);
    expect(request.method).toBe("POST");
    expect(request.headers.get("X-XSRF-TOKEN")).toBe("token-2");
    expect(request.headers.get("Content-Type")).toBe("application/json");
    expect(await request.text()).toBe('{"name":"billing"}');
  });

  it("sends the CSRF token on PUT and DELETE too", async () => {
    csrfCookie("token-3");
    const requests = stubFetch(() => noContent());
    const path = { params: { path: { serviceId: service.id } } };

    await done(api.PUT("/api/v1/services/{serviceId}/alert-subscription", path));
    await done(api.DELETE("/api/v1/services/{serviceId}/alert-subscription", path));

    expect(requests.map((request) => request.method)).toEqual(["PUT", "DELETE"]);
    expect(requests.map((request) => request.headers.get("X-XSRF-TOKEN"))).toEqual(["token-3", "token-3"]);
  });

  it("sends no CSRF token on a read", async () => {
    csrfCookie("token-4");
    const requests = stubFetch(() => json(200, { services: [] }));

    await ok(api.GET("/api/v1/services"));

    expect(only(requests).headers.get("X-XSRF-TOKEN")).toBeNull();
  });

  it("sends a change without a token when there is no CSRF cookie yet", async () => {
    const requests = stubFetch(() => json(201, service));

    await ok(api.POST("/api/v1/services", { body: { name: "billing" } }));

    expect(only(requests).headers.get("X-XSRF-TOKEN")).toBeNull();
  });

  it("asks only the page's own origin, with its cookies", async () => {
    const requests = stubFetch(() => json(200, { services: [] }));

    await ok(api.GET("/api/v1/services"));

    const request = only(requests);
    expect(new URL(request.url).origin).toBe(globalThis.location.origin);
    expect(new URL(request.url).pathname).toBe("/api/v1/services");
    expect(request.credentials).toBe("same-origin");
  });

  it("throws SignedOut on a 401", async () => {
    stubFetch(() => unauthenticated());

    await expect(ok(api.GET("/api/v1/services"))).rejects.toBeInstanceOf(SignedOut);
  });

  it("throws an ApiFailure with the server's code and message on any other error answer", async () => {
    stubFetch(() => apiError(409, "name_taken", "A service with that name exists."));

    const failure = await ok(api.POST("/api/v1/services", { body: { name: "billing" } })).catch((error) => error);

    expect(failure).toBeInstanceOf(ApiFailure);
    expect(failure).toMatchObject({ status: 409, code: "name_taken", message: "A service with that name exists." });
  });

  it("calls an answer that is not the API's error shape internal", async () => {
    stubFetch(() => new Response("<html>Bad gateway</html>", { status: 502, headers: { "Content-Type": "text/html" } }));

    const failure = await ok(api.GET("/api/v1/services")).catch((error) => error);

    expect(failure).toBeInstanceOf(ApiFailure);
    expect(failure).toMatchObject({ status: 502, code: "internal", message: "The service gave an unexpected answer." });
  });

  it("reads the CSRF token among other cookies, and nothing when it is absent", () => {
    expect(csrfToken()).toBeNull();
    document.cookie = "other=1; Path=/";
    csrfCookie("token-5");

    expect(csrfToken()).toBe("token-5");
  });
});
