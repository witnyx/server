import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { api, ok } from "@/api/client";
import { queryKeys } from "@/api/queries";
import { apiError, csrfCookie, json, noContent, signedIn, stubApi, unauthenticated } from "@/test/http";
import { renderRoute } from "@/test/render";

const serviceId = "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d";

/** The footer's links (plan C5B2, ruling 12): the server's addresses, which redirect to the website. */
const legalPages = [
  ["Privacy notice", "/legal/privacy"],
  ["Processing agreement", "/legal/processing-agreement"],
  ["Sub-processors", "/legal/sub-processors"],
];

/** The links in the footer's "Legal pages" navigation, in order, as [name, href]. */
function legalLinks() {
  const footer = screen.getByRole("navigation", { name: "Legal pages" });
  return within(footer)
    .getAllByRole("link")
    .map((link) => [link.textContent, link.getAttribute("href")]);
}

/** What `GET /api/v1/instance` answers, with no contact. */
function instance(legalPages: boolean): Response {
  return json(200, { operatorContact: null, legalPages });
}

const demoBanner =
  "Demo: sample data that is deleted when the demo stops. The vulnerability data is a recording, not live.";

/** What `GET /api/v1/instance` answers on a demo. */
function demoInstance(): Response {
  return json(200, { operatorContact: null, legalPages: false, demo: true });
}

describe("the shell", () => {
  it("offers to sign in when no one is signed in", async () => {
    renderRoute("/", { fetch: stubApi({ "GET /api/v1/me": unauthenticated() }) });

    const signIn = await screen.findByRole("link", { name: "Sign in" });
    expect(signIn).toHaveAttribute("href", "/oauth2/authorization/oidc");
    expect(screen.getByRole("heading", { name: "Sign in to Witnyx" })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sign out" })).not.toBeInTheDocument();
  });

  it("says the account is not invited after a refused sign-in", async () => {
    renderRoute("/?signin=not-invited", { fetch: stubApi({ "GET /api/v1/me": unauthenticated() }) });

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This account is not invited. Sign-in is by invitation: ask the person who runs this server to invite the email address you sign in with.",
    );
    expect(screen.queryByRole("link", { name: /@/ })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/oauth2/authorization/oidc");
  });

  it("names the operator's contact, as a mailto link, when the instance has one", async () => {
    renderRoute("/?signin=not-invited", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/instance": json(200, { operatorContact: "owner@example.com", legalPages: false }),
      }),
    });

    const link = await screen.findByRole("link", { name: "owner@example.com" });
    expect(link).toHaveAttribute("href", "mailto:owner@example.com");
    expect(screen.getByRole("alert")).toHaveTextContent(
      "This account is not invited. Sign-in is by invitation: write to owner@example.com to be invited with the email address you sign in with.",
    );
  });

  it("says the sign-in did not complete after a failed sign-in", async () => {
    renderRoute("/?signin=failed", { fetch: stubApi({ "GET /api/v1/me": unauthenticated() }) });

    expect(await screen.findByRole("alert")).toHaveTextContent("The sign-in did not complete. Please try again.");
    expect(screen.getByRole("link", { name: "Sign in" })).toBeInTheDocument();
  });

  it("ignores any other sign-in outcome in the address", async () => {
    renderRoute("/?signin=%3Cb%3Eexpired%3C%2Fb%3E", { fetch: stubApi({ "GET /api/v1/me": unauthenticated() }) });

    await screen.findByRole("link", { name: "Sign in" });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByText(/expired/)).not.toBeInTheDocument();
  });

  it("shows the tenant, the person, the sign-out button and the page when signed in", async () => {
    renderRoute("/", { fetch: stubApi({ "GET /api/v1/me": json(200, signedIn) }) });

    expect(await screen.findByRole("heading", { name: "Services" })).toBeInTheDocument();
    expect(screen.getByText("Acme Analytics")).toBeInTheDocument();
    expect(screen.getByText("Ada Lovelace")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeEnabled();
    expect(screen.getByRole("link", { name: "Witnyx" })).toHaveAttribute("href", "/");
    expect(screen.queryByRole("link", { name: "Sign in" })).not.toBeInTheDocument();
  });

  it("shows the signed-in pages even when the address still names a sign-in outcome", async () => {
    renderRoute("/?signin=failed", { fetch: stubApi({ "GET /api/v1/me": json(200, signedIn) }) });

    expect(await screen.findByRole("heading", { name: "Services" })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it.each([
    [`/services/${serviceId}`, "Service"],
    [`/services/${serviceId}/keys`, "Upload keys"],
    [`/findings/${serviceId}`, "Finding"],
  ])("shows the page at %s under the shell", async (path, heading) => {
    renderRoute(path, { fetch: stubApi({ "GET /api/v1/me": json(200, signedIn) }) });

    expect(await screen.findByRole("heading", { name: heading })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
  });

  it("says when the service cannot be reached, and tries again when asked", async () => {
    let asked = 0;
    const { user } = renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": () => {
          asked += 1;
          return asked === 1 ? apiError(500, "internal", "Something went wrong.") : json(200, signedIn);
        },
      }),
    });

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Witnyx could not be reached. Please try again later.",
    );
    await user.click(screen.getByRole("button", { name: "Try again" }));

    expect(await screen.findByRole("heading", { name: "Services" })).toBeInTheDocument();
    expect(asked).toBe(2);
  });

  it("signs out with the CSRF header, then shows signed out", async () => {
    csrfCookie("token-1");
    const { user, requests } = renderRoute("/", {
      fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), "POST /logout": noContent() }),
    });

    await user.click(await screen.findByRole("button", { name: "Sign out" }));

    expect(await screen.findByRole("link", { name: "Sign in" })).toBeInTheDocument();
    expect(screen.queryByText("Ada Lovelace")).not.toBeInTheDocument();
    const logout = requests.filter((request) => new URL(request.url).pathname === "/logout");
    expect(logout).toHaveLength(1);
    expect(logout[0]?.method).toBe("POST");
    expect(logout[0]?.headers.get("X-XSRF-TOKEN")).toBe("token-1");
    expect(new URL(logout[0]?.url ?? "").origin).toBe(globalThis.location.origin);
  });

  it("stays signed in and says so when signing out fails", async () => {
    const { user } = renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "POST /logout": apiError(403, "csrf", "The CSRF token is missing or wrong."),
      }),
    });

    await user.click(await screen.findByRole("button", { name: "Sign out" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Signing out did not complete. Please try again.");
    expect(screen.getByText("Ada Lovelace")).toBeInTheDocument();
  });

  it("returns to signed out when a later read answers 401, and forgets what it read", async () => {
    const { queryClient } = renderRoute("/", {
      fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), "GET /api/v1/services": unauthenticated() }),
    });
    await screen.findByRole("heading", { name: "Services" });
    queryClient.setQueryData(queryKeys.service(serviceId), { name: "kept from before" });

    await queryClient
      .fetchQuery({ queryKey: queryKeys.services, queryFn: () => ok(api.GET("/api/v1/services")) })
      .catch(() => undefined);

    expect(await screen.findByRole("link", { name: "Sign in" })).toBeInTheDocument();
    expect(queryClient.getQueryData(queryKeys.me)).toBeNull();
    expect(queryClient.getQueryData(queryKeys.service(serviceId))).toBeUndefined();
  });

  it("returns to signed out when a later change answers 401", async () => {
    const { queryClient } = renderRoute("/", {
      fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), "POST /api/v1/services": unauthenticated() }),
    });
    await screen.findByRole("heading", { name: "Services" });

    await queryClient
      .getMutationCache()
      .build(queryClient, { mutationFn: () => ok(api.POST("/api/v1/services", { body: { name: "billing" } })) })
      .execute(undefined)
      .catch(() => undefined);

    expect(await screen.findByRole("link", { name: "Sign in" })).toBeInTheDocument();
  });

  it("shows names from outside as text, never as markup", async () => {
    const { container } = renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, {
          ...signedIn,
          displayName: "<img src=x onerror=alert(1)>",
          tenant: { ...signedIn.tenant, name: "<b>Acme</b><script>alert(2)</script>" },
        }),
      }),
    });

    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(screen.getByText("<b>Acme</b><script>alert(2)</script>")).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
  });

  it("links to the three legal pages from the signed-out page", async () => {
    renderRoute("/?signin=not-invited", {
      fetch: stubApi({ "GET /api/v1/me": unauthenticated(), "GET /api/v1/instance": instance(true) }),
    });

    expect(await screen.findByRole("heading", { name: "Sign in to Witnyx" })).toBeInTheDocument();
    await screen.findByRole("navigation", { name: "Legal pages" });
    expect(legalLinks()).toEqual(legalPages);
  });

  it.each(["/", `/services/${serviceId}`, `/services/${serviceId}/keys`, `/findings/${serviceId}`])(
    "links to the three legal pages from the signed-in page at %s",
    async (path) => {
      renderRoute(path, {
        fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), "GET /api/v1/instance": instance(true) }),
      });

      expect(await screen.findByRole("button", { name: "Sign out" })).toBeInTheDocument();
      await screen.findByRole("navigation", { name: "Legal pages" });
      expect(legalLinks()).toEqual(legalPages);
    },
  );

  it.each([
    ["the instance says there are no legal pages", { "GET /api/v1/instance": instance(false) }],
    ["the instance cannot be read", {}],
  ])("shows no legal pages navigation when %s", async (_name, answers) => {
    renderRoute("/", { fetch: stubApi({ "GET /api/v1/me": unauthenticated(), ...answers }) });

    expect(await screen.findByRole("heading", { name: "Sign in to Witnyx" })).toBeInTheDocument();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("navigation", { name: "Legal pages" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Privacy notice" })).not.toBeInTheDocument();
  });

  it("shows no footer when it cannot learn who is signed in", async () => {
    renderRoute("/", { fetch: stubApi({ "GET /api/v1/me": apiError(500, "internal", "Something went wrong.") }) });

    expect(await screen.findByRole("alert")).toHaveTextContent("Witnyx could not be reached.");
    expect(screen.queryByRole("navigation", { name: "Legal pages" })).not.toBeInTheDocument();
  });

  it.each([
    ["loading", { "GET /api/v1/me": () => new Promise<Response>(() => undefined) }],
    ["an error", { "GET /api/v1/me": apiError(500, "internal", "Something went wrong.") }],
    ["signed out", { "GET /api/v1/me": unauthenticated() }],
    ["the sign-up page", { "GET /api/v1/me": unauthenticated() }, "/signup"],
    ["signed in", { "GET /api/v1/me": json(200, signedIn) }],
  ])("shows the demo banner in every state: %s", async (_state, answers, path = "/") => {
    renderRoute(path, { fetch: stubApi({ ...answers, "GET /api/v1/instance": demoInstance() }) });

    expect(await screen.findByText(demoBanner)).toBeInTheDocument();
    expect(screen.getAllByText(demoBanner)).toHaveLength(1);
  });

  it.each([
    ["the instance says it is not a demo", { "GET /api/v1/instance": instance(false) }],
    ["the instance cannot be read", {}],
  ])("shows no demo banner when %s", async (_name, answers) => {
    renderRoute("/", { fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), ...answers }) });

    expect(await screen.findByRole("button", { name: "Sign out" })).toBeInTheDocument();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByText(/^Demo:/)).not.toBeInTheDocument();
  });
});
