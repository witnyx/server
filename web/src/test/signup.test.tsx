import { screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { apiError, csrfCookie, json, signedIn, stubApi, unauthenticated } from "@/test/http";
import { renderRoute } from "@/test/render";

/** What `GET /api/v1/signup` answers while the session holds a sign-up (plan M7). */
const terms = {
  termsUrl: "https://witnyx.dev/beta-terms.html",
  termsVersion: "2027-01-15",
  dpaUrl: "https://witnyx.dev/processing-agreement.html",
  dpaVersion: "2027-01-16",
};

const TERMS_BOX = "I accept the beta terms, version 2027-01-15.";
const DPA_BOX = "I accept the processing agreement, version 2027-01-16, for the personal data my workspace holds.";

describe("the sign-up page", () => {
  it("asks for two names and offers two unticked boxes, each linking its document and naming its version", async () => {
    renderRoute("/signup", {
      fetch: stubApi({ "GET /api/v1/me": unauthenticated(), "GET /api/v1/signup": json(200, terms) }),
    });

    expect(await screen.findByRole("heading", { name: "Create your workspace" })).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Workspace name" })).toHaveValue("");
    expect(screen.getByRole("textbox", { name: "Your name" })).toHaveValue("");
    expect(screen.getByRole("checkbox", { name: TERMS_BOX })).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: DPA_BOX })).not.toBeChecked();
    expect(screen.getByRole("link", { name: "beta terms" })).toHaveAttribute("href", terms.termsUrl);
    expect(screen.getByRole("link", { name: "processing agreement" })).toHaveAttribute("href", terms.dpaUrl);
    expect(screen.getByRole("link", { name: "beta terms" })).toHaveAccessibleDescription("(opens in a new tab)");
    expect(screen.getByRole("link", { name: "processing agreement" })).toHaveAccessibleDescription(
      "(opens in a new tab)",
    );
    expect(screen.queryByRole("link", { name: "Sign in" })).not.toBeInTheDocument();
  });

  it("sends nothing until both boxes are ticked", async () => {
    const { user, requests } = renderRoute("/signup", {
      fetch: stubApi({ "GET /api/v1/me": unauthenticated(), "GET /api/v1/signup": json(200, terms) }),
    });
    await user.type(await screen.findByRole("textbox", { name: "Workspace name" }), "Acme");
    await user.type(screen.getByRole("textbox", { name: "Your name" }), "Dana Example");
    await user.click(screen.getByRole("checkbox", { name: TERMS_BOX }));

    await user.click(screen.getByRole("button", { name: "Create your workspace" }));

    expect(await screen.findByText("Accept the processing agreement to continue.")).toBeInTheDocument();
    expect(requests.filter((request) => request.method === "POST")).toHaveLength(0);
  });

  it("sends the names and both versions with the CSRF token, then shows the first steps", async () => {
    csrfCookie("tok-7");
    const me = { ...signedIn, displayName: "Dana Example", tenant: { ...signedIn.tenant, name: "Acme" } };
    const { user, requests } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/signup": json(200, terms),
        "POST /api/v1/signup": json(201, me),
        "GET /api/v1/services": json(200, { services: [] }),
      }),
    });
    await user.type(await screen.findByRole("textbox", { name: "Workspace name" }), "Acme");
    await user.type(screen.getByRole("textbox", { name: "Your name" }), "Dana Example");
    await user.click(screen.getByRole("checkbox", { name: TERMS_BOX }));
    await user.click(screen.getByRole("checkbox", { name: DPA_BOX }));

    await user.click(screen.getByRole("button", { name: "Create your workspace" }));

    expect(await screen.findByRole("heading", { name: "Your workspace is ready" })).toBeInTheDocument();
    expect(screen.getByText("Acme")).toBeInTheDocument();
    const post = requests.find((request) => request.method === "POST");
    expect(post?.headers.get("X-XSRF-TOKEN")).toBe("tok-7");
    expect(await post?.json()).toEqual({
      workspaceName: "Acme",
      displayName: "Dana Example",
      termsVersion: "2027-01-15",
      dpaVersion: "2027-01-16",
    });
  });

  it("says the beta is full for now and tells the person to ask whoever runs the server, without a contact", async () => {
    const { user } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/signup": json(200, terms),
        "POST /api/v1/signup": apiError(409, "beta_full", "the beta is full for now"),
      }),
    });
    await fillAndSubmit(user);

    expect(await screen.findByText(/The beta is full for now\./)).toHaveTextContent(
      "The beta is full for now. Ask the person who runs this server when there will be room.",
    );
    expect(screen.queryByRole("link", { name: /@/ })).not.toBeInTheDocument();
  });

  it("says the beta is full for now and names the operator's contact when the instance has one", async () => {
    const { user } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/instance": json(200, { operatorContact: "owner@example.com", legalPages: true }),
        "GET /api/v1/signup": json(200, terms),
        "POST /api/v1/signup": apiError(409, "beta_full", "the beta is full for now"),
      }),
    });
    await fillAndSubmit(user);

    expect(await screen.findByText(/The beta is full for now\./)).toHaveTextContent(
      "The beta is full for now. Write to owner@example.com to hear when there is room.",
    );
    expect(screen.getByRole("link", { name: "owner@example.com" })).toHaveAttribute(
      "href",
      "mailto:owner@example.com",
    );
  });

  it("asks to sign in again when the account can sign in", async () => {
    const { user } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/signup": json(200, terms),
        "POST /api/v1/signup": apiError(409, "sign_in_again", "this account can sign in: sign in again"),
      }),
    });
    await fillAndSubmit(user);

    expect(await screen.findByText(/again to continue\./)).toBeInTheDocument();
    expect(screen.queryByText(/can sign in/)).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/oauth2/authorization/oidc");
  });

  it("reads the documents again and unticks both boxes when their versions changed", async () => {
    const { user, requests } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/signup": json(200, terms),
        "POST /api/v1/signup": apiError(409, "versions_changed", "the documents' versions changed: read them again"),
      }),
    });
    await fillAndSubmit(user);

    expect(await screen.findByText(/The documents changed while this page was open\./)).toBeInTheDocument();
    await waitFor(() =>
      expect(
        requests.filter((request) => request.method === "GET" && new URL(request.url).pathname === "/api/v1/signup"),
      ).toHaveLength(2),
    );
    expect(screen.getByRole("checkbox", { name: TERMS_BOX })).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: DPA_BOX })).not.toBeChecked();
  });

  it("tells the names to check when the server refuses them", async () => {
    const { user } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/signup": json(200, terms),
        "POST /api/v1/signup": apiError(400, "bad_request", "workspaceName must be 1 to 200 characters"),
      }),
    });
    await fillAndSubmit(user);

    expect(
      await screen.findByText("Check both names: 1 to 200 characters each, without control characters."),
    ).toBeInTheDocument();
  });

  it("says in fixed words that the workspace could not be created when anything else goes wrong", async () => {
    const { user } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/signup": json(200, terms),
        "POST /api/v1/signup": apiError(500, "internal_error", "something the server says"),
      }),
    });
    await fillAndSubmit(user);

    expect(await screen.findByText("The workspace could not be created. Please try again.")).toBeInTheDocument();
    expect(screen.queryByText(/something the server says/)).not.toBeInTheDocument();
  });

  it("keeps the button disabled while the workspace is being made", async () => {
    let release: () => void = () => undefined;
    const pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { user } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/signup": json(200, terms),
        "POST /api/v1/signup": async () => {
          await pending;
          return apiError(500, "internal_error", "failed");
        },
      }),
    });
    await fillAndSubmit(user);

    await waitFor(() => expect(screen.getByRole("button", { name: "Create your workspace" })).toBeDisabled());
    release();
    await waitFor(() => expect(screen.getByRole("button", { name: "Create your workspace" })).toBeEnabled());
  });

  it("sends the versions it read again when the first ones had changed", async () => {
    const changed = { ...terms, termsVersion: "2027-02-01", dpaVersion: "2027-02-02" };
    let reads = 0;
    let posts = 0;
    const { user, requests } = renderRoute("/signup", {
      fetch: stubApi({
        "GET /api/v1/me": unauthenticated(),
        "GET /api/v1/signup": () => json(200, ++reads === 1 ? terms : changed),
        "POST /api/v1/signup": () =>
          ++posts === 1
            ? apiError(409, "versions_changed", "the documents' versions changed: read them again")
            : json(201, signedIn),
        "GET /api/v1/services": json(200, { services: [] }),
      }),
    });
    await fillAndSubmit(user);
    expect(await screen.findByText(/The documents changed while this page was open\./)).toBeInTheDocument();

    await user.click(await screen.findByRole("checkbox", { name: "I accept the beta terms, version 2027-02-01." }));
    await user.click(
      screen.getByRole("checkbox", {
        name: "I accept the processing agreement, version 2027-02-02, for the personal data my workspace holds.",
      }),
    );
    await user.click(screen.getByRole("button", { name: "Create your workspace" }));

    expect(await screen.findByRole("heading", { name: "Your workspace is ready" })).toBeInTheDocument();
    const sent = await Promise.all(requests.filter((request) => request.method === "POST").map((request) => request.json()));
    expect(sent).toHaveLength(2);
    expect(sent[0]).toMatchObject({ termsVersion: "2027-01-15", dpaVersion: "2027-01-16" });
    expect(sent[1]).toMatchObject({ termsVersion: "2027-02-01", dpaVersion: "2027-02-02" });
  });

  it("says the sign-up has ended when the session holds none", async () => {
    renderRoute("/signup", {
      fetch: stubApi({ "GET /api/v1/me": unauthenticated(), "GET /api/v1/signup": unauthenticated() }),
    });

    expect(await screen.findByText("This sign-up has ended. Sign in again to start over.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/oauth2/authorization/oidc");
  });
});

describe("the first steps", () => {
  it("offers to add a service, then links each service's upload keys", async () => {
    const service = {
      id: "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d",
      name: "billing-api",
      createdAt: "2027-01-20T09:00:00.000Z",
      openFindings: 0,
      environments: [],
    };
    renderRoute("/welcome", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "GET /api/v1/services": json(200, { services: [service] }),
      }),
    });

    expect(await screen.findByRole("heading", { name: "Your workspace is ready" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Add a service" })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "Upload keys for billing-api" })).toHaveAttribute(
      "href",
      `/services/${service.id}/keys`,
    );
  });
});

/** Fills both names, ticks both boxes and submits. */
async function fillAndSubmit(user: import("@testing-library/user-event").UserEvent) {
  await user.type(await screen.findByRole("textbox", { name: "Workspace name" }), "Acme");
  await user.type(screen.getByRole("textbox", { name: "Your name" }), "Dana Example");
  await user.click(screen.getByRole("checkbox", { name: TERMS_BOX }));
  await user.click(screen.getByRole("checkbox", { name: DPA_BOX }));
  await user.click(screen.getByRole("button", { name: "Create your workspace" }));
}
