import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { apiError, csrfCookie, json, signedIn, stubApi } from "@/test/http";
import { renderRoute } from "@/test/render";

const billing = {
  id: "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d",
  name: "billing-api",
  createdAt: "2026-11-01T08:00:00.000Z",
  openFindings: 3,
  environments: [
    { name: "production", lastDeployAt: "2026-11-17T14:30:12.000Z", lastDeploySeq: 41 },
    { name: "staging", lastDeployAt: "2026-11-18T09:05:00.000Z", lastDeploySeq: 44 },
  ],
};
const web = { ...billing, id: "6b7c8d9e-0f1a-4b2c-8d3e-4f5a6b7c8d9e", name: "web-shop", openFindings: 0, environments: [] };

describe("the services page", () => {
  it("lists the services with the findings that need attention and each environment's last deploy", async () => {
    renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "GET /api/v1/services": json(200, { services: [billing, web] }),
      }),
    });

    const link = await screen.findByRole("link", { name: "billing-api" });
    expect(link).toHaveAttribute("href", `/services/${billing.id}`);
    expect(screen.getAllByRole("columnheader").map((header) => header.textContent)).toEqual([
      "Service",
      "Need attention",
      "Last deploy",
    ]);
    const row = link.closest("tr") as HTMLElement;
    expect(within(row).getByText("3")).toBeInTheDocument();
    expect(within(row).getByText("production: 2026-11-17 14:30 UTC")).toBeInTheDocument();
    expect(within(row).getByText("staging: 2026-11-18 09:05 UTC")).toBeInTheDocument();
    const second = screen.getByRole("link", { name: "web-shop" }).closest("tr") as HTMLElement;
    expect(within(second).getByText("No deploys yet")).toBeInTheDocument();
  });

  it("says so when there are no services", async () => {
    renderRoute("/", {
      fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), "GET /api/v1/services": json(200, { services: [] }) }),
    });

    expect(await screen.findByText("No services yet. Add your first service below.")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Add a service" })).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("says when the services cannot be read", async () => {
    renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "GET /api/v1/services": apiError(500, "internal", "Something went wrong."),
      }),
    });

    expect(await screen.findByRole("status")).toHaveTextContent("Something went wrong.");
  });

  it("shows names from outside as text", async () => {
    const hostile = { ...billing, name: "<img src=x onerror=alert(1)>", environments: [{ ...billing.environments[0], name: "<b>prod</b>" }] };
    const { container } = renderRoute("/", {
      fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), "GET /api/v1/services": json(200, { services: [hostile] }) }),
    });

    expect(await screen.findByRole("link", { name: "<img src=x onerror=alert(1)>" })).toBeInTheDocument();
    expect(screen.getByText(/<b>prod<\/b>/)).toBeInTheDocument();
    expect(container.querySelector("main img")).toBeNull();
    expect(container.querySelector("main b")).toBeNull();
  });

  it("adds a service, sends the CSRF token, and shows the new list", async () => {
    csrfCookie("tok-1");
    let created = false;
    const { user, requests } = renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "GET /api/v1/services": () => json(200, { services: created ? [web] : [] }),
        "POST /api/v1/services": async (request) => {
          expect(await request.json()).toEqual({ name: "web-shop" });
          created = true;
          return json(201, web);
        },
      }),
    });

    await user.type(await screen.findByRole("textbox", { name: "Service name" }), "web-shop");
    await user.click(screen.getByRole("button", { name: "Add service" }));

    expect(await screen.findByRole("link", { name: "web-shop" })).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Service name" })).toHaveValue("");
    const post = requests.find((request) => request.method === "POST");
    expect(post?.headers.get("X-XSRF-TOKEN")).toBe("tok-1");
    expect(requests.filter((request) => request.url.endsWith("/api/v1/services") && request.method === "GET")).toHaveLength(2);
  });

  it.each([
    ["", "Enter a service name."],
    ["Billing", "Use lowercase letters, digits and hyphens, starting with a letter or digit, up to 63 characters."],
    ["-billing", "Use lowercase letters, digits and hyphens, starting with a letter or digit, up to 63 characters."],
    ["a".repeat(64), "Use lowercase letters, digits and hyphens, starting with a letter or digit, up to 63 characters."],
  ])("refuses the name %j before asking the server", async (name, message) => {
    const { user, requests } = renderRoute("/", {
      fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), "GET /api/v1/services": json(200, { services: [] }) }),
    });

    const input = await screen.findByRole("textbox", { name: "Service name" });
    if (name !== "") {
      await user.type(input, name);
    }
    await user.click(screen.getByRole("button", { name: "Add service" }));

    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(requests.some((request) => request.method === "POST")).toBe(false);
  });

  it("accepts a name of 63 characters", async () => {
    const { user, requests } = renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "GET /api/v1/services": json(200, { services: [] }),
        "POST /api/v1/services": json(201, web),
      }),
    });

    await user.type(await screen.findByRole("textbox", { name: "Service name" }), "a".repeat(63));
    await user.click(screen.getByRole("button", { name: "Add service" }));

    await waitFor(() => expect(requests.some((request) => request.method === "POST")).toBe(true));
    expect(screen.queryByText(/^Use lowercase letters/)).not.toBeInTheDocument();
    expect(screen.queryByText("Enter a service name.")).not.toBeInTheDocument();
  });

  it("shows a taken name as fixed text next to the field", async () => {
    const { user } = renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "GET /api/v1/services": json(200, { services: [billing] }),
        "POST /api/v1/services": apiError(409, "name_taken", "A service with this name exists."),
      }),
    });

    await user.type(await screen.findByRole("textbox", { name: "Service name" }), "billing-api");
    await user.click(screen.getByRole("button", { name: "Add service" }));

    expect(await screen.findByText("A service with this name already exists.")).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Service name" })).toHaveValue("billing-api");
    expect(screen.getByRole("textbox", { name: "Service name" })).toBeInvalid();
  });

  it("shows the server's sentence for a workspace at its limit next to the field", async () => {
    const sentence = "this workspace has reached its limit of 100 services";
    const { user } = renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "GET /api/v1/services": json(200, { services: [billing] }),
        "POST /api/v1/services": apiError(409, "limit_reached", sentence),
      }),
    });

    await user.type(await screen.findByRole("textbox", { name: "Service name" }), "one-more");
    await user.click(screen.getByRole("button", { name: "Add service" }));

    expect(await screen.findByText(sentence)).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Service name" })).toHaveValue("one-more");
    expect(screen.getByRole("textbox", { name: "Service name" })).toBeInvalid();
  });

  it("shows a bad request as fixed text next to the field", async () => {
    const { user } = renderRoute("/", {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        "GET /api/v1/services": json(200, { services: [] }),
        "POST /api/v1/services": apiError(400, "bad_request", "The name is not valid."),
      }),
    });

    await user.type(await screen.findByRole("textbox", { name: "Service name" }), "ok-name");
    await user.click(screen.getByRole("button", { name: "Add service" }));

    expect(await screen.findByText("This name is not valid.")).toBeInTheDocument();
  });
});
