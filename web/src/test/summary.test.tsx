import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { apiError, csrfCookie, json, noContent, signedIn, stubApi, unauthenticated } from "@/test/http";
import { renderRoute } from "@/test/render";

const name = "Email me the monthly summary";

/** The home page's answers, with the person's monthly summary `on` or not. */
function home(on: boolean) {
  return {
    "GET /api/v1/me": json(200, { ...signedIn, monthlySummary: on }),
    "GET /api/v1/services": json(200, { services: [] }),
  };
}

function path(request: Request): string {
  return `${request.method} ${new URL(request.url).pathname}`;
}

describe("the monthly summary switch", () => {
  it("shows the person's own setting off, in its own section of the home page", async () => {
    renderRoute("/", { fetch: stubApi(home(false)) });

    const toggle = await screen.findByRole("switch", { name });
    expect(toggle).not.toBeChecked();
    expect(toggle).toBeEnabled();
    const heading = screen.getByRole("heading", { name: "Monthly summary", level: 2 });
    const section = heading.closest("section") as HTMLElement;
    expect(within(section).getByRole("switch", { name })).toBe(toggle);
    expect(within(section).getByText("Off")).toBeInTheDocument();
  });

  it("shows it on when the person gets the summary", async () => {
    renderRoute("/", { fetch: stubApi(home(true)) });

    expect(await screen.findByRole("switch", { name })).toBeChecked();
    expect(screen.getByText("On")).toBeInTheDocument();
  });

  it("turns it on with PUT and the CSRF header, then off with DELETE, reading the person again each time", async () => {
    csrfCookie("tok-3");
    let on = false;
    const { user, requests } = renderRoute("/", {
      fetch: stubApi({
        ...home(false),
        "GET /api/v1/me": () => json(200, { ...signedIn, monthlySummary: on }),
        "PUT /api/v1/summary-subscription": () => {
          on = true;
          return noContent();
        },
        "DELETE /api/v1/summary-subscription": () => {
          on = false;
          return noContent();
        },
      }),
    });

    await user.click(await screen.findByRole("switch", { name, checked: false }));
    await user.click(await screen.findByRole("switch", { name, checked: true }));
    await screen.findByRole("switch", { name, checked: false });

    const changes = requests.filter((request) => request.method !== "GET");
    expect(changes.map(path)).toEqual(["PUT /api/v1/summary-subscription", "DELETE /api/v1/summary-subscription"]);
    expect(changes.map((request) => request.headers.get("X-XSRF-TOKEN"))).toEqual(["tok-3", "tok-3"]);
    expect(requests.map(path).filter((request) => request === "GET /api/v1/me")).toHaveLength(3);
  });

  it("says when the setting was not changed", async () => {
    const { user } = renderRoute("/", {
      fetch: stubApi({ ...home(false), "PUT /api/v1/summary-subscription": apiError(500, "internal", "Oops.") }),
    });

    await user.click(await screen.findByRole("switch", { name }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The monthly summary setting was not changed. Please try again.",
    );
    expect(screen.getByRole("switch", { name })).not.toBeChecked();
  });

  it("returns to the sign-in page when the person is no longer signed in", async () => {
    let gone = false;
    const { user } = renderRoute("/", {
      fetch: stubApi({
        ...home(false),
        "GET /api/v1/me": () => (gone ? unauthenticated() : json(200, signedIn)),
        "PUT /api/v1/summary-subscription": () => {
          gone = true;
          return unauthenticated();
        },
      }),
    });

    await user.click(await screen.findByRole("switch", { name }));

    expect(await screen.findByRole("heading", { name: "Sign in to Witnyx" })).toBeInTheDocument();
    expect(screen.queryByRole("switch", { name })).not.toBeInTheDocument();
  });
});
