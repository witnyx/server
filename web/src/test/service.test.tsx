import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { apiError, csrfCookie, json, noContent, signedIn, stubApi } from "@/test/http";
import { renderRoute } from "@/test/render";

const serviceId = "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d";
const findingId = "7c8d9e0f-1a2b-4c3d-8e4f-5a6b7c8d9e0f";
const path = `/services/${serviceId}`;

function detail(alerts: string, name = "billing-api") {
  return {
    id: serviceId,
    name,
    createdAt: "2026-11-01T08:00:00.000Z",
    openFindings: 1,
    alerts,
    environments: [{ name: "production", lastDeployAt: "2026-11-17T14:30:12.000Z", lastDeploySeq: 41 }],
  };
}

const finding = {
  id: findingId,
  serviceId,
  serviceName: "billing-api",
  environment: "production",
  ids: ["CVE-2026-1234", "GHSA-abcd-efgh-ijkl"],
  packageUrl: "pkg:maven/org.example/lib@1.2.3",
  state: "open",
  exploited: true,
  notAffected: false,
  openedAt: "2026-11-16T10:00:00.000Z",
  closedAt: null,
};

function deployEvent(seq: number, environment = "production") {
  return {
    seq,
    recordedAt: "2026-11-17T14:30:12.000Z",
    kind: "deploy",
    gap: null,
    deploy: {
      id: `8d9e0f1a-2b3c-4d4e-8f5a-6b7c8d9e0f${String(seq).padStart(2, "0")}`,
      environment,
      event: "deploy",
      commit: "9f8e7d6c5b4a",
      reportedAt: "2026-11-17T14:29:00.000Z",
      sbomFormat: "cyclonedx-json",
      components: 212,
      report: true,
      apiKeyPrefix: "wx_ab12cd34",
    },
  };
}

const gapEvent = {
  seq: 40,
  recordedAt: "2026-11-17T10:00:00.000Z",
  kind: "upload_gap",
  deploy: null,
  gap: { environment: "production", event: "deploy", commit: "1a2b3c4d5e6f", failedAt: "2026-11-17T09:58:00.000Z", reason: "timeout" },
};

type Options = {
  alerts?: string;
  findings?: unknown[];
  timeline?: (request: Request) => Response;
  service?: Response;
};

function stub(options: Options = {}) {
  return stubApi({
    "GET /api/v1/me": json(200, signedIn),
    "GET /api/v1/services/5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d": options.service ?? json(200, detail(options.alerts ?? "off")),
    "GET /api/v1/findings": json(200, { findings: options.findings ?? [] }),
    "GET /api/v1/services/5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d/timeline":
      options.timeline ?? (() => json(200, { events: [], nextBefore: null })),
    "GET /api/v1/exports/availability": json(200, { enabled: false }),
    "PUT /api/v1/services/5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d/alert-subscription": noContent(),
    "DELETE /api/v1/services/5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d/alert-subscription": noContent(),
  });
}

describe("the service page", () => {
  it("shows the service, its environments, the keys link and the export form", async () => {
    renderRoute(path, { fetch: stub() });

    expect(await screen.findByRole("heading", { name: "billing-api" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Service" })).toBeInTheDocument();
    expect(screen.getByText("production: last deploy 2026-11-17 14:30 UTC")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Upload keys" })).toHaveAttribute("href", `/services/${serviceId}/keys`);
    expect(screen.getByRole("heading", { name: "Export a dossier" })).toBeInTheDocument();
  });

  it("says so when the service has no deploys, findings or timeline", async () => {
    renderRoute(path, {
      fetch: stub({ service: json(200, { ...detail("off"), environments: [] }) }),
    });

    expect(await screen.findByText("No open findings.")).toBeInTheDocument();
    expect(screen.getAllByText("No deploys yet.")).toHaveLength(2);
  });

  it("lists the open findings with links and badges", async () => {
    const other = { ...finding, id: "9e0f1a2b-3c4d-4e5f-8a6b-7c8d9e0f1a2b", ids: ["CVE-2026-9999"], exploited: false, notAffected: true, state: "acknowledged", packageUrl: null };
    const { requests } = renderRoute(path, { fetch: stub({ findings: [finding, other] }) });

    const link = await screen.findByRole("link", { name: "CVE-2026-1234, GHSA-abcd-efgh-ijkl" });
    expect(link).toHaveAttribute("href", `/findings/${findingId}`);
    const row = link.closest("tr") as HTMLElement;
    expect(within(row).getByText("Exploited")).toBeInTheDocument();
    expect(within(row).getByText("open")).toBeInTheDocument();
    expect(within(row).getByText("pkg:maven/org.example/lib@1.2.3")).toBeInTheDocument();
    const otherRow = screen.getByRole("link", { name: "CVE-2026-9999" }).closest("tr") as HTMLElement;
    expect(within(otherRow).getByText("Not affected")).toBeInTheDocument();
    expect(within(otherRow).getByText("acknowledged")).toBeInTheDocument();
    expect(within(otherRow).queryByText("Exploited")).not.toBeInTheDocument();
    expect(within(otherRow).getByText("unknown package")).toBeInTheDocument();
    const asked = requests.find((request) => new URL(request.url).pathname === "/api/v1/findings");
    expect(new URL(asked?.url ?? "").searchParams.get("service")).toBe(serviceId);
  });

  it("shows a gap as a gap, among the deploys, newest first", async () => {
    renderRoute(path, {
      fetch: stub({ timeline: () => json(200, { events: [deployEvent(41), gapEvent, deployEvent(39)], nextBefore: null }) }),
    });

    await screen.findByText("Upload gap");
    const items = screen.getAllByRole("listitem").filter((item) => item.closest("ol") !== null) as [HTMLElement, HTMLElement, HTMLElement];
    expect(items).toHaveLength(3);
    expect(within(items[0]).getByText("Deploy")).toBeInTheDocument();
    expect(within(items[0]).getByText(/Commit 9f8e7d6c5b4a\./)).toBeInTheDocument();
    expect(within(items[1]).getByText("Upload gap")).toBeInTheDocument();
    expect(within(items[1]).getByText("A deploy upload for production failed in your CI and was not received.")).toBeInTheDocument();
    expect(within(items[1]).getByText(/Failed at 2026-11-17 09:58 UTC\. Reason given: timeout\./)).toBeInTheDocument();
    expect(within(items[2]).queryByText("Upload gap")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Show older" })).not.toBeInTheDocument();
  });

  it("shows older events when asked, with the page's nextBefore", async () => {
    const befores: (string | null)[] = [];
    const { user } = renderRoute(path, {
      fetch: stub({
        timeline: (request) => {
          const before = new URL(request.url).searchParams.get("before");
          befores.push(before);
          return before === null
            ? json(200, { events: [deployEvent(41)], nextBefore: 41 })
            : json(200, { events: [deployEvent(30, "staging")], nextBefore: null });
        },
      }),
    });

    await user.click(await screen.findByRole("button", { name: "Show older" }));

    expect(await screen.findByText("staging")).toBeInTheDocument();
    expect(befores).toEqual([null, "41"]);
    expect(screen.getAllByRole("listitem").filter((item) => item.closest("ol") !== null)).toHaveLength(2);
    expect(screen.queryByRole("button", { name: "Show older" })).not.toBeInTheDocument();
  });

  it("turns the alert switch on with PUT and the CSRF header, then off with DELETE", async () => {
    csrfCookie("tok-2");
    let alerts = "off";
    const base = stub();
    const { user, requests } = renderRoute(path, {
      fetch: async (request) => {
        const url = new URL(request.url).pathname;
        if (request.method === "GET" && url === `/api/v1/services/${serviceId}`) {
          return json(200, detail(alerts));
        }
        if (url.endsWith("/alert-subscription")) {
          alerts = request.method === "PUT" ? "on" : "off";
        }
        return base(request);
      },
    });

    const toggle = await screen.findByRole("switch", { name: "Email me about new findings in this service" });
    expect(toggle).not.toBeChecked();
    await user.click(toggle);
    await user.click(await screen.findByRole("switch", { name: /Email me/, checked: true }));
    await screen.findByRole("switch", { name: /Email me/, checked: false });

    const changes = requests.filter((request) => request.method !== "GET");
    expect(changes.map((request) => request.method)).toEqual(["PUT", "DELETE"]);
    expect(changes.map((request) => request.headers.get("X-XSRF-TOKEN"))).toEqual(["tok-2", "tok-2"]);
  });

  it("shows alerts on for all services as read-only", async () => {
    renderRoute(path, { fetch: stub({ alerts: "all-services" }) });

    const toggle = await screen.findByRole("switch", { name: "Email me about new findings in this service" });
    expect(toggle).toBeChecked();
    expect(toggle).toBeDisabled();
    expect(screen.getByText("On for all services")).toBeInTheDocument();
  });

  it("says when the alert setting was not changed", async () => {
    const base = stub();
    const { user } = renderRoute(path, {
      fetch: (request) => (request.method === "PUT" ? apiError(404, "not_found", "Not found.") : base(request)),
    });

    await user.click(await screen.findByRole("switch", { name: /Email me/ }));

    expect(await screen.findByRole("alert")).toHaveTextContent("The alert setting was not changed. Please try again.");
  });

  it("says the service was not found on a 404", async () => {
    renderRoute(path, { fetch: stub({ service: apiError(404, "not_found", "Not found.") }) });

    expect(await screen.findByText("This service was not found")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Timeline" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Export a dossier" })).not.toBeInTheDocument();
  });

  it("shows names, commits, packages and reasons from outside as text", async () => {
    const hostile = "<img src=x onerror=alert(1)>";
    const { container } = renderRoute(path, {
      fetch: stub({
        service: json(200, detail("off", hostile)),
        findings: [{ ...finding, packageUrl: "<b>pkg</b>", environment: "<i>env</i>" }],
        timeline: () =>
          json(200, {
            events: [{ ...gapEvent, gap: { ...gapEvent.gap, commit: "<u>c</u>", reason: "<script>x</script>" } }],
            nextBefore: null,
          }),
      }),
    });

    expect(await screen.findByRole("heading", { name: hostile })).toBeInTheDocument();
    expect(await screen.findByText("<b>pkg</b>")).toBeInTheDocument();
    expect(screen.getByText(/<u>c<\/u>/)).toBeInTheDocument();
    expect(screen.getByText(/<script>x<\/script>/)).toBeInTheDocument();
    for (const tag of ["img", "b", "i", "u", "script"]) {
      expect(container.querySelector(`main ${tag}`)).toBeNull();
    }
  });
});
