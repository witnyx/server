import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Schemas } from "@/api/client";
import { describeEvent } from "@/components/FindingEvents";
import { apiError, json, signedIn, stubApi } from "@/test/http";
import { renderRoute } from "@/test/render";

const findingId = "7c1e2f3a-4b5c-4d6e-8f70-81920a3b4c5d";
const serviceId = "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d";

const finding: Schemas["FindingSummary"] = {
  id: findingId,
  serviceId,
  serviceName: "checkout",
  environment: "production",
  ids: ["CVE-2026-12345"],
  packageUrl: "pkg:maven/org.example/lib@1.2.3",
  state: "open",
  exploited: false,
  notAffected: false,
  openedAt: "2026-11-16T07:15:00.000Z",
  closedAt: null,
};

const response: Schemas["ResponseView"] = {
  firstAlertAt: null,
  acknowledgedAt: null,
  closedAt: null,
  timeToAcknowledge: null,
  timeToFix: null,
};

function detail(overrides: Partial<Schemas["FindingDetail"]> = {}): Schemas["FindingDetail"] {
  return {
    finding,
    events: [
      { seq: 3, recordedAt: "2026-11-16T07:15:00.000Z", type: "finding_opened", actorKind: "system", actorName: null, detail: null },
    ],
    knownWhen: [],
    response,
    ...overrides,
  };
}

function page(body: Schemas["FindingDetail"], exports = false) {
  return renderRoute(`/findings/${findingId}`, {
    fetch: stubApi({
      "GET /api/v1/me": json(200, signedIn),
      [`GET /api/v1/findings/${findingId}`]: json(200, body),
      "GET /api/v1/exports/availability": json(200, { enabled: exports }),
    }),
  });
}

/** An event as the server writes it, by `FindingsController`; the details are its exact words. */
function event(seq: number, type: string, actorKind: string, actorName: string | null, detail: string | null): Schemas["FindingEvent"] {
  return { seq, recordedAt: "2026-11-16T07:15:00.000Z", type, actorKind, actorName, detail };
}

describe("the finding page", () => {
  it("shows the finding, its service link, state and times", async () => {
    page(detail());

    expect(await screen.findByRole("link", { name: "checkout" })).toHaveAttribute("href", `/services/${serviceId}`);
    expect(screen.getByRole("heading", { name: "Finding" })).toBeInTheDocument();
    expect(screen.getByText("production")).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-12345")).toBeInTheDocument();
    expect(screen.getByText("pkg:maven/org.example/lib@1.2.3")).toBeInTheDocument();
    expect(screen.getByText("open")).toBeInTheDocument();
    expect(screen.getAllByText("2026-11-16 07:15 UTC")).toHaveLength(2);
    expect(screen.getByText("still open")).toBeInTheDocument();
    expect(screen.queryByText("exploited")).not.toBeInTheDocument();
  });

  it("shows the exploited and not affected badges and the closing time", async () => {
    page(
      detail({
        finding: { ...finding, state: "fixed", exploited: true, notAffected: true, closedAt: "2026-11-17T10:00:00.000Z", packageUrl: null },
      }),
    );

    expect(await screen.findByText("fixed")).toBeInTheDocument();
    expect(screen.getByText("exploited")).toBeInTheDocument();
    expect(screen.getByText("not affected")).toBeInTheDocument();
    expect(screen.getByText("2026-11-17 10:00 UTC")).toBeInTheDocument();
    expect(screen.getByText("not known")).toBeInTheDocument();
  });

  it("names a close as not applicable in words", async () => {
    page(detail({ finding: { ...finding, state: "not_applicable", closedAt: "2026-11-17T10:00:00.000Z" } }));

    expect(await screen.findByText("not applicable")).toBeInTheDocument();
    expect(screen.queryByText("not_applicable")).not.toBeInTheDocument();
  });

  it("tells each event in words, with who did it", async () => {
    page(
      detail({
        events: [
          { seq: 3, recordedAt: "2026-11-16T07:15:00.000Z", type: "finding_opened", actorKind: "system", actorName: null, detail: "exploited when opened" },
          {
            seq: 4,
            recordedAt: "2026-11-16T07:15:30.000Z",
            type: "not_affected_recorded",
            actorKind: "system",
            actorName: null,
            detail: "the report of deploy 66666666-7777-4888-9999-000000000000 marks it not affected",
          },
          { seq: 5, recordedAt: "2026-11-16T07:16:00.000Z", type: "alert_sent", actorKind: "person", actorName: "Ada Lovelace", detail: "delivery accepted, reason new" },
          { seq: 6, recordedAt: "2026-11-16T07:17:00.000Z", type: "alert_sent", actorKind: "erased", actorName: null, detail: "delivery failed, reason exploited" },
          { seq: 7, recordedAt: "2026-11-16T08:00:00.000Z", type: "alert_acknowledged", actorKind: "person", actorName: "Grace Hopper", detail: null },
          { seq: 8, recordedAt: "2026-11-16T09:00:00.000Z", type: "alert_acknowledged", actorKind: "erased", actorName: null, detail: null },
          { seq: 9, recordedAt: "2026-11-17T10:00:00.000Z", type: "fixed", actorKind: "system", actorName: null, detail: "by deploy 11111111-2222-4333-8444-555555555555" },
        ],
      }),
    );

    const table = await screen.findByRole("table", { name: "Events" });
    const rows = within(table).getAllByRole("row").slice(1);
    const text = rows.map((row) => within(row).getAllByRole("cell").map((cell) => cell.textContent));
    expect(text).toEqual([
      ["2026-11-16 07:15 UTC", "Finding opened, already known to be exploited", "The system"],
      ["2026-11-16 07:15 UTC", "Marked not affected by the report of deploy 66666666-7777-4888-9999-000000000000", "The system"],
      ["2026-11-16 07:16 UTC", "Alert email: delivery accepted, reason new", "Sent to Ada Lovelace"],
      ["2026-11-16 07:17 UTC", "Alert email: delivery failed, reason exploited", "Sent to erased person"],
      ["2026-11-16 08:00 UTC", "Alert acknowledged", "Grace Hopper"],
      ["2026-11-16 09:00 UTC", "Alert acknowledged", "erased person"],
      ["2026-11-17 10:00 UTC", "Closed as fixed by deploy 11111111-2222-4333-8444-555555555555", "The system"],
    ]);
  });

  it("reads each detail by the server's exact words, and nothing else as a known one", () => {
    expect(describeEvent(event(1, "finding_opened", "system", null, null))).toBe("Finding opened");
    expect(describeEvent(event(1, "finding_opened", "system", null, "exploited when opened"))).toBe(
      "Finding opened, already known to be exploited",
    );
    expect(describeEvent(event(1, "finding_opened", "system", null, "exploited"))).toBe("Finding opened: exploited");
    expect(describeEvent(event(2, "not_affected_recorded", "system", null, "marks it not affected"))).toBe(
      "Marked not affected by a report",
    );
    expect(describeEvent(event(2, "not_affected_recorded", "system", null, null))).toBe("Marked not affected by a report");
    expect(describeEvent(event(9, "not_applicable", "system", null, "by deploy 11111111-2222-4333-8444-555555555555"))).toBe(
      "Closed as not applicable by deploy 11111111-2222-4333-8444-555555555555",
    );
    expect(describeEvent(event(9, "not_applicable", "system", null, null))).toBe("Closed as not applicable");
    expect(describeEvent(event(9, "removed", "system", null, "by deploy x"))).toBe("Closed as removed by deploy x");
  });

  it("shows known-when rows with day precision and grades, and explains the grades", async () => {
    page(
      detail({
        knownWhen: [
          { source: "osv", kind: "listed", at: "2026-11-10T00:00:00.000Z", dayPrecision: true, grade: "reconstructed" },
          { source: "cisa-kev", kind: "listed", at: "2026-11-12T08:30:00.000Z", dayPrecision: false, grade: "observed" },
          { source: "cisa-kev", kind: "exploited", at: "2026-11-13T00:00:00.000Z", dayPrecision: true, grade: "observed" },
        ],
      }),
    );

    const table = await screen.findByRole("table", { name: "Known when" });
    const rows = within(table).getAllByRole("row").slice(1);
    const text = rows.map((row) => within(row).getAllByRole("cell").map((cell) => cell.textContent));
    expect(text).toEqual([
      ["osv", "Listed", "2026-11-10", "Reconstructed"],
      ["cisa-kev", "Listed", "2026-11-12 08:30 UTC", "Observed"],
      ["cisa-kev", "Exploited", "2026-11-13", "Observed"],
    ]);
    expect(screen.getByText(/Observed means a snapshot taken at the time says it/)).toBeInTheDocument();
  });

  it("says when no source is recorded", async () => {
    page(detail());

    expect(await screen.findByText("No source has been recorded as listing this vulnerability.")).toBeInTheDocument();
  });

  it("shows the response times", async () => {
    page(
      detail({
        response: {
          firstAlertAt: "2026-11-16T07:16:00.000Z",
          acknowledgedAt: "2026-11-16T08:00:00.000Z",
          closedAt: "2026-11-17T10:00:00.000Z",
          timeToAcknowledge: "PT44M",
          timeToFix: "PT26H44M",
        },
      }),
    );

    expect(await screen.findByText("44 min")).toBeInTheDocument();
    expect(screen.getByText("1 d 2 h 44 min")).toBeInTheDocument();
    expect(screen.getByText("2026-11-16 07:16 UTC")).toBeInTheDocument();
  });

  it("says what is not there yet in the response times", async () => {
    page(detail());

    expect(await screen.findByText("none yet")).toBeInTheDocument();
    expect(screen.getAllByText("not yet")).toHaveLength(4);
  });

  it("offers the export for the finding's identifier", async () => {
    const { container } = page(detail(), true);

    await screen.findByRole("button", { name: "Export dossier" });
    expect(screen.getByRole("heading", { name: "Export a dossier" })).toBeInTheDocument();
    expect(container.querySelector<HTMLInputElement>("input[name=scope]")?.value).toBe("vulnerability");
    expect(container.querySelector<HTMLInputElement>("input[name=vulnerability]")?.value).toBe("CVE-2026-12345");
    expect(screen.getByText("CVE-2026-12345", { selector: "form span" })).toBeInTheDocument();
    expect(screen.getByText(/^Dossier for/)).toHaveTextContent("Dossier for CVE-2026-12345");
  });

  it("says exports are not available yet when they are off", async () => {
    page(detail());

    expect(await screen.findByText("Exports are not available yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Export dossier" })).not.toBeInTheDocument();
  });

  it("lets the person choose among several identifiers for the export", async () => {
    const { user, container } = renderRoute(`/findings/${findingId}`, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET /api/v1/findings/${findingId}`]: json(200, detail({ finding: { ...finding, ids: ["CVE-2026-12345", "GHSA-abcd-efgh-ijkl"] } })),
        "GET /api/v1/exports/availability": json(200, { enabled: true }),
      }),
    });

    const select = await screen.findByRole("combobox", { name: "Vulnerability" });
    await screen.findByRole("button", { name: "Export dossier" });
    expect(container.querySelector<HTMLInputElement>("input[name=vulnerability]")?.value).toBe("CVE-2026-12345");
    await user.selectOptions(select, "GHSA-abcd-efgh-ijkl");
    expect(container.querySelector<HTMLInputElement>("input[name=vulnerability]")?.value).toBe("GHSA-abcd-efgh-ijkl");
  });

  it("shows no choice when there is one identifier", async () => {
    page(detail());

    await screen.findByRole("heading", { name: "Export a dossier" });
    expect(screen.queryByRole("combobox", { name: "Vulnerability" })).not.toBeInTheDocument();
  });

  it("says the finding was not found on a 404", async () => {
    renderRoute(`/findings/${findingId}`, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET /api/v1/findings/${findingId}`]: apiError(404, "not_found", "Not found."),
      }),
    });

    expect(await screen.findByRole("status")).toHaveTextContent("This finding was not found");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Finding" })).toBeInTheDocument();
  });

  it("says the finding could not be loaded on any other failure", async () => {
    renderRoute(`/findings/${findingId}`, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET /api/v1/findings/${findingId}`]: apiError(500, "internal", "Something went wrong."),
      }),
    });

    expect(await screen.findByRole("status")).toHaveTextContent("The finding could not be loaded. Please try again later.");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows the server's sentence when the workspace's history is too large to read", async () => {
    const sentence =
      "this workspace's history is larger than this server reads at once; the operator can raise witnyx.limits.max-history-entries";
    renderRoute(`/findings/${findingId}`, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET /api/v1/findings/${findingId}`]: apiError(503, "history_too_large", sentence),
      }),
    });

    expect(await screen.findByRole("status")).toHaveTextContent(sentence);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows text from outside as text, never as markup", async () => {
    const { container } = page(
      detail({
        finding: { ...finding, serviceName: "<img src=x onerror=alert(1)>", environment: "<b>prod</b>", packageUrl: "pkg:npm/<script>alert(1)</script>" },
        events: [
          { seq: 3, recordedAt: "2026-11-16T07:15:00.000Z", type: "alert_acknowledged", actorKind: "person", actorName: "<i>Eve</i>", detail: null },
        ],
      }),
    );

    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(screen.getByText("<b>prod</b>")).toBeInTheDocument();
    expect(screen.getByText("pkg:npm/<script>alert(1)</script>")).toBeInTheDocument();
    expect(screen.getByText("<i>Eve</i>")).toBeInTheDocument();
    expect(container.querySelector("main img, main b, main i, main script")).toBeNull();
  });
});
