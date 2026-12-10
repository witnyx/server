import { QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createQueryClient } from "@/api/queries";
import { ExportForm, periodProblem, type ExportFormProps } from "@/components/ExportForm";
import { apiError, csrfCookie, json, stubApi } from "@/test/http";

const serviceId = "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d";

type Submitted = { prevented: boolean; fields: Record<string, string>; action: string; method: string; target: string };

/** Records what the form would send; the document listener runs after the page's own handler, then stops the navigation. */
const listeners: EventListener[] = [];

function recordSubmits(): Submitted[] {
  const submits: Submitted[] = [];
  const listener = (event: Event) => {
    const form = event.target as HTMLFormElement;
    submits.push({
      prevented: event.defaultPrevented,
      fields: Object.fromEntries([...new FormData(form).entries()].map(([name, value]) => [name, String(value)])),
      action: form.getAttribute("action") ?? "",
      method: form.method,
      target: form.target,
    });
    event.preventDefault();
  };
  listeners.push(listener);
  document.addEventListener("submit", listener);
  return submits;
}

function renderForm(props: ExportFormProps, availability: Response) {
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => stubApi({ "GET /api/v1/exports/availability": availability })(new Request(input, init))));
  const user = userEvent.setup();
  render(
    <QueryClientProvider client={createQueryClient()}>
      <ExportForm {...props} />
    </QueryClientProvider>,
  );
  return user;
}

const NOW = new Date("2026-11-18T10:00:00.000Z");

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"], now: NOW });
});

/** The CSRF field as the browser reads it when it builds the form's data, after React's render of the submit. */
function csrfField(): string | undefined {
  return document.querySelector<HTMLInputElement>("input[name=_csrf]")?.value;
}

/** Once the form is shown: timers too are faked, so the button's wait runs on the test's clock. */
async function readyWithFakeTimers(): Promise<HTMLElement> {
  const button = await screen.findByRole("button", { name: "Export dossier" });
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"], now: NOW });
  return button;
}

function exportsSent(submits: Submitted[]): number {
  return submits.filter((submit) => !submit.prevented).length;
}

afterEach(() => {
  for (const listener of listeners.splice(0)) {
    document.removeEventListener("submit", listener);
  }
  vi.useRealTimers();
});

describe("periodProblem", () => {
  it.each([
    ["", "2026-11-10", "Choose the first day (From)."],
    ["2026-11-10", "", "Choose the last day (To)."],
    ["12026-11-10", "2026-11-12", "Choose the first day (From)."],
    ["2026-11-10", "2026-11-19", "The last day must not be after today (UTC)."],
    ["2026-11-12", "2026-11-10", "The first day must not be after the last day."],
  ])("refuses from %s to %s", (from, to, message) => {
    expect(periodProblem(from, to, "2026-11-18")).toBe(message);
  });

  it("accepts one day, and a period ending today", () => {
    expect(periodProblem("2026-11-18", "2026-11-18", "2026-11-18")).toBeNull();
    expect(periodProblem("2026-11-01", "2026-11-18", "2026-11-18")).toBeNull();
  });
});

describe("the export form", () => {
  it("says exports are not available yet, with no form, when they are off", async () => {
    renderForm({ scope: "service", serviceId }, json(200, { enabled: false }));

    expect(screen.getByRole("heading", { name: "Export a dossier" })).toBeInTheDocument();
    expect(await screen.findByText("Exports are not available yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Export dossier" })).not.toBeInTheDocument();
    expect(document.querySelector("form")).toBeNull();
  });

  it("keeps its heading and says so when availability cannot be read", async () => {
    renderForm({ scope: "service", serviceId }, apiError(500, "internal", "Something went wrong."));

    expect(await screen.findByText("Exports could not be checked. Please try again later.")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Export a dossier" })).toBeInTheDocument();
    expect(document.querySelector("form")).toBeNull();
  });

  it("is a real form that posts to the exports address in a new tab, with its hidden fields", async () => {
    renderForm({ scope: "service", serviceId }, json(200, { enabled: true }));

    await screen.findByRole("button", { name: "Export dossier" });
    const form = document.querySelector("form");
    expect(form).toHaveAttribute("method", "post");
    expect(form).toHaveAttribute("action", "/api/v1/exports");
    expect(form).toHaveAttribute("target", "_blank");
    expect(form?.querySelector<HTMLInputElement>("input[name=scope]")).toHaveValue("service");
    expect(form?.querySelector<HTMLInputElement>("input[name=service]")).toHaveValue(serviceId);
    expect(form?.querySelector("input[name=vulnerability]")).toBeNull();
    expect(screen.getByLabelText("From")).toHaveAttribute("type", "date");
    expect(screen.getByLabelText("To")).toHaveAttribute("max", "2026-11-18");
    expect(screen.getByLabelText("From")).toHaveAccessibleDescription("First day included");
    expect(screen.getByLabelText("To")).toHaveAccessibleDescription("Last day included, in UTC");
    expect(screen.getByText(/opens in a new tab as a zip file/)).toBeInTheDocument();
    expect(screen.getByText(/evidence record/)).toBeInTheDocument();
  });

  it("sends the service, both days and the current CSRF cookie", async () => {
    const submits = recordSubmits();
    csrfCookie("first");
    const user = renderForm({ scope: "service", serviceId }, json(200, { enabled: true }));
    await screen.findByRole("button", { name: "Export dossier" });
    await user.type(screen.getByLabelText("From"), "2026-11-14");
    await user.type(screen.getByLabelText("To"), "2026-11-15");
    csrfCookie("renewed");

    await user.click(screen.getByRole("button", { name: "Export dossier" }));

    expect(submits).toEqual([
      {
        prevented: false,
        fields: { _csrf: "renewed", scope: "service", service: serviceId, from: "2026-11-14", to: "2026-11-15" },
        action: "/api/v1/exports",
        method: "post",
        target: "_blank",
      },
    ]);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(csrfField()).toBe("renewed");
  });

  it("accepts a period ending today", async () => {
    const submits = recordSubmits();
    const user = renderForm({ scope: "service", serviceId }, json(200, { enabled: true }));
    await screen.findByRole("button", { name: "Export dossier" });
    await user.type(screen.getByLabelText("From"), "2026-11-18");
    await user.type(screen.getByLabelText("To"), "2026-11-18");

    await user.click(screen.getByRole("button", { name: "Export dossier" }));

    expect(submits).toHaveLength(1);
    expect(submits[0]?.prevented).toBe(false);
  });

  it.each([
    [{ from: "", to: "2026-11-15" }, "Choose the first day (From)."],
    [{ from: "2026-11-14", to: "" }, "Choose the last day (To)."],
    [{ from: "2026-11-14", to: "2026-11-19" }, "The last day must not be after today (UTC)."],
    [{ from: "2026-11-16", to: "2026-11-15" }, "The first day must not be after the last day."],
  ])("does not submit %j, and says why", async (days, message) => {
    const submits = recordSubmits();
    const user = renderForm({ scope: "service", serviceId }, json(200, { enabled: true }));
    await screen.findByRole("button", { name: "Export dossier" });
    for (const [label, value] of [["From", days.from], ["To", days.to]] as const) {
      if (value !== "") {
        fireEvent.change(screen.getByLabelText(label), { target: { value } });
      }
    }

    await user.click(screen.getByRole("button", { name: "Export dossier" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(submits.map((submit) => submit.prevented)).toEqual([true]);
  });

  it("takes the message away once the period is right, and still sends the CSRF token", async () => {
    const submits = recordSubmits();
    csrfCookie("tok-1");
    const user = renderForm({ scope: "service", serviceId }, json(200, { enabled: true }));
    await screen.findByRole("button", { name: "Export dossier" });
    await user.click(screen.getByRole("button", { name: "Export dossier" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    await user.type(screen.getByLabelText("From"), "2026-11-14");
    await user.type(screen.getByLabelText("To"), "2026-11-15");

    await user.click(screen.getByRole("button", { name: "Export dossier" }));

    await waitFor(() => expect(screen.queryByRole("alert")).not.toBeInTheDocument());
    expect(submits.map((submit) => submit.prevented)).toEqual([true, false]);
    expect(submits[1]?.fields._csrf).toBe("tok-1");
    expect(csrfField()).toBe("tok-1");
  });

  it("takes one export for a double click, and the next one only 5 seconds later", async () => {
    const submits = recordSubmits();
    renderForm({ scope: "vulnerability", vulnerability: "CVE-2026-12345" }, json(200, { enabled: true }));
    const button = await readyWithFakeTimers();

    act(() => {
      button.click();
      button.click();
    });

    expect(exportsSent(submits)).toBe(1);
    expect(button).toBeDisabled();
    act(() => button.click());
    act(() => vi.advanceTimersByTime(4999));
    expect(button).toBeDisabled();
    act(() => vi.advanceTimersByTime(1));
    expect(button).toBeEnabled();
    expect(exportsSent(submits)).toBe(1);
    act(() => button.click());
    expect(exportsSent(submits)).toBe(2);
  });

  it("waits for the page to have its focus back when the person went to the new tab", async () => {
    renderForm({ scope: "vulnerability", vulnerability: "CVE-2026-12345" }, json(200, { enabled: true }));
    const button = await readyWithFakeTimers();

    act(() => button.click());
    act(() => {
      window.dispatchEvent(new Event("blur"));
    });
    act(() => vi.advanceTimersByTime(60_000));
    expect(button).toBeDisabled();
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });

    expect(button).toBeEnabled();
  });

  it("still waits the 5 seconds when the page has its focus back sooner", async () => {
    renderForm({ scope: "vulnerability", vulnerability: "CVE-2026-12345" }, json(200, { enabled: true }));
    const button = await readyWithFakeTimers();

    act(() => button.click());
    act(() => {
      window.dispatchEvent(new Event("blur"));
    });
    act(() => vi.advanceTimersByTime(1000));
    act(() => {
      window.dispatchEvent(new Event("focus"));
    });
    expect(button).toBeDisabled();
    act(() => vi.advanceTimersByTime(4000));

    expect(button).toBeEnabled();
  });

  it("leaves the button as it was after a refused period", async () => {
    const user = renderForm({ scope: "service", serviceId }, json(200, { enabled: true }));
    await screen.findByRole("button", { name: "Export dossier" });

    await user.click(screen.getByRole("button", { name: "Export dossier" }));

    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Export dossier" })).toBeEnabled();
  });

  it("for a vulnerability sends only the scope, the identifier and the CSRF cookie", async () => {
    const submits = recordSubmits();
    csrfCookie("tok-3");
    const user = renderForm({ scope: "vulnerability", vulnerability: "CVE-2026-12345" }, json(200, { enabled: true }));

    await user.click(await screen.findByRole("button", { name: "Export dossier" }));

    expect(screen.queryByLabelText("From")).not.toBeInTheDocument();
    expect(submits).toEqual([
      {
        prevented: false,
        fields: { _csrf: "tok-3", scope: "vulnerability", vulnerability: "CVE-2026-12345" },
        action: "/api/v1/exports",
        method: "post",
        target: "_blank",
      },
    ]);
  });

  it("shows the vulnerability's identifier as text, never as markup", async () => {
    renderForm({ scope: "vulnerability", vulnerability: "<img src=x onerror=alert(1)>" }, json(200, { enabled: true }));

    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(document.querySelector("form img")).toBeNull();
  });

  it("claims nothing it must not claim", async () => {
    renderForm({ scope: "service", serviceId }, json(200, { enabled: true }));

    await screen.findByRole("button", { name: "Export dossier" });
    expect(document.body.textContent).not.toMatch(/compliant|court-proof|protects|CRA/i);
  });
});
