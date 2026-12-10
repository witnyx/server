import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Schemas } from "@/api/client";
import { apiError, csrfCookie, json, noContent, signedIn, stubApi } from "@/test/http";
import { renderRoute } from "@/test/render";

const serviceId = "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d";
const path = `/services/${serviceId}/keys`;
const keysPath = `/api/v1/services/${serviceId}/keys`;
const SECRET = "wx_live_THE-ONLY-TIME-THIS-IS-SEEN";

const active: Schemas["KeyView"] = { prefix: "ab12cd34", createdAt: "2026-11-16T07:15:00.000Z", revokedAt: null };
const revoked: Schemas["KeyView"] = { prefix: "ef56ab78", createdAt: "2026-11-10T09:00:00.000Z", revokedAt: "2026-11-12T10:30:00.000Z" };

function clipboard(writeText: (text: string) => Promise<void>) {
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
}

describe("the keys page", () => {
  it("lists the keys with their prefix, creation time and status", async () => {
    renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: json(200, { keys: [active, revoked] }),
      }),
    });

    const table = await screen.findByRole("table", { name: "Keys" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((row) => within(row).getAllByRole("cell").map((cell) => cell.textContent))).toEqual([
      ["ab12cd34", "2026-11-16 07:15 UTC", "Active", "Revoke"],
      ["ef56ab78", "2026-11-10 09:00 UTC", "Revoked 2026-11-12 10:30 UTC", ""],
    ]);
    expect(screen.getByRole("heading", { name: "Upload keys" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to the service" })).toHaveAttribute("href", `/services/${serviceId}`);
    expect(screen.getByRole("button", { name: "Revoke key ab12cd34" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke key ef56ab78" })).not.toBeInTheDocument();
  });

  it("says when there are no keys", async () => {
    renderRoute(path, {
      fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), [`GET ${keysPath}`]: json(200, { keys: [] }) }),
    });

    expect(await screen.findByText("This service has no keys yet.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create a key" })).toBeEnabled();
  });

  it("shows fixed text when the service was not found", async () => {
    renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: apiError(404, "not_found", "Not found."),
      }),
    });

    expect(await screen.findByRole("status")).toHaveTextContent("This service was not found");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Upload keys" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create a key" })).not.toBeInTheDocument();
  });

  it("shows a failed load as a status, not an alert", async () => {
    renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: apiError(500, "internal", "Something went wrong."),
      }),
    });

    expect(await screen.findByRole("status")).toHaveTextContent("The keys could not be loaded. Please try again later.");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("creates a key, shows it once, copies it, and refreshes the list", async () => {
    csrfCookie("tok-9");
    let created = false;
    const { user, requests, queryClient } = renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: () => json(200, { keys: created ? [{ prefix: "99aa88bb", createdAt: "2026-11-18T09:00:00.000Z", revokedAt: null }, active] : [active] }),
        [`POST ${keysPath}`]: () => {
          created = true;
          return json(201, { prefix: "99aa88bb", key: SECRET, createdAt: "2026-11-18T09:00:00.000Z" });
        },
      }),
    });
    const writeText = vi.fn(async () => undefined);
    await screen.findByRole("table", { name: "Keys" });
    clipboard(writeText);

    await user.click(screen.getByRole("button", { name: "Create a key" }));

    const dialog = await screen.findByRole("dialog", { name: "Your new upload key" });
    expect(within(dialog).getByText(SECRET)).toBeInTheDocument();
    expect(dialog).toHaveTextContent("You will not see it again");
    await user.click(within(dialog).getByRole("button", { name: "Copy key" }));
    expect(writeText).toHaveBeenCalledWith(SECRET);
    expect(await within(dialog).findByRole("status")).toHaveTextContent("Copied");

    const post = requests.find((request) => request.method === "POST");
    expect(post?.headers.get("X-XSRF-TOKEN")).toBe("tok-9");
    await waitFor(() => expect(screen.getAllByRole("row", { hidden: true })).toHaveLength(3));

    await user.click(within(dialog).getByRole("button", { name: "Done" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();
    expect(JSON.stringify(queryClient.getQueryCache().getAll().map((query) => query.state.data))).not.toContain(SECRET);
    expect(queryClient.getMutationCache().getAll().some((mutation) => JSON.stringify(mutation.state.data ?? null).includes(SECRET))).toBe(false);
    expect(JSON.stringify({ ...localStorage })).not.toContain(SECRET);
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(SECRET);
    expect(document.cookie).not.toContain(SECRET);
  });

  it("keeps the new key on Escape: only Done closes its dialog", async () => {
    const { user } = renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: json(200, { keys: [] }),
        [`POST ${keysPath}`]: json(201, { prefix: "99aa88bb", key: SECRET, createdAt: "2026-11-18T09:00:00.000Z" }),
      }),
    });
    await screen.findByText("This service has no keys yet.");
    await user.click(screen.getByRole("button", { name: "Create a key" }));
    const dialog = await screen.findByRole("dialog", { name: "Your new upload key" });

    await user.keyboard("{Escape}");

    expect(screen.getByRole("dialog", { name: "Your new upload key" })).toHaveTextContent(SECRET);
    await user.click(within(dialog).getByRole("button", { name: "Done" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("selects the key's text when the clipboard is not there or refuses", async () => {
    const { user } = renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: json(200, { keys: [] }),
        [`POST ${keysPath}`]: json(201, { prefix: "99aa88bb", key: SECRET, createdAt: "2026-11-18T09:00:00.000Z" }),
      }),
    });
    await screen.findByText("This service has no keys yet.");
    clipboard(async () => {
      throw new Error("refused");
    });

    await user.click(screen.getByRole("button", { name: "Create a key" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Copy key" }));

    expect(await within(dialog).findByRole("status")).toHaveTextContent("The key is selected. Press Ctrl+C or Cmd+C to copy it.");
    expect(globalThis.getSelection()?.toString()).toBe(SECRET);
  });

  it("shows the server's sentence when a key is refused at a limit", async () => {
    const sentence = "this service has reached its limit of 5 active keys";
    const { user } = renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: json(200, { keys: [active] }),
        [`POST ${keysPath}`]: apiError(409, "limit_reached", sentence),
      }),
    });

    await user.click(await screen.findByRole("button", { name: "Create a key" }));

    expect(await screen.findByText(sentence)).toBeInTheDocument();
    expect(screen.queryByText("The key could not be created. Please try again.")).not.toBeInTheDocument();
  });

  it("shows fixed text when the key could not be created", async () => {
    const { user } = renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: json(200, { keys: [] }),
        [`POST ${keysPath}`]: apiError(500, "internal", "Something went wrong."),
      }),
    });
    await screen.findByText("This service has no keys yet.");

    await user.click(screen.getByRole("button", { name: "Create a key" }));

    expect(await screen.findByText("The key could not be created. Please try again.")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("asks before revoking, then revokes with the CSRF header and refreshes", async () => {
    csrfCookie("tok-7");
    let gone = false;
    const { user, requests } = renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: () => json(200, { keys: [gone ? { ...active, revokedAt: "2026-11-18T09:00:00.000Z" } : active] }),
        [`DELETE ${keysPath}/ab12cd34`]: () => {
          gone = true;
          return noContent();
        },
      }),
    });

    await user.click(await screen.findByRole("button", { name: "Revoke key ab12cd34" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Revoke this key?" });
    expect(dialog).toHaveTextContent("ab12cd34");
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    expect(requests.some((request) => request.method === "DELETE")).toBe(false);
    await user.click(within(dialog).getByRole("button", { name: "Yes, revoke" }));

    expect(await screen.findByText("Revoked 2026-11-18 09:00 UTC")).toBeInTheDocument();
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    const del = requests.find((request) => request.method === "DELETE");
    expect(del?.headers.get("X-XSRF-TOKEN")).toBe("tok-7");
  });

  it("revokes nothing when the person cancels", async () => {
    const { user, requests } = renderRoute(path, {
      fetch: stubApi({ "GET /api/v1/me": json(200, signedIn), [`GET ${keysPath}`]: json(200, { keys: [active] }) }),
    });

    await user.click(await screen.findByRole("button", { name: "Revoke key ab12cd34" }));
    await user.click(await screen.findByRole("button", { name: "Cancel" }));

    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(requests.some((request) => request.method === "DELETE")).toBe(false);
    expect(screen.getByText("Active")).toBeInTheDocument();
  });

  it("refreshes quietly when the key was already revoked elsewhere", async () => {
    const { user } = renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: json(200, { keys: [active] }),
        [`DELETE ${keysPath}/ab12cd34`]: apiError(404, "not_found", "Not found."),
      }),
    });

    await user.click(await screen.findByRole("button", { name: "Revoke key ab12cd34" }));
    await user.click(await screen.findByRole("button", { name: "Yes, revoke" }));

    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("says when a revocation failed", async () => {
    const { user } = renderRoute(path, {
      fetch: stubApi({
        "GET /api/v1/me": json(200, signedIn),
        [`GET ${keysPath}`]: json(200, { keys: [active] }),
        [`DELETE ${keysPath}/ab12cd34`]: apiError(500, "internal", "Something went wrong."),
      }),
    });

    await user.click(await screen.findByRole("button", { name: "Revoke key ab12cd34" }));
    await user.click(await screen.findByRole("button", { name: "Yes, revoke" }));

    expect(await screen.findByText("The key could not be revoked. Please try again.")).toBeInTheDocument();
  });
});
