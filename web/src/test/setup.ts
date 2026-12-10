import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// jsdom has no scrolling; the router scrolls to the top after each navigation.
window.scrollTo = () => undefined;

/** Each test starts with an empty page and no cookies. `vi.stubGlobal` is undone by `unstubGlobals` in vite.config.ts. */
afterEach(() => {
  cleanup();
  for (const part of document.cookie.split(";")) {
    const name = part.split("=")[0]?.trim();
    if (name) {
      document.cookie = `${name}=; Path=/; Secure; Max-Age=0`;
    }
  }
});
