import { describe, expect, it } from "vitest";
import { z } from "@/lib/zod";

describe("zod for the web app", () => {
  it("never compiles a schema into code, so the CSP has nothing to report", () => {
    expect(z.config().jitless).toBe(true);
    expect(z.object({ name: z.string().min(1) }).safeParse({ name: "billing" }).success).toBe(true);
    expect(z.object({ name: z.string().min(1) }).safeParse({ name: "" }).success).toBe(false);
  });
});
