import { describe, expect, it } from "vitest";
import { cn } from "@/lib/utils";

describe("joining class names", () => {
  it("drops empty values and lets the later Tailwind class win a conflict", () => {
    expect(cn("px-2 py-1", false, null, undefined, "", { hidden: false, block: true }, ["text-sm"])).toBe(
      "px-2 py-1 block text-sm",
    );
    expect(cn("px-2 bg-primary", "px-4")).toBe("bg-primary px-4");
    expect(cn("text-muted-foreground", "text-destructive")).toBe("text-destructive");
  });
});
