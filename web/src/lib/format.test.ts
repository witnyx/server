import { describe, expect, it } from "vitest";
import { formatDate, formatDuration, formatState, formatTime } from "@/lib/format";

describe("formatting the API's values", () => {
  it("writes a finding's state in words", () => {
    expect(formatState("not_applicable")).toBe("not applicable");
    expect(formatState("fixed")).toBe("fixed");
    expect(formatState("acknowledged")).toBe("acknowledged");
  });

  it("writes a time in UTC to the minute", () => {
    expect(formatTime("2026-11-18T09:05:07.123Z")).toBe("2026-11-18 09:05 UTC");
    expect(formatTime("2026-01-02T23:59:59.999Z")).toBe("2026-01-02 23:59 UTC");
  });

  it("writes a time known only to the day as a date", () => {
    expect(formatDate("2026-11-18T00:00:00.000Z")).toBe("2026-11-18");
  });

  it("writes a duration in days, hours and minutes, or seconds when under a minute", () => {
    expect(formatDuration("PT30M")).toBe("30 min");
    expect(formatDuration("PT1H50M")).toBe("1 h 50 min");
    expect(formatDuration("PT3H")).toBe("3 h");
    expect(formatDuration("PT51H12M")).toBe("2 d 3 h 12 min");
    expect(formatDuration("PT48H")).toBe("2 d");
    expect(formatDuration("PT2H0M30S")).toBe("2 h");
    expect(formatDuration("PT45S")).toBe("45 s");
    expect(formatDuration("PT0.5S")).toBe("0 s");
    expect(formatDuration("PT0S")).toBe("0 s");
  });

  it("shows a value of another form as it came", () => {
    expect(formatTime("yesterday")).toBe("yesterday");
    expect(formatDate("2026-11-18")).toBe("2026-11-18");
    expect(formatDuration("P2D")).toBe("P2D");
    expect(formatDuration("PT")).toBe("PT");
    expect(formatDuration("PT-1H")).toBe("PT-1H");
  });
});
