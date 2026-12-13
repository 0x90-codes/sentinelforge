import { describe, expect, it } from "vitest";
import {
  formatBytes,
  formatDuration,
  humanize,
  pathOf,
  percentage,
  riskLabel,
  severityWeight,
  sortBySeverity,
} from "./format";

describe("format helpers", () => {
  it("orders severities from most to least severe", () => {
    const sorted = sortBySeverity([
      { severity: "info" as const },
      { severity: "critical" as const },
      { severity: "low" as const },
      { severity: "high" as const },
    ]);
    expect(sorted.map((item) => item.severity)).toEqual(["critical", "high", "low", "info"]);
    expect(severityWeight("critical")).toBeGreaterThan(severityWeight("medium"));
  });

  it("formats bytes and durations", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KiB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MiB");
    expect(formatDuration(450)).toBe("450 ms");
    expect(formatDuration(2500)).toBe("2.5 s");
    expect(formatDuration(65_000)).toBe("1m 5s");
    expect(formatDuration(null)).toBe("—");
  });

  it("computes percentages safely", () => {
    expect(percentage(1, 4)).toBe(25);
    expect(percentage(0, 0)).toBe(0);
  });

  it("maps risk scores to labels", () => {
    expect(riskLabel(77).label).toBe("Elevated");
    expect(riskLabel(45).label).toBe("Moderate");
    expect(riskLabel(20).label).toBe("Guarded");
    expect(riskLabel(3).label).toBe("Low");
  });

  it("humanizes enum values and URLs", () => {
    expect(humanize("false_positive")).toBe("False positive");
    expect(pathOf("http://127.0.0.1:9099/admin/?x=1")).toBe("/admin/?x=1");
    expect(pathOf("not a url")).toBe("not a url");
  });
});
