import type { AssessmentStatus, FindingStatus, Severity } from "../api/types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const SEVERITY_TONE: Record<Severity, string> = {
  critical: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  high: "border-orange-400/40 bg-orange-400/10 text-orange-300",
  medium: "border-yellow-400/40 bg-yellow-400/10 text-yellow-200",
  low: "border-sky-400/40 bg-sky-400/10 text-sky-300",
  info: "border-slate-400/30 bg-slate-400/10 text-slate-300",
};

export const SEVERITY_BAR: Record<Severity, string> = {
  critical: "bg-rose-500",
  high: "bg-orange-400",
  medium: "bg-yellow-400",
  low: "bg-sky-400",
  info: "bg-slate-400",
};

export function severityWeight(severity: Severity): number {
  return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[severity] ?? 0;
}

export function sortBySeverity<T extends { severity: Severity }>(items: T[]): T[] {
  return [...items].sort(
    (a, b) => severityWeight(b.severity) - severityWeight(a.severity) || a.severity.localeCompare(b.severity),
  );
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatShortDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" }).format(date);
}

export function relativeTime(value: string | null | undefined): string {
  if (!value) return "never";
  const date = new Date(value).getTime();
  if (Number.isNaN(date)) return "never";
  const seconds = Math.round((Date.now() - date) / 1000);
  const ranges: [number, Intl.RelativeTimeFormatUnit][] = [
    [60, "second"],
    [60, "minute"],
    [24, "hour"],
    [30, "day"],
    [12, "month"],
    [Number.POSITIVE_INFINITY, "year"],
  ];
  let valueInUnit = seconds;
  for (const [limit, unit] of ranges) {
    if (Math.abs(valueInUnit) < limit) {
      return new Intl.RelativeTimeFormat(undefined, { numeric: "auto" }).format(
        -Math.round(valueInUnit),
        unit,
      );
    }
    valueInUnit /= limit;
  }
  return "never";
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)}m ${Math.round((ms % 60_000) / 1000)}s`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB"];
  let value = bytes / 1024;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[index]}`;
}

export function riskLabel(score: number): { label: string; tone: string } {
  if (score >= 70) return { label: "Elevated", tone: "text-rose-300" };
  if (score >= 40) return { label: "Moderate", tone: "text-yellow-200" };
  if (score >= 15) return { label: "Guarded", tone: "text-sky-300" };
  return { label: "Low", tone: "text-emerald-300" };
}

export function assessmentTone(status: AssessmentStatus): string {
  switch (status) {
    case "completed":
      return "border-emerald-400/30 bg-emerald-400/10 text-emerald-300";
    case "running":
      return "border-accent/40 bg-accent/10 text-accent";
    case "queued":
      return "border-violet/40 bg-violet/10 text-violet";
    case "failed":
      return "border-rose-500/40 bg-rose-500/10 text-rose-300";
    case "cancelled":
      return "border-slate-500/30 bg-slate-500/10 text-slate-300";
    default:
      return "border-line bg-ink-800 text-slate-300";
  }
}

export function findingStatusTone(status: FindingStatus): string {
  switch (status) {
    case "open":
      return "border-rose-400/30 bg-rose-400/10 text-rose-300";
    case "confirmed":
      return "border-orange-400/30 bg-orange-400/10 text-orange-300";
    case "accepted_risk":
      return "border-yellow-400/30 bg-yellow-400/10 text-yellow-200";
    case "false_positive":
      return "border-slate-400/30 bg-slate-400/10 text-slate-300";
    case "resolved":
      return "border-emerald-400/30 bg-emerald-400/10 text-emerald-300";
    default:
      return "border-line bg-ink-800 text-slate-300";
  }
}

export function percentage(value: number, total: number): number {
  if (!total) return 0;
  return Math.round((value / total) * 100);
}

export function humanize(value: string): string {
  const text = value.replaceAll("_", " ").trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function pathOf(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return url;
  }
}

export function pluralize(count: number, singular: string, plural?: string): string {
  return count === 1 ? singular : (plural ?? `${singular}s`);
}
