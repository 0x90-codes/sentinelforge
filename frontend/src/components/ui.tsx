import type { ReactNode } from "react";
import type { AssessmentStatus, FindingStatus, Severity, Verification } from "../api/types";
import {
  SEVERITY_LABEL,
  SEVERITY_TONE,
  assessmentTone,
  findingStatusTone,
  humanize,
} from "../lib/format";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge ${SEVERITY_TONE[severity]}`}>{SEVERITY_LABEL[severity]}</span>;
}

export function VerificationBadge({ verification }: { verification: Verification }) {
  const tone =
    verification === "confirmed"
      ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
      : verification === "potential"
        ? "border-violet/30 bg-violet/10 text-violet"
        : "border-slate-400/25 bg-slate-400/10 text-slate-300";
  return <span className={`badge ${tone}`}>{verification}</span>;
}

export function StatusBadge({ status }: { status: AssessmentStatus }) {
  return <span className={`badge ${assessmentTone(status)}`}>{status}</span>;
}

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  return <span className={`badge ${findingStatusTone(status)}`}>{humanize(status)}</span>;
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow?: string;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        {eyebrow ? <div className="label mb-1.5">{eyebrow}</div> : null}
        <h1 className="text-2xl font-semibold tracking-tight text-white sm:text-[28px]">{title}</h1>
        {description ? <p className="mt-1.5 max-w-2xl text-sm text-slate-400">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Stat({
  label,
  value,
  hint,
  tone = "text-white",
  icon,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: string;
  icon?: ReactNode;
}) {
  return (
    <div className="card card-pad">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="label">{label}</div>
          <div className={`mt-2 text-3xl font-semibold tracking-tight ${tone}`}>{value}</div>
          {hint ? <div className="mt-1.5 text-xs text-slate-500">{hint}</div> : null}
        </div>
        {icon ? <div className="rounded-xl border border-line bg-ink-900/60 p-2.5 text-slate-400">{icon}</div> : null}
      </div>
    </div>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 py-10 text-sm text-slate-400">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-accent/30 border-t-accent" />
      {label}…
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="card card-pad border-rose-500/30 bg-rose-500/[0.04]">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="text-sm font-semibold text-rose-300">Something went wrong</div>
          <p className="mt-1 text-sm text-slate-400">{message}</p>
        </div>
        {onRetry ? (
          <button type="button" className="btn-ghost btn-sm" onClick={onRetry}>
            Retry
          </button>
        ) : null}
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="card flex flex-col items-center justify-center gap-2 px-6 py-14 text-center">
      <div className="grid h-11 w-11 place-items-center rounded-2xl border border-line bg-ink-800 text-accent">
        <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.7">
          <path d="M12 3l7 3v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z" />
        </svg>
      </div>
      <div className="text-sm font-semibold text-white">{title}</div>
      {description ? <p className="max-w-sm text-sm text-slate-500">{description}</p> : null}
      {action ? <div className="mt-3">{action}</div> : null}
    </div>
  );
}

export function Pagination({
  total,
  limit,
  offset,
  onChange,
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
}) {
  if (total <= limit) return null;
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.max(1, Math.ceil(total / limit));
  return (
    <div className="mt-4 flex items-center justify-between text-xs text-slate-500">
      <span>
        Showing {offset + 1}–{Math.min(offset + limit, total)} of {total}
      </span>
      <div className="flex items-center gap-2">
        <button
          type="button"
          className="btn-ghost btn-sm"
          disabled={page <= 1}
          onClick={() => onChange(Math.max(0, offset - limit))}
        >
          Previous
        </button>
        <span className="tabular-nums">
          {page} / {pages}
        </span>
        <button
          type="button"
          className="btn-ghost btn-sm"
          disabled={page >= pages}
          onClick={() => onChange(offset + limit)}
        >
          Next
        </button>
      </div>
    </div>
  );
}

export function KeyValue({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <div className="label">{label}</div>
      <div className="mt-1 text-sm text-slate-200">{children}</div>
    </div>
  );
}
