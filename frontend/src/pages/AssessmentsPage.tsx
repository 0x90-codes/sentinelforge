import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Assessment, AssessmentStatus, Target } from "../api/types";
import { SeverityStrip } from "../components/charts";
import { EmptyState, ErrorState, PageHeader, Spinner, StatusBadge } from "../components/ui";
import { formatDuration, formatShortDate, relativeTime } from "../lib/format";

const STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "All statuses" },
  { value: "queued,running", label: "Active" },
  { value: "completed", label: "Completed" },
  { value: "failed", label: "Failed" },
  { value: "cancelled", label: "Cancelled" },
];

export default function AssessmentsPage() {
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [total, setTotal] = useState(0);
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [formOpen, setFormOpen] = useState(false);
  const [targetId, setTargetId] = useState("");
  const [name, setName] = useState("");
  const [autoStart, setAutoStart] = useState(true);
  const [creating, setCreating] = useState(false);

  const hasActive = assessments.some((item) => item.status === "queued" || item.status === "running");

  const load = useCallback(async (silent = false) => {
    try {
      if (!silent) setError(null);
      const page = await api.assessments.list({ status: status || undefined, limit: 100 });
      setAssessments(page.items);
      setTotal(page.total);
    } catch (err) {
      if (!silent) setError(err instanceof Error ? err.message : "Failed to load assessments");
    } finally {
      if (!silent) setLoading(false);
    }
  }, [status]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  useEffect(() => {
    if (!hasActive) return;
    const timer = window.setInterval(() => void load(true), 2500);
    return () => window.clearInterval(timer);
  }, [hasActive, load]);

  useEffect(() => {
    api.targets
      .list({ active_only: true, limit: 100 })
      .then((page) => {
        setTargets(page.items);
        setTargetId((current) => current || page.items[0]?.id || "");
      })
      .catch(() => setTargets([]));
  }, []);

  async function create(event: React.FormEvent) {
    event.preventDefault();
    if (!targetId) return;
    setCreating(true);
    setError(null);
    try {
      const assessment = await api.assessments.create({
        target_id: targetId,
        name: name.trim() || undefined,
        auto_start: autoStart,
      });
      setFormOpen(false);
      setName("");
      await load();
      window.location.assign(`/assessments/${assessment.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create assessment");
    } finally {
      setCreating(false);
    }
  }

  async function start(item: Assessment) {
    try {
      await api.assessments.start(item.id);
      await load(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start assessment");
    }
  }

  async function stop(item: Assessment) {
    try {
      await api.assessments.stop(item.id);
      await load(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not stop assessment");
    }
  }

  const riskOf = (item: Assessment) => Number(item.summary.risk_score ?? 0);

  return (
    <>
      <PageHeader
        eyebrow="Assessment engine"
        title="Assessments"
        description="Each run is non-destructive, bounded by a request budget and compared with its predecessor for regressions."
        actions={
          <button type="button" className="btn-primary" onClick={() => setFormOpen((open) => !open)}>
            New assessment
          </button>
        }
      />

      {formOpen ? (
        <form onSubmit={create} className="card card-pad mb-5 grid gap-4 sm:grid-cols-[1.2fr_1fr_auto] sm:items-end">
          <div>
            <label className="label mb-1.5 block" htmlFor="target">Target</label>
            <select id="target" className="field" value={targetId} onChange={(event) => setTargetId(event.target.value)} required>
              {targets.length === 0 ? <option value="">No active targets</option> : null}
              {targets.map((target) => (
                <option key={target.id} value={target.id}>
                  {target.name} — {target.host}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="label mb-1.5 block" htmlFor="run-name">Name (optional)</label>
            <input id="run-name" className="field" value={name} onChange={(event) => setName(event.target.value)} placeholder="Sprint 14 baseline" maxLength={160} />
          </div>
          <div className="flex items-center gap-3">
            <label className="flex items-center gap-2 text-xs text-slate-400">
              <input type="checkbox" className="h-4 w-4 accent-accent" checked={autoStart} onChange={(event) => setAutoStart(event.target.checked)} />
              start now
            </label>
            <button type="submit" className="btn-primary" disabled={!targetId || creating}>
              {creating ? "Creating…" : "Create"}
            </button>
          </div>
        </form>
      ) : null}

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <select className="field max-w-[190px]" value={status} onChange={(event) => setStatus(event.target.value)}>
          {STATUS_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
        <span className="text-xs text-slate-500">
          {total} {total === 1 ? "assessment" : "assessments"}
          {hasActive ? " · live polling" : ""}
        </span>
        <button type="button" className="btn-ghost btn-sm ml-auto" onClick={() => void load()}>
          Refresh
        </button>
      </div>

      {error ? <div className="mb-4"><ErrorState message={error} onRetry={() => void load()} /></div> : null}

      {loading ? (
        <Spinner label="Loading assessments" />
      ) : assessments.length === 0 ? (
        <EmptyState
          title="No assessments yet"
          description="Create an assessment for an active target to start collecting evidence."
          action={<button type="button" className="btn-primary" onClick={() => setFormOpen(true)}>New assessment</button>}
        />
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Assessment</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Risk</th>
                <th>Requests</th>
                <th>Duration</th>
                <th>Finished</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {assessments.map((item) => {
                const active = item.status === "queued" || item.status === "running";
                const distribution = item.summary.by_severity;
                return (
                  <tr key={item.id}>
                    <td className="min-w-[220px]">
                      <Link to={`/assessments/${item.id}`} className="font-medium text-slate-200 hover:text-accent">
                        {item.name}
                      </Link>
                      <div className="mt-0.5 text-xs text-slate-500">
                        {item.target_name} · {relativeTime(item.created_at)}
                      </div>
                    </td>
                    <td><StatusBadge status={item.status as AssessmentStatus} /></td>
                    <td>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs">{item.finding_count}</span>
                        {distribution ? <div className="w-16"><SeverityStrip distribution={distribution} /></div> : null}
                      </div>
                    </td>
                    <td>
                      <span className={`font-mono text-xs ${riskOf(item) >= 70 ? "text-rose-300" : riskOf(item) >= 40 ? "text-yellow-200" : "text-slate-300"}`}>
                        {riskOf(item)}
                      </span>
                    </td>
                    <td className="font-mono text-xs">{item.request_count}</td>
                    <td className="font-mono text-xs text-slate-400">{formatDuration(item.summary.duration_ms as number | undefined)}</td>
                    <td className="whitespace-nowrap text-xs text-slate-500">
                      {item.finished_at ? formatShortDate(item.finished_at) : active ? "in progress…" : "—"}
                    </td>
                    <td className="text-right">
                      {item.status === "queued" ? (
                        <button type="button" className="btn-ghost btn-sm" onClick={() => void start(item)}>Start</button>
                      ) : item.status === "running" ? (
                        <button type="button" className="btn-danger btn-sm" onClick={() => void stop(item)}>Stop</button>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {assessments.some((item) => item.finding_count > 0) ? (
        <p className="mt-4 text-[11px] text-slate-600">
          Risk is a bounded 0–100 posture score weighted by severity; open findings only.
        </p>
      ) : null}
    </>
  );
}
