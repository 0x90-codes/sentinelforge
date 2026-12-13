import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { AuditEvent } from "../api/types";
import { EmptyState, ErrorState, PageHeader, Pagination, Spinner } from "../components/ui";
import { formatDate, humanize } from "../lib/format";

const PAGE_SIZE = 50;

const ACTIONS = [
  "",
  "target.created",
  "target.updated",
  "target.deleted",
  "assessment.created",
  "assessment.started",
  "assessment.completed",
  "assessment.cancelled",
  "assessment.failed",
  "finding.status_changed",
  "report.generated",
  "report.downloaded",
];

function ActionBadge({ action }: { action: string }) {
  const tone = action.startsWith("target.")
    ? "border-sky-400/30 bg-sky-400/10 text-sky-300"
    : action.startsWith("assessment.")
      ? "border-accent/30 bg-accent/10 text-accent"
      : action.startsWith("finding.")
        ? "border-yellow-400/30 bg-yellow-400/10 text-yellow-200"
        : action.startsWith("report.")
          ? "border-violet/30 bg-violet/10 text-violet"
          : "border-line bg-ink-800 text-slate-300";
  return <span className={`badge ${tone}`}>{action}</span>;
}

function EventDetail({ detail }: { detail: Record<string, unknown> }) {
  const entries = Object.entries(detail).filter(([, value]) => value !== null && value !== undefined);
  if (!entries.length) return <span className="text-slate-600">—</span>;
  return (
    <div className="flex flex-wrap gap-x-3 gap-y-1">
      {entries.map(([key, value]) => (
        <span key={key} className="text-[11px] text-slate-500">
          {humanize(key)}: <span className="text-slate-400">{typeof value === "object" ? JSON.stringify(value) : String(value)}</span>
        </span>
      ))}
    </div>
  );
}

function objectLink(event: AuditEvent) {
  if (event.object_type === "assessment" && event.object_id) {
    return `/assessments/${event.object_id}`;
  }
  if (event.object_type === "finding" && event.object_id) {
    return `/findings?focus=${event.object_id}`;
  }
  if (event.object_type === "target") {
    return "/targets";
  }
  return null;
}

export default function AuditPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [action, setAction] = useState("");
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const page = await api.audit.list({
        action: action || undefined,
        limit: PAGE_SIZE,
        offset,
      });
      setEvents(page.items);
      setTotal(page.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit log");
    } finally {
      setLoading(false);
    }
  }, [action, offset]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  return (
    <>
      <PageHeader
        eyebrow="Accountability"
        title="Audit log"
        description="Every scope change, assessment transition, triage edit and report action is recorded with actor and source address."
        actions={
          <button type="button" className="btn-ghost" onClick={() => void load()}>
            Refresh
          </button>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <select
          className="field max-w-xs"
          value={action}
          onChange={(event) => {
            setAction(event.target.value);
            setOffset(0);
          }}
        >
          {ACTIONS.map((value) => (
            <option key={value || "all"} value={value}>
              {value || "All actions"}
            </option>
          ))}
        </select>
        <span className="text-xs text-slate-500">{total} events</span>
      </div>

      {error ? <div className="mb-4"><ErrorState message={error} onRetry={() => void load()} /></div> : null}

      {loading ? (
        <Spinner label="Loading audit events" />
      ) : events.length === 0 ? (
        <EmptyState
          title="No audit events"
          description="Actions are recorded as you register targets, run assessments and triage findings."
        />
      ) : (
        <>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Action</th>
                  <th>Object</th>
                  <th>Actor</th>
                  <th>Source</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => {
                  const href = objectLink(event);
                  return (
                    <tr key={event.id}>
                      <td className="whitespace-nowrap text-xs text-slate-500">{formatDate(event.created_at)}</td>
                      <td><ActionBadge action={event.action} /></td>
                      <td className="text-xs text-slate-400">
                        <span className="chip">{event.object_type}</span>
                        {event.object_id ? (
                          href ? (
                            <Link to={href} className="ml-2 font-mono text-[11px] text-accent hover:underline">
                              {event.object_id.slice(0, 10)}
                            </Link>
                          ) : (
                            <span className="ml-2 font-mono text-[11px] text-slate-500">{event.object_id.slice(0, 10)}</span>
                          )
                        ) : null}
                      </td>
                      <td className="text-xs text-slate-400">{event.actor}</td>
                      <td className="font-mono text-[11px] text-slate-500">{event.source_ip ?? "—"}</td>
                      <td className="max-w-[360px]"><EventDetail detail={event.detail} /></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <Pagination total={total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
        </>
      )}
    </>
  );
}
