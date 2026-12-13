import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import type { Target } from "../api/types";
import TargetForm from "../components/TargetForm";
import { EmptyState, ErrorState, PageHeader, Spinner } from "../components/ui";
import { formatDate, relativeTime } from "../lib/format";

function ScopeBadge({ target }: { target: Target }) {
  const tone =
    target.scope_status === "authorized"
      ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
      : target.scope_status === "needs_authorization"
        ? "border-yellow-400/30 bg-yellow-400/10 text-yellow-200"
        : "border-accent/30 bg-accent/10 text-accent";
  return <span className={`badge ${tone}`}>{target.scope_status.replaceAll("_", " ")}</span>;
}

export default function TargetsPage() {
  const navigate = useNavigate();
  const [targets, setTargets] = useState<Target[]>([]);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Target | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const page = await api.targets.list({ q: query || undefined, limit: 100 });
      setTargets(page.items);
      setTotal(page.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load targets");
    } finally {
      setLoading(false);
    }
  }, [query]);

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), query ? 250 : 0);
    return () => window.clearTimeout(timer);
  }, [load, query]);

  async function runAssessment(target: Target) {
    setBusy(target.id);
    try {
      const assessment = await api.assessments.create({ target_id: target.id });
      navigate(`/assessments/${assessment.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start assessment");
    } finally {
      setBusy(null);
    }
  }

  async function toggle(target: Target) {
    setBusy(target.id);
    try {
      await api.targets.update(target.id, { is_active: !target.is_active });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update target");
    } finally {
      setBusy(null);
    }
  }

  async function remove(target: Target) {
    if (!window.confirm(`Delete ${target.name}? Targets with assessment history cannot be deleted.`)) return;
    setBusy(target.id);
    try {
      await api.targets.remove(target.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete target");
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="Inventory"
        title="Targets"
        description="Every assessment is bound to an explicitly registered scope. External targets require a recorded authorization reference."
        actions={
          <button
            type="button"
            className="btn-primary"
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            Register target
          </button>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <input
          className="field max-w-xs"
          placeholder="Search name or URL…"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <span className="text-xs text-slate-500">
          {total} {total === 1 ? "target" : "targets"}
        </span>
      </div>

      {error ? <div className="mb-4"><ErrorState message={error} onRetry={() => void load()} /></div> : null}

      {loading ? (
        <Spinner label="Loading targets" />
      ) : targets.length === 0 ? (
        <EmptyState
          title="No targets registered"
          description="Register a loopback or private lab URL to run your first assessment."
          action={
            <button type="button" className="btn-primary" onClick={() => { setEditing(null); setFormOpen(true); }}>
              Register target
            </button>
          }
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {targets.map((target) => (
            <div key={target.id} className="card card-pad">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="truncate text-base font-semibold text-white">{target.name}</h2>
                    <ScopeBadge target={target} />
                    {!target.is_active ? <span className="badge border-slate-500/30 bg-slate-500/10 text-slate-400">disabled</span> : null}
                  </div>
                  <div className="mt-1 truncate font-mono text-xs text-slate-500">{target.base_url}</div>
                </div>
                <span className="chip shrink-0">{target.kind}</span>
              </div>

              <div className="mt-4 grid grid-cols-3 gap-3 rounded-xl border border-line bg-ink-900/40 px-3.5 py-3 text-center">
                <div>
                  <div className="text-lg font-semibold text-white">{target.assessment_count}</div>
                  <div className="label mt-0.5">Assessments</div>
                </div>
                <div>
                  <div className="text-lg font-semibold text-rose-300">{target.open_findings}</div>
                  <div className="label mt-0.5">Open findings</div>
                </div>
                <div>
                  <div className="text-xs font-medium text-slate-300">{relativeTime(target.updated_at)}</div>
                  <div className="label mt-0.5">Updated</div>
                </div>
              </div>

              <div className="mt-3 space-y-1 text-xs text-slate-500">
                {target.authorization_reference ? (
                  <div>
                    Authorization: <span className="text-slate-300">{target.authorization_reference}</span>
                    {target.authorized_by ? ` · ${target.authorized_by}` : ""}
                  </div>
                ) : null}
                {target.allowed_hosts.length ? (
                  <div className="truncate">Extra hosts: <span className="font-mono text-slate-400">{target.allowed_hosts.join(", ")}</span></div>
                ) : null}
                <div>Registered {formatDate(target.created_at)}</div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line/70 pt-3">
                <button
                  type="button"
                  className="btn-primary btn-sm"
                  disabled={!target.is_active || busy === target.id}
                  onClick={() => void runAssessment(target)}
                >
                  Run assessment
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-sm"
                  onClick={() => { setEditing(target); setFormOpen(true); }}
                >
                  Edit
                </button>
                <button type="button" className="btn-ghost btn-sm" disabled={busy === target.id} onClick={() => void toggle(target)}>
                  {target.is_active ? "Disable" : "Enable"}
                </button>
                <button type="button" className="btn-danger btn-sm ml-auto" disabled={busy === target.id} onClick={() => void remove(target)}>
                  Delete
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {formOpen ? (
        <TargetForm
          target={editing}
          onClose={() => setFormOpen(false)}
          onSaved={() => {
            setFormOpen(false);
            void load();
          }}
        />
      ) : null}
    </>
  );
}
