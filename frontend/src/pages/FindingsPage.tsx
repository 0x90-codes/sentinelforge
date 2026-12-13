import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type {
  FindingDetail,
  FindingStatus,
  FindingSummary,
  Severity,
  Target,
  Verification,
} from "../api/types";
import {
  EmptyState,
  ErrorState,
  FindingStatusBadge,
  PageHeader,
  Pagination,
  SeverityBadge,
  Spinner,
  VerificationBadge,
} from "../components/ui";
import {
  SEVERITIES,
  SEVERITY_LABEL,
  formatDate,
  humanize,
  pathOf,
  relativeTime,
} from "../lib/format";


const STATUSES: FindingStatus[] = ["open", "confirmed", "accepted_risk", "false_positive", "resolved"];
const VERIFICATIONS: Verification[] = ["confirmed", "potential", "informational"];
const PAGE_SIZE = 25;

function TriageControls({
  detail,
  onChanged,
}: {
  detail: FindingDetail;
  onChanged: (next: FindingDetail) => void;
}) {
  const [status, setStatus] = useState<FindingStatus>(detail.status);
  const [note, setNote] = useState(detail.status_note ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setStatus(detail.status);
    setNote(detail.status_note ?? "");
    setError(null);
  }, [detail.id, detail.status, detail.status_note]);

  const dirty = status !== detail.status || (note ?? "") !== (detail.status_note ?? "");

  async function save() {
    setSaving(true);
    setError(null);
    try {
      await api.findings.update(detail.id, status, note.trim() || undefined);
      const refreshed = await api.findings.get(detail.id);
      onChanged(refreshed);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update finding");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="rounded-xl border border-line bg-ink-900/50 p-4">
      <div className="label mb-2">Triage</div>
      <div className="grid gap-3 sm:grid-cols-[180px_1fr]">
        <select className="field" value={status} onChange={(event) => setStatus(event.target.value as FindingStatus)}>
          {STATUSES.map((value) => (
            <option key={value} value={value}>
              {humanize(value)}
            </option>
          ))}
        </select>
        <input
          className="field"
          value={note}
          onChange={(event) => setNote(event.target.value)}
          placeholder="Triage note (stored with the finding)"
          maxLength={4000}
        />
      </div>
      {error ? <p className="mt-2 text-xs text-rose-300">{error}</p> : null}
      <div className="mt-3 flex items-center justify-between gap-3">
        <span className="text-[11px] text-slate-500">
          Status changes are recorded in the audit log and finding history.
        </span>
        <button type="button" className="btn-primary btn-sm" disabled={!dirty || saving} onClick={() => void save()}>
          {saving ? "Saving…" : "Save triage"}
        </button>
      </div>
    </div>
  );
}

function FindingDrawer({
  id,
  targetsById,
  onClose,
  onChanged,
}: {
  id: string;
  targetsById: Map<string, Target>;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setDetail(await api.findings.get(id));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load finding");
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const target = detail ? targetsById.get(detail.target_id) : undefined;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-ink-950/70 backdrop-blur-sm" onClick={onClose}>
      <div
        className="h-full w-full max-w-3xl overflow-y-auto border-l border-line bg-ink-900 shadow-2xl"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="sticky top-0 z-10 flex items-start justify-between gap-4 border-b border-line bg-ink-900/95 px-5 py-4 backdrop-blur">
          <div className="min-w-0">
            <div className="label">Finding detail</div>
            <h2 className="mt-1 text-lg font-semibold leading-snug text-white">{detail?.title ?? "Loading…"}</h2>
            {detail ? (
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <SeverityBadge severity={detail.severity as Severity} />
                <VerificationBadge verification={detail.verification as Verification} />
                <FindingStatusBadge status={detail.status as FindingStatus} />
                <span className="chip">{detail.confidence} confidence</span>
              </div>
            ) : null}
          </div>
          <button type="button" className="btn-ghost btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        {loading ? (
          <div className="p-5"><Spinner label="Loading finding" /></div>
        ) : error ? (
          <div className="p-5"><ErrorState message={error} onRetry={() => void load()} /></div>
        ) : detail ? (
          <div className="space-y-5 p-5">
            <TriageControls
              detail={detail}
              onChanged={(next) => {
                setDetail(next);
                onChanged();
              }}
            />

            <div className="grid gap-5 sm:grid-cols-2">
              <div>
                <div className="label">Target</div>
                <div className="mt-1 text-sm text-slate-200">{target?.name ?? detail.target_name ?? "—"}</div>
                <div className="text-xs text-slate-500">{target?.base_url}</div>
              </div>
              <div>
                <div className="label">Endpoint</div>
                <div className="mt-1 break-all font-mono text-xs text-slate-300">{detail.endpoint}</div>
              </div>
              <div>
                <div className="label">Plugin</div>
                <div className="mt-1 font-mono text-xs text-slate-300">{detail.plugin_id}</div>
              </div>
              <div>
                <div className="label">Seen</div>
                <div className="mt-1 text-xs text-slate-300">
                  {detail.seen_count}× · first {formatDate(detail.first_seen)} · last {relativeTime(detail.last_seen)}
                </div>
              </div>
            </div>

            <section>
              <h3 className="text-sm font-semibold text-white">Description</h3>
              <p className="mt-1.5 whitespace-pre-wrap text-sm leading-relaxed text-slate-300">{detail.description}</p>
            </section>

            <section>
              <h3 className="text-sm font-semibold text-white">Evidence</h3>
              <p className="mt-1 text-[11px] text-slate-500">
                Secrets in captured headers and bodies are redacted before storage.
              </p>
              <pre className="mt-2 max-h-64 overflow-auto rounded-xl border border-line bg-ink-950/80 p-3 text-[11.5px] leading-relaxed text-slate-400">
                {JSON.stringify(detail.evidence, null, 2)}
              </pre>
            </section>

            <section>
              <h3 className="text-sm font-semibold text-white">Reproduction</h3>
              <pre className="mt-2 overflow-auto rounded-xl border border-line bg-ink-950/80 p-3 text-[11.5px] leading-relaxed text-slate-400">
                {detail.reproduction}
              </pre>
            </section>

            <section>
              <h3 className="text-sm font-semibold text-white">Remediation</h3>
              <p className="mt-1.5 whitespace-pre-wrap text-sm leading-relaxed text-slate-300">{detail.remediation}</p>
            </section>

            {detail.references.length ? (
              <section>
                <h3 className="text-sm font-semibold text-white">References</h3>
                <ul className="mt-2 space-y-1">
                  {detail.references.map((reference) => (
                    <li key={reference}>
                      <a
                        href={reference}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="break-all text-xs text-accent hover:underline"
                      >
                        {reference}
                      </a>
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}

            <section>
              <h3 className="text-sm font-semibold text-white">Observation history</h3>
              {detail.occurrences.length ? (
                <div className="mt-2 overflow-hidden rounded-xl border border-line">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Assessment</th>
                        <th>Severity</th>
                        <th>Verification</th>
                        <th>Observed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {detail.occurrences.map((occurrence, index) => (
                        <tr key={`${occurrence.assessment_id}-${index}`}>
                          <td>
                            <Link
                              to={`/assessments/${occurrence.assessment_id}`}
                              className="text-xs text-slate-300 hover:text-accent"
                            >
                              {occurrence.assessment_name ?? occurrence.assessment_id.slice(0, 8)}
                            </Link>
                          </td>
                          <td><SeverityBadge severity={occurrence.severity as Severity} /></td>
                          <td><VerificationBadge verification={occurrence.verification as Verification} /></td>
                          <td className="whitespace-nowrap text-xs text-slate-500">
                            {formatDate(occurrence.observed_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="mt-1 text-xs text-slate-500">No occurrence records.</p>
              )}
            </section>

            <section>
              <h3 className="text-sm font-semibold text-white">Lifecycle events</h3>
              {detail.events.length ? (
                <ul className="mt-2 space-y-2">
                  {detail.events.map((event) => (
                    <li key={event.id} className="rounded-xl border border-line bg-ink-900/50 px-3.5 py-2.5">
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-xs font-medium text-slate-200">{humanize(event.event_type)}</span>
                        <span className="text-[11px] text-slate-500">{formatDate(event.created_at)}</span>
                      </div>
                      {Object.keys(event.detail).length ? (
                        <div className="mt-1 text-[11px] text-slate-500">
                          {Object.entries(event.detail).map(([key, value]) => (
                            <span key={key} className="mr-3">
                              {key}: <span className="text-slate-400">{String(value)}</span>
                            </span>
                          ))}
                        </div>
                      ) : null}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-xs text-slate-500">No lifecycle events recorded.</p>
              )}
            </section>

            {detail.last_assessment_id ? (
              <div className="border-t border-line pt-3 text-xs text-slate-500">
                Last observed in{" "}
                <Link to={`/assessments/${detail.last_assessment_id}`} className="text-accent hover:underline">
                  this assessment
                </Link>
                .
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  );
}

export default function FindingsPage() {
  const [params, setParams] = useSearchParams();
  const focus = params.get("focus");

  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [verification, setVerification] = useState("");
  const [sort, setSort] = useState<"recent" | "severity" | "first_seen">("recent");
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [targets, setTargets] = useState<Target[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const targetsById = useMemo(() => new Map(targets.map((target) => [target.id, target])), [targets]);

  useEffect(() => {
    api.targets
      .list({ limit: 200 })
      .then((page) => setTargets(page.items))
      .catch(() => setTargets([]));
  }, []);

  const load = useCallback(async () => {
    try {
      setError(null);
      const page = await api.findings.list({
        severity: severity || undefined,
        status: status || undefined,
        verification: verification || undefined,
        q: query.trim() || undefined,
        sort,
        limit: PAGE_SIZE,
        offset,
      });
      setFindings(page.items);
      setTotal(page.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings");
    } finally {
      setLoading(false);
    }
  }, [severity, status, verification, query, sort, offset]);

  useEffect(() => {
    setLoading(true);
    const timer = window.setTimeout(() => void load(), query ? 250 : 0);
    return () => window.clearTimeout(timer);
  }, [load, query]);

  useEffect(() => {
    setOffset(0);
  }, [severity, status, verification, query, sort]);

  function openFinding(id: string) {
    const next = new URLSearchParams(params);
    next.set("focus", id);
    setParams(next, { replace: true });
  }

  function closeFinding() {
    const next = new URLSearchParams(params);
    next.delete("focus");
    setParams(next, { replace: true });
  }

  const filtersActive = Boolean(severity || status || verification || query);

  return (
    <>
      <PageHeader
        eyebrow="Inventory"
        title="Findings"
        description="Deduplicated, fingerprinted findings with lifecycle state, evidence and regression history."
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <input
          className="field max-w-xs"
          placeholder="Search title or endpoint…"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <select className="field max-w-[170px]" value={severity} onChange={(event) => setSeverity(event.target.value)}>
          <option value="">All severities</option>
          {SEVERITIES.map((item) => (
            <option key={item} value={item}>
              {SEVERITY_LABEL[item]}
            </option>
          ))}
        </select>
        <select className="field max-w-[170px]" value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="">All statuses</option>
          {STATUSES.map((item) => (
            <option key={item} value={item}>
              {humanize(item)}
            </option>
          ))}
        </select>
        <select className="field max-w-[190px]" value={verification} onChange={(event) => setVerification(event.target.value)}>
          <option value="">Any verification</option>
          {VERIFICATIONS.map((item) => (
            <option key={item} value={item}>
              {humanize(item)}
            </option>
          ))}
        </select>
        <select
          className="field max-w-[170px]"
          value={sort}
          onChange={(event) => setSort(event.target.value as typeof sort)}
        >
          <option value="recent">Most recent</option>
          <option value="severity">Severity</option>
          <option value="first_seen">First seen</option>
        </select>
        {filtersActive ? (
          <button
            type="button"
            className="btn-ghost btn-sm"
            onClick={() => {
              setQuery("");
              setSeverity("");
              setStatus("");
              setVerification("");
            }}
          >
            Clear filters
          </button>
        ) : null}
        <span className="ml-auto text-xs text-slate-500">
          {total} {total === 1 ? "finding" : "findings"}
        </span>
      </div>

      {error ? <div className="mb-4"><ErrorState message={error} onRetry={() => void load()} /></div> : null}

      {loading ? (
        <Spinner label="Loading findings" />
      ) : findings.length === 0 ? (
        <EmptyState
          title={filtersActive ? "No findings match these filters" : "No findings recorded"}
          description={
            filtersActive
              ? "Adjust the filters to widen the search."
              : "Run an assessment against an authorized target to populate the inventory."
          }
        />
      ) : (
        <>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Severity</th>
                  <th>Verification</th>
                  <th>Target</th>
                  <th>Endpoint</th>
                  <th>Status</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((finding) => {
                  const target = targetsById.get(finding.target_id);
                  return (
                    <tr key={finding.id} className="cursor-pointer" onClick={() => openFinding(finding.id)}>
                      <td className="max-w-[400px]">
                        <div className="font-medium text-slate-200">{finding.title}</div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                          <span>{humanize(finding.category)}</span>
                          <span>·</span>
                          <span className="font-mono">{finding.plugin_id}</span>
                          <span>·</span>
                          <span>seen {finding.seen_count}×</span>
                        </div>
                      </td>
                      <td><SeverityBadge severity={finding.severity as Severity} /></td>
                      <td><VerificationBadge verification={finding.verification as Verification} /></td>
                      <td className="max-w-[150px] truncate text-xs text-slate-400">{target?.name ?? "—"}</td>
                      <td className="max-w-[240px] truncate font-mono text-xs text-slate-400" title={finding.endpoint}>
                        {pathOf(finding.endpoint)}
                      </td>
                      <td><FindingStatusBadge status={finding.status as FindingStatus} /></td>
                      <td className="whitespace-nowrap text-xs text-slate-500" title={formatDate(finding.last_seen)}>
                        {relativeTime(finding.last_seen)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <Pagination total={total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
        </>
      )}

      {focus ? (
        <FindingDrawer id={focus} targetsById={targetsById} onClose={closeFinding} onChanged={() => void load()} />
      ) : null}
    </>
  );
}
