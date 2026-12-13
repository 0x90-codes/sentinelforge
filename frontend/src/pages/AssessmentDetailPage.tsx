import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import type {
  AssessmentDetail,
  Diff,
  DiffItem,
  Endpoint,
  FindingSummary,
  PluginRun,
  Report,
  Severity,
} from "../api/types";
import {
  EmptyState,
  ErrorState,
  FindingStatusBadge,
  PageHeader,
  SeverityBadge,
  Spinner,
  StatusBadge,
  VerificationBadge,
  KeyValue,
  Stat,
} from "../components/ui";
import {
  SEVERITIES,
  SEVERITY_LABEL,
  formatBytes,
  formatDate,
  formatDuration,
  humanize,
  pathOf,
  relativeTime,
  riskLabel,
} from "../lib/format";

type Tab = "findings" | "changes" | "plugins" | "endpoints" | "reports";

const TABS: Array<{ id: Tab; label: string }> = [
  { id: "findings", label: "Findings" },
  { id: "changes", label: "Regression diff" },
  { id: "plugins", label: "Plugins" },
  { id: "endpoints", label: "Endpoints" },
  { id: "reports", label: "Reports" },
];

const DIFF_GROUPS: Array<{ key: keyof Diff; label: string; tone: string }> = [
  { key: "new", label: "New", tone: "text-rose-300" },
  { key: "recurring", label: "Recurring", tone: "text-violet" },
  { key: "changed", label: "Changed", tone: "text-yellow-200" },
  { key: "resolved", label: "Resolved", tone: "text-emerald-300" },
  { key: "persisting", label: "Persisting", tone: "text-slate-300" },
];

function DiffTable({ items, kind }: { items: DiffItem[]; kind: string }) {
  if (!items.length) {
    return (
      <div className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-xs text-slate-500">
        No {kind} findings in this comparison.
      </div>
    );
  }
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Finding</th>
            <th>Severity</th>
            {kind === "changed" ? <th>Previous</th> : null}
            <th>Endpoint</th>
            <th>Status</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.finding_id}>
              <td className="max-w-[360px]">
                <Link to={`/findings?focus=${item.finding_id}`} className="font-medium text-slate-200 hover:text-accent">
                  {item.title}
                </Link>
                <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                  <VerificationBadge verification={item.verification} />
                  <span className="chip">{item.confidence}</span>
                </div>
              </td>
              <td><SeverityBadge severity={item.severity} /></td>
              {kind === "changed" ? (
                <td>
                  {item.previous_severity ? (
                    <span className="text-xs text-slate-500">
                      {SEVERITY_LABEL[item.previous_severity]} → {SEVERITY_LABEL[item.severity]}
                    </span>
                  ) : (
                    <span className="text-xs text-slate-600">—</span>
                  )}
                </td>
              ) : null}
              <td className="max-w-[280px] truncate font-mono text-xs text-slate-400" title={item.endpoint}>
                {pathOf(item.endpoint)}
              </td>
              <td><FindingStatusBadge status={item.status} /></td>
              <td className="whitespace-nowrap text-xs text-slate-500" title={formatDate(item.last_seen)}>
                {relativeTime(item.last_seen)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DiffPanel({ diff }: { diff: Diff | null }) {
  if (!diff) {
    return (
      <div className="rounded-xl border border-dashed border-line px-4 py-8 text-center text-sm text-slate-500">
        The regression diff is computed when an assessment completes.
      </div>
    );
  }
  const { counts } = diff;
  return (
    <div className="space-y-5">
      <div className="card card-pad">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="label">{diff.mode === "initial" ? "Initial baseline" : "Compared with"}</div>
            <div className="mt-1 text-sm text-slate-200">
              {diff.mode === "initial"
                ? "First completed assessment for this target — every finding is new."
                : diff.baseline_name ?? "previous completed assessment"}
              {diff.baseline_finished_at ? (
                <span className="ml-2 text-xs text-slate-500">({formatDate(diff.baseline_finished_at)})</span>
              ) : null}
            </div>
          </div>
          {diff.baseline_id ? (
            <Link to={`/assessments/${diff.baseline_id}`} className="btn-ghost btn-sm">
              Open baseline
            </Link>
          ) : null}
        </div>
        <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-5">
          {DIFF_GROUPS.map((group) => (
            <div key={group.key} className="rounded-xl border border-line bg-ink-900/40 px-3 py-3">
              <div className={`text-2xl font-semibold tabular-nums ${group.tone}`}>
                {counts[group.key as keyof typeof counts] ?? 0}
              </div>
              <div className="label mt-1">{group.label}</div>
            </div>
          ))}
        </div>
        {diff.severity_delta ? (
          <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line/70 pt-3 text-xs text-slate-500">
            <span>Severity delta:</span>
            {SEVERITIES.filter((severity) => diff.severity_delta[severity]).map((severity) => (
              <span key={severity} className="chip">
                {SEVERITY_LABEL[severity]} {diff.severity_delta[severity] > 0 ? "+" : ""}
                {diff.severity_delta[severity]}
              </span>
            ))}
            {SEVERITIES.every((severity) => !diff.severity_delta[severity]) ? (
              <span>no severity movement</span>
            ) : null}
          </div>
        ) : null}
      </div>

      {DIFF_GROUPS.map((group) => {
        const items = diff[group.key as "new" | "resolved" | "recurring" | "persisting" | "changed"] as DiffItem[];
        return (
          <section key={group.key}>
            <h2 className={`mb-2 text-sm font-semibold ${group.tone}`}>
              {group.label} <span className="ml-1 font-mono text-xs text-slate-500">{items.length}</span>
            </h2>
            <DiffTable items={items} kind={group.key} />
          </section>
        );
      })}
    </div>
  );
}

export default function AssessmentDetailPage() {
  const { id = "" } = useParams();
  const [detail, setDetail] = useState<AssessmentDetail | null>(null);
  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [runs, setRuns] = useState<PluginRun[]>([]);
  const [reports, setReports] = useState<Report[]>([]);
  const [tab, setTab] = useState<Tab>("findings");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [reportBusy, setReportBusy] = useState(false);

  const loadReports = useCallback(async () => {
    try {
      const page = await api.reports.list(id);
      setReports(page.items);
    } catch {
      setReports([]);
    }
  }, [id]);

  const load = useCallback(async (silent = false) => {
    try {
      if (!silent) setError(null);
      const [nextDetail, nextFindings, nextEndpoints, nextRuns] = await Promise.all([
        api.assessments.get(id),
        api.assessments.findings(id, 500),
        api.assessments.endpoints(id, 500),
        api.assessments.plugins(id),
      ]);
      setDetail(nextDetail);
      setFindings(nextFindings.items);
      setEndpoints(nextEndpoints.items);
      setRuns(nextRuns);
    } catch (err) {
      if (!silent) setError(err instanceof Error ? err.message : "Failed to load assessment");
    } finally {
      if (!silent) setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    void loadReports();
  }, [loadReports]);

  const active = detail?.status === "queued" || detail?.status === "running";

  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => void load(true), 2000);
    return () => window.clearInterval(timer);
  }, [active, load]);

  useEffect(() => {
    if (detail?.status === "completed") void loadReports();
  }, [detail?.status, loadReports]);

  const severityCounts = useMemo(() => {
    const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0])) as Record<Severity, number>;
    for (const finding of findings) counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    return counts;
  }, [findings]);

  async function action(kind: "start" | "stop") {
    setBusy(kind);
    try {
      if (kind === "start") await api.assessments.start(id);
      else await api.assessments.stop(id);
      await load(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Action failed");
    } finally {
      setBusy(null);
    }
  }

  async function generateReport() {
    setReportBusy(true);
    try {
      await api.reports.generate(id);
      await loadReports();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not generate report");
    } finally {
      setReportBusy(false);
    }
  }

  async function download(report: Report) {
    try {
      const { blob, filename } = await api.reports.download(report.id);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed");
    }
  }

  if (loading) return <Spinner label="Loading assessment" />;
  if (error && !detail) return <ErrorState message={error} onRetry={() => void load()} />;
  if (!detail) return null;

  const risk = riskLabel(detail.summary.risk_score ?? 0);
  const completed = detail.status === "completed";

  return (
    <div className="space-y-5">
      <div>
        <Link to="/assessments" className="text-xs text-slate-500 hover:text-accent">
          ← Assessments
        </Link>
      </div>

      <PageHeader
        eyebrow={`${detail.target_name} · ${detail.profile} profile`}
        title={detail.name}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <StatusBadge status={detail.status} />
            <span className="text-xs text-slate-500">
              created {formatDate(detail.created_at)}
              {detail.finished_at ? ` · finished ${formatDate(detail.finished_at)}` : ""}
            </span>
          </span>
        }
        actions={
          <>
            {detail.status === "queued" ? (
              <button type="button" className="btn-primary" disabled={busy !== null} onClick={() => void action("start")}>
                {busy === "start" ? "Starting…" : "Start"}
              </button>
            ) : null}
            {detail.status === "running" ? (
              <button type="button" className="btn-danger" disabled={busy !== null} onClick={() => void action("stop")}>
                {busy === "stop" ? "Stopping…" : "Stop"}
              </button>
            ) : null}
            {completed ? (
              <button type="button" className="btn-primary" disabled={reportBusy} onClick={() => void generateReport()}>
                {reportBusy ? "Generating…" : "Generate report"}
              </button>
            ) : null}
            <button type="button" className="btn-ghost" onClick={() => void load()}>
              Refresh
            </button>
          </>
        }
      />

      {error ? <ErrorState message={error} onRetry={() => void load()} /> : null}

      {detail.status === "failed" && detail.error ? (
        <div className="card card-pad border-rose-500/30 bg-rose-500/[0.04]">
          <div className="text-sm font-semibold text-rose-300">Assessment failed</div>
          <p className="mt-1 text-sm text-slate-400">{detail.error}</p>
        </div>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat
          label="Findings"
          value={detail.finding_count}
          hint={`${severityCounts.critical} critical · ${severityCounts.high} high`}
          tone={detail.finding_count ? "text-white" : "text-emerald-300"}
        />
        <Stat
          label="Posture score"
          value={detail.summary.risk_score ?? 0}
          hint={<span className={risk.tone}>{risk.label} risk</span>}
          tone={risk.tone}
        />
        <Stat
          label="Requests"
          value={detail.request_count}
          hint={`${detail.endpoint_count} endpoints · GET/HEAD only`}
        />
        <Stat
          label="Duration"
          value={formatDuration(detail.summary.duration_ms as number | undefined)}
          hint={detail.summary.technologies?.length ? String(detail.summary.technologies.join(", ")) : "no fingerprint"}
        />
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="card card-pad">
          <KeyValue label="Target">
            <span className="font-mono text-xs">{detail.target_name}</span>
            <div className="mt-1 text-[11px] text-slate-500">{detail.target_kind}</div>
          </KeyValue>
        </div>
        <div className="card card-pad">
          <KeyValue label="Pages crawled">
            {String(detail.summary.pages ?? "—")}
          </KeyValue>
        </div>
        <div className="card card-pad">
          <KeyValue label="Baseline">
            {detail.baseline_id ? (
              <Link to={`/assessments/${detail.baseline_id}`} className="text-xs text-accent hover:underline">
                {detail.diff?.baseline_name ?? detail.baseline_id.slice(0, 8)}
              </Link>
            ) : (
              <span className="text-xs text-slate-500">initial run</span>
            )}
          </KeyValue>
        </div>
        <div className="card card-pad">
          <KeyValue label="Plugins">
            <span className="text-xs">{runs.length} executed · {runs.filter((run) => run.status === "success").length} ok</span>
          </KeyValue>
        </div>
      </div>

      <div className="flex flex-wrap gap-1 border-b border-line">
        {TABS.map((item) => {
          const count =
            item.id === "findings"
              ? findings.length
              : item.id === "plugins"
                ? runs.length
                : item.id === "endpoints"
                  ? endpoints.length
                  : item.id === "reports"
                    ? reports.length
                    : detail.diff
                      ? detail.diff.counts.new + detail.diff.counts.resolved + detail.diff.counts.recurring + detail.diff.counts.changed
                      : 0;
          return (
            <button
              key={item.id}
              type="button"
              className={`-mb-px border-b-2 px-3.5 py-2.5 text-sm transition ${
                tab === item.id
                  ? "border-accent text-accent"
                  : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
              onClick={() => setTab(item.id)}
            >
              {item.label}
              <span className="ml-1.5 font-mono text-[11px] text-slate-600">{count}</span>
            </button>
          );
        })}
      </div>

      {tab === "findings" ? (
        findings.length === 0 ? (
          <EmptyState
            title={active ? "Assessment in progress" : "No findings recorded"}
            description={
              active
                ? "Findings appear as each plugin completes. This view refreshes automatically."
                : "This assessment did not record any findings."
            }
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Severity</th>
                  <th>Verification</th>
                  <th>Endpoint</th>
                  <th>Plugin</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((finding) => (
                  <tr key={finding.id}>
                    <td className="max-w-[420px]">
                      <Link to={`/findings?focus=${finding.id}`} className="font-medium text-slate-200 hover:text-accent">
                        {finding.title}
                      </Link>
                      <div className="mt-0.5 text-[11px] text-slate-500">{humanize(finding.category)}</div>
                    </td>
                    <td><SeverityBadge severity={finding.severity} /></td>
                    <td><VerificationBadge verification={finding.verification} /></td>
                    <td className="max-w-[260px] truncate font-mono text-xs text-slate-400" title={finding.endpoint}>
                      {pathOf(finding.endpoint)}
                    </td>
                    <td className="font-mono text-[11px] text-slate-500">{finding.plugin_id}</td>
                    <td><FindingStatusBadge status={finding.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : null}

      {tab === "changes" ? <DiffPanel diff={detail.diff} /> : null}

      {tab === "plugins" ? (
        runs.length === 0 ? (
          <EmptyState title="No plugin runs yet" description="Plugin execution records appear when the assessment starts." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Plugin</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Requests</th>
                  <th>Duration</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <tr key={run.id}>
                    <td>
                      <div className="font-mono text-xs text-slate-200">{run.plugin_id}</div>
                      <div className="text-[11px] text-slate-500">v{run.plugin_version}</div>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          run.status === "success"
                            ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
                            : run.status === "failed" || run.status === "timed_out"
                              ? "border-rose-500/30 bg-rose-500/10 text-rose-300"
                              : "border-line bg-ink-800 text-slate-400"
                        }`}
                      >
                        {run.status}
                      </span>
                      {run.error ? <div className="mt-1 max-w-[280px] text-[11px] text-rose-300">{run.error}</div> : null}
                    </td>
                    <td className="font-mono text-xs">{run.findings_count}</td>
                    <td className="font-mono text-xs">{run.requests_count}</td>
                    <td className="font-mono text-xs text-slate-400">{formatDuration(run.duration_ms)}</td>
                    <td className="max-w-[320px] text-[11px] text-slate-500">
                      {run.notes.length ? run.notes.join(" · ") : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : null}

      {tab === "endpoints" ? (
        endpoints.length === 0 ? (
          <EmptyState title="No endpoints discovered" description="Only in-scope responses are recorded." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Path</th>
                  <th>Status</th>
                  <th>Content type</th>
                  <th>Size</th>
                  <th>Server</th>
                  <th>Title</th>
                  <th>Depth</th>
                </tr>
              </thead>
              <tbody>
                {endpoints.map((endpoint) => (
                  <tr key={`${endpoint.method}-${endpoint.url}`}>
                    <td className="max-w-[340px] truncate font-mono text-xs text-slate-300" title={endpoint.url}>
                      {endpoint.path}
                    </td>
                    <td className="font-mono text-xs">{endpoint.status_code ?? "—"}</td>
                    <td className="font-mono text-[11px] text-slate-500">{endpoint.content_type ?? "—"}</td>
                    <td className="font-mono text-xs text-slate-500">
                      {endpoint.content_length != null ? formatBytes(endpoint.content_length) : "—"}
                    </td>
                    <td className="font-mono text-[11px] text-slate-500">{endpoint.server ?? "—"}</td>
                    <td className="max-w-[200px] truncate text-xs text-slate-400">{endpoint.title ?? "—"}</td>
                    <td className="font-mono text-xs text-slate-500">{endpoint.depth}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : null}

      {tab === "reports" ? (
        <div className="space-y-4">
          <div className="card card-pad flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-sm font-semibold text-white">Evidence exports</div>
              <p className="mt-1 text-sm text-slate-400">
                Self-contained JSON, Markdown and HTML reports. HTML reports are generated with escaped content and no external assets.
              </p>
            </div>
            <button type="button" className="btn-primary" disabled={!completed || reportBusy} onClick={() => void generateReport()}>
              {reportBusy ? "Generating…" : "Generate JSON · Markdown · HTML"}
            </button>
          </div>
          {!completed ? (
            <EmptyState title="Reports require a completed assessment" description="Reports can be generated once the run finishes successfully." />
          ) : reports.length === 0 ? (
            <EmptyState title="No reports generated" description="Generate a report to download the assessment evidence." />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Format</th>
                    <th>Filename</th>
                    <th>Size</th>
                    <th>Created</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {reports.map((report) => (
                    <tr key={report.id}>
                      <td><span className="chip uppercase">{report.format}</span></td>
                      <td className="max-w-[360px] truncate font-mono text-xs text-slate-300">{report.filename}</td>
                      <td className="font-mono text-xs text-slate-500">{formatBytes(report.size_bytes)}</td>
                      <td className="whitespace-nowrap text-xs text-slate-500">{formatDate(report.created_at)}</td>
                      <td className="text-right">
                        <button type="button" className="btn-ghost btn-sm" onClick={() => void download(report)}>
                          Download
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}
    </div>
  );
}
