import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { DashboardSummary } from "../api/types";
import { RecentChangeList, SeverityDistribution, SeverityStrip, TrendChart } from "../components/charts";
import {
  EmptyState,
  ErrorState,
  PageHeader,
  SeverityBadge,
  Spinner,
  Stat,
  StatusBadge,
} from "../components/ui";
import { formatDate, formatShortDate, relativeTime, riskLabel } from "../lib/format";

export default function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      setError(null);
      setSummary(await api.dashboard.summary());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(load, 20_000);
    return () => window.clearInterval(timer);
  }, [load]);

  if (loading) return <Spinner label="Loading security posture" />;
  if (error) return <ErrorState message={error} onRetry={() => void load()} />;
  if (!summary) return null;

  const { totals } = summary;
  const risk = riskLabel(totals.risk_score);
  const hasData = totals.assessments > 0;

  return (
    <>
      <PageHeader
        eyebrow="Overview"
        title="Security posture"
        description="Evidence-backed findings, remediation progress and regression history across authorized targets."
        actions={
          <>
            <Link to="/targets" className="btn-ghost">
              Manage targets
            </Link>
            <Link to="/assessments" className="btn-primary">
              New assessment
            </Link>
          </>
        }
      />

      {!hasData ? (
        <div className="space-y-5">
          <EmptyState
            title="Start with an authorized target"
            description="Add a loopback or private lab target to explore the platform. External targets require a recorded authorization reference before any request is sent."
            action={
              <Link to="/targets" className="btn-primary">
                Add a target
              </Link>
            }
          />
          <div className="grid gap-4 md:grid-cols-3">
            {[
              ["1 · Scope", "Register the base URL. Lab targets stay on loopback; public targets need authorization."],
              ["2 · Assess", "Run the non-destructive GET/HEAD engine across nine built-in plugins."],
              ["3 · Track", "Every run becomes a baseline. New, resolved and recurring findings are diffed automatically."],
            ].map(([title, text]) => (
              <div key={title} className="card card-pad">
                <div className="text-sm font-semibold text-white">{title}</div>
                <p className="mt-1.5 text-sm text-slate-400">{text}</p>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Stat
              label="Open findings"
              value={totals.open_findings}
              hint={`${totals.total_findings} observed in total`}
              tone={totals.open_findings ? "text-rose-300" : "text-emerald-300"}
            />
            <Stat
              label="Posture score"
              value={totals.risk_score}
              hint={<span className={risk.tone}>{risk.label} risk · 0 is best</span>}
              tone={risk.tone}
            />
            <Stat
              label="Completed assessments"
              value={totals.completed_assessments}
              hint={`${totals.active_assessments} active · ${totals.assessments} total`}
            />
            <Stat
              label="Targets in scope"
              value={totals.targets}
              hint="Loopback and authorized systems"
            />
          </div>

          <div className="grid gap-4 xl:grid-cols-[1.05fr_1.35fr]">
            <div className="card card-pad">
              <div className="mb-4 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Open severity distribution</h2>
                <span className="label">{totals.open_findings} open</span>
              </div>
              <SeverityDistribution distribution={summary.severity_distribution} total={totals.open_findings} />
              <div className="mt-5 grid grid-cols-3 gap-3 border-t border-line/70 pt-4 text-center">
                {Object.entries(summary.verification_distribution).map(([key, value]) => (
                  <div key={key}>
                    <div className="text-lg font-semibold text-white">{value}</div>
                    <div className="label mt-0.5">{key}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="card card-pad">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Finding trend</h2>
                <span className="label">Last {summary.trend.length} completed runs</span>
              </div>
              <TrendChart points={summary.trend} />
            </div>
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            <div className="card card-pad">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Regression changes</h2>
                <Link to="/assessments" className="text-xs text-accent hover:underline">
                  View assessments
                </Link>
              </div>
              <RecentChangeList changes={summary.recent_changes} />
            </div>

            <div className="card card-pad">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Recent findings</h2>
                <Link to="/findings" className="text-xs text-accent hover:underline">
                  All findings
                </Link>
              </div>
              {summary.recent_findings.length ? (
                <ul className="divide-y divide-line/70">
                  {summary.recent_findings.slice(0, 6).map((finding) => (
                    <li key={finding.id} className="py-2.5 first:pt-0 last:pb-0">
                      <Link to={`/findings?focus=${finding.id}`} className="group flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <div className="truncate text-sm text-slate-200 group-hover:text-accent">{finding.title}</div>
                          <div className="mt-0.5 flex items-center gap-2 text-[11px] text-slate-500">
                            <span className="truncate font-mono">{finding.endpoint}</span>
                            <span>·</span>
                            <span className="shrink-0">{relativeTime(finding.last_seen)}</span>
                          </div>
                        </div>
                        <SeverityBadge severity={finding.severity} />
                      </Link>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="py-6 text-center text-sm text-slate-500">No open findings.</p>
              )}
            </div>
          </div>

          <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
            <div className="card">
              <div className="flex items-center justify-between px-5 pt-5">
                <h2 className="text-sm font-semibold text-white">Recent assessments</h2>
                <Link to="/assessments" className="text-xs text-accent hover:underline">
                  View all
                </Link>
              </div>
              <div className="mt-3 table-wrap border-0">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Assessment</th>
                      <th>Status</th>
                      <th>Findings</th>
                      <th>Finished</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.recent_assessments.map((assessment) => (
                      <tr key={assessment.id}>
                        <td>
                          <Link to={`/assessments/${assessment.id}`} className="font-medium text-slate-200 hover:text-accent">
                            {assessment.name}
                          </Link>
                          <div className="text-xs text-slate-500">{assessment.target_name}</div>
                        </td>
                        <td><StatusBadge status={assessment.status} /></td>
                        <td>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs">{assessment.finding_count}</span>
                            <div className="w-16">
                              <SeverityStrip distribution={assessment.by_severity} />
                            </div>
                          </div>
                        </td>
                        <td className="whitespace-nowrap text-xs text-slate-500" title={formatDate(assessment.finished_at)}>
                          {assessment.finished_at ? formatShortDate(assessment.finished_at) : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card card-pad">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Targets</h2>
                <Link to="/targets" className="text-xs text-accent hover:underline">
                  Manage
                </Link>
              </div>
              <ul className="space-y-2.5">
                {summary.targets.slice(0, 6).map((target) => (
                  <li key={target.id} className="rounded-xl border border-line bg-ink-900/50 px-3.5 py-3">
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="truncate text-sm font-medium text-slate-200">{target.name}</div>
                        <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500">{target.base_url}</div>
                      </div>
                      <span className={`badge ${target.is_active ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300" : "border-slate-500/30 bg-slate-500/10 text-slate-400"}`}>
                        {target.is_active ? "active" : "disabled"}
                      </span>
                    </div>
                    <div className="mt-2 flex items-center gap-4 text-[11px] text-slate-500">
                      <span>{target.assessment_count} runs</span>
                      <span>{target.open_findings} open</span>
                      <span className="ml-auto">{relativeTime(target.last_assessment_at)}</span>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
