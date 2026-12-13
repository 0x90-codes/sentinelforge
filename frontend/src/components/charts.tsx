import { Link } from "react-router-dom";
import type { Severity, TrendPoint } from "../api/types";
import { SEVERITIES, SEVERITY_BAR, SEVERITY_LABEL, percentage } from "../lib/format";

export function SeverityDistribution({
  distribution,
  total,
}: {
  distribution: Record<Severity, number>;
  total: number;
}) {
  return (
    <div className="space-y-3">
      {SEVERITIES.map((severity) => {
        const count = distribution[severity] ?? 0;
        const width = percentage(count, total);
        return (
          <div key={severity} className="flex items-center gap-3">
            <span className="w-16 shrink-0 text-xs text-slate-400">{SEVERITY_LABEL[severity]}</span>
            <div className="h-2 flex-1 overflow-hidden rounded-full bg-ink-800">
              <div
                className={`h-full rounded-full ${SEVERITY_BAR[severity]} transition-all`}
                style={{ width: `${Math.max(width, count ? 3 : 0)}%` }}
              />
            </div>
            <span className="w-9 shrink-0 text-right font-mono text-xs tabular-nums text-slate-300">
              {count}
            </span>
          </div>
        );
      })}
    </div>
  );
}

export function SeverityStrip({ distribution }: { distribution: Record<Severity, number> }) {
  const total = SEVERITIES.reduce((sum, severity) => sum + (distribution[severity] ?? 0), 0);
  if (!total) return <div className="h-1.5 rounded-full bg-ink-800" />;
  return (
    <div className="flex h-1.5 overflow-hidden rounded-full bg-ink-800">
      {SEVERITIES.map((severity) => {
        const count = distribution[severity] ?? 0;
        if (!count) return null;
        return (
          <div
            key={severity}
            className={SEVERITY_BAR[severity]}
            style={{ width: `${(count / total) * 100}%` }}
            title={`${SEVERITY_LABEL[severity]}: ${count}`}
          />
        );
      })}
    </div>
  );
}

export function TrendChart({ points }: { points: TrendPoint[] }) {
  if (points.length < 2) {
    return (
      <div className="flex h-40 items-center justify-center rounded-xl border border-dashed border-line text-xs text-slate-500">
        At least two completed assessments are needed to plot a trend.
      </div>
    );
  }
  const width = 640;
  const height = 180;
  const pad = 18;
  const max = Math.max(...points.map((point) => point.total), 1);
  const coords = points.map((point, index) => {
    const x = pad + (index / (points.length - 1)) * (width - pad * 2);
    const y = height - pad - (point.total / max) * (height - pad * 2);
    return { x, y, point };
  });
  const line = coords.map(({ x, y }) => `${x},${y}`).join(" ");
  const area = `${pad},${height - pad} ${line} ${width - pad},${height - pad}`;

  return (
    <div className="relative">
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full" role="img" aria-label="Findings trend">
        <defs>
          <linearGradient id="trend-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity="0" />
          </linearGradient>
        </defs>
        {[0.25, 0.5, 0.75, 1].map((fraction) => (
          <line
            key={fraction}
            x1={pad}
            x2={width - pad}
            y1={height - pad - fraction * (height - pad * 2)}
            y2={height - pad - fraction * (height - pad * 2)}
            stroke="#1e2a3d"
            strokeDasharray="3 5"
          />
        ))}
        <polygon points={area} fill="url(#trend-fill)" />
        <polyline
          points={line}
          fill="none"
          stroke="#22d3ee"
          strokeWidth="2.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        {coords.map(({ x, y, point }) => (
          <g key={point.assessment_id}>
            <circle cx={x} cy={y} r="4" fill="#06090f" stroke="#22d3ee" strokeWidth="2" />
            <title>
              {point.name}: {point.total} findings
            </title>
          </g>
        ))}
      </svg>
      <div className="mt-1 flex justify-between text-[10px] uppercase tracking-wider text-slate-600">
        <span>{points[0].name}</span>
        <span>{points[points.length - 1].name}</span>
      </div>
    </div>
  );
}

export function RecentChangeList({
  changes,
}: {
  changes: Array<{
    assessment_id: string;
    assessment_name: string;
    target_name: string;
    finished_at: string | null;
    new: number;
    resolved: number;
    recurring: number;
    changed: number;
  }>;
}) {
  if (!changes.length) {
    return <div className="py-8 text-center text-sm text-slate-500">No regression comparisons yet.</div>;
  }
  return (
    <ul className="divide-y divide-line/70">
      {changes.map((change) => (
        <li key={change.assessment_id} className="py-3 first:pt-0 last:pb-0">
          <Link to={`/assessments/${change.assessment_id}`} className="group flex items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="truncate text-sm font-medium text-slate-200 group-hover:text-accent">
                {change.assessment_name}
              </div>
              <div className="mt-0.5 truncate text-xs text-slate-500">{change.target_name}</div>
            </div>
            <div className="flex shrink-0 items-center gap-2 font-mono text-[11px]">
              {change.new ? <span className="text-rose-300">+{change.new} new</span> : null}
              {change.resolved ? <span className="text-emerald-300">−{change.resolved} fixed</span> : null}
              {change.recurring ? <span className="text-violet">↻{change.recurring}</span> : null}
              {change.changed ? <span className="text-yellow-200">Δ{change.changed}</span> : null}
              {!change.new && !change.resolved && !change.recurring && !change.changed ? (
                <span className="text-slate-500">no change</span>
              ) : null}
            </div>
          </Link>
        </li>
      ))}
    </ul>
  );
}
