import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Health, SystemInfo } from "../api/types";
import { ErrorState, KeyValue, PageHeader, Spinner } from "../components/ui";

function Row({ label, value }: { label: string; value: string | number | boolean }) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-line/70 py-2.5 last:border-b-0">
      <span className="text-xs text-slate-500">{label}</span>
      <span className="font-mono text-xs text-slate-300">{String(value)}</span>
    </div>
  );
}

export default function SystemPage() {
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    Promise.all([api.system(), api.health()])
      .then(([nextInfo, nextHealth]) => {
        if (!active) return;
        setInfo(nextInfo);
        setHealth(nextHealth);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load system information");
      })
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, []);

  if (loading) return <Spinner label="Loading system information" />;
  if (error) return <ErrorState message={error} />;
  if (!info) return null;

  const { limits } = info;

  return (
    <>
      <PageHeader
        eyebrow="Operations"
        title="System"
        description="Runtime limits, safety controls and the installed plugin inventory. Defaults favour constrained, non-destructive testing."
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card card-pad lg:col-span-2">
          <h2 className="text-sm font-semibold text-white">Runtime</h2>
          <div className="mt-3 grid gap-x-6 sm:grid-cols-2">
            <div>
              <Row label="Engine" value={`${info.name} ${info.version}`} />
              <Row label="Health" value={health?.status ?? "unknown"} />
              <Row label="Database" value={info.database_backend} />
              <Row label="Data directory" value={info.data_dir} />
            </div>
            <div>
              <Row label="API authentication" value={info.auth_enabled ? "bearer token required" : "loopback/local only"} />
              <Row label="External lookups (OSV)" value={limits.osv_enabled ? "enabled" : "disabled (offline advisory DB)"} />
              <Row label="Private targets" value={limits.allow_private_targets ? "permitted" : "blocked"} />
              <Row label="Plugins installed" value={info.plugins.length} />
            </div>
          </div>
          {!info.auth_enabled ? (
            <p className="mt-4 rounded-xl border border-yellow-400/30 bg-yellow-400/10 px-3.5 py-2.5 text-xs text-yellow-200">
              Authentication is disabled. Only expose this instance on loopback or set{" "}
              <code className="rounded bg-ink-900 px-1">SENTINELFORGE_API_TOKEN</code> before binding to a network address.
            </p>
          ) : null}
        </div>

        <div className="card card-pad">
          <h2 className="text-sm font-semibold text-white">Safety envelope</h2>
          <div className="mt-3">
            <Row label="Request budget" value={`${limits.max_requests_per_assessment} requests`} />
            <Row label="Rate limit" value={`${limits.requests_per_second}/s`} />
            <Row label="Request timeout" value={`${limits.request_timeout_seconds}s`} />
            <Row label="Max response size" value={`${Math.round(limits.max_response_bytes / 1024)} KiB`} />
            <Row label="Max pages" value={limits.max_pages} />
            <Row label="Discovery depth" value={limits.max_discovery_depth} />
            <Row label="Max redirects" value={limits.max_redirects} />
            <Row label="Plugin timeout" value={`${limits.plugin_timeout_seconds}s`} />
            <Row label="Assessment timeout" value={`${limits.assessment_timeout_seconds}s`} />
          </div>
        </div>
      </div>

      <div className="mt-4 card">
        <div className="flex items-center justify-between px-5 pt-5">
          <div>
            <h2 className="text-sm font-semibold text-white">Plugin inventory</h2>
            <p className="mt-1 text-xs text-slate-500">
              Built-in, read-only checks. Each plugin declares its safe methods and documentation.
            </p>
          </div>
          <span className="chip">{info.plugins.length} plugins</span>
        </div>
        <div className="mt-4 grid gap-3 px-5 pb-5 md:grid-cols-2 xl:grid-cols-3">
          {info.plugins.map((plugin) => (
            <div key={plugin.id} className="rounded-xl border border-line bg-ink-900/50 p-4">
              <div className="flex items-start justify-between gap-2">
                <div className="text-sm font-semibold text-slate-200">{plugin.name}</div>
                <span className="chip">v{plugin.version}</span>
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-500">{plugin.id}</div>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">{plugin.description}</p>
              <div className="mt-3 flex flex-wrap items-center gap-1.5">
                <span className="chip">{plugin.category}</span>
                {plugin.safe_methods.map((method) => (
                  <span key={method} className="chip text-accent">{method}</span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <div className="card card-pad">
          <KeyValue label="Authorized use only">
            <p className="text-xs leading-relaxed text-slate-400">
              SentinelForge performs passive, non-destructive GET/HEAD checks. External targets must carry a recorded
              authorization reference and confirmation. Requests to link-local and cloud metadata addresses are always refused.
            </p>
          </KeyValue>
        </div>
        <div className="card card-pad">
          <KeyValue label="Evidence handling">
            <p className="text-xs leading-relaxed text-slate-400">
              Captured headers and response bodies pass through redaction before storage. Reports are written under the
              configured data directory and downloads are restricted to report artefacts.
            </p>
          </KeyValue>
        </div>
      </div>
    </>
  );
}
