import { useEffect, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { api, clearToken, getToken, setToken } from "../api/client";
import type { Health } from "../api/types";

const NAV = [
  { to: "/", label: "Overview", end: true },
  { to: "/targets", label: "Targets" },
  { to: "/assessments", label: "Assessments" },
  { to: "/findings", label: "Findings" },
  { to: "/audit", label: "Audit log" },
  { to: "/system", label: "System" },
];

function Icon({ name }: { name: string }) {
  const paths: Record<string, ReactNode> = {
    overview: <path d="M4 13h6V4H4v9zm0 7h6v-5H4v5zm10 0h6V11h-6v9zm0-16v5h6V4h-6z" />,
    targets: <path d="M12 3l8 4-8 4-8-4 8-4zm-8 8l8 4 8-4M4 15l8 4 8-4" />,
    assessments: <path d="M9 11l2 2 4-4M6 3h9l4 4v14H6V3z" />,
    findings: <path d="M12 9v4m0 4h.01M10.3 3.9L2.8 17a2 2 0 001.7 3h15a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z" />,
    audit: <path d="M4 5h16M4 12h16M4 19h10" />,
    system: <path d="M12 15a3 3 0 100-6 3 3 0 000 6zm8-3a8 8 0 01-.2 1.8l2 1.6-2 3.4-2.4-1a8 8 0 01-3.1 1.8L14 22h-4l-.3-2.4a8 8 0 01-3.1-1.8l-2.4 1-2-3.4 2-1.6A8 8 0 014 12c0-.6.1-1.2.2-1.8l-2-1.6 2-3.4 2.4 1a8 8 0 013.1-1.8L10 2h4l.3 2.4a8 8 0 013.1 1.8l2.4-1 2 3.4-2 1.6c.1.6.2 1.2.2 1.8z" />,
  };
  return (
    <svg viewBox="0 0 24 24" className="h-[18px] w-[18px]" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
      {paths[name]}
    </svg>
  );
}

function TokenDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [value, setValue] = useState(getToken);
  useEffect(() => {
    if (open) setValue(getToken());
  }, [open]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-ink-950/80 p-4 backdrop-blur-sm">
      <form
        className="card w-full max-w-md card-pad"
        onSubmit={(event) => {
          event.preventDefault();
          setToken(value.trim());
          onClose();
        }}
      >
        <div className="text-lg font-semibold text-white">API token required</div>
        <p className="mt-1.5 text-sm text-slate-400">
          This deployment requires a bearer token. Paste the value configured in
          <code className="mx-1 rounded bg-ink-800 px-1.5 py-0.5 text-xs">SENTINELFORGE_API_TOKEN</code>.
        </p>
        <input
          className="field mt-4"
          type="password"
          autoFocus
          placeholder="Paste API token"
          value={value}
          onChange={(event) => setValue(event.target.value)}
        />
        <div className="mt-5 flex items-center justify-between gap-3">
          <button
            type="button"
            className="btn-ghost text-xs"
            onClick={() => {
              clearToken();
              onClose();
            }}
          >
            Clear stored token
          </button>
          <button type="submit" className="btn-primary" disabled={!value.trim()}>
            Save token
          </button>
        </div>
      </form>
    </div>
  );
}

export default function Layout({ children }: { children: ReactNode }) {
  const location = useLocation();
  const [health, setHealth] = useState<Health | null>(null);
  const [authOpen, setAuthOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    let active = true;
    const load = () =>
      api
        .health()
        .then((value) => active && setHealth(value))
        .catch(() => active && setHealth(null));
    load();
    const timer = window.setInterval(load, 30_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    const unauthorized = () => setAuthOpen(true);
    const tokenChanged = () => window.location.reload();
    window.addEventListener("sentinelforge:unauthorized", unauthorized);
    window.addEventListener("sentinelforge:token", tokenChanged);
    return () => {
      window.removeEventListener("sentinelforge:unauthorized", unauthorized);
      window.removeEventListener("sentinelforge:token", tokenChanged);
    };
  }, []);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const online = health?.status === "ok";

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[236px_1fr]">
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[236px] transform border-r border-line bg-ink-900/95 transition-transform lg:static lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-full flex-col">
          <div className="flex items-center gap-3 px-5 py-5">
            <div className="grid h-9 w-9 place-items-center rounded-xl border border-accent/40 bg-gradient-to-br from-accent/25 to-violet/25 font-bold text-accent">
              S
            </div>
            <div>
              <div className="text-[15px] font-semibold tracking-tight text-white">SentinelForge</div>
              <div className="text-[10px] uppercase tracking-[0.16em] text-slate-500">AppSec platform</div>
            </div>
          </div>

          <nav className="flex-1 space-y-1 px-3">
            {NAV.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) => `nav-link ${isActive ? "nav-link-active" : ""}`}
              >
                <Icon name={item.to === "/" ? "overview" : item.to.slice(1)} />
                {item.label}
              </NavLink>
            ))}
          </nav>

          <div className="border-t border-line p-4">
            <div className="flex items-center justify-between rounded-xl border border-line bg-ink-850 px-3 py-2.5 text-xs">
              <span className="flex items-center gap-2 text-slate-400">
                <span className={`h-2 w-2 rounded-full ${online ? "bg-emerald-400" : "bg-rose-500"}`} />
                {online ? "API online" : "API offline"}
              </span>
              <span className="font-mono text-slate-600">{health?.version ?? "—"}</span>
            </div>
            <button type="button" className="btn-ghost mt-2 w-full text-xs" onClick={() => setAuthOpen(true)}>
              API token
            </button>
            <p className="mt-3 px-1 text-[10.5px] leading-relaxed text-slate-600">
              Authorized, non-destructive assessment only. GET/HEAD requests with explicit scope.
            </p>
          </div>
        </div>
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-30 bg-ink-950/70 backdrop-blur-sm lg:hidden" onClick={() => setMobileOpen(false)} />
      ) : null}

      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-line bg-ink-950/80 px-4 backdrop-blur lg:hidden">
          <button type="button" className="btn-ghost btn-sm" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
            ☰
          </button>
          <span className="text-sm font-semibold text-white">SentinelForge</span>
        </header>
        <main className="mx-auto w-full max-w-[1400px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">{children}</main>
      </div>

      <TokenDialog open={authOpen} onClose={() => setAuthOpen(false)} />
    </div>
  );
}
