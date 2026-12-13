import type {
  Assessment,
  AssessmentDetail,
  AuditEvent,
  DashboardSummary,
  Diff,
  Endpoint,
  Finding,
  FindingDetail,
  FindingSummary,
  Health,
  Page,
  PluginRun,
  Report,
  SystemInfo,
  Target,
} from "./types";

const BASE = "/api/v1";
const TOKEN_KEY = "sentinelforge.token";

export class ApiError extends Error {
  status: number;
  code: string;
  detail: unknown;

  constructor(status: number, code: string, message: string, detail?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export function getToken(): string {
  try {
    return localStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setToken(token: string): void {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage may be unavailable; the header simply stays empty */
  }
  window.dispatchEvent(new Event("sentinelforge:token"));
}

export function clearToken(): void {
  setToken("");
}

function notifyUnauthorized(): void {
  window.dispatchEvent(new Event("sentinelforge:unauthorized"));
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  const token = getToken();
  if (token) headers.set("authorization", `Bearer ${token}`);
  headers.set("accept", "application/json");

  let response: Response;
  try {
    response = await fetch(`${BASE}${path}`, { ...init, headers });
  } catch (error) {
    throw new ApiError(0, "network_error", `Cannot reach the API: ${String(error)}`);
  }

  if (response.status === 401) {
    notifyUnauthorized();
  }

  const contentType = response.headers.get("content-type") ?? "";
  const payload = contentType.includes("application/json")
    ? await response.json().catch(() => null)
    : await response.text();

  if (!response.ok) {
    const envelope = payload as
      | { error?: { code?: string; message?: string; detail?: unknown } }
      | string
      | null;
    if (envelope && typeof envelope === "object" && envelope.error) {
      throw new ApiError(
        response.status,
        envelope.error.code ?? "error",
        envelope.error.message ?? response.statusText,
        envelope.error.detail,
      );
    }
    throw new ApiError(
      response.status,
      "http_error",
      typeof payload === "string" && payload ? payload : response.statusText,
    );
  }
  return payload as T;
}

function query(params: object): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params) as Array<[string, string | number | boolean | undefined]>) {
    if (value !== undefined && value !== "" && value !== false) {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

export interface AssessmentFilters {
  target_id?: string;
  status?: string;
  limit?: number;
  offset?: number;
}

export interface FindingFilters {
  target_id?: string;
  severity?: string;
  status?: string;
  verification?: string;
  plugin_id?: string;
  q?: string;
  sort?: "recent" | "severity" | "first_seen";
  limit?: number;
  offset?: number;
}

export interface TargetInput {
  name: string;
  base_url: string;
  kind?: string;
  allowed_hosts?: string[];
  authorization_reference?: string | null;
  authorized_by?: string | null;
  authorization_note?: string | null;
  authorization_confirmed?: boolean;
  allow_insecure_tls?: boolean;
}

export const api = {
  health: () => request<Health>("/health"),
  system: () => request<SystemInfo>("/system/info"),

  dashboard: {
    summary: (targetId?: string) =>
      request<DashboardSummary>(`/dashboard/summary${query({ target_id: targetId })}`),
  },

  targets: {
    list: (params: { q?: string; active_only?: boolean; limit?: number; offset?: number } = {}) =>
      request<Page<Target>>(`/targets${query(params)}`),
    get: (id: string) => request<Target>(`/targets/${id}`),
    create: (input: TargetInput) =>
      request<Target>("/targets", { method: "POST", body: JSON.stringify(input) }),
    update: (id: string, input: Partial<TargetInput> & { is_active?: boolean }) =>
      request<Target>(`/targets/${id}`, { method: "PATCH", body: JSON.stringify(input) }),
    remove: (id: string) => request<{ message: string }>(`/targets/${id}`, { method: "DELETE" }),
  },

  assessments: {
    list: (params: AssessmentFilters = {}) =>
      request<Page<Assessment>>(`/assessments${query(params)}`),
    get: (id: string) => request<AssessmentDetail>(`/assessments/${id}`),
    create: (input: {
      target_id: string;
      name?: string;
      plugin_ids?: string[];
      baseline_id?: string | null;
      auto_start?: boolean;
    }) => request<Assessment>("/assessments", { method: "POST", body: JSON.stringify(input) }),
    start: (id: string) =>
      request<Assessment>(`/assessments/${id}/start`, { method: "POST" }),
    stop: (id: string) => request<Assessment>(`/assessments/${id}/stop`, { method: "POST" }),
    diff: (id: string) => request<Diff>(`/assessments/${id}/diff`),
    plugins: (id: string) => request<PluginRun[]>(`/assessments/${id}/plugins`),
    endpoints: (id: string, limit = 200) =>
      request<Page<Endpoint>>(`/assessments/${id}/endpoints${query({ limit })}`),
    findings: (id: string, limit = 200) =>
      request<Page<FindingSummary>>(`/assessments/${id}/findings${query({ limit })}`),
  },

  findings: {
    list: (params: FindingFilters = {}) =>
      request<Page<FindingSummary>>(`/findings${query(params)}`),
    get: (id: string) => request<FindingDetail>(`/findings/${id}`),
    update: (id: string, status: string, note?: string) =>
      request<Finding>(`/findings/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status, note: note ?? null }),
      }),
  },

  reports: {
    list: (assessmentId?: string) =>
      request<Page<Report>>(`/reports${query({ assessment_id: assessmentId })}`),
    generate: (assessmentId: string, formats: string[] = ["json", "markdown", "html"]) =>
      request<Report[]>("/reports", {
        method: "POST",
        body: JSON.stringify({ assessment_id: assessmentId, formats }),
      }),
    download: async (reportId: string): Promise<{ blob: Blob; filename: string }> => {
      const headers = new Headers();
      const token = getToken();
      if (token) headers.set("authorization", `Bearer ${token}`);
      const response = await fetch(`${BASE}/reports/${reportId}/download`, { headers });
      if (!response.ok) {
        throw new ApiError(response.status, "download_failed", "Could not download the report");
      }
      const disposition = response.headers.get("content-disposition") ?? "";
      const match = /filename="?([^";]+)"?/i.exec(disposition);
      return {
        blob: await response.blob(),
        filename: match?.[1] ?? `sentinelforge-report-${reportId}`,
      };
    },
  },

  audit: {
    list: (params: { action?: string; object_type?: string; limit?: number; offset?: number } = {}) =>
      request<Page<AuditEvent>>(`/audit${query(params)}`),
  },

  plugins: () => request<SystemInfo["plugins"]>("/plugins"),
};
