/** Chamadas à API e os formatos que ela devolve. */

export type Status = "queued" | "running" | "done" | "failed";
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type ScanSummary = {
  id: number;
  target: string;
  kind: "repository" | "site";
  status: Status;
  created_at: string;
  finished_at: string | null;
  grade: string | null;
  score: number | null;
  partial: boolean;
  counts: Partial<Record<Severity, number>>;
  error: string | null;
};

export type Finding = {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  path: string;
  line: number;
  snippet: string;
  explanation: string;
  remediation: string;
  example: string | null;
  reference: string | null;
  commit: string | null;
  commit_date: string | null;
  current: boolean;
};

export type ScanReport = ScanSummary & {
  repository_id: number | null;
  site_id: number | null;
  details: {
    files_scanned?: number | null;
    commits_scanned?: number | null;
    dependencies_checked?: number | null;
    ignored?: number;
    skipped?: number;
    warnings?: string[];
    url?: string | null;
  };
  findings: Finding[];
};

export type Me = {
  login: string;
  name: string | null;
  avatar_url: string | null;
  explanations: boolean;
};

export type Repository = { id: number; full_name: string; scans: ScanSummary[] };

export type Site = {
  id: number;
  host: string;
  verified: boolean;
  proof: { txt_name: string; txt_value: string; file_url: string };
  scans: ScanSummary[];
};

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

export async function api<T>(path: string, options: { method?: string; body?: unknown } = {}) {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method: options.method ?? "GET",
      // A API só aceita mudanças com este cabeçalho, que outro site não consegue mandar.
      headers: {
        "X-PenteFino": "1",
        ...(options.body ? { "Content-Type": "application/json" } : {}),
      },
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
  } catch {
    throw new ApiError("sem conexão com o servidor", 0);
  }
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = typeof data?.detail === "string" ? data.detail : null;
    throw new ApiError(detail ?? "algo deu errado; tente de novo", response.status);
  }
  return data as T;
}

export function message(error: unknown) {
  const text = error instanceof Error ? error.message : "algo deu errado";
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function isActive(scan: ScanSummary | undefined) {
  return scan?.status === "queued" || scan?.status === "running";
}

export const SEVERITIES: { key: Severity; label: string }[] = [
  { key: "critical", label: "crítica" },
  { key: "high", label: "alta" },
  { key: "medium", label: "média" },
  { key: "low", label: "baixa" },
  { key: "info", label: "info" },
];

export function countsText(counts: ScanSummary["counts"]) {
  const parts = SEVERITIES.flatMap(({ key, label }) => {
    const total = counts[key] ?? 0;
    const plural = total > 1 && key !== "info" ? "s" : "";
    return total ? [`${total} ${label}${plural}`] : [];
  });
  return parts.join(", ") || "nenhum achado";
}

export function formatDate(iso: string) {
  return new Date(iso).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" });
}
