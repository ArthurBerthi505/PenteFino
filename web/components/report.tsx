"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

import {
  api,
  ApiError,
  countsText,
  formatDate,
  isActive,
  message,
  SEVERITIES,
  type Me,
  type ScanReport,
  type Severity,
} from "@/lib/api";

import { FindingCard } from "./finding-card";
import { GradeBadge } from "./grade-badge";

type Explanation = { text?: string; error?: string; loading?: boolean };

export function Report({ id }: { id: string }) {
  const router = useRouter();
  const [report, setReport] = useState<ScanReport | null>(null);
  const [me, setMe] = useState<Me | null>(null);
  const [only, setOnly] = useState<Severity | null>(null);
  const [explanations, setExplanations] = useState<Record<string, Explanation>>({});
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const [scan, user] = await Promise.all([api<ScanReport>(`/scans/${id}`), api<Me>("/me")]);
      setReport(scan);
      setMe(user);
      setError("");
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) router.replace("/");
      else setError(message(failure));
    }
  }, [id, router]);

  useEffect(() => {
    load();
  }, [load]);

  const running = isActive(report ?? undefined);
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [running, load]);

  async function explain(rule: string) {
    const set = (value: Explanation) => setExplanations((all) => ({ ...all, [rule]: value }));
    set({ loading: true });
    try {
      const found = await api<{ text: string }>(`/rules/${encodeURIComponent(rule)}/explanation`, {
        method: "POST",
      });
      set({ text: found.text });
    } catch (failure) {
      set({ error: message(failure) });
    }
  }

  if (!report) return <p className="text-muted">{error || "Carregando…"}</p>;

  const { details } = report;
  const checked = [
    details.url ? `endereço ${details.url}` : null,
    details.files_scanned ? `${details.files_scanned} arquivo(s)` : null,
    details.commits_scanned != null ? `${details.commits_scanned} commit(s)` : null,
    details.dependencies_checked != null ? `${details.dependencies_checked} dependência(s)` : null,
    details.ignored ? `${details.ignored} achado(s) ignorado(s)` : null,
  ].filter(Boolean);
  const findings = report.findings.filter((finding) => !only || finding.severity === only);

  return (
    <div className="space-y-4">
      <Link href="/painel" className="text-sm underline">
        Voltar ao painel
      </Link>
      <h1 className="text-2xl font-bold break-all">{report.target}</h1>
      <p className="text-sm text-muted">Análise de {formatDate(report.created_at)}</p>

      {running && <p className="card">Analisando… a página atualiza sozinha.</p>}
      {report.status === "failed" && <p className="card">A análise falhou: {report.error}.</p>}

      {report.status === "done" && (
        <>
          <section className="card flex flex-wrap items-center gap-5">
            {report.grade && <GradeBadge grade={report.grade} size="large" />}
            <div>
              <p className="font-semibold">
                {report.grade
                  ? `Nota ${report.grade} · ${report.score} de 100`
                  : "Nada foi analisado, então não há nota."}
                {report.partial && " (parcial: nem tudo pôde ser verificado)"}
              </p>
              <p className="text-sm">{countsText(report.counts)}</p>
              {checked.length > 0 && (
                <p className="text-sm text-muted">Conferido: {checked.join(", ")}.</p>
              )}
            </div>
          </section>
          {details.warnings?.map((warning) => (
            <p key={warning} className="card border-l-4 border-l-[#b7791f] text-sm">
              {warning}
            </p>
          ))}
          <div className="flex flex-wrap gap-2">
            <a className="button" href={`/api/scans/${report.id}/export?format=html`} download>
              Baixar relatório (HTML, para imprimir em PDF)
            </a>
            <a className="button" href={`/api/scans/${report.id}/export?format=markdown`} download>
              Baixar em Markdown
            </a>
          </div>

          {report.findings.length > 1 && (
            <div className="flex flex-wrap gap-2" role="group" aria-label="Filtrar por gravidade">
              {SEVERITIES.filter(({ key }) => report.counts[key]).map(({ key, label }) => (
                <button
                  key={key}
                  type="button"
                  aria-pressed={only === key}
                  className={only === key ? "button button-primary" : "button"}
                  onClick={() => setOnly(only === key ? null : key)}
                >
                  {label} ({report.counts[key]})
                </button>
              ))}
            </div>
          )}

          {!report.findings.length && (
            <p className="card">Nenhum problema foi encontrado nas verificações feitas.</p>
          )}
          {findings.map((finding, index) => (
            <FindingCard
              key={`${finding.id}-${finding.path}-${finding.line}-${index}`}
              finding={finding}
              explanation={explanations[finding.rule_id]}
              onExplain={me?.explanations ? () => explain(finding.rule_id) : undefined}
            />
          ))}
          <p className="text-sm text-muted">
            Uma análise automática encontra erros comuns. Não achar nada não prova que o sistema é
            seguro.
          </p>
        </>
      )}
    </div>
  );
}
