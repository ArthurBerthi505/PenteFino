"use client";

import { isActive, type ScanSummary } from "@/lib/api";

import { ConfirmButton } from "./confirm-button";
import { GradeBadge } from "./grade-badge";
import { ScanHistory } from "./scan-history";
import { ScoreChart } from "./score-chart";

/** Um repositório ou site, com a última nota, o gráfico e as análises. */
export function TargetCard({
  name,
  scans,
  onScan,
  onRemove,
  children,
}: {
  name: string;
  scans: ScanSummary[];
  onScan?: () => void;
  onRemove: () => void;
  children?: React.ReactNode;
}) {
  const last = scans.find((scan) => scan.status === "done");
  const running = isActive(scans[0]);
  return (
    <article className="card space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        {last?.grade && <GradeBadge grade={last.grade} />}
        <div className="mr-auto min-w-0">
          <h3 className="font-semibold break-all">{name}</h3>
          <p className="text-sm text-muted" aria-live="polite">
            {running
              ? "Analisando… a página atualiza sozinha."
              : scans[0]?.status === "failed"
                ? `A última análise falhou: ${scans[0].error}.`
                : last
                  ? `${last.score} de 100${last.partial ? " (parcial)" : ""}`
                  : ""}
          </p>
        </div>
        {onScan && (
          <button type="button" className="button button-primary" disabled={running} onClick={onScan}>
            Analisar
          </button>
        )}
        <ConfirmButton label="Remover" confirmLabel="Apagar com os relatórios" onConfirm={onRemove} />
      </div>
      {children}
      <ScoreChart scans={scans} />
      {(onScan || scans.length > 0) && <ScanHistory scans={scans} />}
    </article>
  );
}
