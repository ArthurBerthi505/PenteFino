import { SEVERITIES, type Finding } from "@/lib/api";

const BORDERS = {
  critical: "border-l-[#b42318]",
  high: "border-l-[#d9480f]",
  medium: "border-l-[#b7791f]",
  low: "border-l-[#1d6fa5]",
  info: "border-l-[#8a877e]",
};

export function FindingCard({
  finding,
  explanation,
  onExplain,
}: {
  finding: Finding;
  explanation?: { text?: string; error?: string; loading?: boolean };
  onExplain?: () => void;
}) {
  const severity = SEVERITIES.find((item) => item.key === finding.severity)?.label;
  return (
    <article className={`card border-l-4 ${BORDERS[finding.severity]} space-y-2 text-sm`}>
      <h3 className="text-base font-semibold">
        <span className="mr-2 rounded-full border border-line px-2 py-0.5 text-xs font-bold uppercase">
          {severity}
        </span>
        {finding.title}
      </h3>
      <p className="break-all text-muted">
        {finding.line ? `${finding.path}:${finding.line}` : finding.path}
      </p>
      <pre className="rounded-lg bg-code p-3 text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
        {finding.snippet}
      </pre>
      {finding.commit && (
        <p className="text-muted">
          {finding.current ? "Já está no histórico" : "Só no histórico"}: commit{" "}
          {finding.commit.slice(0, 7)} ({finding.commit_date}).
        </p>
      )}
      <p>
        <strong>Por quê:</strong> {finding.explanation}
      </p>
      <p>
        <strong>Como corrigir:</strong> {finding.remediation}
      </p>
      {finding.example && (
        <pre className="rounded-lg bg-code p-3 text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
          {finding.example}
        </pre>
      )}
      {onExplain && !explanation?.text && (
        <button type="button" className="button" disabled={explanation?.loading} onClick={onExplain}>
          {explanation?.loading ? "Gerando…" : "Explicar melhor"}
        </button>
      )}
      {explanation?.error && <p className="text-red-700 dark:text-red-400">{explanation.error}</p>}
      {explanation?.text && (
        <div className="rounded-lg border border-line p-3 whitespace-pre-wrap">
          <p className="mb-1 text-xs font-bold text-muted uppercase">
            Explicação gerada por IA: confira antes de aplicar
          </p>
          {explanation.text}
        </div>
      )}
      <p className="text-xs text-muted">
        id:{finding.id}
        {finding.reference && ` · ${finding.reference}`}
      </p>
    </article>
  );
}
