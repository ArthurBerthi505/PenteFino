import Link from "next/link";

import { countsText, formatDate, type ScanSummary } from "@/lib/api";

const STATUS = { queued: "na fila", running: "analisando", done: "concluída", failed: "falhou" };

/** A tabela com os mesmos números do gráfico. */
export function ScanHistory({ scans }: { scans: ScanSummary[] }) {
  if (!scans.length) return <p className="text-sm text-muted">Nenhuma análise ainda.</p>;
  return (
    <details open={scans.length < 4}>
      <summary className="cursor-pointer text-sm font-medium">
        Análises ({scans.length})
      </summary>
      <div className="mt-2 overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="text-muted">
            <tr>
              <th className="py-1 pr-3 font-medium">Data</th>
              <th className="py-1 pr-3 font-medium">Nota</th>
              <th className="py-1 pr-3 font-medium">Achados</th>
              <th className="py-1 font-medium">Relatório</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((scan) => (
              <tr key={scan.id} className="border-t border-line align-top">
                <td className="py-1.5 pr-3 whitespace-nowrap">{formatDate(scan.created_at)}</td>
                <td className="py-1.5 pr-3 whitespace-nowrap">
                  {scan.grade ? `${scan.grade} (${scan.score})` : "–"}
                </td>
                <td className="py-1.5 pr-3">
                  {scan.status === "done" ? countsText(scan.counts) : (scan.error ?? STATUS[scan.status])}
                </td>
                <td className="py-1.5">
                  <Link href={`/relatorios/${scan.id}`} className="underline">
                    abrir
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}
