import type { Site } from "@/lib/api";

/** Como provar que o domínio é seu. */
export function SiteProof({ site, onVerify }: { site: Site; onVerify: () => void }) {
  return (
    <div className="space-y-2 text-sm">
      <p>
        Só dá para analisar um site que você administra: sites de outras pessoas, como youtube.com,
        não passam. Prove que o domínio é seu de uma destas formas:
      </p>
      <p>
        <strong>DNS:</strong> crie um registro TXT com o nome e o valor abaixo.
      </p>
      <pre className="overflow-x-auto rounded-lg bg-code p-3 text-xs">
        {`nome:  ${site.proof.txt_name}\nvalor: ${site.proof.txt_value}`}
      </pre>
      <p>
        <strong>Arquivo:</strong> publique o valor acima em
      </p>
      <pre className="overflow-x-auto rounded-lg bg-code p-3 text-xs">{site.proof.file_url}</pre>
      <button type="button" className="button button-primary" onClick={onVerify}>
        Verificar
      </button>
    </div>
  );
}
