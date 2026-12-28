"use client";

import { useState } from "react";

import { api, message } from "@/lib/api";

type Available = { full_name: string; added: boolean };

export function AddRepository({ onAdd }: { onAdd: (fullName: string) => Promise<void> }) {
  const [list, setList] = useState<Available[] | null>(null);
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const [error, setError] = useState("");

  async function show() {
    setOpen(true);
    setError("");
    try {
      setList(await api<Available[]>("/github/repositories"));
    } catch (failure) {
      setError(message(failure));
    }
  }

  if (!open) {
    return (
      <button type="button" className="button" onClick={show}>
        Adicionar repositório
      </button>
    );
  }

  const shown = (list ?? []).filter((item) =>
    item.full_name.toLowerCase().includes(filter.trim().toLowerCase()),
  );
  return (
    <div className="card space-y-3">
      <div className="flex gap-2">
        <input
          className="field"
          placeholder="Procurar"
          aria-label="Procurar repositório"
          value={filter}
          onChange={(event) => setFilter(event.target.value)}
        />
        <button type="button" className="button" onClick={() => setOpen(false)}>
          Fechar
        </button>
      </div>
      {error && <p className="text-sm text-red-700 dark:text-red-400">{error}</p>}
      {!list && !error && <p className="text-sm text-muted">Buscando no GitHub…</p>}
      {list && !shown.length && (
        <p className="text-sm text-muted">
          Nenhum repositório público em que você possa escrever foi encontrado.
        </p>
      )}
      <ul className="max-h-72 divide-y divide-line overflow-y-auto">
        {shown.map((item) => (
          <li key={item.full_name} className="flex items-center gap-3 py-2 text-sm">
            <span className="mr-auto break-all">{item.full_name}</span>
            <button
              type="button"
              className="button"
              disabled={item.added}
              onClick={async () => {
                await onAdd(item.full_name);
                setOpen(false);
              }}
            >
              {item.added ? "Já na lista" : "Adicionar"}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
