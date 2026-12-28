"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

import { api, ApiError, isActive, message, type Repository, type Site } from "@/lib/api";

import { AddRepository } from "./add-repository";
import { SiteProof } from "./site-proof";
import { TargetCard } from "./target-card";

export function Dashboard() {
  const router = useRouter();
  const [repositories, setRepositories] = useState<Repository[] | null>(null);
  const [sites, setSites] = useState<Site[] | null>(null);
  const [address, setAddress] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const [first, second] = await Promise.all([
        api<Repository[]>("/repositories"),
        api<Site[]>("/sites"),
      ]);
      setRepositories(first);
      setSites(second);
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) router.replace("/");
      else setError(message(failure));
    }
  }, [router]);

  useEffect(() => {
    load();
  }, [load]);

  const busy = [...(repositories ?? []), ...(sites ?? [])].some((item) => isActive(item.scans[0]));
  useEffect(() => {
    if (!busy) return;
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [busy, load]);

  /** Faz a mudança, recarrega e mostra o erro, se houver. */
  async function act(path: string, method = "POST", body?: unknown) {
    setError("");
    try {
      await api(path, { method, body });
      await load();
      return true;
    } catch (failure) {
      setError(message(failure));
      return false;
    }
  }

  if (!repositories || !sites) {
    return <p className="text-muted">{error || "Carregando…"}</p>;
  }

  return (
    <div className="space-y-10">
      {error && (
        <p role="alert" className="card sticky top-2 z-10 border-red-700 text-sm">
          {error}
        </p>
      )}
      <section className="space-y-4">
        <h2 className="text-xl font-bold">Repositórios</h2>
        {repositories.map((item) => (
          <TargetCard
            key={item.id}
            name={item.full_name}
            scans={item.scans}
            onScan={() => act(`/repositories/${item.id}/scans`)}
            onRemove={() => act(`/repositories/${item.id}`, "DELETE")}
          />
        ))}
        <AddRepository
          onAdd={async (fullName) => {
            await act("/repositories", "POST", { full_name: fullName });
          }}
        />
      </section>
      <section className="space-y-4">
        <h2 className="text-xl font-bold">Sites</h2>
        <p className="text-sm text-muted">
          Só sites que você administra: antes da análise, você publica neles uma prova.
        </p>
        {sites.map((site) => (
          <TargetCard
            key={site.id}
            name={site.host}
            scans={site.scans}
            onScan={site.verified ? () => act(`/sites/${site.id}/scans`) : undefined}
            onRemove={() => act(`/sites/${site.id}`, "DELETE")}
          >
            {!site.verified && (
              <SiteProof site={site} onVerify={() => act(`/sites/${site.id}/verify`)} />
            )}
          </TargetCard>
        ))}
        <form
          className="flex gap-2"
          onSubmit={async (event) => {
            event.preventDefault();
            if (await act("/sites", "POST", { address })) setAddress("");
          }}
        >
          <input
            className="field"
            placeholder="seusite.com.br"
            aria-label="Domínio do site"
            required
            minLength={3}
            value={address}
            onChange={(event) => setAddress(event.target.value)}
          />
          <button type="submit" className="button whitespace-nowrap">
            Adicionar site
          </button>
        </form>
      </section>
    </div>
  );
}
