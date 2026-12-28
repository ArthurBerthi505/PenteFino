"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { api, ApiError, message, type Me } from "@/lib/api";

export function Account() {
  const router = useRouter();
  const [me, setMe] = useState<Me | null>(null);
  const [typed, setTyped] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api<Me>("/me")
      .then(setMe)
      .catch((failure) => {
        if (failure instanceof ApiError && failure.status === 401) router.replace("/");
        else setError(message(failure));
      });
  }, [router]);

  async function leave(path: string, method: string) {
    try {
      await api(path, { method });
      router.replace("/");
    } catch (failure) {
      setError(message(failure));
    }
  }

  if (!me) return <p className="text-muted">{error || "Carregando…"}</p>;

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        {me.avatar_url && (
          // eslint-disable-next-line @next/next/no-img-element -- imagem pequena, de um só host
          <img src={me.avatar_url} alt="" width={48} height={48} className="rounded-full" />
        )}
        <h1 className="mr-auto text-2xl font-bold">{me.name ?? me.login}</h1>
        <button type="button" className="button" onClick={() => leave("/auth/logout", "POST")}>
          Sair
        </button>
      </div>
      {error && <p role="alert" className="card border-red-700 text-sm">{error}</p>}
      <section className="card space-y-2">
        <h2 className="font-semibold">Seus dados</h2>
        <p className="text-sm">Tudo que a plataforma guarda sobre você, em um arquivo.</p>
        <a className="button" href="/api/me/export" download>
          Baixar meus dados
        </a>
      </section>
      <section className="card space-y-2">
        <h2 className="font-semibold">Excluir a conta</h2>
        <p className="text-sm">
          Apaga repositórios, sites e relatórios e retira a autorização no GitHub. Não dá para
          desfazer. Digite <strong>{me.login}</strong> para confirmar.
        </p>
        <div className="flex flex-wrap gap-2">
          <input
            className="field max-w-xs"
            aria-label="Nome de usuário, para confirmar"
            value={typed}
            onChange={(event) => setTyped(event.target.value)}
          />
          <button
            type="button"
            className="button button-danger"
            disabled={typed !== me.login}
            onClick={() => leave("/me", "DELETE")}
          >
            Excluir minha conta
          </button>
        </div>
      </section>
    </div>
  );
}
