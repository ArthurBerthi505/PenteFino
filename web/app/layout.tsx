import type { Metadata } from "next";
import Link from "next/link";
import { connection } from "next/server";

import "./globals.css";

export const metadata: Metadata = {
  title: "PenteFino",
  description: "Encontra falhas de segurança no seu projeto e explica cada uma em português.",
};

export default async function Layout({ children }: { children: React.ReactNode }) {
  // A política de conteúdo usa um código novo a cada pedido: nada é gerado antes da hora.
  await connection();
  return (
    <html lang="pt-BR">
      <body className="flex min-h-screen flex-col antialiased">
        <header className="border-b border-line">
          <nav className="mx-auto flex max-w-3xl items-center gap-5 px-4 py-3 text-sm">
            <Link href="/" className="mr-auto text-base font-bold">
              PenteFino
            </Link>
            <Link href="/painel" className="hover:underline">
              Painel
            </Link>
            <Link href="/conta" className="hover:underline">
              Conta
            </Link>
          </nav>
        </header>
        <main className="mx-auto w-full max-w-3xl flex-1 px-4 py-8">{children}</main>
        <footer className="mx-auto w-full max-w-3xl px-4 py-6 text-sm text-muted">
          <Link href="/privacidade" className="underline">
            Privacidade
          </Link>
          {" · "}
          <a href="https://github.com/ArthurBerthi505/PenteFino" className="underline">
            Código-fonte
          </a>
        </footer>
      </body>
    </html>
  );
}
