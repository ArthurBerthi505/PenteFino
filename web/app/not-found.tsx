import Link from "next/link";

export default function NotFound() {
  return (
    <>
      <h1 className="text-2xl font-bold">Página não encontrada</h1>
      <Link href="/" className="mt-3 inline-block underline">
        Voltar ao início
      </Link>
    </>
  );
}
