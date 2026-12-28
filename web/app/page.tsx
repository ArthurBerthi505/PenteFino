const CHECKS = [
  ["Segredos no código", "chaves, senhas e tokens, inclusive os já apagados que seguem no histórico"],
  ["Dependências vulneráveis", "bibliotecas com falha publicada e a versão que corrige"],
  ["Código inseguro", "injeção de SQL, XSS, senhas mal guardadas e outros erros comuns"],
  ["Sites", "HTTPS, cabeçalhos de segurança, cookies e CORS, sem atacar nada"],
  ["LGPD", "dados pessoais parados no código ou indo para o log"],
];

export default async function Home({
  searchParams,
}: {
  searchParams: Promise<{ erro?: string }>;
}) {
  const { erro } = await searchParams;
  return (
    <>
      <h1 className="text-3xl font-bold tracking-tight">
        Passe um pente-fino na segurança do seu projeto
      </h1>
      <p className="mt-3 text-muted">
        Cada falha explicada em português, com o que fazer para corrigir, e uma nota de A a F.
      </p>
      {erro === "login" && (
        <p role="alert" className="card mt-4 border-red-700 text-sm">
          Não foi possível entrar com o GitHub. Tente de novo.
        </p>
      )}
      <a href="/api/auth/login" className="button button-primary mt-6">
        Entrar com o GitHub
      </a>
      <p className="mt-2 text-sm text-muted">
        O acesso pedido só lê dados públicos. A análise vale para repositórios públicos em que você
        tem permissão de escrita e para domínios que você provar que são seus.
      </p>
      <h2 className="mt-10 mb-3 text-lg font-semibold">O que é conferido</h2>
      <ul className="card space-y-2 text-sm">
        {CHECKS.map(([name, description]) => (
          <li key={name}>
            <strong>{name}:</strong> {description}.
          </li>
        ))}
      </ul>
      <p className="mt-6 text-sm text-muted">
        Prefere rodar na sua máquina ou no CI? O PenteFino também é uma ferramenta de linha de
        comando e uma GitHub Action.
      </p>
    </>
  );
}
