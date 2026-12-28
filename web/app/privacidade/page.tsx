import type { Metadata } from "next";

export const metadata: Metadata = { title: "Privacidade · PenteFino" };

const SECTIONS: [string, string[]][] = [
  [
    "O que é guardado",
    [
      "Do GitHub: seu número de usuário, nome de usuário, nome e foto do perfil. Não pedimos e-mail.",
      "O token de acesso, cifrado. Ele só lê dados públicos.",
      "Os repositórios e domínios que você escolheu analisar.",
      "Os horários das análises pedidas recentemente, para o limite por hora.",
      "Os relatórios: arquivo, linha, tipo da falha e o trecho com segredos já mascarados.",
    ],
  ],
  [
    "O que não é guardado",
    [
      "O código dos seus repositórios: o clone é apagado quando a análise termina.",
      "Segredos completos: eles são mascarados antes de qualquer gravação.",
    ],
  ],
  [
    "Com quem os dados são compartilhados",
    [
      "GitHub, para o login e para conferir sua permissão nos repositórios.",
      "OSV.dev, que recebe os nomes e versões das dependências para apontar falhas conhecidas.",
      "Anthropic, se as explicações detalhadas estiverem ligadas: recebe só o texto da regra, nunca seu código ou seus dados.",
      "Sentry, se configurado por quem hospeda: recebe erros do servidor, sem dados do pedido.",
    ],
  ],
  [
    "Cookies",
    [
      "Só os necessários: um para manter você conectado e um, temporário, durante o login. Não há rastreamento nem propaganda.",
    ],
  ],
  [
    "Seus direitos (LGPD)",
    [
      "Em Conta você baixa tudo que está guardado e exclui a conta. A exclusão apaga os dados na hora e retira a autorização no GitHub.",
      "Os dados ficam até você excluir. Para dúvidas, fale com quem hospeda esta instância, que é o controlador dos dados.",
    ],
  ],
];

export default function Page() {
  return (
    <>
      <h1 className="text-2xl font-bold">Privacidade</h1>
      {SECTIONS.map(([title, items]) => (
        <section key={title} className="mt-6">
          <h2 className="mb-2 font-semibold">{title}</h2>
          <ul className="list-disc space-y-1 pl-5 text-sm">
            {items.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </section>
      ))}
    </>
  );
}
