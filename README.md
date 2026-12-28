# PenteFino

Scanner de segurança que encontra segredos expostos, código inseguro, dependências vulneráveis e
falhas de configuração em sites, e explica, em português, o risco e como corrigir.

![O PenteFino analisando um projeto de exemplo](https://raw.githubusercontent.com/ArthurBerthi505/PenteFino/main/docs/demo.gif)

## Instalação

Requer Python 3.12 ou mais novo.

```bash
pip install git+https://github.com/ArthurBerthi505/PenteFino   # direto do GitHub
pip install pentefino                                          # a partir da primeira versão no PyPI
```

## Uso

```bash
pentefino scan .                              # código, segredos, dependências e histórico
pentefino scan . -f html -o relatorio.html    # relatório para enviar ou imprimir em PDF
pentefino scan . --fail-on high               # falha o CI também com achados de gravidade alta
pentefino scan . --no-history --no-deps       # só os arquivos atuais, sem consultar a internet
pentefino site exemplo.com.br                 # configuração de um site
```

| Formato (`--format`) | Para quê |
| --- | --- |
| `terminal` (padrão) | ler na hora |
| `json` | integrar com outras ferramentas |
| `html` | um arquivo só, com explicação e exemplo de correção de cada achado |
| `markdown` | comentário de Pull Request |

| Código de saída | Significado |
| --- | --- |
| 0 | Nada com a gravidade de `--fail-on` (padrão: crítica) |
| 1 | Há achado com essa gravidade ou pior |
| 2 | Uso incorreto, por exemplo um caminho que não existe |
| 3 | Sem achado, mas uma verificação não pôde ser feita (OSV.dev ou o site fora do ar) |

## No GitHub Actions

```yaml
name: Segurança
on: [push, pull_request]

jobs:
  pentefino:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write   # para o comentário no Pull Request
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0     # sem isso, o histórico não é analisado
      - uses: ArthurBerthi505/PenteFino@main
        with:
          fail-on: high
```

O relatório vai para o resumo do job e para um comentário no Pull Request, atualizado a cada envio.
As entradas estão em [action.yml](https://github.com/ArthurBerthi505/PenteFino/blob/main/action.yml).

## Nota de A a F

Todo relatório traz uma nota. Ela começa em 100 e perde pontos por achado (crítica 40, alta 15,
média 7, baixa 2). Repetir a mesma falha pesa menos que ter falhas diferentes, e a pior gravidade
limita o resultado: com uma falha crítica, a nota máxima é D. **A** vale 90 ou mais, **B** 75,
**C** 60, **D** 40. Se alguma verificação não pôde ser feita, a nota sai marcada como parcial.

## Código inseguro

Analisa **Python** (pela árvore sintática, o que evita confundir comentário com código),
**JavaScript/TypeScript** e **PHP**:

| Falha | Exemplos |
| --- | --- |
| Injeção de SQL | comando montado com f-string, template ou concatenação |
| Injeção de comando | `shell=True`, `os.system`, `exec`, `shell_exec` |
| Execução de código | `eval`, `exec`, `new Function` |
| XSS | `innerHTML`, `dangerouslySetInnerHTML`, `bypassSecurityTrust…`, `echo $_GET` |
| Desserialização insegura | `pickle`, `yaml.load`, `unserialize` |
| Criptografia e autenticação | MD5/SHA-1 em senha, certificado não conferido, JWT sem assinatura |
| Acesso indevido | caminho de arquivo, endereço ou redirecionamento vindos da requisição |
| LGPD | CPF válido no repositório; senha, CPF ou token escritos em log |
| Configuração | depuração ligada no Flask e no Django |

A gravidade sobe para **crítica** quando o valor perigoso vem visivelmente da requisição do
usuário. Testes, código de terceiros (`vendor/`, `dist/`) e arquivos minificados ficam de fora
desta análise, mas não da busca por segredos. `--no-code` desliga.

As regras são arquivos YAML em [src/pentefino/rules](https://github.com/ArthurBerthi505/PenteFino/tree/main/src/pentefino/rules), fáceis de ajustar e de
receber contribuições.

## Verificação de sites

```bash
pentefino site exemplo.com.br
```

Confere HTTPS e redirecionamento, certificado, HSTS, Content-Security-Policy, proteção contra
enquadramento, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, marcas dos
cookies, CORS e versão do servidor exposta. São requisições comuns, como as de um navegador: nada é
explorado. **Use em sites seus ou que você tem autorização para avaliar.** Cabeçalhos valem para a
página pedida; outras páginas do mesmo site podem responder diferente.

## Segredos

| Regra | Gravidade |
| --- | --- |
| Chave de acesso e chave secreta da AWS | crítica |
| Tokens do GitHub | crítica |
| Chave secreta ou restrita da Stripe (produção) | crítica |
| Chave privada (RSA, EC, OpenSSH, PGP) | crítica |
| Chave de API do Google | alta |
| Chave secreta da Stripe (teste) | baixa |

O valor encontrado nunca é exibido por inteiro: o relatório mostra algo como `sk_live_****abcd`.

**Se um segredo foi commitado, apagar do arquivo não basta.** Ele continua no histórico do Git:
revogue a chave no provedor e gere outra.

## Dependências vulneráveis

O PenteFino lê `requirements*.txt`, `pyproject.toml`, `package.json`, `package-lock.json` e
`npm-shrinkwrap.json` e consulta o [OSV.dev](https://osv.dev/). Cada pacote vulnerável aparece uma
vez, com todas as falhas dele, a gravidade da pior e a versão para a qual atualizar. Essa versão
também é consultada, para não indicar uma que tenha outras falhas conhecidas.

Só versões exatas podem ser conferidas (`==` no Python, `1.2.3` no npm). O relatório diz quantas
ficaram de fora. Com um `package-lock.json` ao lado, ele vale no lugar do `package.json`.

**Privacidade:** o nome e a versão de cada dependência são enviados ao `api.osv.dev`, inclusive de
pacotes internos da sua empresa, se houver. Nenhum código é enviado. Use `--no-deps` para não
consultar.

As respostas ficam em cache por 24 horas, em `%LOCALAPPDATA%\pentefino` no Windows ou
`~/.cache/pentefino` nos demais. `PENTEFINO_CACHE_DIR` muda o lugar.

## Segredos sem formato conhecido

Além das chaves de cada provedor, o PenteFino aponta valores atribuídos a nomes como `password`,
`senha`, `secret`, `token` e `api_key`, quando o valor parece real: pelo menos 8 caracteres, sem
espaços, com algum dígito ou símbolo e [entropia](https://pt.wikipedia.org/wiki/Entropia_da_informa%C3%A7%C3%A3o)
de 3 bits ou mais. Sem aspas, só em arquivos de configuração (`.env`, `.ini`, `.yaml` e afins).

Por ser um palpite, a gravidade é alta, e não crítica: não muda o código de saída. O relatório não
mostra nenhum caractere do valor, e o `id` desses achados vem do arquivo e do nome, não do valor,
para que o `.pentefinoignore` não permita adivinhar uma senha. Por isso, ignorar um deles ignora
também um valor novo com o mesmo nome, no mesmo arquivo.

Ficam de fora senhas só com letras, frases com espaços e senhas dentro de URLs de conexão.

## Histórico do Git

Em um repositório Git, o PenteFino também procura em todas as versões já commitadas, em todos os
branches e tags. Cada segredo aparece uma vez, com o commit em que entrou; os que já saíram dos
arquivos atuais são marcados como "só no histórico".

Um segredo já revogado continua no histórico e continua sendo apontado. Depois de revogar, coloque o
`id` dele no `.pentefinoignore`.

Em clones rasos (o padrão do GitHub Actions) só parte do histórico está disponível, e o relatório
avisa. No Actions, use `fetch-depth: 0` no `actions/checkout`.

## Ignorando falsos positivos

Crie um arquivo `.pentefinoignore` na pasta analisada:

```gitignore
# caminhos, com a mesma sintaxe do .gitignore
tests/fixtures/
*.snap
!importante.snap

# um achado específico (o relatório mostra o id de cada um)
id:3f2a9c1d8e7b6a5f  # chave de teste, já revogada
```

- Um **caminho** ignorado vale para os arquivos atuais e também para o histórico. Cuidado com o
  `.env`: ignorar o caminho também esconde um `.env` que tenha sido commitado no passado.
- Um **id** vale para aquele segredo onde quer que ele apareça, mesmo que mude de linha ou arquivo.
  A exceção são os [segredos sem formato conhecido](#segredos-sem-formato-conhecido), em que o
  `id` vale para aquele nome naquele arquivo.
- O relatório sempre diz quantos achados foram ignorados. `--no-ignore` mostra todos.

Um segredo de verdade não deve ser ignorado: revogue antes.

## O que não é analisado

- Arquivos binários, arquivos maiores que 2 MB (20 MB para o `package-lock.json`) e links
  simbólicos. O relatório JSON lista cada um.
- As pastas `.git`, `node_modules`, `.next`, `.venv`, `venv`, `__pycache__`, `.mypy_cache`,
  `.pytest_cache` e `.ruff_cache`.

## Limitações atuais

- A análise de código olha um arquivo por vez e não acompanha um valor entre funções ou arquivos.
  Ela erra para os dois lados: pode apontar um valor que já foi validado e deixar passar um caminho
  mais longo.
- Os arquivos `uv.lock`, `poetry.lock` e `yarn.lock` ainda não são lidos.
- Um relatório sem achados não significa que o projeto está seguro.

## Plataforma web

Além da linha de comando, há uma plataforma para acompanhar a segurança ao longo do tempo: login
com GitHub, análise de repositórios e sites, relatórios e gráfico da nota. Ela só analisa o que você
comprova controlar (repositórios públicos em que pode escrever e domínios verificados), não guarda
o seu código e permite apagar a conta e os dados.

Ainda não há uma instância pública. Para hospedar a sua, na Vercel ou em contêineres (Raspberry Pi
ou VM), veja
[docs/hospedagem.md](https://github.com/ArthurBerthi505/PenteFino/blob/main/docs/hospedagem.md). A API e o worker estão em [server](https://github.com/ArthurBerthi505/PenteFino/tree/main/server) e as
telas em [web](https://github.com/ArthurBerthi505/PenteFino/tree/main/web).

## Como funciona

```mermaid
flowchart LR
    CLI[pentefino] --> M[motor]
    M --> S[segredos]
    M --> C[código]
    M --> D[dependências]
    M --> H[histórico do Git]
    D --> OSV[(OSV.dev)]
    CLI --> W[sites]
    S & C & D & W --> R[nota e relatório]
```

Cada verificação é um scanner com a mesma interface, então uma nova entra sem mexer no motor. O
código analisado é só lido, nunca executado. Para publicar uma versão, veja
[docs/publicar.md](https://github.com/ArthurBerthi505/PenteFino/blob/main/docs/publicar.md).

## Desenvolvimento

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]" -e "./server[dev]"

ruff check .
ruff format --check .
mypy
pytest --cov=pentefino

cd server && mypy && pytest --cov=pentefino_server   # plataforma: API e worker
cd ../web && npm ci && npm run typecheck && npm run build   # plataforma: telas
```

Os testes usam segredos falsos montados em tempo de execução (`tests/fake_secrets.py`). Não coloque
valores com formato de segredo direto nos arquivos, nem falsos.

## Licença

[MIT](https://github.com/ArthurBerthi505/PenteFino/blob/main/LICENSE)
