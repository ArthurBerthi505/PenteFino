# Hospedar a plataforma web

Sobe o site, a API, o worker, o PostgreSQL e a fila em contêineres, em uma máquina sua: um
Raspberry Pi 4 ou 5 (sistema de 64 bits, 4 GB ou mais) ou uma VM Linux pequena.

> Os contêineres ainda não foram executados: o código e o site foram testados sem Docker. Se algo
> falhar na primeira subida, `docker compose logs` mostra o motivo.

## 1. Criar o aplicativo no GitHub

Em [Developer settings](https://github.com/settings/developers), crie um **OAuth App**:

| Campo | Valor |
| --- | --- |
| Homepage URL | o endereço do site, como `https://pentefino.seudominio.com.br` |
| Authorization callback URL | o mesmo endereço seguido de `/api/auth/callback` |

Para só experimentar na própria máquina, use `http://localhost:3000`. Anote o *Client ID* e gere um
*Client secret*.

## 2. Configurar

Com o [Docker](https://docs.docker.com/engine/install/) instalado:

```bash
git clone https://github.com/ArthurBerthi505/PenteFino.git
cd PenteFino
cp .env.example .env
```

Preencha o `.env`. Para os dois valores secretos:

```bash
openssl rand -hex 24                      # POSTGRES_PASSWORD
openssl rand -base64 32 | tr '+/' '-_'    # PENTEFINO_ENCRYPTION_KEY
```

Guarde a chave: ela cifra os tokens do GitHub. Se mudar, todos precisam entrar de novo.

## 3. Subir

```bash
docker compose up -d --build
docker compose ps
```

O site fica em `http://localhost:3000`, acessível só na própria máquina.

## 4. Publicar com HTTPS

Fora de `localhost` o HTTPS é obrigatório: a API se recusa a iniciar sem ele. O caminho mais
simples em casa, sem abrir portas no roteador, é o
[Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/):

1. No painel do Cloudflare Zero Trust, crie um túnel e copie o token.
2. No túnel, aponte o seu endereço público para `http://web:3000`.
3. No `.env`, defina `CLOUDFLARE_TUNNEL_TOKEN` e `PENTEFINO_BASE_URL=https://seu-endereco`.
4. `docker compose --profile tunel up -d`

Quem preferir pode pôr um proxy próprio (Caddy, nginx) apontando para `127.0.0.1:3000`.

## Explicações detalhadas (opcional)

Com `PENTEFINO_EXPLANATIONS=true` e `ANTHROPIC_API_KEY` no `.env`, o relatório ganha o botão
"Explicar melhor", respondido pelo Claude (`claude-opus-5-6`).

- Só o texto da regra é enviado: nunca código, caminhos ou dados de usuário.
- Cada regra é gerada uma vez e guardada no banco (são cerca de 60). Uma falha pausa a regra por
  alguns minutos, e cada pessoa pode pedir até 10 gerações por hora.
- É cobrado pela Anthropic, na conta da chave. O modelo exige retenção de dados de 30 dias na
  organização.

Sem isso, cada achado já traz a explicação e a correção fixas.

## Cuidar

```bash
git pull && docker compose up -d --build        # atualizar
docker compose logs -f api worker               # acompanhar
docker compose exec -T db pg_dump -U pentefino pentefino > backup.sql
```

## O que cada contêiner alcança

- O banco e a fila ficam em uma rede sem acesso à internet.
- O worker precisa da internet (GitHub e OSV.dev) e do banco e da fila. Ele não recebe o token de
  ninguém nem os segredos do login, roda sem privilégios, com o disco somente leitura e limites de
  memória, CPU e processos.
- O código analisado nunca é executado. A análise roda em um processo à parte, sem as variáveis de
  ambiente do worker e com limites próprios.
- Quem puder explorar uma falha no leitor de arquivos teria o alcance do contêiner do worker,
  incluindo o banco. Para isolar mais, rode o worker em outra máquina ou com
  [gVisor](https://gvisor.dev/).

## Antes de abrir para outras pessoas

Você passa a ser o controlador dos dados delas (LGPD). Revise a página `/privacidade`, diga como
falar com você e mantenha o sistema atualizado.
