# PBS Loader — Diretório Público de Servidores

Serviço HTTP leve em **Node.js + TypeScript (Fastify)** que mantém a **Lista Pública de Servidores** do multiplayer do [PBSU Loader](https://github.com/Sebola3461/pbsu-loader).

Instância oficial padrão: **`https://diretorio.pbs-loader.tech`**

---

## Como funciona

1. Um `mp-servidor` com `[diretorio] publico = true` envia um **heartbeat assinado** (`POST /v1/announce`) a cada **45 segundos**, usando a própria chave criptográfica ECDSA P-256 (`identidade.key`).
2. O diretório valida a assinatura ECDSA P-256 (compatível bit a bit com `ServerIdentity.cs`), confere limites anti-spam e mantém o servidor em memória por **120 segundos** (TTL). Se o servidor cair ou for desligado (`DELETE /v1/announce`), sai da lista automaticamente.
3. O mod `PBSLoaderCommonMultiplayer` no jogo consulta `GET /v1/servers` para descobrir servidores públicos e depois faz o **ping UDP direto** em cada um para mostrar latência real, status atualizado e identidade verificada.

---

## Endpoints

| Método | Rota | Descrição |
|---|---|---|
| `GET` | `/health` | Saúde do serviço (`ok`, `activeServers`, `uptimeSeconds`) |
| `GET` | `/v1/servers` | Lista pública de servidores ativos (ordenada por jogadores online) |
| `POST` | `/v1/announce` | Heartbeat assinado pelo `mp-servidor` (ECDSA P-256 + SHA-256) |
| `DELETE` | `/v1/announce` | Remoção imediata assinada no encerramento limpo do `mp-servidor` |
| `GET` | `/v1/admin/blocked` | Lista fingerprints banidos (requer header `X-Admin-Token` e `ADMIN_TOKEN` configurado) |
| `POST` | `/v1/admin/block` | Bloqueia um servidor por `fingerprint` ou `shortFingerprint` (`{ "fingerprint": "..." }`) |
| `DELETE` | `/v1/admin/block/:fingerprint` | Desbloqueia um servidor |

---

## Subindo na sua VPS

### Opção A — Docker Compose (recomendado)

```bash
git clone https://github.com/Sebola3461/pbs-loader-diretorio.git
cd pbs-loader-diretorio
cp .env.example .env
# Opcional: defina ADMIN_TOKEN no .env se quiser moderar servidores
docker compose up -d --build
```

O serviço escuta em `127.0.0.1:8787`. Coloque um proxy reverso com HTTPS na frente usando os exemplos em [`deploy/Caddyfile.example`](deploy/Caddyfile.example) ou [`deploy/nginx.conf.example`](deploy/nginx.conf.example).

### Opção B — Node.js 20+ com systemd

```bash
git clone https://github.com/Sebola3461/pbs-loader-diretorio.git /opt/pbs-loader-diretorio
cd /opt/pbs-loader-diretorio
npm install
npm run build
cp .env.example .env
sudo cp deploy/pbsu-diretorio.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pbsu-diretorio
```

Verifique se está de pé:

```bash
curl -s http://127.0.0.1:8787/health
```

---

## Desenvolvimento e testes

Requer Node.js 20+:

```bash
npm install
npm run typecheck
npm run build
npm test
```

A suíte de testes inclui vetores reais assinados pelo `PBSLoaderCommonMultiplayer.Protocol` (.NET `ServerIdentity`) para garantir compatibilidade criptográfica entre o C# e o Node.js.
