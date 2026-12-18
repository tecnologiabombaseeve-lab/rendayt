# Rendayt

Plataforma de recompensas e investimentos: o usuário completa tarefas reais
(CPX, BitLabs, GameMonetize etc.), ganha pontos, converte em saldo BRL que rende
conforme um perfil de investimento (Conservador, Moderado ou Arrojado), e pode
sacar via Pix.

## Stack
- Node.js 20 + Express
- PostgreSQL (Render)
- Passport Google OAuth 2.0 + PKCE
- Asaas (Pix real)
- Yield Engine (benchmarks do BCB + perfis)
- CSRF + Helmet + rate limit

## Fluxo de dinheiro
1. Empresa de tarefas (CPX/BitLabs) → PayPal (USD)
2. PayPal/parceiro de câmbio → BRL → Pix para a conta Asaas
3. Webhook `/api/webhooks/funding` (ou reconciliação automática) abastece a tesouraria
4. Usuário saca → Asaas dispara Pix na hora
5. Warren (opcional, YIELD_MODE=live) investe o caixa

## Deploy
1. GitHub: subir os arquivos
2. Google Cloud: criar OAuth Client (redirect `/auth/google/callback`)
3. Asaas: criar conta sandbox, gerar API Key e configurar webhook
4. Render: New → Blueprint → conectar repo → preencher variáveis
5. Abrir `https://rendayt-3.onrender.com/healthz`

## Automação da tesouraria
- `POST /api/webhooks/funding?token=FUNDING_WEBHOOK_TOKEN` (banco/parceiro chama quando o BRL entra)
- `POST /api/cron/reconcile?token=CRON_TOKEN` (cron externo a cada 30-60 min)
- Cron interno ativo se `RECONCILE_ENABLED=1`
- `asaas.getBalance()` é comparado com `platform_treasury.brl_balance` para abastecer a diferença automaticamente

## Aviso legal
Não é instituição financeira. Custódia via BaaS autorizado (Asaas).
Produção exige KYC/AML e conformidade LGPD.
