# Rendayt

**Rende todo dia.** Carteira digital multi-usuário com login Google, Pix real (Asaas),
rendimento 100% CDI, tracking de anúncios (AdSense no site, AdMob no APK) e repasse
automático de receita para os usuários.

## Stack
- Node.js 20 + Express
- PostgreSQL (Render)
- Passport Google OAuth 2.0 (PKCE)
- Asaas (Pix real — sandbox grátis)
- AdSense (site) / AdMob (APK)

## Deploy

### 1. GitHub
```bash
git init && git add . && git commit -m "init"
git remote add origin https://github.com/SEU_USER/rendayt.git
git push -u origin main
```

### 2. Google Cloud (OAuth)
- Novo projeto em https://console.cloud.google.com
- OAuth consent screen → External
- Credentials → Create OAuth Client ID → Web
- Redirect URI: `https://rendayt.onrender.com/auth/google/callback`

### 3. Asaas (Pix real)
- Sandbox: https://sandbox.asaas.com (grátis)
- Integrations → API Key → copiar
- Webhooks → `https://rendayt.onrender.com/api/webhooks/asaas`

### 4. Render
- New → Blueprint → conectar repo
- Preencher: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_CALLBACK_URL`,
  `ASAAS_API_KEY`, `ASAAS_WEBHOOK_TOKEN`, `ADMIN_EMAIL`
- (Opcional) `ADSENSE_CLIENT_ID`, `ADSENSE_SLOT_DASHBOARD`, `ADSENSE_SLOT_WALLET`
- Aplicar

### 5. APK (opcional)
Ver `mobile/README.md`.

## Fluxo do dinheiro
1. Login Google → conta criada
2. Pix real (Asaas) → webhook credita o saldo
3. Saldo rende 100% CDI diariamente
4. Anúncios (AdSense/AdMob) → impressões registradas
5. Google paga você → `POST /api/admin/settle` divide entre usuários
6. Saque via Pix real (Asaas transfer)

## Aviso
Não é instituição financeira. Custódia via Asaas (BaaS autorizado).
Produção exige KYC/AML e conformidade LGPD.
