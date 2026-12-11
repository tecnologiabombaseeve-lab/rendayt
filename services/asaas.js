const BASE = process.env.ASAAS_ENV === 'production'
  ? 'https://api.asaas.com/v3'
  : 'https://sandbox.asaas.com/api/v3';

const TOKEN = process.env.ASAAS_API_KEY;

async function call(path, method = 'GET', body = null) {
  if (!TOKEN) throw new Error('ASAAS_API_KEY ausente');
  const res = await fetch(BASE + path, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'access_token': TOKEN,
      'User-Agent': 'Rendayt/1.0'
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data?.errors?.[0]?.description || `Asaas ${res.status}`;
    const err = new Error(msg);
    err.asaas = data;
    err.status = res.status;
    throw err;
  }
  return data;
}

async function createCustomer({ name, email, cpfCnpj, externalReference }) {
  return call('/customers', 'POST', {
    name,
    email,
    cpfCnpj: cpfCnpj || null,
    externalReference,
    notificationDisabled: true
  });
}

async function createPixCharge({ customerId, amount, description, externalReference }) {
  const dueDate = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
  const payment = await call('/payments', 'POST', {
    customer: customerId,
    billingType: 'PIX',
    value: Number(amount.toFixed(2)),
    dueDate,
    description: description || 'Depósito Rendayt',
    externalReference
  });
  const qr = await call(`/payments/${payment.id}/pixQrCode`);
  return {
    chargeId: payment.id,
    invoiceUrl: payment.invoiceUrl,
    qrCodeImage: qr.encodedImage,
    copyPaste: qr.payload,
    expirationDate: qr.expirationDate
  };
}

async function createTransfer({ amount, pixKey, pixKeyType = 'EVP', name, cpfCnpj }) {
  return call('/transfers', 'POST', {
    value: Number(amount.toFixed(2)),
    pixAddressKey: pixKey,
    pixAddressKeyType: pixKeyType,
    description: 'Saque Rendayt',
    ...(name && { receiverName: name }),
    ...(cpfCnpj && { receiverDocument: cpfCnpj })
  });
}

async function getBalance() {
  const r = await call('/finance/balance');
  return Number(r.balance || 0);
}

function verifyWebhook(headers) {
  const token = process.env.ASAAS_WEBHOOK_TOKEN;
  if (!token) return false;
  return headers['asaas-access-token'] === token;
}

module.exports = {
  createCustomer,
  createPixCharge,
  createTransfer,
  getBalance,
  verifyWebhook,
  call
};
