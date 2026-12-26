// =====================================================================
//  Netlify Function: pe  —  Portal do Empresário (Pacote 2, 20/12/2026)
//
//  Ações (POST JSON { acao, ... }):
//    checkout  (público)    cria acesso + empresa + assinatura + aceite do contrato
//                           e devolve o link do Mercado Pago (Checkout Pro)
//    pix       (empresário) gera o Pix de uma cobrança em aberto da PRÓPRIA empresa
//    convidar  (admin)      cria o acesso de um cliente atual (piloto) e devolve
//                           o link para ele definir a senha
//
//  Variáveis de ambiente (Netlify): SUPABASE_URL, SUPABASE_SERVICE_KEY,
//  SUPABASE_ANON_KEY, MP_ACCESS_TOKEN. Nada de chave no navegador.
// =====================================================================
const crypto = require('crypto');

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};
const out = (code, obj) => ({ statusCode: code, headers: cors, body: JSON.stringify(obj) });
const ENV = () => ({ url: process.env.SUPABASE_URL, key: process.env.SUPABASE_SERVICE_KEY, anon: process.env.SUPABASE_ANON_KEY, mp: process.env.MP_ACCESS_TOKEN });
const BASE = () => (process.env.URL && /^https:\/\//.test(process.env.URL) ? process.env.URL : 'https://rodriguesconta.com.br').replace(/\/$/, '');
const so = s => String(s || '').replace(/\D/g, '');

class Erro extends Error { constructor(msg, code) { super(msg); this.code = code || 400; } }

async function sb(path, opt = {}) {
  const { url, key } = ENV();
  const r = await fetch(url + path, {
    ...opt,
    headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/json', ...(opt.headers || {}) }
  });
  const t = await r.text();
  let j = null; try { j = t ? JSON.parse(t) : null; } catch (e) { j = t; }
  if (!r.ok) {
    const msg = (j && (j.message || j.msg || j.error_description || j.error)) || ('HTTP ' + r.status);
    const e = new Erro(String(msg), r.status >= 500 ? 502 : 400); e.status = r.status; e.body = j; throw e;
  }
  return j;
}
const rpc = (fn, args) => sb('/rest/v1/rpc/' + fn, { method: 'POST', body: JSON.stringify(args || {}) });

// ---------- validações ----------
function cpfOk(c) {
  c = so(c); if (c.length !== 11 || /^(\d)\1+$/.test(c)) return false;
  for (let t = 9; t < 11; t++) { let s = 0; for (let i = 0; i < t; i++) s += +c[i] * (t + 1 - i); if (((s * 10) % 11) % 10 !== +c[t]) return false; }
  return true;
}
function cnpjOk(c) {
  c = so(c); if (c.length !== 14 || /^(\d)\1+$/.test(c)) return false;
  const calc = n => { let s = 0, p = n - 7; for (let i = 0; i < n; i++) { s += +c[i] * p--; if (p < 2) p = 9; } const r = s % 11; return r < 2 ? 0 : 11 - r; };
  return calc(12) === +c[12] && calc(13) === +c[13];
}
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(e || ''));

// ---------- quem chama ----------
async function usuarioDoToken(event) {
  const tok = (event.headers['authorization'] || event.headers['Authorization'] || '').replace(/^Bearer\s+/i, '').trim();
  if (!tok) throw new Erro('não autenticado', 401);
  const { url, anon } = ENV();
  const r = await fetch(url + '/auth/v1/user', { headers: { apikey: anon, Authorization: 'Bearer ' + tok } });
  if (!r.ok) throw new Erro('sessão expirada — entre de novo', 401);
  return r.json();
}
async function equipe(email) {
  const us = await sb('/rest/v1/usuarios?select=email,role,nome&email=ilike.' + encodeURIComponent(String(email || '').toLowerCase()));
  return us && us[0] ? us[0] : null;
}

// ---------- Auth admin ----------
async function criarUsuario(email, senha, meta) {
  return sb('/auth/v1/admin/users', { method: 'POST', body: JSON.stringify({ email, password: senha, email_confirm: true, user_metadata: meta || {} }) });
}
async function apagarUsuario(id) { try { await sb('/auth/v1/admin/users/' + id, { method: 'DELETE' }); } catch (e) {} }
async function entrar(email, senha) {
  const { url, anon } = ENV();
  const r = await fetch(url + '/auth/v1/token?grant_type=password', { method: 'POST', headers: { apikey: anon, 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password: senha }) });
  if (!r.ok) return null;
  const j = await r.json(); return j && j.user ? j.user : null;
}
async function linkSenha(email, tipo) {
  const j = await sb('/auth/v1/admin/generate_link', { method: 'POST', body: JSON.stringify({ type: tipo || 'recovery', email, redirect_to: BASE() + '/portal/?senha=1' }) });
  return (j && (j.action_link || (j.properties && j.properties.action_link))) || null;
}

// ---------- Mercado Pago ----------
async function mp(path, opt = {}) {
  const { mp: tok } = ENV();
  if (!tok) throw new Erro('MP_ACCESS_TOKEN não configurado na Netlify.', 500);
  const r = await fetch('https://api.mercadopago.com' + path, { ...opt, headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json', ...(opt.headers || {}) } });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Erro('Mercado Pago: ' + (j.message || j.error || ('HTTP ' + r.status)), 502);
  return j;
}

// =====================================================================
async function checkout(b, event) {
  const cfg = {};
  (await sb('/rest/v1/config_portal_empresario?select=chave,valor')).forEach(x => cfg[x.chave] = x.valor);
  if (cfg.checkout_aberto !== '1') throw new Erro('As vendas do Portal do Empresário abrem em breve. Fale com a gente pelo WhatsApp.', 403);
  if (b.site) throw new Erro('Não foi possível concluir.', 400); // armadilha para robôs (campo invisível)

  const nome = String(b.nome || '').trim().replace(/\s+/g, ' ');
  const email = String(b.email || '').trim().toLowerCase();
  const senha = String(b.senha || '');
  if (nome.split(' ').length < 2) throw new Erro('Digite seu nome completo.');
  if (!cpfOk(b.cpf)) throw new Erro('CPF inválido.');
  if (!emailOk(email)) throw new Erro('E-mail inválido.');
  if (so(b.whatsapp).length < 10) throw new Erro('WhatsApp inválido (com DDD).');
  if (!cnpjOk(b.cnpj)) throw new Erro('CNPJ inválido.');
  if (senha.length < 8) throw new Erro('A senha precisa ter pelo menos 8 caracteres.');
  const ativos = String(cfg.planos_ativos || 'mensal,semestral').replace(/\s/g, '').split(',');
  if (!['mensal', 'semestral', 'anual'].includes(b.plano) || !ativos.includes(b.plano)) throw new Erro('Escolha o plano.');
  if (b.plano === 'mensal') b.forma = 'pix_boleto';
  if (!['cartao', 'pix_boleto', 'pix_parcelado'].includes(b.forma)) throw new Erro('Escolha a forma de pagamento.');
  if (b.aceite !== true) throw new Erro('É preciso aceitar o contrato e a política de privacidade.');
  const cupom = String(b.cupom || '').trim().toUpperCase().slice(0, 30) || null;
  if (cupom) {   // confere antes de criar o acesso (a validação que vale é a do pe_checkout_criar)
    const cv = await rpc('pe_cupom_validar', { p_codigo: cupom, p_plano: b.plano });
    if (!cv || !cv.ok) throw new Erro('Cupom inválido ou esgotado. Remova o cupom para continuar.');
  }
  if (b.versao && cfg.contrato_versao && b.versao !== cfg.contrato_versao) throw new Erro('O contrato foi atualizado. Recarregue a página e leia a nova versão.', 409);

  const ip = String(event.headers['x-nf-client-connection-ip'] || event.headers['x-forwarded-for'] || '').split(',')[0].trim();
  if (ip) {
    const desde = new Date(Date.now() - 3600e3).toISOString();
    const n = await sb('/rest/v1/contratos_aceites?select=id&ip=eq.' + encodeURIComponent(ip) + '&aceito_em=gte.' + desde);
    if (n && n.length >= 5) throw new Erro('Muitas tentativas. Tente de novo em uma hora.', 429);
  }
  if (await equipe(email)) throw new Erro('Este e-mail já é usado por alguém da equipe Rodrigues. Para o Portal do Empresário, use outro e-mail.');

  // usuário de acesso (novo, ou o mesmo de um checkout que não foi pago)
  let userId = null, novo = false;
  try {
    const u = await criarUsuario(email, senha, { nome, tipo: 'empresario' });
    userId = u.id || (u.user && u.user.id); novo = true;
  } catch (e) {
    if (!(e.status === 422 || /already|registered|exists/i.test(e.message))) throw e;
    const u = await entrar(email, senha);
    if (!u) throw new Erro('Este e-mail já tem cadastro. Use a mesma senha da primeira tentativa ou recupere a senha na tela de login.', 409);
    userId = u.id;
  }
  if (!userId) throw new Erro('Não foi possível criar o acesso.', 502);

  let r;
  try {
    const end = b.endereco || {};
    r = await rpc('pe_checkout_criar', { p: {
      nome, cpf: so(b.cpf).replace(/(\d{3})(\d{3})(\d{3})(\d{2})/, '$1.$2.$3-$4'), email, whatsapp: so(b.whatsapp), cnpj: so(b.cnpj),
      razao: String(b.razao || '').trim().slice(0, 150), plano: b.plano, forma: b.forma, user_id: userId, cupom,
      utm: b.utm && typeof b.utm === 'object' ? b.utm : null, lead_id: /^[0-9a-f-]{36}$/i.test(b.lead_id || '') ? b.lead_id : null,
      ip, user_agent: String(event.headers['user-agent'] || '').slice(0, 300),
      cidade: end.municipio || null, uf: end.uf || null, cep: so(end.cep) || null, rua: end.logradouro || null, numero: end.numero || null,
      bairro: end.bairro || null, complemento: end.complemento || null
    } });
  } catch (e) {
    if (novo) await apagarUsuario(userId);
    throw e;
  }

  const pref = await mp('/checkout/preferences', { method: 'POST', body: JSON.stringify({
    items: [{ id: 'portal-' + r.plano, title: 'Portal do Empresário — plano ' + r.plano + (r.cupom ? ' · cupom ' + r.cupom : '') + (!r.prepago ? ' (1ª mensalidade)' : r.forma === 'pix_parcelado' ? ' (parcela 1/' + r.meses + ')' : r.forma === 'cartao' ? '' : ' (pagamento único)'),
              quantity: 1, unit_price: Number(r.cobrar), currency_id: 'BRL' }],
    payer: { name: nome.split(' ')[0], surname: nome.split(' ').slice(1).join(' '), email, identification: { type: 'CPF', number: so(b.cpf) } },
    payment_methods: !r.prepago
      ? { excluded_payment_types: [{ id: 'atm' }], installments: 1 }                       // mensal: cartão (1x), Pix ou boleto
      : r.forma === 'pix_parcelado'
        ? { excluded_payment_types: [{ id: 'credit_card' }, { id: 'debit_card' }, { id: 'prepaid_card' }, { id: 'ticket' }, { id: 'atm' }], installments: 1 }   // só Pix
      : r.forma === 'cartao'
        ? { excluded_payment_types: [{ id: 'ticket' }, { id: 'bank_transfer' }, { id: 'atm' }, { id: 'debit_card' }], installments: Number(r.parcelas_max) || 1 }
        : { excluded_payment_types: [{ id: 'credit_card' }, { id: 'debit_card' }, { id: 'prepaid_card' }], installments: 1 },
    back_urls: { success: BASE() + '/portal/?checkout=ok', pending: BASE() + '/portal/?checkout=pendente', failure: BASE() + '/portal/?checkout=erro' },
    auto_return: 'approved',
    external_reference: 'pe:' + r.assinatura_id,
    notification_url: BASE() + '/.netlify/functions/webhook-mp',
    statement_descriptor: 'RODRIGUESCONTA',
    metadata: { assinatura_id: r.assinatura_id }
  }) });
  await sb('/rest/v1/assinaturas?id=eq.' + r.assinatura_id, { method: 'PATCH', body: JSON.stringify({ gateway_preference_id: pref.id }) }).catch(() => {});
  return { ok: true, link: pref.init_point, assinatura_id: r.assinatura_id, valor: r.cobrar, novo };
}

// =====================================================================
async function pix(b, event) {
  const u = await usuarioDoToken(event);
  const pe = await sb('/rest/v1/empresario_usuarios?select=cliente_id&ativo=eq.true&user_id=eq.' + encodeURIComponent(u.id));
  if (!pe || !pe.length) throw new Erro('sem acesso', 403);
  const cli = pe[0].cliente_id;
  if (!/^[0-9a-f-]{36}$/i.test(b.cobranca_id || '')) throw new Erro('cobrança inválida');
  const cs = await sb('/rest/v1/cobrancas?select=id,cliente_id,valor,status,observacao,pix_qr_code,mp_payment_id,data_vencimento,mes_referencia&id=eq.' + b.cobranca_id);
  const c = cs && cs[0];
  if (!c || c.cliente_id !== cli) throw new Erro('Cobrança não encontrada.', 404);
  if (!['a_receber', 'atrasado'].includes(c.status)) throw new Erro('Esta cobrança já está paga.');
  if (c.pix_qr_code && !b.novo) return { ok: true, pix: c.pix_qr_code, valor: c.valor, existente: true };
  const cl = (await sb('/rest/v1/clientes?select=nome,documento,email&id=eq.' + cli))[0] || {};
  const doc = so(cl.documento);
  const exp = new Date(Date.now() + 30 * 86400000 - 3 * 3600e3).toISOString().slice(0, 10) + 'T23:59:59.000-03:00';
  const pg = await mp('/v1/payments', { method: 'POST', headers: { 'X-Idempotency-Key': c.id + '-pe-' + Date.now() }, body: JSON.stringify({
    transaction_amount: Number(c.valor),
    description: (c.observacao || 'Portal do Empresário — mensalidade ' + (c.mes_referencia || '')).slice(0, 120),
    payment_method_id: 'pix',
    date_of_expiration: exp,
    payer: { email: u.email || cl.email || 'cliente@rodriguesconta.com.br', first_name: String(cl.nome || 'Cliente').split(' ')[0],
             last_name: String(cl.nome || '').split(' ').slice(1).join(' ') || '.', identification: { type: doc.length === 14 ? 'CNPJ' : 'CPF', number: doc || '00000000000' } },
    notification_url: BASE() + '/.netlify/functions/webhook-mp',
    external_reference: c.id
  }) });
  const qr = pg.point_of_interaction && pg.point_of_interaction.transaction_data && pg.point_of_interaction.transaction_data.qr_code;
  if (!qr) throw new Erro('O Mercado Pago não devolveu o Pix. Tente de novo.', 502);
  await sb('/rest/v1/cobrancas?id=eq.' + c.id, { method: 'PATCH', body: JSON.stringify({ mp_payment_id: String(pg.id), pix_qr_code: qr }) });
  await sb('/rest/v1/auditoria_portal', { method: 'POST', body: JSON.stringify({ user_id: u.id, cliente_id: cli, acao: 'pix_gerado', detalhe: { cobranca: c.id, payment: pg.id } }) }).catch(() => {});
  return { ok: true, pix: qr, qr_base64: pg.point_of_interaction.transaction_data.qr_code_base64 || null, valor: c.valor };
}

// =====================================================================
async function convidar(b, event) {
  const u = await usuarioDoToken(event);
  const eq = await equipe(u.email);
  if (!eq || eq.role !== 'admin') throw new Erro('Só o administrador cria acesso ao Portal do Empresário.', 403);
  const email = String(b.email || '').trim().toLowerCase();
  const nome = String(b.nome || '').trim();
  if (!emailOk(email)) throw new Erro('E-mail inválido.');
  if (!/^[0-9a-f-]{36}$/i.test(b.cliente_id || '')) throw new Erro('Cliente inválido.');
  if (await equipe(email)) throw new Erro('Este e-mail é de alguém da equipe. Use o e-mail do empresário.');
  const cl = (await sb('/rest/v1/clientes?select=id,nome&id=eq.' + b.cliente_id))[0];
  if (!cl) throw new Erro('Cliente não encontrado.', 404);
  // já existe vínculo com este e-mail?
  const ja = await sb('/rest/v1/empresario_usuarios?select=user_id,cliente_id&email=eq.' + encodeURIComponent(email));
  let userId = ja && ja[0] && ja[0].user_id;
  if (ja && ja[0] && ja[0].cliente_id !== cl.id) throw new Erro('Este e-mail já acessa o portal de outra empresa.');
  if (!userId) {
    try {
      const nu = await criarUsuario(email, crypto.randomBytes(24).toString('base64url') + 'a1!', { nome, tipo: 'empresario' });
      userId = nu.id || (nu.user && nu.user.id);
    } catch (e) {
      if (e.status === 422 || /already|registered|exists/i.test(e.message)) throw new Erro('Este e-mail já tem login no Supabase (talvez de outro sistema). Use outro e-mail ou fale com o suporte.');
      throw e;
    }
  }
  await rpc('pe_vincular', { p_cliente: cl.id, p_user: userId, p_email: email, p_nome: nome || null });
  const link = await linkSenha(email, 'recovery');
  return { ok: true, link, cliente: cl.nome, email };
}

// =====================================================================
// cupom: confere no servidor (a tabela de cupons nunca vai ao navegador)
const _tentCupom = new Map();
async function cupomValidar(b, event) {
  const ip = String(event.headers['x-nf-client-connection-ip'] || event.headers['x-forwarded-for'] || '').split(',')[0].trim() || '-';
  const agora = Date.now(), t = (_tentCupom.get(ip) || []).filter(x => agora - x < 600e3);
  if (t.length >= 10) throw new Erro('Muitas tentativas. Tente de novo em alguns minutos.', 429);
  t.push(agora); _tentCupom.set(ip, t);
  const codigo = String(b.codigo || '').trim().toUpperCase();
  if (!/^[A-Z0-9_-]{3,30}$/.test(codigo)) return { ok: false, erro: 'Cupom inválido ou esgotado' };
  if (!['mensal', 'semestral', 'anual'].includes(b.plano)) throw new Erro('Escolha o plano.');
  const r = await rpc('pe_cupom_validar', { p_codigo: codigo, p_plano: b.plano });
  return r && r.ok ? { ok: true, codigo: r.codigo, percentual: Number(r.percentual), duracao_meses: r.duracao_meses } : { ok: false, erro: 'Cupom inválido ou esgotado' };
}

// =====================================================================
exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: cors, body: 'OK' };
  if (event.httpMethod !== 'POST') return out(405, { erro: 'Use POST' });
  const { url, key, anon } = ENV();
  if (!url || !key || !anon) return out(500, { erro: 'Variáveis do Supabase não configuradas na Netlify.' });
  let b = {}; try { b = JSON.parse(event.body || '{}'); } catch (e) { return out(400, { erro: 'JSON inválido' }); }
  try {
    if (b.acao === 'checkout') return out(200, await checkout(b, event));
    if (b.acao === 'pix') return out(200, await pix(b, event));
    if (b.acao === 'cupom') return out(200, await cupomValidar(b, event));
    if (b.acao === 'convidar') return out(200, await convidar(b, event));
    return out(400, { erro: 'ação desconhecida' });
  } catch (e) {
    console.warn('pe', b.acao, e.message);
    return out(e.code && e.code < 600 ? e.code : 500, { erro: e.message || 'erro' });
  }
};
module.exports._t = { cpfOk, cnpjOk, emailOk };
