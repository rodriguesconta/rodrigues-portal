// =====================================================================
//  Netlify Function: mp  (Pacote 2, 20/12/2026)
//  Ponte do /admin para a API do Mercado Pago. O token sai do navegador
//  e fica só na variável MP_ACCESS_TOKEN da Netlify.
//  Só equipe (tabela usuarios). Caminhos permitidos:
//    GET  /v1/payments/search?...   GET /v1/payments/<id>   POST /v1/payments
// =====================================================================
const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'POST, OPTIONS' };
exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: cors, body: 'OK' };
  if (event.httpMethod !== 'POST') return { statusCode: 405, headers: cors, body: '{"message":"Use POST"}' };
  const URL_SB = process.env.SUPABASE_URL, KEY = process.env.SUPABASE_SERVICE_KEY, ANON = process.env.SUPABASE_ANON_KEY, MP = process.env.MP_ACCESS_TOKEN;
  const j = (c, o) => ({ statusCode: c, headers: { ...cors, 'Content-Type': 'application/json' }, body: typeof o === 'string' ? o : JSON.stringify(o) });
  if (!URL_SB || !KEY || !ANON || !MP) return j(500, { message: 'Variáveis de ambiente faltando na Netlify (MP_ACCESS_TOKEN / SUPABASE_*).' });
  try {
    const tok = (event.headers.authorization || event.headers.Authorization || '').replace(/^Bearer\s+/i, '').trim();
    if (!tok) return j(401, { message: 'não autenticado' });
    const au = await fetch(URL_SB + '/auth/v1/user', { headers: { apikey: ANON, Authorization: 'Bearer ' + tok } });
    if (!au.ok) return j(401, { message: 'sessão inválida' });
    const u = await au.json();
    const us = await fetch(URL_SB + '/rest/v1/usuarios?select=email&email=ilike.' + encodeURIComponent(String(u.email || '').toLowerCase()), { headers: { apikey: KEY, Authorization: 'Bearer ' + KEY } }).then(r => r.json());
    if (!Array.isArray(us) || !us.length) return j(403, { message: 'sem permissão' });
    const b = JSON.parse(event.body || '{}');
    const path = String(b.path || ''), metodo = String(b.method || 'GET').toUpperCase();
    const okGet = /^\/v1\/payments\/(search\?[\w%.:=&+-]*|\d+)$/.test(path);
    const okPost = path === '/v1/payments' && metodo === 'POST';
    if (!(metodo === 'GET' && okGet) && !okPost) return j(400, { message: 'caminho não permitido' });
    const h = { Authorization: 'Bearer ' + MP, 'Content-Type': 'application/json' };
    if (okPost) h['X-Idempotency-Key'] = String(b.idem || Date.now()).slice(0, 120);
    const r = await fetch('https://api.mercadopago.com' + path, { method: metodo, headers: h, body: okPost ? JSON.stringify(b.body || {}) : undefined });
    return j(r.status, await r.text());
  } catch (e) {
    return j(500, { message: e.message });
  }
};
