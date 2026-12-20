// =====================================================================
//  Netlify Function: webhook-mp  (reescrita no Pacote 2, 20/12/2026)
//  - Token do Mercado Pago e chave do Supabase agora vêm das variáveis de
//    ambiente da Netlify (antes estavam escritos no código, no GitHub).
//  - external_reference = id da cobrança  → marca a cobrança como paga (igual antes)
//  - external_reference = "pe:<assinatura>[:<cobranca>]" → Portal do Empresário
//    (ativa a assinatura / quita a cobrança / desbloqueia o portal)
//  Aceita o webhook novo ({type:'payment', data:{id}}) e o IPN antigo (?topic=payment&id=).
//  Segurança: o pagamento é sempre conferido direto na API do Mercado Pago.
// =====================================================================
exports.handler = async (event) => {
  const ok = { statusCode: 200, body: 'OK' };
  const MP = process.env.MP_ACCESS_TOKEN;
  const URL_SB = process.env.SUPABASE_URL;
  const KEY = process.env.SUPABASE_SERVICE_KEY;
  if (!MP || !URL_SB || !KEY) { console.log('webhook-mp: variáveis de ambiente faltando'); return ok; }
  try {
    const q = event.queryStringParameters || {};
    let body = {}; try { body = JSON.parse(event.body || '{}'); } catch (e) {}
    const tipo = body.type || body.topic || q.type || q.topic;
    const id = (body.data && body.data.id) || q['data.id'] || (tipo === 'payment' ? (q.id || body.id) : null);
    if (tipo !== 'payment' || !id || !/^\d+$/.test(String(id))) return ok;

    const r = await fetch('https://api.mercadopago.com/v1/payments/' + id, { headers: { Authorization: 'Bearer ' + MP } });
    if (!r.ok) { console.log('webhook-mp: MP HTTP ' + r.status + ' para ' + id); return ok; }
    const p = await r.json();
    if (p.status !== 'approved' || !p.external_reference) return ok;
    const ref = String(p.external_reference);
    const h = { apikey: KEY, Authorization: 'Bearer ' + KEY, 'Content-Type': 'application/json' };

    if (ref.startsWith('pe:')) {
      const [, assin, cob] = ref.split(':');
      const rr = await fetch(URL_SB + '/rest/v1/rpc/pe_pagamento_aprovado', { method: 'POST', headers: h, body: JSON.stringify({
        p_assinatura: assin || null, p_payment_id: String(p.id), p_valor: Number(p.transaction_amount) || 0,
        p_parcelas: p.installments || null, p_cobranca: cob || null }) });
      console.log('webhook-mp: portal ' + ref + ' payment ' + id + ' | HTTP ' + rr.status + ' ' + (await rr.text()).slice(0, 200));
      return ok;
    }
    if (!/^[0-9a-f-]{36}$/i.test(ref)) return ok;
    const pr = await fetch(URL_SB + '/rest/v1/cobrancas?id=eq.' + ref + '&status=in.(a_receber,atrasado)', {
      method: 'PATCH', headers: { ...h, Prefer: 'return=representation' },
      body: JSON.stringify({ status: 'pago', data_pagamento: new Date(Date.now() - 3 * 3600e3).toISOString().slice(0, 10), mp_payment_id: String(id) })
    });
    const up = await pr.json().catch(() => []);
    console.log('webhook-mp: payment ' + id + ' | atualizadas: ' + (Array.isArray(up) ? up.length : 0) + ' | HTTP ' + pr.status);
    return ok;
  } catch (err) {
    console.log('webhook-mp erro: ' + (err && err.message));
    return ok;
  }
};
