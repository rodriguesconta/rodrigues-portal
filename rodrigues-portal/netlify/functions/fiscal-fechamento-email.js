// =====================================================================
//  Netlify Function: fiscal-fechamento-email
//  Envia o e-mail do fechamento fiscal do mês (planilha .xlsx em anexo)
//  pelo RESEND, com a mesma chave/remetente da tabela integracoes
//  usada pelo email-campanha.
//
//  Env vars (já existentes): SUPABASE_URL, SUPABASE_SERVICE_KEY, SUPABASE_ANON_KEY
//  Body (POST JSON): { empresa_id, para:[...], assunto, html, anexo_nome, anexo_base64 }
//  Header: Authorization: Bearer <access_token do usuário logado>
// =====================================================================
exports.handler = async (event) => {
  const cors = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'POST, OPTIONS'
  };
  const out = (code, obj) => ({ statusCode: code, headers: cors, body: JSON.stringify(obj) });
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: cors, body: 'OK' };
  if (event.httpMethod !== 'POST') return out(405, { erro: 'Method not allowed' });

  const SUPABASE_URL = process.env.SUPABASE_URL;
  const SERVICE_KEY = process.env.SUPABASE_SERVICE_KEY;
  const ANON_KEY = process.env.SUPABASE_ANON_KEY;
  if (!SUPABASE_URL || !SERVICE_KEY || !ANON_KEY) return out(500, { erro: 'Env vars do Supabase não configuradas.' });

  try {
    // 1) Só usuário logado no portal
    const auth = (event.headers['authorization'] || event.headers['Authorization'] || '').replace(/^Bearer\s+/i, '').trim();
    if (!auth) return out(401, { erro: 'não autenticado' });
    const au = await fetch(SUPABASE_URL + '/auth/v1/user', { headers: { apikey: ANON_KEY, Authorization: 'Bearer ' + auth } });
    if (!au.ok) return out(401, { erro: 'sessão inválida' });

    // 2) Entrada
    const b = JSON.parse(event.body || '{}');
    const para = (Array.isArray(b.para) ? b.para : []).map(s => String(s).trim()).filter(s => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s));
    if (!b.empresa_id) return out(400, { erro: 'empresa_id obrigatório' });
    if (!para.length) return out(400, { erro: 'Informe pelo menos um destinatário válido.' });
    if (para.length > 10) return out(400, { erro: 'Máximo de 10 destinatários.' });
    if (!b.anexo_base64) return out(400, { erro: 'Planilha não enviada.' });
    if (b.anexo_base64.length > 12 * 1024 * 1024) return out(400, { erro: 'Planilha grande demais.' });

    // 3) Credenciais do Resend da empresa
    const ri = await fetch(SUPABASE_URL + '/rest/v1/integracoes?empresa_id=eq.' + encodeURIComponent(b.empresa_id) + '&select=email_api_key,email_remetente,email_reply_to',
      { headers: { apikey: SERVICE_KEY, Authorization: 'Bearer ' + SERVICE_KEY } });
    const cfg = (await ri.json())[0] || {};
    const KEY = (cfg.email_api_key || '').trim(), FROM = (cfg.email_remetente || '').trim();
    if (!KEY) return out(400, { erro: 'Motor de e-mail (Resend) não configurado em Integrações.' });
    if (!FROM) return out(400, { erro: 'E-mail remetente não configurado em Integrações.' });

    // 4) Envio
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: 'Rodrigues Assessoria Empresarial <' + FROM + '>',
        to: para,
        reply_to: cfg.email_reply_to || undefined,
        subject: String(b.assunto || 'Faturamento — levantamento das notas emitidas').slice(0, 200),
        html: String(b.html || '<p>Segue a planilha do fechamento em anexo.</p>'),
        attachments: [{ filename: String(b.anexo_nome || 'fechamento.xlsx').replace(/[\\/:*?"<>|]/g, ''), content: b.anexo_base64 }]
      })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) return out(502, { erro: 'Resend: ' + (d.message || d.error || r.status) });
    return out(200, { ok: true, id: d.id });
  } catch (e) {
    return out(500, { erro: e.message });
  }
};
