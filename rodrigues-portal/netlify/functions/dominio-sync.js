// =====================================================================
//  Netlify Function: dominio-sync — recebe o CSV semanal da Domínio (Cláudio)
//  POST https://rodriguesconta.com.br/.netlify/functions/dominio-sync
//  Header: x-sync-token: <token do Vault "dominio_sync_token">
//  Corpo: o CSV (texto) com separador ";" e cabeçalho:
//    codigo_dominio;cnpj;razao;regime;modulos_folha;modulos_fiscal;modulos_contabil
//  A lista é a COMPLETA da Domínio: substitui a relação anterior.
//  Env vars (já existentes): SUPABASE_URL, SUPABASE_SERVICE_KEY
// =====================================================================
const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, x-sync-token', 'Access-Control-Allow-Methods': 'POST, OPTIONS' };
const out = (c, o) => ({ statusCode: c, headers: { ...cors, 'Content-Type': 'application/json' }, body: JSON.stringify(o) });

function lerCsv(txt) {
  const linhas = String(txt || '').replace(/^\uFEFF/, '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (!linhas.length) return [];
  const sep = (linhas[0].match(/;/g) || []).length >= (linhas[0].match(/,/g) || []).length ? ';' : ',';
  const cab = linhas[0].toLowerCase().split(sep).map(s => s.replace(/"/g, '').trim());
  const ix = n => cab.findIndex(c => c === n || c.startsWith(n));
  const temCab = ix('cnpj') >= 0;
  const I = temCab ? { codigo: ix('codigo'), cnpj: ix('cnpj'), razao: ix('razao'), regime: ix('regime'), folha: ix('modulos_folha'), fiscal: ix('modulos_fiscal'), contabil: ix('modulos_contabil') }
                   : { codigo: 0, cnpj: 1, razao: 2, regime: 3, folha: 4, fiscal: 5, contabil: 6 };
  const sim = v => /^(s|sim|1|true|x)$/i.test(String(v || '').trim());
  return linhas.slice(temCab ? 1 : 0).map(l => {
    const c = l.split(sep).map(s => s.replace(/^"|"$/g, '').trim());
    return { codigo: c[I.codigo] || null, cnpj: (c[I.cnpj] || '').replace(/\D/g, ''), razao: c[I.razao] || null, regime: c[I.regime] || null, folha: sim(c[I.folha]), fiscal: sim(c[I.fiscal]), contabil: sim(c[I.contabil]) };
  }).filter(x => x.cnpj.length === 14 || x.cnpj.length === 11);
}
exports.lerCsv = lerCsv;

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: cors, body: 'OK' };
  if (event.httpMethod !== 'POST') return out(405, { erro: 'Use POST com o CSV no corpo.' });
  const URL_ = process.env.SUPABASE_URL, KEY = process.env.SUPABASE_SERVICE_KEY;
  if (!URL_ || !KEY) return out(500, { erro: 'Env vars do Supabase não configuradas.' });
  const h = { apikey: KEY, Authorization: 'Bearer ' + KEY, 'Content-Type': 'application/json' };
  try {
    const tok = event.headers['x-sync-token'] || event.headers['X-Sync-Token'] || '';
    const ok = await fetch(URL_ + '/rest/v1/rpc/dominio_sync_token_ok', { method: 'POST', headers: h, body: JSON.stringify({ p_token: tok }) }).then(r => r.json());
    if (ok !== true) return out(401, { erro: 'token inválido' });
    const corpo = event.isBase64Encoded ? Buffer.from(event.body || '', 'base64').toString('utf8') : (event.body || '');
    const linhas = lerCsv(corpo);
    if (!linhas.length) return out(400, { erro: 'CSV vazio ou sem CNPJ válido.' });
    const r = await fetch(URL_ + '/rest/v1/rpc/dominio_sync', { method: 'POST', headers: h, body: JSON.stringify({ p_linhas: linhas, p_origem: 'automatico' }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) return out(500, { erro: (j && j.message) || 'falha ao gravar' });
    return out(200, { ok: true, recebidas: linhas.length, ...j });
  } catch (e) { return out(500, { erro: e.message }); }
};
