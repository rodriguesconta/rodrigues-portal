// =====================================================================
//  Netlify Function: integra  —  SERPRO Integra Contador (Portal Rodrigues)
//
//  • O certificado e-CNPJ da Rodrigues (.pfx), a senha e as chaves
//    (Consumer Key/Secret) ficam no Supabase Vault. Esta função lê com a
//    service key, faz o mTLS só no servidor e nunca devolve nada disso.
//  • Env vars (já existentes): SUPABASE_URL, SUPABASE_SERVICE_KEY, SUPABASE_ANON_KEY
//  • Chamada pelo portal: POST {acao, cliente_id?}  + Authorization: Bearer <token do usuário>
//  • Chamada pelo cron (Supabase pg_cron): POST {acao} + header x-cron-token
//  • Ações: teste | procuracoes | sitfis
//  • Toda chamada ao SERPRO é registrada em integra_chamadas (custo).
// =====================================================================
const https = require('https');
const tls = require('tls');
// nunca deixar a função cair sem resposta
process.on('uncaughtException', e => console.error('uncaught', e && e.message));
process.on('unhandledRejection', e => console.error('unhandled', e && e.message));

const RODRIGUES = '55650943000151';
const GATEWAY = 'https://gateway.apiserpro.serpro.gov.br/integra-contador/v1';
const AUTH_URL = 'https://autenticacao.sapi.serpro.gov.br/authenticate';
const ORCAMENTO_MS = 8000; // função síncrona da Netlify: ~10s

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-cron-token',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};
const out = (code, obj) => ({ statusCode: code, headers: cors, body: JSON.stringify(obj) });

const SB = () => ({ url: process.env.SUPABASE_URL, key: process.env.SUPABASE_SERVICE_KEY, anon: process.env.SUPABASE_ANON_KEY });
async function sb(path, opt = {}) {
  const { url, key } = SB();
  const r = await fetch(url + path, {
    ...opt,
    headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/json', ...(opt.headers || {}) }
  });
  const txt = await r.text();
  let data = null; try { data = txt ? JSON.parse(txt) : null; } catch (e) { data = txt; }
  if (!r.ok) throw new Error('Supabase ' + r.status + ': ' + (data && data.message ? data.message : txt).toString().slice(0, 300));
  return data;
}
const so = s => String(s || '').replace(/\D/g, '');
const hojeBR = () => new Date(Date.now() - 3 * 3600e3).toISOString().slice(0, 10);

// ---------- segredos e token ----------
async function segredos() {
  const s = await sb('/rest/v1/rpc/integra_segredos', { method: 'POST', body: '{}' });
  if (!s || !s.consumer_key || !s.consumer_secret || !(s.pem || s.pfx_b64) || !s.senha) throw new Error('Integra Contador não configurado: cadastre as chaves e o certificado em Controle › ⚙ Integra Contador.');
  return s;
}
// Certificado: de preferência o PEM convertido no navegador (A1 do ICP-Brasil costuma usar
// criptografia antiga no .pfx, que o OpenSSL 3 da Netlify recusa: "Unsupported PKCS12 PFX data")
function credTls(s) {
  if (s.pem) { const p = JSON.parse(s.pem); return { cert: p.cert, key: p.key, passphrase: s.senha }; }
  return { pfx: Buffer.from(s.pfx_b64, 'base64'), passphrase: s.senha };
}
function postMtls(url, headers, body, tlsOpt) {
  return new Promise((ok, er) => {
    const u = new URL(url);
    let req;
    try {
      req = https.request({ method: 'POST', hostname: u.hostname, path: u.pathname + u.search, agent: false, headers: { ...headers, 'Content-Length': Buffer.byteLength(body) }, ...tlsOpt, timeout: 6000 }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => ok({ status: res.statusCode, body: d })); res.on('error', er);
    });
    } catch (e) { return er(new Error('Certificado: ' + e.message)); }
    req.on('timeout', () => req.destroy(new Error('tempo esgotado no SERPRO')));
    req.on('error', er); req.write(body); req.end();
  });
}
async function token(forcar) {
  if (!forcar) {
    const t = (await sb('/rest/v1/integra_token?id=eq.1&select=*'))[0];
    if (t && t.access_token && t.expira_em && new Date(t.expira_em).getTime() - Date.now() > 5 * 60e3) return t;
  }
  const s = await segredos();
  const r = await postMtls(AUTH_URL, {
    Authorization: 'Basic ' + Buffer.from(s.consumer_key + ':' + s.consumer_secret).toString('base64'),
    'Role-Type': 'TERCEIROS',
    'Content-Type': 'application/x-www-form-urlencoded'
  }, 'grant_type=client_credentials', credTls(s));
  let j = {}; try { j = JSON.parse(r.body); } catch (e) {}
  if (r.status !== 200 || !j.access_token) throw new Error('Token SERPRO recusado (HTTP ' + r.status + '): ' + String(j.error_description || j.message || r.body).slice(0, 200));
  const t = { id: 1, access_token: j.access_token, jwt_token: j.jwt_token || '', expira_em: new Date(Date.now() + (Number(j.expires_in) || 3600) * 1000).toISOString(), atualizado_em: new Date().toISOString() };
  await sb('/rest/v1/integra_token?on_conflict=id', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates' }, body: JSON.stringify(t) });
  await log({ sistema: 'AUTENTICACAO', servico: 'TOKEN', tipo: 'token', sucesso: true, http_status: 200, custo_unitario: 0 });
  return t;
}
let _precos = null;
async function preco(tipo) {
  if (!_precos) { _precos = {}; (await sb('/rest/v1/integra_precos?select=tipo,valor')).forEach(p => _precos[p.tipo] = Number(p.valor) || 0); }
  return _precos[tipo] || 0;
}
let _ultimoLog = null;
async function log(x) {
  _ultimoLog = null;
  try { const r = await sb('/rest/v1/integra_chamadas', { method: 'POST', headers: { Prefer: 'return=representation' }, body: JSON.stringify({ origem: 'portal', quantidade: 1, ...x }) }); _ultimoLog = r && r[0] && r[0].id; } catch (e) { console.warn('log', e.message); }
}
// procura um protocolo em qualquer campo da resposta
function acharProtocolo(d) {
  if (!d || typeof d !== 'object') return null;
  for (const [k, v] of Object.entries(d)) {
    if (/protocolo/i.test(k) && v && typeof v !== 'object') return String(v);
    if (v && typeof v === 'object') { const p = acharProtocolo(v); if (p) return p; }
  }
  return null;
}
// Versões aceitas mudam por serviço no catálogo do SERPRO: tenta a lista e guarda a que funcionou
const VERSOES = { SITFIS: ['2.0', '1.0', '2', '1'], PROCURACOES: ['1', '1.0', '2.0'] };
const _versaoOk = {};
async function chamar(endpoint, idSistema, idServico, versao, contribuinte, dados, tipoCusto, cliente_id) {
  const lista = _versaoOk[idSistema] ? [_versaoOk[idSistema]] : (VERSOES[idSistema] || [versao]);
  let r;
  for (const v of lista) {
    r = await chamar1(endpoint, idSistema, idServico, v, contribuinte, dados, tipoCusto, cliente_id);
    if (!/vers[aã]o inexistente/i.test(r.mensagens || '')) { if (r.ok) _versaoOk[idSistema] = v; return r; }
  }
  return r;
}
async function chamar1(endpoint, idSistema, idServico, versao, contribuinte, dados, tipoCusto, cliente_id) {
  const t = await token(false);
  const body = {
    contratante: { numero: RODRIGUES, tipo: 2 },
    autorPedidoDados: { numero: RODRIGUES, tipo: 2 },
    contribuinte: { numero: contribuinte, tipo: contribuinte.length === 11 ? 1 : 2 },
    pedidoDados: { idSistema, idServico, versaoSistema: versao, dados: typeof dados === 'string' ? dados : JSON.stringify(dados || {}) }
  };
  const r = await fetch(GATEWAY + '/' + endpoint, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + t.access_token, jwt_token: t.jwt_token, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(body)
  });
  const txt = await r.text();
  let j = {}; try { j = JSON.parse(txt); } catch (e) {}
  const msgs = (j.mensagens || []).map(m => (m.codigo ? m.codigo + ': ' : '') + (m.texto || '')).join(' | ');
  const ok = r.ok && (j.status == null || Number(j.status) < 300);
  await log({ cliente_id: cliente_id || null, cnpj: contribuinte, sistema: idSistema, servico: idServico, tipo: tipoCusto, sucesso: ok, http_status: r.status, custo_unitario: ok ? await preco(tipoCusto) : 0, request_id: r.headers.get('x-request-tag') || r.headers.get('x-request-id') || null, detalhe: ok ? null : (msgs || txt).slice(0, 500) });
  let dadosResp = j.dados;
  if (typeof dadosResp === 'string') { try { dadosResp = JSON.parse(dadosResp); } catch (e) {} }
  // registro técnico da resposta (sem PDF) para diagnóstico — fica em integra_chamadas.detalhe
  try {
    const semPdf = JSON.stringify(dadosResp, (k, v) => (typeof v === 'string' && v.length > 300) ? '[' + v.length + ' chars]' : v);
    await sb('/rest/v1/integra_chamadas?id=eq.' + encodeURIComponent(_ultimoLog || ''), { method: 'PATCH', body: JSON.stringify({ detalhe: ('HTTP ' + r.status + ' status ' + (j.status ?? '-') + ' | ' + (msgs || '') + ' | dados: ' + semPdf).slice(0, 1500) }) });
  } catch (e) {}
  return { ok, status: r.status, dados: dadosResp, mensagens: msgs, bruto: j };
}

// ---------- quem chama ----------
async function autorizado(event, b) {
  const cron = event.headers['x-cron-token'] || event.headers['X-Cron-Token'];
  if (cron) {
    const s = await sb('/rest/v1/rpc/integra_segredos', { method: 'POST', body: '{}' });
    if (s && s.cron_token && cron === s.cron_token) return { quem: 'Rotina automática', admin: true, cron: true };
    throw new Error('cron token inválido');
  }
  const tok = (event.headers['authorization'] || event.headers['Authorization'] || '').replace(/^Bearer\s+/i, '').trim();
  if (!tok) throw new Error('não autenticado');
  const { url, anon } = SB();
  const au = await fetch(url + '/auth/v1/user', { headers: { apikey: anon, Authorization: 'Bearer ' + tok } });
  if (!au.ok) throw new Error('sessão inválida');
  const u = await au.json();
  const email = String(u.email || '').toLowerCase();
  const us = await sb('/rest/v1/usuarios?select=email,role,nome&email=ilike.' + encodeURIComponent(email));
  if (!us || !us.length) throw new Error('usuário sem acesso ao portal');
  return { quem: us[0].nome || email, admin: us[0].role === 'admin', cron: false };
}

// ---------- PROCURAÇÕES (PROCURACOES / OBTERPROCURACAO41) ----------
function lerProcuracao(dados) {
  // A resposta é uma lista de procurações do outorgante para o outorgado.
  const L = Array.isArray(dados) ? dados : (dados && Array.isArray(dados.procuracoes) ? dados.procuracoes : (dados ? [dados] : []));
  let melhor = null;
  for (const p of L) {
    const dt = so(p.dtexpiracao || p.dataExpiracao || p.dtExpiracao || p.validade || '');
    // aceita AAAAMMDD (padrão do SERPRO) e DDMMAAAA
    const iso = dt.length !== 8 ? null : (/^(19|20)\d{2}(0[1-9]|1[0-2])/.test(dt) ? dt.slice(0, 4) + '-' + dt.slice(4, 6) + '-' + dt.slice(6) : dt.slice(4) + '-' + dt.slice(2, 4) + '-' + dt.slice(0, 2));
    const sist = Array.isArray(p.sistemas) ? p.sistemas : [];
    if (!melhor || (iso || '') > (melhor.validade || '')) melhor = { validade: iso, servicos: sist.length ? sist.join(', ').slice(0, 900) : (p.nrsistemas ? p.nrsistemas + ' serviço(s)' : null) };
  }
  return melhor;
}
async function procuracaoDe(cli, outorgado, docOutorgado, quem) {
  const cnpj = so(cli.documento);
  const r = await chamar('Consultar', 'PROCURACOES', 'OBTERPROCURACAO41', '1', cnpj,
    { outorgante: cnpj, tipoOutorgante: '2', outorgado: docOutorgado, tipoOutorgado: docOutorgado.length === 11 ? '1' : '2' }, 'consulta', cli.id);
  const agora = new Date().toISOString();
  const p = { cliente_id: cli.id, outorgado, atualizado_por: quem + ' (Integra)', updated_at: agora, verificado_em: agora, fonte: 'integra' };
  if (r.ok) {
    const m = lerProcuracao(r.dados);
    if (m && (m.validade || m.servicos)) { p.status = 'ativa'; p.validade = m.validade; p.servicos = m.servicos; p.observacao = m.validade && m.validade < hojeBR() ? 'Expirada (Integra)' : null; }
    else { p.status = 'inexistente'; p.validade = null; p.servicos = null; p.observacao = null; }
  } else if (/n[aã]o (existe|h[aá]|foi encontrad)|inexist|sem procura/i.test(r.mensagens)) {
    p.status = 'inexistente'; p.validade = null; p.servicos = null; p.observacao = null;
  } else {
    // erro técnico: só marca a verificação, não mexe no status
    await sb('/rest/v1/controle_procuracoes?on_conflict=cliente_id,outorgado', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates' }, body: JSON.stringify({ cliente_id: cli.id, outorgado, verificado_em: agora, observacao: ('Erro Integra: ' + (r.mensagens || 'HTTP ' + r.status)).slice(0, 300) }) });
    return { ok: false, erro: r.mensagens || 'HTTP ' + r.status };
  }
  await sb('/rest/v1/controle_procuracoes?on_conflict=cliente_id,outorgado', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates' }, body: JSON.stringify(p) });
  return { ok: true, status: p.status, validade: p.validade || null };
}
async function rodarProcuracoes(b, ctx, t0) {
  const cfg = (await sb('/rest/v1/rpc/integra_segredos', { method: 'POST', body: '{}' })) || {};
  const cpfGab = so(cfg.cpf_gabriel);
  let clis = await sb('/rest/v1/clientes?select=id,nome,documento,regime,exige_procuracao&status=eq.ativo');
  clis = clis.filter(c => so(c.documento).length === 14 && c.exige_procuracao !== false);
  if (b.cliente_id) clis = clis.filter(c => c.id === b.cliente_id);
  else {
    if (!ctx.admin) throw new Error('Só o administrador roda o lote.');
    const ver = await sb('/rest/v1/controle_procuracoes?select=cliente_id,verificado_em&outorgado=eq.rodrigues');
    const vm = {}; ver.forEach(v => vm[v.cliente_id] = v.verificado_em);
    const limite = Date.now() - 20 * 3600e3;
    clis = clis.filter(c => !vm[c.id] || new Date(vm[c.id]).getTime() < limite).sort((a, c) => String(vm[a.id] || '').localeCompare(String(vm[c.id] || '')));
  }
  const feitos = [];
  for (const c of clis) {
    if (Date.now() - t0 > ORCAMENTO_MS - 1500) break;
    // O SERPRO só deixa o autor do pedido (Rodrigues) consultar procurações dadas a ele mesmo:
    // consultar o CPF do Gabriel volta AcessoNegado-PROCURACOES-40300. Gabriel segue pelo PDF do e-CAC.
    const r1 = await procuracaoDe(c, 'rodrigues', RODRIGUES, ctx.quem);
    feitos.push({ cliente: c.nome, rodrigues: r1 });
  }
  const faltam = Math.max(0, clis.length - feitos.length);
  if (!faltam && !b.cliente_id) await sb('/rest/v1/integra_config?id=eq.1', { method: 'PATCH', body: JSON.stringify({ ult_procuracoes_em: new Date().toISOString() }) });
  return { feitos, faltam };
}

// ---------- SITUAÇÃO FISCAL (SITFIS 91 → 92) ----------
async function salvarPdf(cliId, comp, b64) {
  const { url, key } = SB();
  const path = 'sitfis/' + cliId + '/' + comp + '.pdf';
  const r = await fetch(url + '/storage/v1/object/controle-docs/' + path, { method: 'POST', headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/pdf', 'x-upsert': 'true' }, body: Buffer.from(b64, 'base64') });
  if (!r.ok) throw new Error('Storage: ' + r.status + ' ' + (await r.text()).slice(0, 200));
  return path;
}
// tempoEspera vem em milissegundos (se vier pequeno, tratamos como segundos)
function msEspera(v) { const n = Number(v) || 0; return n > 0 && n < 1000 ? n * 1000 : n; }
async function sitfisDe(cli, comp, linha) {
  const cnpj = so(cli.documento);
  const base = { cliente_id: cli.id, cnpj, competencia: comp };
  const upsert = x => sb('/rest/v1/controle_situacao_fiscal?on_conflict=cliente_id,competencia', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates' }, body: JSON.stringify({ ...base, ...x }) });
  let protocolo = linha && linha.status === 'processando' ? linha.protocolo : null;
  if (!protocolo) {
    const r = await chamar('Apoiar', 'SITFIS', 'SOLICITARPROTOCOLO91', '2', cnpj, '', 'consulta', cli.id);
    const d = r.dados || {};
    protocolo = d.protocoloRelatorio || d.protocolo || acharProtocolo(d) || null;
    const espera = msEspera(d.tempoEspera);
    const aguardar = /AV03|tempoEspera|aguarde/i.test(r.mensagens || '');
    if (!r.ok && !protocolo && !espera && !aguardar) { await upsert({ status: 'erro', resumo_pendencias: ('Protocolo: ' + (r.mensagens || 'HTTP ' + r.status)).slice(0, 500), data_consulta: new Date().toISOString() }); return { ok: false, erro: r.mensagens }; }
    await upsert({ status: 'processando', protocolo, data_consulta: new Date().toISOString(), resumo_pendencias: protocolo ? null : 'O SERPRO pediu para aguardar antes de uma nova solicitação.' });
    if (!protocolo) return { ok: true, processando: true, espera: espera || 60000, aviso: r.mensagens };
    if (espera > 3500) return { ok: true, processando: true, espera };
    if (espera) await new Promise(z => setTimeout(z, espera));
  }
  const r2 = await chamar('Emitir', 'SITFIS', 'RELATORIOSITFIS92', '2', cnpj, { protocoloRelatorio: protocolo }, 'emissao', cli.id);
  const pdf = r2.dados && (r2.dados.pdf || r2.dados.relatorio || r2.dados.arquivo);
  if (r2.ok && pdf) {
    const path = await salvarPdf(cli.id, comp, pdf);
    await upsert({ status: 'a_ler', storage_path: path, protocolo, data_consulta: new Date().toISOString(), custo_estimado: (await preco('consulta')) + (await preco('emissao')) });
    return { ok: true, pdf: true };
  }
  if ((r2.dados && r2.dados.tempoEspera) || /AV0\d|tempoEspera|aguarde|processamento/i.test(r2.mensagens || '')) {
    await upsert({ status: 'processando', protocolo });
    return { ok: true, processando: true, espera: msEspera(r2.dados && r2.dados.tempoEspera) || 15000, aviso: r2.mensagens };
  }
  await upsert({ status: 'erro', resumo_pendencias: ('Relatório: ' + (r2.mensagens || 'HTTP ' + r2.status)).slice(0, 500) });
  return { ok: false, erro: r2.mensagens };
}
async function rodarSitfis(b, ctx, t0) {
  const comp = /^\d{4}-\d{2}$/.test(b.competencia || '') ? b.competencia : hojeBR().slice(0, 7);
  let clis = await sb('/rest/v1/clientes?select=id,nome,documento,exige_procuracao&status=eq.ativo');
  clis = clis.filter(c => so(c.documento).length === 14);
  const linhas = await sb('/rest/v1/controle_situacao_fiscal?select=cliente_id,status,protocolo&competencia=eq.' + comp);
  const lm = {}; linhas.forEach(l => lm[l.cliente_id] = l);
  if (b.cliente_id) clis = clis.filter(c => c.id === b.cliente_id);
  else {
    if (!ctx.admin) throw new Error('Só o administrador roda o lote.');
    const procs = await sb('/rest/v1/controle_procuracoes?select=cliente_id,status,validade&outorgado=eq.rodrigues&status=eq.ativa');
    const ok = new Set(procs.filter(p => !p.validade || p.validade >= hojeBR()).map(p => p.cliente_id));
    clis = clis.filter(c => ok.has(c.id) && (!lm[c.id] || lm[c.id].status === 'processando'))
      .sort((a, c) => (lm[c.id] ? 1 : 0) - (lm[a.id] ? 1 : 0)); // quem já tem protocolo primeiro
  }
  const feitos = [];
  for (const c of clis) {
    if (Date.now() - t0 > ORCAMENTO_MS - 3000) break;
    feitos.push({ cliente: c.nome, ...(await sitfisDe(c, comp, lm[c.id])) });
  }
  const faltam = Math.max(0, clis.length - feitos.length);
  if (!faltam && !b.cliente_id) await sb('/rest/v1/integra_config?id=eq.1', { method: 'PATCH', body: JSON.stringify({ ult_sitfis_em: new Date().toISOString() }) });
  return { competencia: comp, feitos, faltam };
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: cors, body: 'OK' };
  if (event.httpMethod !== 'POST') return out(405, { erro: 'Method not allowed' });
  const { url, key, anon } = SB();
  if (!url || !key || !anon) return out(500, { erro: 'Env vars do Supabase não configuradas.' });
  const t0 = Date.now();
  let b = {}; try { b = JSON.parse(event.body || '{}'); } catch (e) {}
  let ctx;
  try { ctx = await autorizado(event, b); } catch (e) { return out(401, { erro: e.message }); }
  try {
    if (b.acao === 'teste') {
      if (!ctx.admin) return out(403, { erro: 'Só o administrador.' });
      // diagnóstico passo a passo (sem expor segredo)
      const passos = [];
      const s = await segredos(); passos.push('chaves e certificado lidos do cofre' + (s.pem ? ' (PEM)' : ' (PFX)'));
      try { tls.createSecureContext(credTls(s)); passos.push('certificado aberto com a senha'); }
      catch (e) { return out(200, { ok: false, erro: 'Certificado não abriu no servidor: ' + e.message + (s.pem ? '' : ' — salve o .pfx de novo pela tela (gera o PEM).'), passos }); }
      try {
        const t = await token(true);
        passos.push('token recebido do SERPRO');
        return out(200, { ok: true, expira_em: t.expira_em, jwt: !!t.jwt_token, passos, ms: Date.now() - t0 });
      } catch (e) { return out(200, { ok: false, erro: e.message, passos, ms: Date.now() - t0 }); }
    }
    if (b.acao === 'procuracoes') return out(200, { ok: true, ...(await rodarProcuracoes(b, ctx, t0)) });
    if (b.acao === 'sitfis') return out(200, { ok: true, ...(await rodarSitfis(b, ctx, t0)) });
    return out(400, { erro: 'ação desconhecida' });
  } catch (e) {
    return out(500, { erro: e.message });
  }
};
