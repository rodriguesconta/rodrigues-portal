// =====================================================================
//  Netlify Function: integra  —  SERPRO Integra Contador (Portal Rodrigues)
//
//  • O certificado e-CNPJ da Rodrigues (.pfx), a senha e as chaves
//    (Consumer Key/Secret) ficam no Supabase Vault. Esta função lê com a
//    service key, faz o mTLS só no servidor e nunca devolve nada disso.
//  • Env vars (já existentes): SUPABASE_URL, SUPABASE_SERVICE_KEY, SUPABASE_ANON_KEY
//  • Chamada pelo portal: POST {acao, cliente_id?}  + Authorization: Bearer <token do usuário>
//  • Chamada pelo cron (Supabase pg_cron): POST {acao} + header x-cron-token
//  • Ações: teste | procuracoes | sitfis | servico | caixapostal | nfse_captura | das
//  • Cláudio (sem tela): header x-sync-token (cofre do dominio-sync), só a ação das
//  • Toda chamada ao SERPRO é registrada em integra_chamadas (custo).
// =====================================================================
const https = require('https');
const tls = require('tls');
// nunca deixar a função cair sem resposta
process.on('uncaughtException', e => console.error('uncaught', e && e.message));
process.on('unhandledRejection', e => console.error('unhandled', e && e.message));

const RODRIGUES = '55650943000151';
// Associação da Igreja Metodista e igrejas (raiz 03.502.814): ficam no portal Gestão 1 RE, nunca neste portal (Ezequiel, 23/12/2026)
const RAIZES_BLOQUEADAS = ['03502814'];
const bloqueado = doc => RAIZES_BLOQUEADAS.includes(String(doc || '').replace(/\D/g, '').slice(0, 8));
const MSG_BLOQ = 'CNPJ bloqueado no Portal Rodrigues: a Associação Metodista e as igrejas são atendidas no portal Gestão 1 RE.';
const GATEWAY = 'https://gateway.apiserpro.serpro.gov.br/integra-contador/v1';
const AUTH_URL = 'https://autenticacao.sapi.serpro.gov.br/authenticate';
const ORCAMENTO_MS = 8000; // função síncrona da Netlify: ~10s
let _T0 = Date.now(); // início da requisição atual

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-cron-token, x-sync-token',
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
const hojeBR = () => new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());   // fuso de Brasília, nunca o UTC do servidor
// dia útil: sábado, domingo, feriados nacionais e datas bancárias móveis (Carnaval, Sexta-feira Santa, Corpus Christi)
function _pascoa(a) { const b = a % 19, c = Math.floor(a / 100), d = a % 100, e = Math.floor(c / 4), f = c % 4, g = Math.floor((c + 8) / 25), h = Math.floor((c - g + 1) / 3), i = (19 * b + c - e - h + 15) % 30, k = Math.floor(d / 4), l = d % 4, m = (32 + 2 * f + 2 * k - i - l) % 7, n = Math.floor((b + 11 * i + 22 * m) / 451), mes = Math.floor((i + m - 7 * n + 114) / 31), dia = ((i + m - 7 * n + 114) % 31) + 1; return Date.UTC(a, mes - 1, dia); }
function naoUtil(iso) {
  const d = new Date(iso + 'T12:00:00Z'), w = d.getUTCDay(), a = d.getUTCFullYear();
  if (w === 0) return 'domingo'; if (w === 6) return 'sábado';
  if (['01-01', '04-21', '05-01', '09-07', '10-12', '11-02', '11-15', '11-20', '12-25'].includes(iso.slice(5))) return 'feriado nacional';
  const P = _pascoa(a), mv = n => new Date(P + n * 864e5).toISOString().slice(0, 10);
  if (iso === mv(-48) || iso === mv(-47)) return 'Carnaval'; if (iso === mv(-2)) return 'Sexta-feira Santa'; if (iso === mv(60)) return 'Corpus Christi';
  return '';
}
function proxDiaUtil(iso) { let d = new Date(iso + 'T12:00:00Z'); for (let i = 0; i < 15 && naoUtil(d.toISOString().slice(0, 10)); i++) d = new Date(d.getTime() + 864e5); return d.toISOString().slice(0, 10); }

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
  if (bloqueado(contribuinte)) return { ok: false, status: 403, mensagens: MSG_BLOQ, dados: null };
  const t = await token(false);
  const body = {
    contratante: { numero: RODRIGUES, tipo: 2 },
    autorPedidoDados: { numero: RODRIGUES, tipo: 2 },
    contribuinte: { numero: contribuinte, tipo: contribuinte.length === 11 ? 1 : 2 },
    pedidoDados: { idSistema, idServico, versaoSistema: versao, dados: typeof dados === 'string' ? dados : JSON.stringify(dados || {}) }
  };
  // não deixa a chamada passar do limite da Netlify (evita o 504 "Inactivity Timeout")
  const resta = ORCAMENTO_MS + 1200 - (Date.now() - _T0);
  if (resta < 2000) return { ok: false, status: 0, mensagens: 'Sem tempo nesta chamada: tente de novo.', dados: null };
  const ac = new AbortController(); const tmo = setTimeout(() => ac.abort(), resta - 600);
  let r;
  try {
    r = await fetch(GATEWAY + '/' + endpoint, {
      method: 'POST', signal: ac.signal,
      headers: { Authorization: 'Bearer ' + t.access_token, jwt_token: t.jwt_token, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body)
    });
  } catch (e) { clearTimeout(tmo); return { ok: false, status: 0, mensagens: 'O SERPRO demorou para responder (tempo esgotado). Tente de novo.', dados: null }; }
  clearTimeout(tmo);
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
  const sync = event.headers['x-sync-token'] || event.headers['X-Sync-Token'];
  if (sync) {
    const ok = await sb('/rest/v1/rpc/dominio_sync_token_ok', { method: 'POST', body: JSON.stringify({ p_token: sync }) }).catch(() => false);
    if (ok === true) return { quem: 'Cláudio (endpoint)', admin: false, cron: false, sync: true };
    throw new Error('x-sync-token inválido');
  }
  const tok = (event.headers['authorization'] || event.headers['Authorization'] || '').replace(/^Bearer\s+/i, '').trim();
  if (!tok) throw new Error('não autenticado');
  const { url, anon } = SB();
  const au = await fetch(url + '/auth/v1/user', { headers: { apikey: anon, Authorization: 'Bearer ' + tok } });
  if (!au.ok) throw new Error('sessão inválida');
  const u = await au.json();
  const email = String(u.email || '').toLowerCase();
  const us = await sb('/rest/v1/usuarios?select=email,role,nome&email=ilike.' + encodeURIComponent(email));
  if (us && us.length) return { quem: us[0].nome || email, admin: us[0].role === 'admin', cron: false };
  // Portal do Empresário: só pode verificar a procuração da PRÓPRIA empresa (onboarding)
  const pe = await sb('/rest/v1/empresario_usuarios?select=cliente_id,nome&ativo=eq.true&user_id=eq.' + encodeURIComponent(u.id || ''));
  if (pe && pe.length) return { quem: 'Empresário ' + (pe[0].nome || email), admin: false, cron: false, empresario: pe[0].cliente_id };
  throw new Error('usuário sem acesso ao portal');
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
  clis = clis.filter(c => so(c.documento).length === 14 && c.exige_procuracao !== false && !bloqueado(c.documento));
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
  clis = clis.filter(c => so(c.documento).length === 14 && !bloqueado(c.documento));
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

// ---------- SERVIÇOS GENÉRICOS (lista liberada em integra_parametros.servicos) ----------
let _params = null;
async function parametros() {
  if (_params) return _params;
  _params = {};
  try { (await sb('/rest/v1/integra_parametros?select=chave,valor')).forEach(p => _params[p.chave] = p.valor); } catch (e) {}
  return _params;
}
// tira os PDFs (base64 começando com JVBER) de dentro da resposta
function extrairPdfs(obj, achados = [], caminho = '') {
  if (Array.isArray(obj)) obj.forEach((v, i) => { if (typeof v === 'string' && v.length > 500 && v.startsWith('JVBER')) { achados.push({ caminho: caminho + '[' + i + ']', b64: v }); obj[i] = '[pdf]'; } else if (v && typeof v === 'object') extrairPdfs(v, achados, caminho + '[' + i + ']'); });
  else if (obj && typeof obj === 'object') for (const k of Object.keys(obj)) { const v = obj[k]; if (typeof v === 'string' && v.length > 500 && v.startsWith('JVBER')) { achados.push({ caminho: caminho + '.' + k, b64: v }); obj[k] = '[pdf]'; } else if (v && typeof v === 'object') extrairPdfs(v, achados, caminho + '.' + k); }
  return achados;
}
async function subir(bucket, path, b64) {
  const { url, key } = SB();
  const r = await fetch(url + '/storage/v1/object/' + bucket + '/' + path, { method: 'POST', headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/pdf', 'x-upsert': 'true' }, body: Buffer.from(b64, 'base64') });
  if (!r.ok) throw new Error('Storage: ' + r.status + ' ' + (await r.text()).slice(0, 200));
  return path;
}
const nomeSeguro = n => String(n || 'documento').normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^A-Za-z0-9 ._-]+/g, '-').replace(/\s+/g, ' ').trim().slice(0, 120);
async function rodarServico(b, ctx) {
  const P = await parametros();
  const def = (P.servicos || {})[b.servico];
  if (!def) throw new Error('Serviço não liberado: ' + b.servico + ' (veja integra_parametros.servicos)');
  const [idSistema, idServico] = b.servico.split('.');
  const cli = b.cliente_id ? (await sb('/rest/v1/clientes?select=id,nome,documento&id=eq.' + encodeURIComponent(b.cliente_id)))[0] : null;
  if (!cli) throw new Error('Cliente não encontrado');
  const doc = so(cli.documento);
  VERSOES[idSistema] = VERSOES[idSistema] || def.versoes || ['1.0'];
  const dados = Object.assign({}, def.dados_padrao || {}, b.dados || {});
  const r = await chamar(def.endpoint || 'Consultar', idSistema, idServico, (def.versoes || ['1.0'])[0], doc, Object.keys(dados).length ? dados : '', def.tipo || 'consulta', cli.id);
  const d = r.dados && typeof r.dados === 'object' ? JSON.parse(JSON.stringify(r.dados)) : r.dados;
  const pdfs = d && typeof d === 'object' ? extrairPdfs(d) : [];
  const salvos = [];
  let iAnexo = 0;
  if (b.anexar_caminho) { const k = pdfs.findIndex(p => new RegExp(String(b.anexar_caminho).replace(/[^A-Za-z0-9_|]/g, ''), 'i').test(p.caminho)); if (k >= 0) iAnexo = k; }
  for (let i = 0; i < pdfs.length; i++) {
    const nome = nomeSeguro((b.nome_pdf || idServico + ' - ' + cli.nome) + (pdfs.length > 1 ? ' (' + (i + 1) + ')' : '')) + '.pdf';
    const path = (b.pasta || 'integra') + '/' + cli.id + '/' + Date.now() + '_' + nome.replace(/ /g, '_');
    await subir('controle-docs', path, pdfs[i].b64);
    const item = { path: 'controle-docs:' + path, nome, caminho: pdfs[i].caminho };
    if (b.anexar_tarefa_id && i === iAnexo) {
      const tp = 'tarefas/' + b.anexar_tarefa_id + '/' + Date.now() + '_' + nome.replace(/ /g, '_');
      await subir('tarefa-anexos', tp, pdfs[i].b64);
      await sb('/rest/v1/tarefa_anexos', { method: 'POST', body: JSON.stringify({ tarefa_id: b.anexar_tarefa_id, nome_arquivo: nome, storage_path: tp, tamanho_bytes: Math.round(pdfs[i].b64.length * 0.75), uploaded_por: ctx.quem + ' (Integra)' }) });
      item.tarefa_path = tp;
    }
    salvos.push(item);
  }
  return { ok: r.ok, status: r.status, mensagens: r.mensagens, dados: d, pdfs: salvos };
}
// ---------- CAIXA POSTAL e-CAC (lote) ----------
function acharLista(d) {
  if (Array.isArray(d) && d.length && typeof d[0] === 'object') return d;
  if (d && typeof d === 'object') for (const v of Object.values(d)) { const l = acharLista(v); if (l) return l; }
  return null;
}
function campo(o, re) { for (const [k, v] of Object.entries(o || {})) if (re.test(k) && v != null && typeof v !== 'object') return String(v); return null; }
function dataBR(v) { if (!v) return null; const s = String(v).replace(/\D/g, ''); if (s.length >= 8) { const iso = /^(19|20)/.test(s) ? s.slice(0, 4) + '-' + s.slice(4, 6) + '-' + s.slice(6, 8) : s.slice(4, 8) + '-' + s.slice(2, 4) + '-' + s.slice(0, 2); return iso + (s.length >= 12 ? 'T' + s.slice(8, 10) + ':' + s.slice(10, 12) + ':00-03:00' : 'T12:00:00-03:00'); } return null; }
async function caixaDe(cli, ctx, P) {
  const r = await rodarServico({ servico: 'CAIXAPOSTAL.MSGCONTRIBUINTE61', cliente_id: cli.id }, ctx);
  if (!r.ok) return { ok: false, erro: r.mensagens || 'HTTP ' + r.status };
  const lista = acharLista(r.dados) || [];
  const reUrg = new RegExp(String(P.caixa_postal_urgente || 'intima|exclus|termo|malha|notifica|cobran'), 'i');
  let novas = 0, urgentes = 0;
  for (const m of lista) {
    const id = campo(m, /^(isn|id|codigo|numero|codigoMensagem|idMensagem)/i) || JSON.stringify(m).slice(0, 60);
    const assunto = campo(m, /assunto|titulo|modelo/i) || '(sem assunto)';
    const row = { cliente_id: cli.id, id_mensagem: String(id), assunto, remetente: campo(m, /remetente|origem|sistema/i), data_envio: dataBR(campo(m, /data|envio/i)), lida_no_ecac: /^(1|true|s|lida)/i.test(campo(m, /leitura|lida/i) || ''), relevancia: campo(m, /relev/i), urgente: reUrg.test(assunto), bruto: m };
    const ja = await sb('/rest/v1/ecac_mensagens?select=id,tarefa_criada&cliente_id=eq.' + cli.id + '&id_mensagem=eq.' + encodeURIComponent(row.id_mensagem));
    if (ja.length) continue;
    await sb('/rest/v1/ecac_mensagens', { method: 'POST', body: JSON.stringify(row) });
    novas++;
    if (row.urgente) {
      urgentes++;
      const pz = new Date(Date.now() + 2 * 864e5 - 3 * 3600e3).toISOString().slice(0, 10);
      await sb('/rest/v1/tarefas', { method: 'POST', body: JSON.stringify({ titulo: '📬 e-CAC: ' + assunto.slice(0, 90) + ' — ' + cli.nome, descricao: 'Mensagem na caixa postal do e-CAC (lida pelo Integra Contador em ' + hojeBR().split('-').reverse().join('/') + ').\nAssunto: ' + assunto + '\n\nAbra Controle › Caixa postal para ver os detalhes.', data_prazo: pz, cliente_id: cli.id, prioridade: 'urgente', responsavel: 'Ezequiel', tipo: 'avulsa', status: 'pendente', competencia: pz.slice(0, 7) }) }).catch(() => {});
      await sb('/rest/v1/ecac_mensagens?cliente_id=eq.' + cli.id + '&id_mensagem=eq.' + encodeURIComponent(row.id_mensagem), { method: 'PATCH', body: JSON.stringify({ tarefa_criada: true }) });
    }
  }
  return { ok: true, total: lista.length, novas, urgentes };
}
async function rodarCaixa(b, ctx, t0) {
  const P = await parametros();
  let clis = await sb('/rest/v1/clientes?select=id,nome,documento&status=eq.ativo');
  clis = clis.filter(c => so(c.documento).length === 14);
  if (b.cliente_id) clis = clis.filter(c => c.id === b.cliente_id);
  else {
    if (!ctx.admin) throw new Error('Só o administrador roda o lote.');
    const procs = await sb('/rest/v1/controle_procuracoes?select=cliente_id,validade&outorgado=eq.rodrigues&status=eq.ativa');
    const ok = new Set(procs.filter(p => !p.validade || p.validade >= hojeBR()).map(p => p.cliente_id));
    // quem já foi lido hoje fica de fora (o lote roda em várias chamadas)
    const hoje = await sb('/rest/v1/integra_chamadas?select=cliente_id&servico=eq.MSGCONTRIBUINTE61&created_at=gte.' + hojeBR() + 'T03:00:00Z');
    const lidos = new Set((hoje || []).map(h => h.cliente_id));
    clis = clis.filter(c => ok.has(c.id) && !lidos.has(c.id));
  }
  const feitos = [];
  for (const c of clis) {
    if (Date.now() - t0 > ORCAMENTO_MS - 2500) break;
    feitos.push({ cliente: c.nome, ...(await caixaDe(c, ctx, P)) });
  }
  return { feitos, faltam: Math.max(0, clis.length - feitos.length) };
}

// ---------- GERAR DAS do Simples (PGDASD/GERARDAS12, com "pagar em"; se recusar, GERARDASCOBRANCA17) ----------
const dasDataBR = v => { const d = so(v); return d.length === 8 ? d.slice(6, 8) + '/' + d.slice(4, 6) + '/' + d.slice(0, 4) : ''; };
const dasDataIso = v => { const d = so(v); return d.length === 8 ? d.slice(0, 4) + '-' + d.slice(4, 6) + '-' + d.slice(6, 8) : null; };
function lerDas(dados) {
  let L = dados; if (typeof L === 'string') { try { L = JSON.parse(L); } catch (e) { L = null; } }
  if (L && !Array.isArray(L) && typeof L === 'object' && (L.das || L.Das || L.lista)) L = L.das || L.Das || L.lista;
  const it = Array.isArray(L) ? L[0] : L;
  if (!it || typeof it !== 'object') return null;
  // procura a chave em qualquer nível (o SERPRO varia entre objeto e lista, e entre "total" e "valorTotal")
  const achar = (o, re, prof) => { prof = prof || 0; if (!o || typeof o !== 'object' || prof > 6) return null;
    for (const [k, v] of Object.entries(o)) if (re.test(k) && v != null && typeof v !== 'object' && String(v).trim() !== '') return v;
    for (const [k, v] of Object.entries(o)) if (k !== 'pdf' && v && typeof v === 'object') { const x = achar(v, re, prof + 1); if (x != null) return x; }
    return null; };
  const num = v => { if (v == null || v === '') return null; if (typeof v === 'number') return v; const t = String(v).trim(); const n = /,\d{1,2}$/.test(t) ? parseFloat(t.replace(/\./g, '').replace(',', '.')) : parseFloat(t.replace(/[^\d.-]/g, '')); return isNaN(n) ? null : Math.round(n * 100) / 100; };
  const pdf = it.pdf || it.PDF || achar(it, /^pdf$/i);
  return { pdf, numero: achar(it, /^numeroDocumento$|^numeroDas$|^numero$/i), vencimento: achar(it, /^dataVencimento$/i), acolhimento: achar(it, /^dataLimiteAcolhimento$|^dataAcolhimento$/i),
    principal: num(achar(it, /^principal$|^valorPrincipal$/i)), multa: num(achar(it, /^multa$|^valorMulta$/i)), juros: num(achar(it, /^juros$|^valorJuros$/i)),
    total: num(achar(it, /^total$|^valorTotal$|^valorTotalDocumento$|^valorDocumento$|^valor$/i)) };
}
async function baixarB64(bucket, path) {
  const { url, key } = SB();
  const r = await fetch(url + '/storage/v1/object/' + bucket + '/' + path, { headers: { apikey: key, Authorization: 'Bearer ' + key } });
  if (!r.ok) throw new Error('Storage (baixar): ' + r.status);
  return Buffer.from(await r.arrayBuffer()).toString('base64');
}
async function anexarNaTarefa(tarefaId, nome, b64, ctx) {
  const tp = 'tarefas/' + tarefaId + '/' + Date.now() + '_' + nome.replace(/ /g, '_');
  await subir('tarefa-anexos', tp, b64);
  await sb('/rest/v1/tarefa_anexos', { method: 'POST', body: JSON.stringify({ tarefa_id: tarefaId, nome_arquivo: nome, storage_path: tp, tamanho_bytes: Math.round(b64.length * 0.75), uploaded_por: ctx.quem + ' (Integra)' }) });
  return tp;
}
async function assinar(bucket, path, seg) {
  const { url, key } = SB();
  const r = await fetch(url + '/storage/v1/object/sign/' + bucket + '/' + path, { method: 'POST', headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify({ expiresIn: seg || 604800 }) });
  const j = await r.json().catch(() => ({}));
  return j.signedURL ? url + '/storage/v1' + j.signedURL : null;
}
const _dg = d => ({ das_id: d.id, periodo: d.periodo_apuracao, ok: true, servico: d.servico, numero_documento: d.numero_documento, vencimento: d.data_vencimento, acolhimento: d.data_acolhimento,
  principal: d.principal, multa: d.multa, juros: d.juros, total: d.valor_total, nome: d.nome_arquivo, pdf_path: d.pdf_path, tarefa_id: d.tarefa_id, gerado_em: d.created_at });
async function gerarDasUm(cli, periodo, pagarEm, tarefaId, ctx, forcar) {
  const doc = so(cli.documento);
  let avisoData = null;
  if (String(cli.regime || '') === 'mei') {   // PGMEI recusa data de consolidação em dia não útil (MSG_23030)
    const hoje = hojeBR();
    let iso = pagarEm ? pagarEm.slice(0, 4) + '-' + pagarEm.slice(4, 6) + '-' + pagarEm.slice(6, 8) : null;
    if (iso && iso < hoje) iso = hoje;
    if (iso && naoUtil(iso)) { const nx = proxDiaUtil(iso); avisoData = dasDataBR(iso.replace(/-/g, '')) + ' é ' + naoUtil(iso) + ': usado o próximo dia útil, ' + dasDataBR(nx.replace(/-/g, '')) + '.'; iso = nx; }
    if (iso) pagarEm = iso.replace(/-/g, '');
  }
  const pgIso = pagarEm ? pagarEm.slice(0, 4) + '-' + pagarEm.slice(4, 6) + '-' + pagarEm.slice(6, 8) : null;
  // 1) já existe DAS desta competência e data de pagamento? reaproveita (cada chamada é cobrada)
  if (!forcar) {
    try {
      const q = '/rest/v1/das_gerados?select=*&cnpj=eq.' + doc + '&periodo_apuracao=eq.' + periodo + '&pdf_path=not.is.null&order=created_at.desc&limit=1&' +
        (pgIso ? 'data_pagamento=eq.' + pgIso : 'data_pagamento=is.null&created_at=gte.' + hojeBR() + 'T03:00:00Z');
      const ex = (await sb(q))[0];
      if (ex) {
        if (tarefaId && !ex.tarefa_id) {
          const tp = await anexarNaTarefa(tarefaId, ex.nome_arquivo || 'DAS.pdf', await baixarB64('controle-docs', String(ex.pdf_path).replace(/^controle-docs:/, '')), ctx);
          await sb('/rest/v1/das_gerados?id=eq.' + ex.id, { method: 'PATCH', body: JSON.stringify({ tarefa_id: tarefaId }) }); ex.tarefa_id = tarefaId; void tp;
        }
        return { ..._dg(ex), reaproveitado: true, pdf_url: await assinar('controle-docs', String(ex.pdf_path).replace(/^controle-docs:/, ''), 604800) };
      }
    } catch (e) { /* tabela ainda não criada: segue gerando */ }
  }
  const dados = { periodoApuracao: periodo }; if (pagarEm) dados.dataConsolidacao = pagarEm;
  const mei = String(cli.regime || '') === 'mei';
  let servico = mei ? 'GERARDASPDF21' : 'GERARDAS12';
  let r = mei ? await chamar('Emitir', 'PGMEI', 'GERARDASPDF21', '1.0', doc, dados, 'emissao', cli.id)     // DAS-MEI (PGMEI), com data de consolidação
              : await chamar('Emitir', 'PGDASD', 'GERARDAS12', '1.0', doc, dados, 'emissao', cli.id);
  let das = r.ok ? lerDas(r.dados) : null;
  const msg1 = r.mensagens || '';
  if (mei && (!das || !das.pdf)) return { periodo, ok: false, servico, pagar_em: pagarEm || null,
    mensagens: /MSG_23030|Consolida[cç][aã]o inv[aá]lida/i.test(msg1) ? 'A Receita recusou a data de pagamento (PGMEI-MSG_23030). Escolha o próximo dia útil e clique em Tentar de novo. | ' + msg1
             : (msg1 ? 'PGMEI: ' + msg1 : 'O SERPRO não devolveu o PDF do DAS-MEI.') };
  if ((!das || !das.pdf) && Date.now() - _T0 > ORCAMENTO_MS - 2500) return { periodo, ok: false, servico: 'GERARDAS12', mensagens: (msg1 || 'O SERPRO não devolveu o PDF.') + ' (sem tempo para tentar o DAS de cobrança nesta chamada: tente de novo esta competência)' };
  if (!das || !das.pdf) {
    servico = 'GERARDASCOBRANCA17';
    const r2 = await chamar('Emitir', 'PGDASD', 'GERARDASCOBRANCA17', '1.0', doc, { periodoApuracao: periodo }, 'emissao', cli.id);
    const d2 = r2.ok ? lerDas(r2.dados) : null;
    if (!d2 || !d2.pdf) return { periodo, ok: false, servico: 'GERARDAS12', mensagens: [msg1 ? 'GERARDAS12: ' + msg1 : '', r2.mensagens ? 'GERARDASCOBRANCA17: ' + r2.mensagens : ''].filter(Boolean).join(' || ') || 'O SERPRO não devolveu o PDF.' };
    r = r2; das = d2;
  }
  const mmaaaa = periodo.slice(4, 6) + '-' + periodo.slice(0, 4);
  const venc = dasDataBR(das.acolhimento || das.vencimento).replace(/\//g, '-');
  const nome = nomeSeguro((mei ? 'DAS-MEI ' : 'DAS ') + cli.nome + ' ' + mmaaaa + (venc ? ' venc ' + venc : '')) + '.pdf';
  const path = 'das/' + cli.id + '/' + Date.now() + '_' + nome.replace(/ /g, '_');
  await subir('controle-docs', path, das.pdf);
  let tarefa_path = null;
  if (tarefaId) tarefa_path = await anexarNaTarefa(tarefaId, nome, das.pdf, ctx);
  const reg = { cliente_id: cli.id, cnpj: doc, periodo_apuracao: periodo, data_pagamento: pgIso, numero_documento: das.numero ? String(das.numero) : null,
    valor_total: das.total, principal: das.principal, multa: das.multa, juros: das.juros, data_vencimento: dasDataIso(das.vencimento), data_acolhimento: dasDataIso(das.acolhimento),
    pdf_path: 'controle-docs:' + path, nome_arquivo: nome, servico, tarefa_id: tarefaId || null, origem: 'integra', criado_por: ctx.quem };
  let das_id = null;
  try { const ins = await sb('/rest/v1/das_gerados', { method: 'POST', headers: { Prefer: 'return=representation' }, body: JSON.stringify(reg) }); das_id = ins && ins[0] && ins[0].id; } catch (e) {}
  try {
    const comp = periodo.slice(0, 4) + '-' + periodo.slice(4, 6) + '-01';
    const p = { das_path: 'controle-docs:' + path, integra_consultado_em: new Date().toISOString() };
    if (das.total != null) p.valor_das = das.total; const vi = dasDataIso(das.acolhimento || das.vencimento); if (vi) p.vencimento = vi; if (das.numero) p.das_numero = String(das.numero);
    await sb('/rest/v1/fechamento_mensal?cliente_id=eq.' + cli.id + '&competencia=eq.' + comp + '&regime=eq.' + (mei ? 'mei' : 'simples'), { method: 'PATCH', body: JSON.stringify(p) });
  } catch (e) {}
  return { das_id, periodo, ok: true, servico, numero_documento: das.numero, vencimento: dasDataIso(das.vencimento), acolhimento: dasDataIso(das.acolhimento), principal: das.principal, multa: das.multa, juros: das.juros, total: das.total,
    nome, pdf_path: 'controle-docs:' + path, tarefa_id: tarefaId || null, tarefa_path, pdf_url: await assinar('controle-docs', path, 604800),
    pagar_em: pagarEm || null, aviso: servico === 'GERARDASCOBRANCA17' ? 'Gerado como DAS de cobrança: a data de pagamento é a da Receita. ' + (msg1 ? 'Motivo: ' + msg1 : '') : avisoData };
}
// anexa um DAS já gerado numa tarefa criada depois (envio sem ter marcado "Criar tarefa")
async function dasAnexar(b, ctx) {
  const d = (await sb('/rest/v1/das_gerados?select=*&id=eq.' + encodeURIComponent(b.das_id || '')))[0];
  if (!d) throw new Error('DAS não encontrado.');
  if (!b.tarefa_id) throw new Error('Informe a tarefa.');
  await anexarNaTarefa(b.tarefa_id, d.nome_arquivo || 'DAS.pdf', await baixarB64('controle-docs', String(d.pdf_path).replace(/^controle-docs:/, '')), ctx);
  await sb('/rest/v1/das_gerados?id=eq.' + d.id, { method: 'PATCH', body: JSON.stringify({ tarefa_id: b.tarefa_id }) });
  return { das_id: d.id, tarefa_id: b.tarefa_id };
}
async function rodarDas(b, ctx, t0) {
  ctx.t0 = t0;
  let cli = null;
  if (b.cliente_id) cli = (await sb('/rest/v1/clientes?select=id,nome,documento,regime&id=eq.' + encodeURIComponent(b.cliente_id)))[0];
  else if (b.cnpj) { const d = so(b.cnpj); cli = (await sb('/rest/v1/clientes?select=id,nome,documento,regime&status=eq.ativo')).find(c => so(c.documento) === d); }
  if (!cli) throw new Error('Cliente não encontrado no Portal Rodrigues' + (b.cnpj ? ' (CNPJ ' + so(b.cnpj) + ')' : ''));
  if (bloqueado(cli.documento)) throw new Error(MSG_BLOQ);
  const periodos = (Array.isArray(b.periodos) ? b.periodos : [b.periodo]).map(p => so(p)).filter(p => /^\d{6}$/.test(p));
  if (!periodos.length) throw new Error('Informe os períodos no formato AAAAMM.');
  const pagarEm = so(b.pagar_em || '');
  if (pagarEm && pagarEm.length !== 8) throw new Error('"pagar_em" no formato AAAAMMDD.');
  const guias = [], faltam = [];
  for (const p of periodos) {
    if (Date.now() - t0 > ORCAMENTO_MS - 3000 && guias.length) { faltam.push(p); continue; }
    guias.push(await gerarDasUm(cli, p, pagarEm, b.anexar_tarefa_id || null, ctx, !!b.forcar));
  }
  return { cliente: cli.nome, regime: cli.regime || null, guias, faltam };
}

// ---------- NFS-e NACIONAL: captação diária das notas (ADN · distribuição por NSU, sem custo) ----------
// Com a procuração do cliente, o certificado da Rodrigues consulta as NFS-e emitidas e recebidas pelo CNPJ dele
// (inclusive as emitidas direto no Emissor Nacional). As notas entram em fiscal_notas (mesmo formato da aba Fiscal).
const zlib = require('zlib');
const ADN = 'https://adn.nfse.gov.br';
function getMtls(url, tlsOpt, tempo) {
  return new Promise((ok, er) => {
    const u = new URL(url);
    let req;
    try {
      req = https.request({ method: 'GET', hostname: u.hostname, path: u.pathname + u.search, agent: false, headers: { Accept: 'application/json' }, ...tlsOpt, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', timeout: Math.max(1500, Math.min(5000, tempo || 5000)) }, res => {
        const ch = []; res.on('data', c => ch.push(c)); res.on('end', () => ok({ status: res.statusCode, body: Buffer.concat(ch).toString('utf8') })); res.on('error', er);
      });
    } catch (e) { return er(new Error('Certificado: ' + e.message)); }
    req.on('timeout', () => req.destroy(new Error('tempo esgotado no Portal Nacional')));
    req.on('error', er); req.end();
  });
}
const xVal = (x, n) => { const m = String(x || '').match(new RegExp('<(?:\\w+:)?' + n + '(?:\\s[^>]*)?>([^<]*)</(?:\\w+:)?' + n + '>')); return m ? m[1].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&').trim() : ''; };
const xPart = (x, n) => { const m = String(x || '').match(new RegExp('<(?:\\w+:)?' + n + '[\\s>][\\s\\S]*?</(?:\\w+:)?' + n + '>')); return m ? m[0] : ''; };
const num = v => { const n = parseFloat(String(v || '').replace(',', '.')); return isNaN(n) ? 0 : Math.round(n * 100) / 100; };
function notaDeXml(xml, chaveAdn, cli) {
  const nfs = xPart(xml, 'infNFSe'); if (!nfs) return null;
  const dps = xPart(nfs, 'infDPS'), emit = xPart(nfs, 'emit'), toma = xPart(dps, 'toma'), val = xPart(nfs, 'valores');
  const tribMun = xPart(dps, 'tribMun'), tribFed = xPart(dps, 'tribFed'), pc = xPart(tribFed, 'piscofins');
  const tpRet = xVal(tribMun, 'tpRetISSQN'), pcRet = xVal(pc, 'tpRetPisCofins') === '1';
  const emitDoc = xVal(emit, 'CNPJ') || xVal(emit, 'CPF'), tomaDoc = xVal(toma, 'CNPJ') || xVal(toma, 'CPF');
  const doc = so(cli.documento), emitida = emitDoc === doc;
  if (!emitida && tomaDoc !== doc) return null;
  const dh = xVal(dps, 'dhEmi') || xVal(nfs, 'dhProc'), dComp = xVal(dps, 'dCompet');
  const idm = nfs.match(/Id="NFS(\d+)"/);
  const chave = (idm && idm[1]) || chaveAdn;
  const comp = dh ? dh.slice(0, 7) + '-01' : null, cst = xVal(nfs, 'cStat');
  return {
    empresa_id: cli.empresa_id || null, cliente_id: cli.id, cnpj_cliente: doc, cliente_nome: cli.nome,
    competencia: comp, competencia_doc: dComp ? dComp.slice(0, 7) + '-01' : null, direcao: emitida ? 'emitida' : 'recebida', modelo: 'nfse',
    chave, numero: xVal(nfs, 'nNFSe') || null, serie: xVal(dps, 'serie') || null, data_emissao: dh ? dh.slice(0, 10) : null,
    contraparte_doc: (emitida ? tomaDoc : emitDoc) || null, contraparte_nome: (emitida ? xVal(toma, 'xNome') : xVal(emit, 'xNome')) || null,
    municipio_incidencia: xVal(nfs, 'xLocIncid') || xVal(nfs, 'xLocPrestacao') || null, cod_trib: xVal(xPart(dps, 'cServ'), 'cTribNac') || null, desc_trib: xVal(nfs, 'xTribNac') || null, cfop: null,
    valor_total: num(xVal(xPart(dps, 'vServPrest'), 'vServ')), base_iss: num(xVal(val, 'vBC')) || null, aliq_iss: num(xVal(val, 'pAliqAplic')) || null, valor_iss: num(xVal(val, 'vISSQN')),
    iss_retido: tpRet === '2' || tpRet === '3', irrf: num(xVal(tribFed, 'vRetIRRF')), csrf: num(xVal(tribFed, 'vRetCSLL')) + (pcRet ? num(xVal(pc, 'vPis')) + num(xVal(pc, 'vCofins')) : 0),
    inss: num(xVal(tribFed, 'vRetCP')), valor_liquido: num(xVal(val, 'vLiq')) || null,
    situacao: cst === '100' ? '100 - NFS-e Gerada' : cst ? 'cStat ' + cst : 'NFS-e', cancelada: false, origem: 'portal_nacional',
    dados: { emit: { doc: emitDoc, nome: xVal(emit, 'xNome') }, dest: { doc: tomaDoc, nome: xVal(toma, 'xNome') } }
  };
}
async function subirXml(path, xml) {
  const { url, key } = SB();
  const r = await fetch(url + '/storage/v1/object/fiscal-xml/' + path, { method: 'POST', headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'text/xml', 'x-upsert': 'true' }, body: xml });
  if (!r.ok) throw new Error('Storage: ' + r.status);
}
async function gravarNota(n) {
  const ins = async o => sb('/rest/v1/fiscal_notas?on_conflict=chave', { method: 'POST', headers: { Prefer: 'resolution=ignore-duplicates,return=minimal' }, body: JSON.stringify([o]) });
  try { await ins(n); } catch (e) { if (/origem|check/i.test(e.message)) await ins({ ...n, origem: 'upload_xml' }); else throw e; }
}
async function capturarCliente(cli, st, cred, t0) {
  const cnpj = so(cli.documento);
  if (bloqueado(cnpj)) return { cliente: cli.nome, novas: 0, canceladas: 0, erro: MSG_BLOQ, pendente: false };
  let nsu = Number(st && st.ult_nsu) || 0, novas = 0, canc = 0, erro = null, pendente = false, paginas = 0;
  try {
    for (;;) {
      const resta = ORCAMENTO_MS - (Date.now() - t0);
      if (resta < 2600 || paginas >= 6) { pendente = true; break; }
      paginas++;
      const r = await getMtls(ADN + '/contribuintes/DFe/' + String(nsu).padStart(20, '0') + '?cnpjConsulta=' + cnpj + '&lote=true', cred, resta - 1200);
      let j = null; try { j = JSON.parse(r.body); } catch (e) {}
      if (r.status === 404 || (j && j.StatusProcessamento === 'NENHUM_DOCUMENTO_LOCALIZADO')) break;
      if (r.status !== 200) {
        const m = j ? ((j.Erros || j.erros || []).map(x => x.Descricao || x.descricao || x.Mensagem || x.mensagem || JSON.stringify(x)).join(' | ') || j.message || j.StatusProcessamento) : r.body.slice(0, 200);
        erro = 'HTTP ' + r.status + (m ? ': ' + String(m).slice(0, 300) : ''); break;
      }
      // o ADN pode devolver a partir do NSU pedido (inclusive): só conta o que for novo
      const lote = ((j && j.LoteDFe) || []).filter(d => (Number(d.NSU) || 0) > nsu);
      if (!lote.length) break;
      const tamLote = ((j && j.LoteDFe) || []).length;
      for (const d of lote) {
        nsu = Math.max(nsu, Number(d.NSU) || 0);
        let xml = ''; try { xml = d.ArquivoXml ? zlib.gunzipSync(Buffer.from(d.ArquivoXml, 'base64')).toString('utf8') : ''; } catch (e) { continue; }
        if (String(d.TipoDocumento).toUpperCase() === 'NFSE') {
          const n = notaDeXml(xml, d.ChaveAcesso, cli); if (!n || !n.chave) continue;
          const path = cnpj + '/' + (n.competencia || '0000-00').slice(0, 7) + '/' + n.chave + '.xml';
          try { await subirXml(path, xml); n.xml_path = path; } catch (e) {}
          await gravarNota(n); novas++;
        } else if (/<(?:\w+:)?e10(1101|5102)>/.test(xml)) {
          const ch = xVal(xml, 'chNFSe');
          if (ch) { await sb('/rest/v1/fiscal_notas?chave=eq.' + encodeURIComponent(ch), { method: 'PATCH', body: JSON.stringify({ cancelada: true, situacao: /e105102/.test(xml) ? 'Substituída' : 'Cancelada' }) }); canc++; }
        }
      }
      if (tamLote < 50) break;
    }
  } catch (e) { erro = /tempo esgotado/i.test(e.message) ? null : e.message; if (!erro) pendente = true; }
  const agora = new Date().toISOString();
  await sb('/rest/v1/nfse_captura_estado?on_conflict=cliente_id', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates' },
    body: JSON.stringify({ cliente_id: cli.id, ult_nsu: nsu, ult_execucao: agora, ult_erro: erro, pendente, notas: (Number(st && st.notas) || 0) + novas }) });
  // ADN é gratuito: não entra em integra_chamadas (não mexe no custo); o resultado fica em nfse_captura_estado
  return { cliente: cli.nome, novas, canceladas: canc, erro, pendente };
}
async function rodarNfseCaptura(b, ctx, t0) {
  const cred = credTls(await segredos());
  let clis = await sb('/rest/v1/clientes?select=id,nome,documento,empresa_id&status=eq.ativo');
  clis = clis.filter(c => so(c.documento).length === 14 && !bloqueado(c.documento));
  if (b.cliente_id) clis = clis.filter(c => c.id === b.cliente_id);
  const est = {}; (await sb('/rest/v1/nfse_captura_estado?select=*')).forEach(e => est[e.cliente_id] = e);
  const hoje = hojeBR();
  const diaBR = iso => iso ? new Date(new Date(iso).getTime() - 3 * 3600e3).toISOString().slice(0, 10) : '';
  if (!b.cliente_id && !b.todos) clis = clis.filter(c => !est[c.id] || est[c.id].pendente || diaBR(est[c.id].ult_execucao) < hoje);
  clis.sort((a, c) => String((est[a.id] || {}).ult_execucao || '').localeCompare(String((est[c.id] || {}).ult_execucao || '')));
  const feitos = [];
  for (const c of clis) {
    if (Date.now() - t0 > ORCAMENTO_MS - 3000) break;
    feitos.push(await capturarCliente(c, est[c.id], cred, t0));
  }
  return { feitos, faltam: Math.max(0, clis.length - feitos.length) + feitos.filter(f => f.pendente).length };
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 200, headers: cors, body: 'OK' };
  if (event.httpMethod !== 'POST') return out(405, { erro: 'Method not allowed' });
  const { url, key, anon } = SB();
  if (!url || !key || !anon) return out(500, { erro: 'Env vars do Supabase não configuradas.' });
  const t0 = Date.now(); _T0 = t0;
  let b = {}; try { b = JSON.parse(event.body || '{}'); } catch (e) {}
  let ctx;
  try { ctx = await autorizado(event, b); } catch (e) { return out(401, { erro: e.message }); }
  try {
    if (ctx.empresario) {
      // empresário: apenas "Já fiz, verificar" da procuração, da própria empresa, com limite diário
      if (b.acao !== 'procuracoes') return out(403, { erro: 'Ação não permitida no Portal do Empresário.' });
      const lim = await sb('/rest/v1/integra_chamadas?select=id&servico=eq.OBTERPROCURACAO41&cliente_id=eq.' + ctx.empresario + '&created_at=gte.' + hojeBR() + 'T03:00:00Z');
      if (lim && lim.length >= 6) return out(429, { erro: 'Limite de verificações de hoje atingido. Tente amanhã ou fale com a equipe.' });
      b = { acao: 'procuracoes', cliente_id: ctx.empresario };
      const r = await rodarProcuracoes(b, ctx, t0);
      const f = r.feitos[0];
      if (f && f.rodrigues && f.rodrigues.ok && f.rodrigues.status === 'ativa') {
        await sb('/rest/v1/rpc/pe_procuracao_ok', { method: 'POST', body: JSON.stringify({ p_cliente: ctx.empresario, p_validade: f.rodrigues.validade || null }) }).catch(() => {});
      }
      return out(200, { ok: true, ...r });
    }
    if (ctx.sync) {
      if (b.acao !== 'das') return out(403, { erro: 'Pelo x-sync-token só a ação "das" está liberada.' });
      return out(200, { ok: true, ...(await rodarDas(b, ctx, t0)) });
    }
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
    if (b.acao === 'servico') return out(200, await rodarServico(b, ctx));
    if (b.acao === 'caixapostal') return out(200, { ok: true, ...(await rodarCaixa(b, ctx, t0)) });
    if (b.acao === 'das') return out(200, { ok: true, ...(await rodarDas(b, ctx, t0)) });
    if (b.acao === 'das_anexar') return out(200, { ok: true, ...(await dasAnexar(b, ctx)) });
    if (b.acao === 'nfse_captura') return out(200, { ok: true, ...(await rodarNfseCaptura(b, ctx, t0)) });
    return out(400, { erro: 'ação desconhecida' });
  } catch (e) {
    return out(500, { erro: e.message });
  }
};
