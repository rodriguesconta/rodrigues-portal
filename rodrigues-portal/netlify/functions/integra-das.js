// =====================================================================
//  Netlify Function: integra-das — endpoint sem tela para o Cláudio
//  POST https://rodriguesconta.com.br/.netlify/functions/integra-das
//  Header: x-sync-token: <token do Vault "dominio_sync_token">
//  Corpo: {"cnpj":"47426676000105","periodos":["202608","202609","202610"],"pagar_em":"20261228"}
//  Resposta: {"ok":true,"guias":[{"periodo","numero_documento","vencimento","acolhimento","total","pdf_url",...}],"faltam":[]}
//  Se "faltam" vier com períodos (limite de ~10 s da Netlify), chame de novo só com eles.
// =====================================================================
const integra = require('./integra.js');
exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS' || event.httpMethod !== 'POST') return integra.handler(event);
  let b = {}; try { b = JSON.parse(event.body || '{}'); } catch (e) {}
  return integra.handler({ ...event, body: JSON.stringify({ ...b, acao: 'das' }) });
};
