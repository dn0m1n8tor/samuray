#!/usr/bin/env node
/**
 * api-discover.mjs — scan live hosts for exposed API documentation, GraphQL endpoints,
 * debug endpoints, and actuator/health endpoints.
 *
 * Reads:  deep-final/live-verified.txt or --hosts file
 * Writes: deep-final/api-endpoints.json   (found endpoints with response info)
 *         deep-final/api-hosts.txt         (hosts with exposed API docs)
 *
 * Usage:  node crawl/api-discover.mjs --from <deep-final> [--hosts file] [--concurrency 10]
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const FROM = opt('--from', '');
const HOSTSF = opt('--hosts', '');
const CONC = Number(opt('--concurrency', 10));
if (!FROM && !HOSTSF) { console.error('usage: node crawl/api-discover.mjs --from <deep-final> [--hosts file]'); process.exit(1); }
const DIR = path.resolve(FROM || '.');
mkdirSync(DIR, { recursive: true });

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const PATHS = [
  { path: '/swagger.json', type: 'swagger' },
  { path: '/swagger/v1/swagger.json', type: 'swagger' },
  { path: '/swagger/v2/swagger.json', type: 'swagger' },
  { path: '/api/swagger.json', type: 'swagger' },
  { path: '/api-docs', type: 'swagger-ui' },
  { path: '/api/api-docs', type: 'swagger-ui' },
  { path: '/openapi.json', type: 'openapi' },
  { path: '/openapi.yaml', type: 'openapi' },
  { path: '/v1/api-docs', type: 'swagger' },
  { path: '/v2/api-docs', type: 'swagger' },
  { path: '/v3/api-docs', type: 'swagger' },
  { path: '/docs', type: 'docs' },
  { path: '/redoc', type: 'redoc' },
  { path: '/graphql', type: 'graphql' },
  { path: '/api/graphql', type: 'graphql' },
  { path: '/graphiql', type: 'graphql-ui' },
  { path: '/altair', type: 'graphql-ui' },
  { path: '/playground', type: 'graphql-ui' },
  { path: '/.well-known/openid-configuration', type: 'oidc' },
  { path: '/actuator', type: 'actuator' },
  { path: '/actuator/health', type: 'actuator' },
  { path: '/actuator/env', type: 'actuator-sensitive' },
  { path: '/actuator/configprops', type: 'actuator-sensitive' },
  { path: '/actuator/mappings', type: 'actuator-sensitive' },
  { path: '/actuator/beans', type: 'actuator-sensitive' },
  { path: '/health', type: 'health' },
  { path: '/info', type: 'info' },
  { path: '/env', type: 'env' },
  { path: '/metrics', type: 'metrics' },
  { path: '/debug', type: 'debug' },
  { path: '/debug/vars', type: 'debug' },
  { path: '/debug/pprof', type: 'debug' },
  { path: '/_catalog', type: 'docker-registry' },
  { path: '/v2/_catalog', type: 'docker-registry' },
  { path: '/server-info', type: 'server-info' },
  { path: '/server-status', type: 'server-status' },
  { path: '/phpinfo.php', type: 'phpinfo' },
  { path: '/elmah.axd', type: 'elmah' },
  { path: '/trace', type: 'trace' },
  { path: '/api', type: 'api-root' },
  { path: '/api/v1', type: 'api-root' },
  { path: '/api/v2', type: 'api-root' },
  { path: '/.env', type: 'dotenv' },
  { path: '/wp-json', type: 'wordpress-api' },
  { path: '/wp-json/wp/v2/users', type: 'wordpress-users' },
];

const GRAPHQL_INTROSPECTION = '{"query":"{ __schema { types { name } } }"}';

const readLines = (f) => { try { return readFileSync(f, 'utf8').split(/\r?\n/).map(s => s.trim()).filter(Boolean); } catch { return []; } };

function getHosts() {
  const hosts = new Set();
  if (HOSTSF) readLines(HOSTSF).forEach(h => hosts.add(h));
  const lv = path.join(DIR, 'live-verified.txt');
  if (existsSync(lv)) readLines(lv).forEach(h => hosts.add(h));
  return [...hosts].map(h => h.replace(/\/+$/, ''));
}

async function probe(baseUrl, p) {
  const url = baseUrl + p.path;
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const opts = { signal: ctl.signal, redirect: 'follow', headers: { 'User-Agent': process.env.HUNT_UA || process.env.UA || 'Mozilla/5.0' } };
    if (p.type === 'graphql') {
      opts.method = 'POST';
      opts.headers['Content-Type'] = 'application/json';
      opts.body = GRAPHQL_INTROSPECTION;
    }
    const r = await fetch(url, opts);
    clearTimeout(t);
    if (r.status >= 400 && r.status !== 401 && r.status !== 403) return null;
    const ct = (r.headers.get('content-type') || '').toLowerCase();
    const body = await r.text();
    const isJson = ct.includes('json') || body.trim().startsWith('{') || body.trim().startsWith('[');
    const isHtml = ct.includes('html');
    const len = body.length;
    if (r.status === 200 && len < 50 && !isJson) return null;
    if (p.type === 'graphql' && !body.includes('__schema') && !body.includes('types') && r.status !== 200) return null;
    if (p.type.includes('swagger') && !body.includes('swagger') && !body.includes('openapi') && !isJson) return null;
    if (p.type === 'dotenv' && (isHtml || len < 10)) return null;
    const snippet = body.slice(0, 500);
    return { host: baseUrl, path: p.path, type: p.type, status: r.status, contentType: ct.split(';')[0], length: len, snippet };
  } catch { clearTimeout(t); return null; }
}

async function main() {
  const hosts = getHosts();
  if (!hosts.length) { console.error('[api-discover] no live hosts found'); process.exit(0); }
  console.error(`[api-discover] scanning ${hosts.length} host(s) × ${PATHS.length} paths…`);

  const results = [];
  const apiHosts = new Set();
  let done = 0;
  const queue = [];
  for (const h of hosts) for (const p of PATHS) queue.push({ h, p });

  async function worker() {
    while (queue.length) {
      const { h, p } = queue.shift();
      const r = await probe(h, p);
      done++;
      if (done % 100 === 0) process.stderr.write(`\r  probing ${done}/${hosts.length * PATHS.length}…`);
      if (r) { results.push(r); apiHosts.add(r.host); }
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONC, queue.length) }, worker));
  process.stderr.write('\r' + ' '.repeat(60) + '\r');

  writeFileSync(path.join(DIR, 'api-endpoints.json'), JSON.stringify(results, null, 2));
  if (apiHosts.size) writeFileSync(path.join(DIR, 'api-hosts.txt'), [...apiHosts].join('\n') + '\n');

  console.log(`[api-discover] ${results.length} endpoint(s) found on ${apiHosts.size} host(s)`);
  const sensitive = results.filter(r => ['actuator-sensitive', 'dotenv', 'phpinfo', 'debug', 'docker-registry', 'env', 'elmah', 'wordpress-users'].includes(r.type));
  if (sensitive.length) {
    console.log(`  ⚠ ${sensitive.length} SENSITIVE endpoint(s):`);
    for (const s of sensitive) console.log(`    [${s.status}] ${s.host}${s.path} (${s.type})`);
  }
}
main().catch(e => { console.error(`[api-discover] fatal: ${e.message}`); process.exit(1); });
