/**
 * host-jobs.mjs — HOST-LEVEL job generator (audit item 25). The param coverage grid only ever
 * reaches the 7 injection classes + name-tagged classes, so 15+ installed specialists (race,
 * cache, csrf, host-header, websocket, smuggling, proto-pollution, oauth, saml, mfa, deser, nosqli,
 * grpc, tech-specific…) never received a job. This module reads what collection already knows
 * about the HOST — response headers, cookies, fingerprint, paths, features, notes — and emits one
 * evidence-backed job per applicable specialist, with the concrete paths to start from.
 *
 * Jobs are `loc: 'host'` (method HOST, path '/'), carry `targets: [...]` and `hint`, and go through
 * the normal briefing + checklist so the coverage gate still accounts for them.
 *
 * As a library:  import { buildHostJobs } from './host-jobs.mjs'
 */
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import path from 'node:path';

const lc = (h) => { const o = {}; for (const k in (h || {})) o[String(k).toLowerCase()] = Array.isArray(h[k]) ? h[k].join('; ') : String(h[k]); return o; };
const uniq = (a) => [...new Set(a)];

export function buildHostJobs({ dir, seed, origin, scope = [], map = {}, analysis = {}, traffic = [], units = [], notes = [], featureModel = [], storage = {}, inScope = () => true }) {
  // ── evidence context ──
  const H = new Map();                 // header name → Set(values)   (in-scope responses only)
  const reqCT = new Set(); const respCT = new Set();
  let bodies = ''; let nb = 0;
  const seenPaths = new Set();
  for (const e of (Array.isArray(traffic) ? traffic : [])) {
    if (!e || !e.url) continue;
    let u; try { u = new URL(e.url, seed); } catch { continue; }
    if (!inScope(u.href)) continue;
    seenPaths.add(u.pathname);
    const rh = lc(e.responseHeaders), qh = lc(e.requestHeaders);
    for (const [k, v] of Object.entries(rh)) { if (!H.has(k)) H.set(k, new Set()); if (H.get(k).size < 20) H.get(k).add(v.slice(0, 120)); }
    if (qh['content-type']) reqCT.add(qh['content-type'].toLowerCase().split(';')[0]);
    if (rh['content-type']) respCT.add(rh['content-type'].toLowerCase().split(';')[0]);
    const b = e.responseBody ?? e.body; if (b && nb < 250) { bodies += String(b).slice(0, 4000) + '\n'; nb++; }
  }
  const hdr = (name) => [...(H.get(name) || [])].join(' | ');
  const hasHdr = (name, re) => H.has(name) && (!re || re.test(hdr(name)));
  const anyHdr = (re) => [...H.keys()].some(k => re.test(k));
  const cookieNames = uniq([...(storage.cookies || []).map(c => c.name), ...(map.cookieNames || [])]).filter(Boolean);
  const cookie = (re) => cookieNames.some(n => re.test(n));
  const ls = Object.keys(storage.storage?.localStorage || {});
  const fp = [...(analysis.fingerprint || []), ...(map.fingerprint || [])].join(' | ');
  const libs = analysis.libraries || [];
  const jsUrls = (analysis.jsEndpoints || []).map(j => j.url).join('\n');
  const jsFiles = ((map.javascript && map.javascript.external) || []).join('\n');
  const noteTypes = new Set(notes.map(n => (n.type || '').toLowerCase()));
  const notesOf = (t) => notes.filter(n => (n.type || '').toLowerCase() === t);
  const specs = map.specs || [];
  const paths = uniq(units.filter(u => !u.offHost).map(u => u.path));
  const unitsM = (re, methods) => units.filter(u => !u.offHost && re.test(u.path) && (!methods || methods.includes(u.method))).map(u => `${u.method} ${u.path}`);
  const stateChanging = uniq(units.filter(u => !u.offHost && /^(POST|PUT|PATCH|DELETE)$/.test(u.method)).map(u => `${u.method} ${u.path}`));
  const pathRe = (re) => uniq(paths.filter(p => re.test(p)));
  const FM = Array.isArray(featureModel) ? featureModel : [];
  const moneyFeatures = FM.filter(f => (f.assets_at_stake || f.assets || []).some(a => /money|payment|wallet|billing/i.test(String(a))));
  let pagesHtml = '';
  try { const pd = path.join(dir, 'pages'); for (const f of readdirSync(pd).slice(0, 25)) { pagesHtml += readFileSync(path.join(pd, f), 'utf8').slice(0, 64000) + '\n'; } } catch {}
  const sourceMaps = ((map.javascript && map.javascript.files) || []).filter(f => f.sourceMap).length;
  const hasCookieSession = cookieNames.some(n => /sess|sid|token|auth|jwt|login|csrf|xsrf|remember|_id$/i.test(n));
  const jwtInStorage = ls.some(k => /token|jwt|auth|access/i.test(k));
  const all = bodies + '\n' + fp + '\n' + jsUrls + '\n' + jsFiles;

  const server = hdr('server'), poweredBy = hdr('x-powered-by');
  const isJava = /tomcat|jetty|weblogic|jboss|wildfly|glassfish|servlet|jsp|spring/i.test(server + poweredBy + fp) || cookie(/^JSESSIONID$/i) || paths.some(p => /\.(jsp|do|action|jsf)$|\/WEB-INF\//i.test(p));
  const isDotnet = /asp\.net|iis/i.test(server + poweredBy + fp) || hasHdr('x-aspnet-version') || cookie(/^(ASP\.NET_SessionId|\.AspNetCore\.)/i) || paths.some(p => /\.(aspx|ashx|asmx|svc|axd)$/i.test(p)) || /__VIEWSTATE/.test(pagesHtml);
  const isPhp = /php/i.test(poweredBy + fp) || cookie(/^PHPSESSID$/i) || paths.some(p => /\.php$/i.test(p));
  const isNode = /express|node/i.test(poweredBy + server + fp) || cookie(/^connect\.sid$/i);
  const isRails = cookie(/_session$|^_[a-z0-9_]+_session$/i) || /rails|phusion passenger|puma/i.test(server + fp) || /authenticity_token/.test(pagesHtml);
  const isNext = /__NEXT_DATA__|\/_next\/static/.test(pagesHtml) || hasHdr('x-nextjs-cache') || /next\.js/i.test(poweredBy) || paths.some(p => /^\/_next\//.test(p)) || noteTypes.has('config-object') && notesOf('config-object').some(n => /NEXT_DATA/i.test(n.label || ''));
  const isLaravel = cookie(/^(laravel_session|XSRF-TOKEN)$/i) || /laravel|livewire|ignition/i.test(all + pagesHtml) || paths.some(p => /^\/(livewire|telescope|horizon|_ignition)/i.test(p));
  const isSpring = (isJava && (paths.some(p => /\/actuator/i.test(p)) || /whitelabel error page|spring/i.test(bodies + fp))) || hasHdr('x-application-context');
  const isSharepoint = paths.some(p => /\/_layouts\/|\/_vti_bin\//i.test(p)) || hasHdr('microsoftsharepointteamservices');
  const cdnHdr = anyHdr(/^(cf-cache-status|x-cache|x-served-by|x-varnish|x-cdn|x-fastly-request-id|x-akamai-.*|x-amz-cf-id|x-nextjs-cache|x-vercel-cache|age)$/i) || /varnish|cloudfront|fastly|akamai|cloudflare|vercel/i.test(hdr('via') + server + (analysis.waf?.vendors || []).join(' '));
  const proxyHops = [hasHdr('via') && `Via: ${hdr('via')}`, /cloudflare|akamai|cloudfront|fastly|awselb|envoy|haproxy|varnish|nginx/i.test(server) && `Server: ${server}`, hasHdr('x-served-by') && 'X-Served-By', cookie(/^AWSALB/i) && 'AWSALB cookie', hasHdr('alt-svc', /h2|h3/) && `Alt-Svc: ${hdr('alt-svc')}`].filter(Boolean);
  const wsUrls = uniq([...notesOf('websocket').map(n => n.label), ...(jsUrls.match(/wss?:\/\/[^\s'"`]+/g) || []), ...units.filter(u => u.method === 'WS').map(u => (u.host ? `wss://${u.host}` : '') + u.path)]).filter(Boolean);
  const graphqlOn = paths.some(p => /graphql/i.test(p)) || specs.some(s => s.graphql) || noteTypes.has('graphql-op');
  const mongoSignal = /MongoError|CastError|ObjectId|E11000|"__v"\s*:/i.test(bodies) || paths.some(p => /\{hash\}/.test(p)) || /mongoose|mongodb/i.test(all);
  const deserStrong = /rO0AB|AAEAAAD\/\/\/\/\/|\bO:\d+:"[A-Za-z_\\]+":\d+:\{|\bgASV|BAh[a-zA-Z0-9+\/]{10,}/.test(bodies + cookieNames.join(' ') + JSON.stringify((storage.cookies || []).map(c => c.value).join(' ')).slice(0, 200000));
  const authPaths = pathRe(/\/(login|signin|sign-in|auth|session|register|signup|sign-up|forgot|reset|password|recover|verify|otp|2fa|mfa)(\/|$)/i);
  const reflections = notesOf('reflection');

  const J = [];
  const add = (specialist, cls, score, evidence, targets, hint, extra = {}) => {
    if (!evidence) return;
    J.push({ specialist, job: { method: 'HOST', url: origin + '/', path: '/', param: null, loc: 'host', class: cls, basis: 'fingerprint', score, hostLevel: true,
      targets: uniq(targets || []).slice(0, 14), hint, evidence: [{ note: evidence }], ...extra } });
  };

  // ── generators ──
  const raceT = uniq([...unitsM(/(coupon|promo|voucher|redeem|discount|transfer|withdraw|deposit|payout|invite|vote|like|follow|claim|apply|checkout|order|purchase|refund|gift|credit|bonus|referral|signup|register|verify|otp|2fa|mfa|password|limit|quota|upload)/i, ['POST', 'PUT', 'PATCH']),
    ...moneyFeatures.flatMap(f => (f.endpoints || []).map(e => typeof e === 'string' ? e : `${e.method || 'POST'} ${e.path || ''}`))]);
  add('hunt-race-condition', 'race-condition', moneyFeatures.length ? 14 : 10, raceT.length ? `${raceT.length} limit/money-sensitive state-changing endpoint(s)${moneyFeatures.length ? ` · money features: ${moneyFeatures.map(f => f.feature || f.id).slice(0, 4).join(', ')}` : ''}` : null, raceT, 'Burst 20–50 parallel copies with `send-as.mjs … --burst N` (last-byte sync); oracle = limit/usage/balance exceeded or duplicate side effect.');

  const csrfTok = notes.some(n => /csrf|xsrf|authenticity|_token|nonce/i.test(n.label || '')) || cookie(/csrf|xsrf/i) || /csrf|xsrf|authenticity_token/i.test(pagesHtml);
  if (hasCookieSession && stateChanging.length) add('hunt-csrf', 'csrf', csrfTok ? 7 : 11, `${stateChanging.length} state-changing endpoint(s) with a cookie session${csrfTok ? ' — a CSRF token IS present (test enforcement, SameSite, method/CT swaps)' : ' and NO csrf token observed in forms/cookies'}`, stateChanging, csrfTok ? 'Remove/blank the token, swap method (POST→GET), change content-type to text/plain, check SameSite=None/Lax + top-level POST.' : 'Build a cross-site HTML PoC for the highest-impact action; verify the cookie\'s SameSite attribute first.');
  else if (jwtInStorage && stateChanging.length) add('hunt-csrf', 'csrf', 3, 'session is a bearer token in localStorage (CSRF largely N/A) — only cookie-authenticated legacy endpoints are candidates', stateChanging.slice(0, 6), 'Look for any endpoint that still accepts the cookie alone.');

  const resetP = pathRe(/\/(forgot|reset|recover|password|invite|magic|verify)(\/|$)/i);
  add('hunt-host-header', 'host-header', resetP.length ? 11 : 6, resetP.length ? `password-reset/invite flow present (${resetP.length} path(s)) — classic Host/X-Forwarded-Host reset poisoning` : 'no reset flow seen — still test Host/X-Forwarded-Host reflection in redirects, links and canonical URLs', [...resetP.map(p => `POST ${p}`), `GET /`], 'Send Host/X-Forwarded-Host/X-Host/X-Original-URL variants; look for the attacker host in Location, links, emails (OOB).');

  if (cdnHdr) add('hunt-cache-poison', 'cache-poison', 11, `cache/CDN layer observed: ${[...H.keys()].filter(k => /cache|served-by|varnish|cdn|age|cf-/.test(k)).slice(0, 5).join(', ') || server}`, [...pathRe(/\/(me|profile|account|user|settings|dashboard|api\/.*\/(me|profile))(\/|$)/i).map(p => `GET ${p}`), 'GET /', ...pathRe(/\.(js|css)$/i).slice(0, 3).map(p => `GET ${p}`)], 'Unkeyed-header poisoning (X-Forwarded-Host, X-Original-URL, Accept-Language…), cache deception (/me.css, /account/x.js), param cloaking; confirm with cache hit/miss headers and a second client.');

  if (proxyHops.length) add('hunt-http-smuggling', 'http-smuggling', proxyHops.length >= 2 ? 10 : 8, `front-end/back-end chain signals: ${proxyHops.join(' · ')}`, [`POST /`, ...stateChanging.slice(0, 5)], 'CL.TE / TE.CL / H2.CL timing probes first (Burp Request Smuggler style); never leave a poisoned socket behind.');

  if (wsUrls.length) add('hunt-websocket', 'websocket', 12, `${wsUrls.length} WebSocket endpoint(s) observed`, wsUrls, 'Cross-site WebSocket hijacking (Origin check), missing auth on the upgrade, message-level IDOR/injection — replay captured frames (traffic.json entries with method WS).');

  const protoSig = [libs.some(l => l.outdated && /lodash|jquery/i.test(l.lib)) && 'outdated lodash/jQuery', noteTypes.has('proto-pollution') && '__proto__/constructor.prototype pattern in JS', /\bqs\b|query-string|deepmerge|merge\(|extend\(true/i.test(jsUrls + jsFiles) && 'deep-merge / qs parser in bundle'].filter(Boolean);
  if (protoSig.length) add('hunt-prototype-pollution', 'prototype-pollution', 10, protoSig.join(' · '), [`GET /?__proto__[hunt]=1`, ...pathRe(/\?|search|filter/i).slice(0, 5).map(p => `GET ${p}`)], 'Client-side: ?__proto__[x]=y / #__proto__ then check Object.prototype in DOM; server-side (Node): JSON body {"__proto__":{...}} on POST endpoints.');

  const oauthP = uniq([...pathRe(/oauth|authorize|\/callback|\/sso\b|\/connect\/|openid|\.well-known\/openid|\/token$|\/login\/(google|github|microsoft|apple|facebook)/i), ...notes.filter(n => /redirect_uri|oauth|client_id/i.test((n.label || '') + (n.path || ''))).map(n => n.path).filter(Boolean)]);
  if (oauthP.length) add('hunt-oauth', 'oauth', 12, `OAuth/OIDC/SSO surface: ${oauthP.slice(0, 4).join(', ')}`, oauthP.map(p => `GET ${p}`), 'redirect_uri validation (path traversal, subdomain, open-redirect chain), state/PKCE absence, scope upgrade, token leak via Referer, code reuse.');

  const samlP = pathRe(/saml|\/acs\b|simplesaml|adfs|\/sso\/|metadata\.xml|federation/i);
  if (samlP.length || /SAMLResponse|SAMLRequest/.test(bodies + pagesHtml)) add('hunt-saml', 'saml', 12, samlP.length ? `SAML endpoints: ${samlP.slice(0, 4).join(', ')}` : 'SAMLRequest/SAMLResponse observed in traffic', samlP.map(p => `POST ${p}`), 'Signature stripping/wrapping (XSW), comment injection in NameID, replay, IdP-initiated assertion reuse, XXE in the assertion.');

  const mfaP = pathRe(/mfa|2fa|otp|totp|verify-?code|verification|authenticator|passkey|webauthn|challenge/i);
  if (mfaP.length) add('hunt-mfa-bypass', 'mfa-bypass', 11, `MFA/OTP flow: ${mfaP.slice(0, 4).join(', ')}`, mfaP.map(p => `POST ${p}`), 'Response-manipulation (success flag), step skipping (direct post-MFA URL), code brute-force/rate-limit, code reuse, remember-device abuse.');

  const deserTech = [isJava && 'Java', isDotnet && '.NET', isPhp && 'PHP', isRails && 'Rails'].filter(Boolean);
  if (deserStrong || deserTech.length) add('hunt-deserialization', 'deserialization', deserStrong ? 14 : 7, deserStrong ? `serialized blob pattern observed in traffic/cookies (${deserTech.join('/') || 'unknown stack'})` : `stack suggests native serialization: ${deserTech.join(', ')}`, [...authPaths.map(p => `POST ${p}`), ...stateChanging.slice(0, 6)], deserStrong ? 'Identify the carrier (cookie/param/body), fingerprint the format, try ysoserial/phpggc/marshal gadget with a DNS-callback payload.' : 'Look for base64/serialized carriers (ViewState, remember-me, session, SOAP) before firing gadget chains.');

  if (mongoSignal || isNode) add('hunt-nosqli', 'nosqli', mongoSignal ? 11 : 6, mongoSignal ? 'MongoDB signals (ObjectId ids / Mongo error strings / __v fields)' : 'Node/Express stack — NoSQL store likely', [...authPaths.map(p => `POST ${p}`), ...unitsM(/(search|filter|query|sort|where|find|list)/i).slice(0, 6)], 'Operator injection in JSON bodies ({"$ne":null}, {"$regex":".*"}), auth bypass on login, $where/mapReduce; also urlencoded a[$ne]=1.');

  if (reqCT.has('application/grpc') || reqCT.has('application/grpc-web') || reqCT.has('application/grpc-web+proto') || anyHdr(/^grpc-/i) || /grpc/i.test(jsUrls + jsFiles)) add('hunt-grpc', 'grpc', 10, 'gRPC / gRPC-web traffic or client library observed', unitsM(/./, ['POST']).slice(0, 8), 'Reflection/service discovery, auth metadata omission, IDOR in message fields, proto decoding with grpcurl/grpc-web proxy.');

  if (isNext) add('hunt-nextjs', 'nextjs', 9, `Next.js app (${hasHdr('x-nextjs-cache') ? 'x-nextjs-cache header' : '__NEXT_DATA__ / _next paths'})`, [`GET /_next/image?url=`, ...pathRe(/^\/api\//).slice(0, 6).map(p => `GET ${p}`), 'GET /'], 'Middleware bypass (x-middleware-subrequest), /_next/image SSRF/DoS, server-action argument tampering, cache poisoning (x-nextjs-cache), exposed __NEXT_DATA__ secrets.');
  if (isNode && !isNext) add('hunt-nodejs', 'nodejs', 7, `Node/Express stack (${poweredBy || cookieNames.find(n => /connect\.sid/i.test(n)) || 'fingerprint'})`, [...stateChanging.slice(0, 6), 'GET /'], 'Prototype pollution via body parsers, path-traversal in express.static, ReDoS, eval/vm sinks, express-session fixation.');
  if (isLaravel) add('hunt-laravel', 'laravel', 9, 'Laravel fingerprint (laravel_session/XSRF-TOKEN cookie or livewire/ignition paths)', ['GET /_ignition/health-check', 'GET /telescope', 'GET /horizon', 'GET /livewire/livewire.js', 'GET /.env', ...stateChanging.slice(0, 4)], 'Debug mode / Ignition RCE (CVE-2021-3129), telescope/horizon exposure, APP_KEY-based cookie forgery, mass assignment via Eloquent.');
  if (isSpring) add('hunt-springboot', 'springboot', 10, 'Spring Boot fingerprint (actuator paths / Whitelabel error / X-Application-Context)', ['GET /actuator', 'GET /actuator/env', 'GET /actuator/heapdump', 'GET /actuator/gateway/routes', 'GET /swagger-ui.html', 'GET /v3/api-docs'], 'Actuator exposure (env/heapdump/gateway RCE), SpEL injection in error pages, Spring Cloud Function routing-expression RCE.');
  if (isDotnet) add('hunt-aspnet', 'aspnet', 9, `ASP.NET fingerprint (${hdr('x-aspnet-version') || poweredBy || 'ViewState/aspx'})`, [...pathRe(/\.(aspx|ashx|asmx|svc|axd)$/i).slice(0, 8).map(p => `GET ${p}`), 'GET /trace.axd', 'GET /elmah.axd'], 'ViewState MAC/deserialization (machineKey), trace.axd/elmah exposure, Telerik dialog handler, padding oracle, request-validation bypass.');
  if (isSharepoint) add('hunt-sharepoint', 'sharepoint', 9, 'SharePoint paths/headers observed', ['GET /_layouts/15/', 'GET /_vti_bin/lists.asmx', 'GET /_api/web', 'GET /_layouts/15/ToolPane.aspx'], 'ToolShell (CVE-2025-53770), _api anonymous reads, user enumeration via _vti_bin, search exposure.');
  if (noteTypes.has('internal-host') && notesOf('internal-host').some(n => /k8s|kubernetes/i.test(n.label || '')) || paths.some(p => /\/api\/v1\/namespaces|\/apis\//i.test(p))) add('hunt-k8s', 'k8s', 9, 'Kubernetes references in JS/traffic', ['GET /api/v1/namespaces', 'GET /healthz', 'GET /metrics', 'GET /version'], 'Anonymous API server access, kubelet 10250, dashboard, metadata via SSRF.');

  const aiP = uniq([...pathRe(/\/(chat|completion|completions|assistant|ai|copilot|llm|prompt|agent|openai|anthropic|gemini|embed|embedding|rag)(\/|$)/i), ...(/(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis|huggingface\.co|openrouter)/i.test(jsUrls + jsFiles) ? ['(LLM provider called from JS)'] : [])]);
  if (aiP.length) add('hunt-llm-ai', 'llm-injection', 12, `LLM/AI feature surface: ${aiP.slice(0, 4).join(', ')}`, aiP.filter(p => p.startsWith('/')).map(p => `POST ${p}`), 'Prompt injection (direct/indirect), system-prompt extraction, tool-use exfil via markdown/image, cross-tenant RAG leakage.');
  if (/\/(embed|embedding|vector|rag|retriev|semantic|knowledge|pinecone|weaviate|qdrant|chroma|milvus)/i.test(paths.join('\n') + jsUrls + jsFiles)) add('hunt-rag-vector', 'rag-vector', 9, 'RAG / vector-store references observed', pathRe(/embed|vector|rag|retriev|semantic|knowledge/i).map(p => `POST ${p}`), 'Cross-tenant retrieval, poisoning via uploaded docs, metadata-filter bypass, embedding inversion.');

  if (/recaptcha|hcaptcha|turnstile|arkose|funcaptcha|geetest/i.test(jsUrls + jsFiles + pagesHtml)) add('hunt-captcha-bypass', 'captcha-bypass', 7, 'CAPTCHA provider loaded on the site', authPaths.map(p => `POST ${p}`), 'Token omission/reuse, response-param removal, mobile/legacy endpoint without captcha, rate-limit via header rotation.');

  const upP = uniq([...units.filter(u => (u.tags || []).includes('file-upload')).map(u => `${u.method} ${u.path}`), ...unitsM(/upload|import|attachment|avatar|media|files?|image|photo|document/i, ['POST', 'PUT']), ...(reqCT.has('multipart/form-data') ? ['(multipart requests observed)'] : [])]);
  if (upP.length) add('hunt-file-upload', 'file-upload', 11, `${upP.length} upload/import endpoint(s)`, upP, 'Extension/magic-byte bypass, SVG/HTML stored XSS, path traversal in filename, polyglots, XXE via DOCX/SVG, S3 key control.');

  if (reflections.length) add('hunt-html-injection', 'html-injection', 6, `${reflections.length} reflected parameter(s) — check for non-executing markup injection where XSS is filtered`, reflections.slice(0, 10).map(n => `GET ${n.path}`), 'Inject benign tags (<b>, <a href>, <img>) and dangling markup; escalate to hunt-xss only if script executes.');

  const ciP = uniq([...pathRe(/\.gitlab-ci\.yml|jenkins|\/\.github|circleci|\.travis|buildkite|\.drone\.yml|azure-pipelines|Jenkinsfile|teamcity|bamboo|argo/i), ...(scope.some(s => /jenkins|ci\.|build\.|drone|teamcity|gitlab/i.test(s)) ? ['(CI host in scope)'] : [])]);
  if (ciP.length) add('hunt-cicd', 'cicd', 10, `CI/CD references: ${ciP.slice(0, 4).join(', ')}`, ciP.filter(p => p.startsWith('/')).map(p => `GET ${p}`), 'Exposed pipeline configs/secrets, unauthenticated Jenkins script console, PR-triggered pipelines with secrets, artifact stores.');
  if (/\bldap|ldap_bind|javax\.naming|OpenLDAP|LDAPException/i.test(bodies) || paths.some(p => /ldap/i.test(p))) add('hunt-ldap', 'ldap', 9, 'LDAP error strings/paths observed', authPaths.map(p => `POST ${p}`), 'LDAP filter injection in login/search (*)(uid=*), blind boolean via valid/invalid filter.');
  if (hasHdr('www-authenticate', /ntlm|negotiate/i) || paths.some(p => /\/(ews|owa|autodiscover|ecp|rpc|_vti_bin)(\/|$)/i.test(p))) add('hunt-ntlm-info', 'ntlm-info', 8, `NTLM/Negotiate auth or Exchange/SharePoint paths (${hdr('www-authenticate') || 'paths'})`, ['GET /autodiscover/autodiscover.xml', 'GET /ews/exchange.asmx', 'GET /rpc/rpcproxy.dll', 'GET /_vti_bin/'], 'NTLM challenge decoding leaks internal hostnames/domain; combine with password spraying rules of the program (do NOT brute force).');
  if (graphqlOn && moneyFeatures.length) add('hunt-fintech-graphql', 'fintech-graphql', 11, 'GraphQL API + money-moving features modelled', [...pathRe(/graphql/i).map(p => `POST ${p}`), ...moneyFeatures.flatMap(f => (f.endpoints || []).slice(0, 2).map(e => typeof e === 'string' ? e : `${e.method || 'POST'} ${e.path || ''}`))], 'Mutation-level authorization, amount/decimal tampering, batching for race/limit bypass, aliasing to bypass rate limits.');
  if (graphqlOn) add('hunt-graphql', 'graphql', 10, `GraphQL endpoint(s)${specs.some(s => s.graphql) ? ' with introspection enabled' : ''}`, pathRe(/graphql/i).map(p => `POST ${p}`), 'Introspection, field suggestion, batching/alias abuse, node(id) IDOR, __typename-based auth gaps, CSRF via GET/urlencoded.');
  const spaSig = [libs.some(l => /react|vue|angular/i.test(l.lib)) && 'SPA framework', /chunk|main\.[0-9a-f]+\.js|runtime~|vendors~|app\.[0-9a-f]+\.js/i.test(jsFiles) && 'bundled chunks', units.some(u => u.host && !u.offHost) && 'separate API host'].filter(Boolean);
  if (spaSig.length >= 2) add('hunt-spa-api', 'spa-api', 8, spaSig.join(' · '), uniq(units.filter(u => u.host && !u.offHost).map(u => `${u.method} https://${u.host}${u.path}`)).slice(0, 10), 'Client-side route guards vs server authz, hidden admin routes in the bundle, API host CORS/auth differences, token storage.');
  if (specs.some(s => /openapi|swagger|api-docs/i.test(s.file || s.url || ''))) add('hunt-api-misconfig', 'mass-assignment', 9, `API spec collected: ${specs.filter(s => /openapi|swagger|api-docs/i.test(s.file || s.url || '')).map(s => s.file).slice(0, 3).join(', ')}`, specs.filter(s => /openapi|swagger|api-docs/i.test(s.file || s.url || '')).map(s => `GET ${s.url}`), 'Mass assignment (role/isAdmin/plan fields), undocumented verbs, OData/filter injection, swagger-ui XSS/SSRF, spec-vs-reality diff.');
  if (noteTypes.has('api-version') || specs.length > 1) add('hunt-shadow-api', 'shadow-api', 9, noteTypes.has('api-version') ? `multiple API version prefixes referenced: ${notesOf('api-version').map(n => n.label).slice(0, 3).join(' · ')}` : `${specs.length} spec files collected — diff them`, [...notesOf('api-version').map(n => `GET ${n.path || '/'}`), ...specs.map(s => `GET ${s.url}`)].slice(0, 10), 'Enumerate v0/v1/v2/beta/internal siblings, Wayback specs, behavioural diff for auth/rate-limit regressions.');
  if (sourceMaps) add('hunt-source-leak', 'source-leak', 8, `${sourceMaps} source map(s) downloaded — original TypeScript/ES source available under maps/`, ['(review maps/ — internal routes, feature flags, secrets, admin UI)'], 'Grep the de-obfuscated sources for internal endpoints, admin flags, API keys and commented-out auth.');
  if (noteTypes.has('error-leak')) add('hunt-exceptional-conditions', 'error-leak', 6, `${notesOf('error-leak').length} verbose error/stack-trace response(s)`, notesOf('error-leak').slice(0, 8).map(n => `GET ${n.path}`), 'Malformed JSON/types/encodings, oversized values, unicode/normalization, integer overflow, null bytes — look for state corruption beyond info leak.');
  if (!hasHdr('strict-transport-security')) add('hunt-tls-network', 'tls-crypto', 4, 'no HSTS observed on in-scope responses', ['GET /'], 'HSTS/preload, TLS versions/ciphers (testssl), mixed content, cookie Secure flag — usually Low; pair with cookie theft for impact.');

  return J;
}
