#!/usr/bin/env node
/**
 * build-chains.mjs — exploit-chain prep. After revalidation + the first merge, this gathers the
 * target's CONFIRMED findings (plus PROBABLE ones, flagged) and other chainable signals (CORS, JWTs,
 * secrets, auth flows, cookie flags, CDN, feature model…) and, when a known chain pattern applies,
 * writes a briefing for ONE chain agent to construct and verify higher-impact chains from THOSE
 * real ingredients only.
 *
 * Ingredient confidence:
 *   - CONFIRMED findings are hard ingredients.
 *   - PENDING findings with confidence `probable` are SOFT ingredients: a chain that needs one is
 *     still evaluated, but it is emitted with `needsValidation: true` and the agent must either
 *     re-prove that ingredient itself or mark the chain `needs-validation`.
 *
 * Reads  out/<host>/report.json (confirmed/pending) + analysis.json + surface-map.json (notes)
 *        + features/feature-model.json + storage.json (cookie domains)
 * Writes out/<host>/chains/briefing.md + candidates.json   (→ spawn the hunt-chain agent)
 *    or  out/<host>/chains/_skip                            (nothing to chain — pipeline moves on)
 *
 * Usage:  node hunt/build-chains.mjs out/<host>
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { readGadgets, renderGadgetsMd } from '../lib/gadgets.mjs';

const arg = process.argv[2];
if (!arg) { console.error('usage: node hunt/build-chains.mjs <out/<host>>'); process.exit(1); }
const OUTROOT = process.env.OUTROOT || 'out';
let DIR = path.resolve(arg);
if (!existsSync(path.join(DIR, 'report.json')) && !existsSync(path.join(DIR, 'findings'))) DIR = path.resolve(OUTROOT, arg);
const rj = (p) => { try { return JSON.parse(readFileSync(path.join(DIR, p), 'utf8')); } catch { return null; } };
const CHAINDIR = path.join(DIR, 'chains'); mkdirSync(CHAINDIR, { recursive: true });
const target = path.basename(DIR);

const report = rj('report.json') || {};
const analysis = rj('analysis.json') || {};
const map = rj('surface-map.json') || {};
const storage = rj('storage.json') || {};
const confirmed = report.confirmed || [];
const pending = report.pending || [];
const probable = pending.filter(f => String(f.confidence || '').toLowerCase() === 'probable');
const notes = map.notes || [];
const noteTypes = new Set(notes.map(n => (n.type || '').toLowerCase()));
const hf = new Set((analysis.headerFindings || []).map(h => (h.type || '').toLowerCase()));
const classOf = (f) => (f.class || f.specialist || '').replace(/^hunt-/, '').toLowerCase();

// feature model (from comprehension) → business-logic chaining context
let FM = []; try { const fm = rj(path.join('features', 'feature-model.json')); FM = Array.isArray(fm) ? fm : (fm && fm.features) || []; } catch {}
const hasFeatureLogic = FM.some(f => (f.abuse_cases || []).length || (f.invariants || []).length);
const featCtx = FM.filter(f => (f.invariants || []).length || (f.abuse_cases || []).length).slice(0, 8)
  .map(f => `- **${f.feature || f.id}** (${f.purpose || ''})\n  - invariants: ${(f.invariants || []).join(' · ') || '—'}${(f.abuse_cases || []).length ? `\n  - abuse: ${(f.abuse_cases || []).map(a => a.idea).slice(0, 4).join(' · ')}` : ''}`).join('\n');

// ── gadgets: half-bugs the specialists recorded but could not turn into findings alone ──
// Before this, the only chain ingredients were CONFIRMED (and PROBABLE) findings — the smallest
// possible set. A specialist that proved "q reflects but does not execute" wrote no finding, so
// the one fact that makes a cache-poisoning chain work was thrown away at the end of every run.
// These are read from the EXISTING signal bus (signals.jsonl), not a second store — see
// lib/gadgets.mjs for why.
const GADGETS = readGadgets(DIR);
const GKALL = {};
for (const g of GADGETS) GKALL[g.kind] = true;

// ── ingredient index (what this target actually has) — built for a given set of findings ──
const cookieDomains = (storage.cookies || []).map(c => String(c.domain || '')).filter(Boolean);
const cdnSignal = [...(analysis.waf?.vendors || []), ...(analysis.fingerprint || [])].some(v => /cloudflare|akamai|fastly|cloudfront|varnish|cdn|vercel/i.test(v)) || notes.some(n => /cache/i.test(n.type || ''));
// `withGadgets` is false for the HARD ingredient set: a gadget is a half-bug a specialist could
// not turn into a finding, so a chain that depends on one must come out `needsValidation` exactly
// like a chain built on a PROBABLE finding. Threading it through here means the existing
// hard-vs-soft comparison below does that for free, instead of each pattern remembering to.
function makeING(finds, withGadgets = true) {
  const GK = withGadgets ? GKALL : {};
  const cls = new Set(finds.map(classOf));
  const I = {
    openRedirect: cls.has('open-redirect') || noteTypes.has('open-redirect'),
    ssrf: cls.has('ssrf'),
    xss: cls.has('xss') || cls.has('xss-reflected') || cls.has('xss-dom') || cls.has('dom') || cls.has('xss-stored'),
    idor: cls.has('idor') || cls.has('access-control'),
    sqli: cls.has('sqli'),
    lfi: cls.has('lfi'),
    fileUpload: cls.has('file-upload'),
    cachePoison: cls.has('cache-poison') || noteTypes.has('cache-poison'),
    hostHeader: cls.has('host-header') || noteTypes.has('host-header'),
    cors: cls.has('cors') || hf.has('cors') || noteTypes.has('cors'),
    jwt: (analysis.jwts || []).length > 0 || cls.has('jwt-crypto') || noteTypes.has('jwt'),
    secret: (analysis.secrets || []).length > 0 || cls.has('source-leak') || noteTypes.has('secret') || noteTypes.has('env-var'),
    authFlow: notes.some(n => /auth-flow|oauth|sso|login|unauth-endpoint/i.test((n.type || '') + (n.label || ''))),
    pwReset: noteTypes.has('pw-reset') || notes.some(n => /forgot|reset|recover/i.test((n.label || '') + (n.path || ''))),
    noHttpOnly: notes.some(n => /cookie-flags/i.test(n.type || '') && /httponly/i.test(n.label || '')),
    // ── new ingredients (all derivable from existing artifacts) ──
    csrfWeak: cls.has('csrf') || (notes.some(n => n.type === 'hidden-input' && !/csrf|token|nonce|authenticity/i.test(n.label || '')) && !notes.some(n => /csrf|xsrf|authenticity/i.test(n.label || ''))),
    cookieParentDomain: cookieDomains.some(d => d.startsWith('.')),
    takeover: noteTypes.has('subdomain-takeover') || cls.has('subdomain') || cls.has('subdomain-takeover'),
    cdn: cdnSignal,
    race: cls.has('race-condition'),
    money: FM.some(f => (f.assets_at_stake || f.assets || []).some(a => /money|payment|wallet|billing/i.test(String(a)))),
    protoPoll: cls.has('prototype-pollution') || (analysis.libraries || []).some(l => l.outdated && /lodash/.test(l.lib)) || noteTypes.has('proto-pollution'),
    graphql: (analysis.specEndpoints || []).some(e => e.gql) || cls.has('graphql') || noteTypes.has('graphql-op'),
    postMessage: (analysis.domSinks || []).some(d => /postMessage|addEventListener-message/.test(d.sink)) || noteTypes.has('postmessage-origin'),
    writeIdor: finds.some(f => /idor|access-control/.test(classOf(f)) && /^(PUT|PATCH|POST)$/i.test(f.method || '')),
    stateChangeConfirmed: finds.some(f => /^(POST|PUT|PATCH)$/i.test(f.method || '')),
    piiFinding: finds.some(f => /pii|profile|account|email|phone|address/i.test(JSON.stringify(f))),
    resetFinding: finds.some(f => /email|token|reset|password/i.test(JSON.stringify(f))),
    oauthNote: notes.some(n => /redirect_uri|oauth|authorize/i.test((n.label || '') + (n.path || ''))),
    takesUrl: notes.some(n => /takes-a-url/i.test(n.signal || n.label || '')) || (analysis.specEndpoints || []).some(e => (e.params || []).some(p => /^(url|uri|callback|webhook|redirect)/i.test(p))),
    domSinks: (analysis.domSinks || []).length > 0,
    internalHosts: (analysis.internalHosts || []).length > 0,
    anyFinding: finds.length > 0,
    // ── gadget-derived ingredients (half-bugs; never findings on their own) ──
    gReflects: !!GK['reflection'],
    gReflectsHost: !!GK['reflects-host'],
    gTakesUrlValidated: !!GK['takes-url-validated'],
    gNoHttpOnly: !!GK['no-httponly'],
    gParentCookie: !!GK['parent-domain-cookie'],
    gTokenInUrl: !!GK['token-in-url'],
    gNoCsrf: !!GK['no-csrf-token'] || !!GK['csrf'],
    gPredictableId: !!GK['predictable-id'],
    gPostMessage: !!GK['postmessage-origin'],
    gUnkeyedHeader: !!GK['cache-key-unkeyed'] || !!GK['cache'],
    gInternalHost: !!GK['internal-host'],
    gSecretInert: !!GK['secret'],
    gRedirectFiltered: !!GK['redirect-filtered'],
    gAuthOnUrlOnly: !!GK['auth-on-url-only'],
    gStepSkippable: !!GK['step-skippable'],
    gUploadAccepted: !!GK['upload-accepted'],
    gRateLimitAbsent: !!GK['rate-limit-absent'],
    gVerboseError: !!GK['error-leak'],
    gAnyGadget: GADGETS.length > 0,
  };
  I.ssrfInternal = I.ssrf && I.internalHosts;
  // a gadget counts as the weaker form of its finding-grade cousin
  I.noHttpOnlyAny = I.noHttpOnly || I.gNoHttpOnly;
  I.cookieParentAny = I.cookieParentDomain || I.gParentCookie;
  I.internalAny = I.internalHosts || I.gInternalHost;
  return I;
}
const ING = makeING(confirmed, false);                      // hard: confirmed findings only
const INGP = makeING([...confirmed, ...probable], true);    // + probable findings + gadgets

// ── known chain patterns (fire only when THIS target has the ingredients) ──
const PATTERNS = [
  { id: 'redirect-oauth-ato', when: (I) => I.openRedirect && I.authFlow, sev: 'high', title: 'Open redirect → OAuth/SSO code theft → account takeover', how: 'Chain the open redirect into the OAuth/login return_uri to leak the authorization code/token to an attacker host.' },
  { id: 'ssrf-metadata', when: (I) => I.ssrf, sev: 'critical', title: 'SSRF → cloud metadata → credential theft', how: 'Pivot the SSRF to the cloud metadata endpoint (169.254.169.254) or internal services to read credentials/secrets; escalate toward internal RCE.' },
  { id: 'xss-session', when: (I) => I.xss && I.noHttpOnly, sev: 'high', title: 'XSS → session/cookie theft → account takeover', how: 'Use the XSS to exfiltrate the session cookie (if not HttpOnly) or perform authenticated actions / read CSRF tokens.' },
  { id: 'cors-exfil', when: (I) => I.cors && (I.idor || I.anyFinding), sev: 'high', title: 'Permissive CORS → cross-origin theft of authenticated data', how: 'From an attacker origin, use the reflected-origin+credentials CORS to read a sensitive authenticated endpoint (pair with any confirmed data-exposing endpoint).' },
  { id: 'idor-ato', when: (I) => I.idor && (I.jwt || I.secret || I.resetFinding), sev: 'high', title: 'IDOR → PII / reset-token exposure → account takeover', how: 'Enumerate the IDOR to harvest another user\'s email/reset token/secret, then drive password reset or token forge to take over the account.' },
  { id: 'jwt-forge', when: (I, cls) => I.jwt && (cls.has('jwt-crypto') || I.secret), sev: 'high', title: 'Leaked/weak JWT → token forgery → privilege escalation', how: 'Forge a JWT (alg:none / weak HS secret / leaked key) to assume another user or elevate role.' },
  { id: 'upload-rce', when: (I, cls) => I.fileUpload && (I.lfi || cls.has('rce')), sev: 'critical', title: 'File upload + path/include → RCE or stored XSS', how: 'Upload a payload and reach it via the LFI/path to execute, or serve it to get stored XSS.' },
  { id: 'cache-mass', when: (I) => I.cachePoison && (I.xss || I.openRedirect), sev: 'high', title: 'Cache poisoning + reflected XSS/redirect → mass exploitation', how: 'Poison a cached response with the reflected XSS/redirect so every visitor is served the payload.' },
  { id: 'hosthdr-reset', when: (I) => I.hostHeader && I.pwReset, sev: 'high', title: 'Host-header injection + password reset → account takeover', how: 'Poison the reset email link via Host header so the victim\'s reset token is delivered to an attacker domain.' },
  { id: 'secret-access', when: (I) => I.secret, sev: 'high', title: 'Exposed secret/source → authenticated API / cloud access', how: 'Use the leaked key/credential to access the API or cloud account; demonstrate concrete access (not just the leak).' },
  // ── +15 (audit item 45) ──
  { id: 'xss-csrf-action', when: (I) => I.xss && I.stateChangeConfirmed, sev: 'high', title: 'XSS → forged state-changing request (bypasses SameSite/CSRF token)', how: 'From the XSS context, read the CSRF token from the DOM/meta and submit the sensitive POST as the victim.' },
  { id: 'idor-write-ato', when: (I) => I.writeIdor, sev: 'critical', title: 'Write-IDOR on account fields → email/phone swap → takeover', how: 'Use the cross-tenant PUT/PATCH to change the victim\'s email or recovery phone, then run password reset.' },
  { id: 'redirect-to-ssrf', when: (I) => I.openRedirect && (I.ssrf || I.takesUrl), sev: 'high', title: 'Open redirect → SSRF allow-list bypass', how: 'Point the SSRF-capable fetcher at the in-scope redirect, which bounces it to the internal target.' },
  { id: 'ssrf-internal-admin', when: (I) => I.ssrfInternal, sev: 'critical', title: 'SSRF → internal host from JS → unauthenticated admin/metrics', how: 'Target the internal hostnames mined from JS (consul/k8s/actuator) via the SSRF and read config/creds.' },
  { id: 'lfi-config-secret', when: (I) => I.lfi, sev: 'critical', title: 'LFI → app config/.env → credential use', how: 'Read the framework config (/proc/self/environ, .env, settings.py) via the LFI, then prove the credential works.' },
  { id: 'race-money', when: (I) => I.race || (I.money && I.anyFinding), sev: 'high', title: 'Race condition on a money/coupon endpoint → financial gain', how: 'Burst 20-50 parallel requests (send-as --burst) on the redeem/transfer/withdraw step; prove balance or usage exceeded the limit.' },
  { id: 'cache-deception-pii', when: (I) => I.cdn && (I.piiFinding || I.idor), sev: 'high', title: 'Web cache deception → cached authenticated PII', how: 'Request an authed JSON/HTML profile page with a static-looking suffix (/me.css); show it is served from cache to an anonymous client.' },
  { id: 'cors-token-theft', when: (I, cls) => I.cors && (I.jwt || cls.has('session')), sev: 'critical', title: 'Reflected-origin CORS → read token-bearing response', how: 'From an attacker origin read the endpoint that returns the JWT/session info; replay the token.' },
  { id: 'takeover-cookie', when: (I) => I.takeover && I.cookieParentDomain, sev: 'high', title: 'Subdomain takeover + parent-domain cookie → session theft', how: 'Host a page on the taken-over sub that reads the parent-scoped session cookie, or set a fixation cookie.' },
  { id: 'oauth-redirect-leak', when: (I) => I.openRedirect && I.oauthNote, sev: 'critical', title: 'redirect_uri path/open-redirect → auth code theft', how: 'Register the in-scope open redirect as the redirect_uri suffix; capture the code on the attacker host.' },
  { id: 'proto-pollution-xss', when: (I) => I.protoPoll && (I.xss || I.domSinks), sev: 'high', title: 'Client prototype pollution → gadget → XSS', how: 'Pollute via ?__proto__[x]=y, then trigger a known gadget in the detected library (lodash template, jQuery, Vue) to execute script.' },
  { id: 'graphql-idor', when: (I) => I.graphql && I.idor, sev: 'high', title: 'GraphQL node(id)/relation traversal → cross-tenant read', how: 'Use the confirmed IDOR id inside node(id:) or a nested relation to pull the victim\'s object graph.' },
  { id: 'postmessage-dom', when: (I) => I.postMessage && I.xss, sev: 'high', title: 'postMessage listener without origin check → DOM XSS/data theft', how: 'Frame the page from an attacker origin and send the message shape found in JS; prove script execution or token exfil.' },
  { id: 'hosthdr-cache', when: (I) => I.hostHeader && I.cdn, sev: 'high', title: 'Host/X-Forwarded-Host reflection + cache → stored redirect/XSS for all users', how: 'Poison a cache key with the reflected host so every visitor receives the attacker URL.' },
  { id: 'csrf-login-fixation', when: (I) => I.csrfWeak && I.authFlow, sev: 'medium', title: 'Login CSRF + session fixation → attacker-owned session capture', how: 'Force the victim into the attacker\'s account, let them enter data, then read it; or fix the session id pre-login.' },
  // ── gadget-driven patterns: each needs a half-bug a specialist recorded but could not use ──
  // These are the chains that were structurally impossible before the gadget store existed,
  // because every one of them needs a fact that is not a finding.
  { id: 'gadget-cache-reflect', when: (I) => I.gReflects && (I.cdn || I.gUnkeyedHeader), sev: 'high', title: 'Harmless reflection + unkeyed header/cache → stored payload for every visitor', how: 'The reflection is inert for the reporter but not once CACHED: find the unkeyed header, poison the cache entry, and show an anonymous client served the attacker content. Encoding that blocks script may still allow a redirect or content spoof at scale.' },
  { id: 'gadget-host-reset', when: (I) => I.gReflectsHost && (I.pwReset || I.authFlow), sev: 'high', title: 'Host-header reflection + password reset → reset link delivered to attacker', how: 'The host reflection alone is cosmetic. Drive the password-reset email through it and show the token link points at your domain.' },
  { id: 'gadget-redirect-bypass', when: (I) => I.gRedirectFiltered && (I.oauthNote || I.authFlow), sev: 'high', title: 'Filtered redirect parameter → parser-differential bypass → OAuth code theft', how: 'The filter stopped the specialist, not necessarily you: try backslash, double-encode, userinfo (@), CRLF, protocol-relative and unicode-dot forms. A bypass on an OAuth redirect_uri is auth-code theft.' },
  { id: 'gadget-token-url-referer', when: (I) => I.gTokenInUrl && (I.gReflects || I.xss || I.openRedirect), sev: 'high', title: 'Token in URL + third-party leak path → token theft', how: 'A token in a URL leaks via Referer, logs and the browser history. Pair it with the redirect/reflection to get that URL loaded cross-origin and capture the token on your host.' },
  { id: 'gadget-predictable-authz', when: (I) => I.gPredictableId && (I.gAuthOnUrlOnly || I.idor || I.gVerboseError), sev: 'high', title: 'Guessable identifiers + URL-only authorization → cross-tenant access', how: 'Enumeration alone is not a bug while authz holds. Attack the authz instead: keep an authorized URL and swap the id in the BODY, or change the method/content-type, then enumerate.' },
  { id: 'gadget-xss-cookie', when: (I) => I.xss && I.gNoHttpOnly, sev: 'high', title: 'XSS + JS-readable session cookie → session theft', how: 'The cookie gadget supplies what makes the XSS an ATO: read document.cookie from the XSS context and replay the session.' },
  { id: 'gadget-takeover-parent-cookie', when: (I) => I.cookieParentAny && (I.takeover || I.gReflects), sev: 'high', title: 'Parent-domain cookie + any subdomain foothold → session theft across the estate', how: 'A parent-scoped cookie means ANY subdomain can read it. Show a foothold on one subdomain reading the session cookie set by another.' },
  { id: 'gadget-csrf-state', when: (I) => I.gNoCsrf && I.stateChangeConfirmed, sev: 'medium', title: 'No CSRF protection + a sensitive state change → forced action', how: 'Prove the state-changing request succeeds cross-site with no token and SameSite not saving it. Severity depends on what the action does — aim at email/password/role changes.' },
  { id: 'gadget-postmessage-origin', when: (I) => I.gPostMessage && (I.gTokenInUrl || I.gReflects || I.domSinks), sev: 'high', title: 'postMessage listener + weak origin check → cross-origin data theft', how: 'Frame the page from an attacker origin, replay the exact message shape recorded in the gadget, and show either script execution or a token returned to your window.' },
  { id: 'gadget-ssrf-internal', when: (I) => (I.ssrf || I.gTakesUrlValidated) && I.internalAny, sev: 'critical', title: 'URL-taking endpoint + known internal host → SSRF to internal service', how: 'The validator stopped the specialist; try DNS rebinding, redirect-bounce, IPv6/decimal/octal encodings and alternate schemes. Aim at the internal hostnames the gadget recorded, not just 169.254.169.254.' },
  { id: 'gadget-secret-use', when: (I) => I.gSecretInert, sev: 'high', title: 'Credential-shaped string → prove it actually authenticates', how: 'An unused key is an info leak; a working key is access. Identify the vendor from the prefix and make one authenticated read-only call that names the account. Do not act beyond proving validity.' },
  { id: 'gadget-upload-retrieval', when: (I) => I.gUploadAccepted && (I.lfi || I.gReflects || I.gVerboseError), sev: 'high', title: 'Accepted upload + a path to reach it → stored XSS or worse', how: 'The upload landed but the specialist never found the retrieval URL. Mine the verbose error / reflection / LFI for the storage path, then serve the file back and check its content-type.' },
  { id: 'gadget-race-no-ratelimit', when: (I) => I.gRateLimitAbsent && (I.money || I.race || I.gStepSkippable), sev: 'high', title: 'No rate limit + a money or multi-step flow → race / repeat abuse', how: 'Missing rate limiting is Low alone. Point it at the coupon/transfer/redeem step with send-as --burst 25 and show the limit or balance exceeded.' },
  { id: 'gadget-step-skip-logic', when: (I) => I.gStepSkippable && (I.money || I.stateChangeConfirmed), sev: 'high', title: 'Skippable workflow step → payment or verification bypass', how: 'Submit the final step directly with the earlier ones never completed, and show the state machine accepted it (order placed unpaid, account verified unverified).' },
];

const confClasses = new Set(confirmed.map(classOf));
const probClasses = new Set([...confirmed, ...probable].map(classOf));
const fires = (p, I, cls) => { try { return !!p.when(I, cls); } catch { return false; } };
const ingredientsPresent = Object.entries(INGP).filter(([, v]) => v).map(([k]) => k);
const candidates = PATTERNS.filter(p => fires(p, INGP, probClasses)).map(p => {
  const hard = fires(p, ING, confClasses);
  return { id: p.id, title: p.title, severity: p.sev, how: p.how, needsValidation: !hard };
});

// Worth an agent when: a catalog pattern fires, OR there is ≥1 confirmed finding plus modelled
// business-logic invariants to chain it against (feature-level chains aren't in PATTERNS).
const catalogWorth = candidates.length > 0;
const featureWorth = confirmed.length >= 1 && hasFeatureLogic;
// Two or more gadgets are worth an agent even with ZERO confirmed findings: the most valuable
// chains on a well-built target are exactly the ones assembled from halves that no single
// specialist could land. A run that found nothing but recorded six gadgets is the case this is for.
const gadgetWorth = GADGETS.length >= 2;
if (!catalogWorth && !featureWorth && !gadgetWorth) {
  rmSync(path.join(CHAINDIR, 'briefing.md'), { force: true });
  writeFileSync(path.join(CHAINDIR, '_skip'), `no chains: ingredients=[${ingredientsPresent.join(',')}] applicable=${candidates.length} featureLogic=${hasFeatureLogic} probable=${probable.length} gadgets=${GADGETS.length}\n`);
  console.log(`[build-chains] ${target}: nothing to chain (ingredients ${ingredientsPresent.length}, patterns ${candidates.length}, featureLogic ${hasFeatureLogic}, probable ${probable.length}, gadgets ${GADGETS.length}) — skipping.`);
  process.exit(0);
}
rmSync(path.join(CHAINDIR, '_skip'), { force: true });

const fmtF = (tag) => (f) => `- ${tag} [${f.severity}] ${f.title || f.class} — \`${f.method || 'GET'} ${f.path || ''}\`${f.param ? ` \`${f.param}\`` : ''}`;
const ingList = confirmed.map(fmtF('CONFIRMED')).join('\n')
  + (probable.length ? '\n' + probable.map(fmtF('PROBABLE (soft — re-prove before relying on it)')).join('\n') : '')
  + (INGP.cors ? '\n- signal: permissive CORS' : '') + (INGP.jwt ? '\n- signal: JWT(s) in use' : '') + (INGP.secret ? '\n- signal: exposed secret/source' : '')
  + (INGP.authFlow ? '\n- signal: OAuth/SSO/login flow present' : '') + (INGP.noHttpOnly ? '\n- signal: cookie without HttpOnly' : '') + (INGP.pwReset ? '\n- signal: password-reset flow' : '')
  + (INGP.cdn ? '\n- signal: CDN / cache layer in front' : '') + (INGP.cookieParentDomain ? '\n- signal: parent-domain-scoped cookie' : '') + (INGP.graphql ? '\n- signal: GraphQL API' : '')
  + (INGP.postMessage ? '\n- signal: postMessage listener in JS' : '') + (INGP.protoPoll ? '\n- signal: prototype-pollution-prone library' : '') + (INGP.money ? '\n- signal: money-moving feature modelled' : '');

const briefing = `# Chain briefing — ${target}

> You are the EXPLOIT-CHAIN agent. Combine the target's **already-confirmed** findings and signals
> below into higher-impact chains. Use ONLY these real ingredients — never invent a component.
> PROBABLE ingredients are soft: a chain that depends on one is \`needs-validation\` unless you
> re-prove that ingredient yourself first.

## Ingredients on this target
${ingList || '- (none)'}
${GADGETS.length ? `
## Gadgets — half-bugs recorded by the specialists (${GADGETS.length})

These are NOT findings. Each one is something a specialist tested and found fell short on its own.
They are here because they are the usual missing link: the reflection that does not execute until
it is cached, the filter that holds until you find the parser differential, the cookie that only
matters once something can read it. **A chain that depends on a gadget is \`needs-validation\`
until you re-prove that gadget yourself.**

${renderGadgetsMd(GADGETS)}` : ''}

## Candidate chains to evaluate (only those whose parts exist here)
${candidates.map((c, i) => `${i + 1}. **[${c.severity}] ${c.title}**${c.needsValidation ? ' _(uses a PROBABLE ingredient → needs-validation unless you confirm it)_' : ''}\n   - how: ${c.how}`).join('\n') || '- (no catalog pattern — build business-logic chains from the feature invariants below)'}
${featCtx ? `
## Feature invariants (business-logic chaining)
Combine a confirmed technical finding with a broken business rule for higher impact
(e.g. IDOR on an order + checkout price-tamper = fraud; email-change logic flaw + no old-email notify = silent ATO).
${featCtx}
` : ''}
## Your method
1. For each candidate, check its components are genuinely present and reachable on THIS target.
2. Build the chain step-by-step with real requests; prove the escalated impact (don't assert it).
3. Also look for FEATURE-LEVEL chains: a confirmed finding that violates one of the invariants above.
4. A chain only counts if each link is demonstrated. If a link can't be shown, mark the chain
   \`needs-validation\` (or drop it) — do not overclaim. A PROBABLE ingredient you could not re-prove
   makes the whole chain \`needs-validation\`.
5. Race steps: \`AUTHORIZED=1 node net/send-as.mjs <dir> <role> POST <url> --body '<json>' --burst 25\`
   sends N copies with last-byte sync over one connection.
6. You are authorized (${process.env.AUTHORIZED === '1' ? 'AUTHORIZED=1' : 'PLAN-ONLY'}); stay in scope; never destructive.

## Write your result — exact schema
Write JSON to \`${path.join(CHAINDIR, 'chains.json').replace(/\\/g, '/')}\`:
\`\`\`json
{ "target": "${target}", "generatedAt": "<ISO8601>", "chains": [
  { "id": "<pattern-id or your own>", "title": "one-line chain statement",
    "severity": "critical|high|medium", "confidence": "confirmed|needs-validation",
    "components": ["which confirmed findings / signals it combines"],
    "steps": "numbered, reproducible steps across the links",
    "impact": "the escalated impact the chain achieves",
    "validation": "what you demonstrated end-to-end (or what's still unproven)" }
]}
\`\`\`
If no chain holds up, write \`{"chains": []}\` — that is a valid result, not a failure.
`;
writeFileSync(path.join(CHAINDIR, 'briefing.md'), briefing);
writeFileSync(path.join(CHAINDIR, 'candidates.json'), JSON.stringify({ target, ingredients: ingredientsPresent, probableIngredients: probable.map(f => ({ class: classOf(f), method: f.method, path: f.path, param: f.param, title: f.title })), gadgets: GADGETS, candidates }, null, 2));
const nv = candidates.filter(c => c.needsValidation).length;
console.log(`[build-chains] ${target}: ${candidates.length} candidate chain(s) from ${ingredientsPresent.length} ingredient(s) + ${GADGETS.length} gadget(s)${nv ? ` (${nv} depend on PROBABLE findings or gadgets → needs-validation)` : ''} → chains/briefing.md`);
console.log(`  → spawn the chain agent (hunt-chain) with chains/briefing.md → writes chains/chains.json`);
