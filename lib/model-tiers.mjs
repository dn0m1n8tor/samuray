/**
 * model-tiers.mjs — PROPOSAL, NOT YET WIRED IN. Nothing imports this file.
 *
 * Which model each agent should run on, and at what effort.
 *
 * ── WHY IT LIVES HERE AND NOT IN THE SKILL FILES ───────────────────────────────────────────────
 * The obvious approach is `model:` in each SKILL.md. Per the Claude Code docs that field only
 * applies to the turn when a human runs the skill as `/name` — for a skill Claude loads itself it
 * does not apply. Our specialists are dispatched by the pipeline, never typed as `/hunt-xss`, so
 * editing ~99 SKILL.md files would have changed nothing at all, while looking like it worked.
 * Unknown/inapplicable frontmatter keys are silently ignored, so there would have been no error
 * to notice either — the same "degradation that reads like success" shape the rest of this
 * framework exists to prevent.
 *
 * The mechanism that DOES work: core/hunt.mjs already prints what to spawn, and the orchestrator
 * spawns each specialist with the Agent tool, whose per-invocation `model` parameter takes
 * precedence over an agent definition. So the framework only has to PRINT the right model and
 * effort next to each specialist. No skill edits, no 99 duplicate agent files.
 *
 * ── HOW THE TIERS WERE CHOSEN ──────────────────────────────────────────────────────────────────
 * Not by "importance" — by whether the work is JUDGMENT or RECOGNITION.
 *
 *   opus    The task has no fixed oracle: it has to decide what matters, invent the proof, or
 *           write something a human will send to a client. Also every GATE, because a gate's
 *           mistakes are the expensive ones (a missed false positive costs reputation; a wrongly
 *           dropped real bug costs the finding).
 *   sonnet  The task has a defined oracle and a known payload space. Competence, not brilliance:
 *           send the variants, check the documented signal, don't overclaim. This is most of the
 *           hunt-* catalog and most of the token spend, which is where the saving comes from.
 *   haiku   The task is a binary check over many endpoints. Header present or not, TLS config,
 *           introspection on or off. Volume matters more than reasoning.
 *
 * Effort is tuned separately and matters as much as the model: a strong model at low effort is
 * often worse than a cheap model at high effort for mechanical work.
 *
 * ── THE FLOORS (do not cheapen these, whatever the budget) ─────────────────────────────────────
 * hunt-revalidate, hunt-chain, hunt-comprehend and hunt-report are marked `floor: true`. They are
 * few per engagement (so they are cheap in aggregate) and they each decide the value of everything
 * else: comprehension sets up every specialist's briefing, revalidation decides what is real,
 * chaining decides the severity ceiling we can reach, and the report is what the client reads.
 */

export const TIERS = {
  opus: { model: 'opus', effort: 'high' },
  opusMax: { model: 'opus', effort: 'xhigh' },
  sonnet: { model: 'sonnet', effort: 'medium' },
  sonnetHigh: { model: 'sonnet', effort: 'high' },
  haiku: { model: 'haiku', effort: 'high' },
};

/**
 * agent/specialist name -> { tier, why, floor? }
 * `floor: true` means: never run this below the stated tier.
 */
export const AGENT_TIER = {
  // ── GATES AND SET-UP: few per engagement, each decides the worth of everything else ──
  'hunt-comprehend':   { tier: 'opus',    floor: true,  why: 'Builds the feature model every specialist briefing is derived from. A weak model here produces vague invariants and silently degrades all 15 downstream agents.' },
  'hunt-revalidate':   { tier: 'opusMax', floor: true,  why: 'THE gate. It must adversarially disprove findings it has no stake in. A false positive it lets through costs programme reputation; a real bug it drops is a lost finding. Both errors are invisible afterwards.' },
  'hunt-chain':        { tier: 'opusMax', floor: true,  why: 'Pure synthesis: combine halves into impact nobody reported alone. No oracle, no payload list. This is the agent that turns a Medium into a Critical, and the one with the most upside.' },
  'hunt-report':       { tier: 'opus',    floor: true,  why: 'Writes what the client actually reads. Tone, precision and honesty-first phrasing are the deliverable; a cheap model hedges, overclaims, or both.' },

  // ── JUDGMENT-HEAVY HUNTING: reasoning about state and intent, not payload lists ──
  'hunt-business-logic': { tier: 'opus',  why: 'Finds broken invariants, which must be inferred from what the feature is FOR. There is no payload list for "the discount should not be applicable twice".' },
  'hunt-ato':            { tier: 'opus',  why: '16 distinct paths plus chains; the work is choosing which path this target exposes and designing a two-account proof.' },
  'hunt-oauth':          { tier: 'opus',  why: 'Multi-party protocol state. The bugs live in parameter interactions (redirect_uri x state x PKCE), which is reasoning, not pattern-matching.' },
  'hunt-saml':           { tier: 'opus',  why: 'Signature-wrapping and parser-differential reasoning over XML trees; mechanical payload replay finds almost none of it.' },
  'hunt-auth-bypass':    { tier: 'opus',  why: 'Cross-protocol trust reasoning (SSO vs legacy endpoint vs token audience). Needs a model that can hold the whole trust chain at once.' },
  'hunt-race-condition': { tier: 'opus',  why: 'Requires designing the proof (what state to observe, what window to hit) and reasoning about whether the result is real or noise.' },
  'hunt-llm-ai':         { tier: 'opus',  why: 'Adversarial prompting against another model, with no fixed oracle. Needs to improvise.' },
  'hunt-rag-vector':     { tier: 'opus',  why: 'Novel class, little published methodology; the agent has to reason from first principles.' },
  'hunt-access-control': { tier: 'opus',  why: 'Vertical escalation needs a model of who SHOULD be able to do what. A 200 is only a bug relative to an intended boundary.' },
  'hunt-business-flow':  { tier: 'opus',  why: 'Multi-step state machines: the bug is an ordering, not a payload.' },

  // ── THE BULK: defined oracle, known payload space. Most of the token spend lives here. ──
  'hunt-xss':                    { tier: 'sonnetHigh', why: 'Large payload/context space but a crisp oracle (script executed or not). High effort because context-escaping needs care.' },
  'hunt-sqli':                   { tier: 'sonnetHigh', why: 'Oracle is well defined (error/boolean/time differential vs control); the skill carries the technique corpus.' },
  'hunt-ssrf':                   { tier: 'sonnetHigh', why: 'Clear oracle (OOB callback / metadata response). Bypass variants are enumerable from the skill.' },
  'hunt-idor':                   { tier: 'sonnetHigh', why: 'Mechanical once the matrix exists: swap the id, compare two accounts. High effort for the denial-response-body subtleties.' },
  'hunt-rce':                    { tier: 'sonnetHigh', why: 'Gate 0 is explicit (show id/whoami or an OOB marker), so the oracle does the judging.' },
  'hunt-deserialization':        { tier: 'sonnetHigh', why: 'Gadget-chain selection is largely lookup against known chains; proof is an OOB callback.' },
  'hunt-http-smuggling':         { tier: 'sonnetHigh', why: 'Technique set is finite and documented; detection is timing/response-splitting, which is measurable.' },
  'hunt-jwt-crypto':             { tier: 'sonnetHigh', why: 'Finite attack set (alg:none, key confusion, kid/jku) with a binary outcome: the forged token is accepted or not.' },
  'hunt-graphql':                { tier: 'sonnet',     why: 'Introspection and traversal are systematic once the schema is in hand.' },
  'hunt-fintech-graphql':        { tier: 'sonnetHigh', why: 'Same as graphql but money-adjacent, so the impact write-up needs more care.' },
  'hunt-nosqli':                 { tier: 'sonnet',     why: 'Operator-injection set is small and well documented.' },
  'hunt-lfi':                    { tier: 'sonnet',     why: 'Traversal and wrapper variants are enumerable; the oracle is file content.' },
  'hunt-xxe':                    { tier: 'sonnet',     why: 'Finite payload set, OOB oracle.' },
  'hunt-ssti':                   { tier: 'sonnet',     why: 'Engine fingerprint then a known payload per engine.' },
  'hunt-csrf':                   { tier: 'sonnet',     why: 'Mechanical: replay cross-site, check SameSite and token enforcement.' },
  'hunt-cors':                   { tier: 'sonnet',     why: 'Header reflection matrix — systematic, with a clear "credentials + reflected origin" oracle.' },
  'hunt-dom':                    { tier: 'sonnetHigh', why: 'Needs to read JS carefully, but the sinks are a known list.' },
  'hunt-prototype-pollution':    { tier: 'sonnet',     why: 'Pollution vector plus known library gadget — mostly lookup.' },
  'hunt-cache-poison':           { tier: 'sonnetHigh', why: 'Unkeyed-input discovery is systematic; needs care not to poison shared caches.' },
  'hunt-host-header':           { tier: 'sonnet',     why: 'Small, well defined header-injection matrix.' },
  'hunt-session':                { tier: 'sonnet',     why: 'Checklist-shaped: regeneration on login, invalidation on logout, cookie attributes.' },
  'hunt-mfa-bypass':             { tier: 'sonnetHigh', why: 'Flow-order reasoning, but the known-bypass list covers most of it.' },
  'hunt-forgot-password':        { tier: 'sonnet',     why: 'Well-catalogued primitive set; chaining to ATO is hunt-ato\'s job.' },
  'hunt-file-upload':            { tier: 'sonnet',     why: 'Bypass table is in the skill; oracle is whether the file is served back executable.' },
  'hunt-api-misconfig':          { tier: 'sonnet',     why: 'Mass assignment and verb tampering are systematic once the spec is known.' },
  'hunt-shadow-api':             { tier: 'sonnet',     why: 'Version enumeration and spec diffing — high volume, low ambiguity.' },
  'hunt-spa-api':                { tier: 'sonnet',     why: 'Bundle mining then endpoint replay.' },
  'hunt-websocket':              { tier: 'sonnet',     why: 'Small surface, mechanical origin/auth checks.' },
  'hunt-grpc':                   { tier: 'sonnet',     why: 'Reflection then method enumeration.' },
  'hunt-source-leak':            { tier: 'sonnet',     why: 'Pattern search with a validity check on anything credential-shaped.' },
  'hunt-open-redirect':          { tier: 'sonnet',     why: 'Finite bypass table; severity is capped anyway unless hunt-chain lifts it.' },
  'hunt-html-injection':         { tier: 'sonnet',     why: 'Same oracle as XSS minus execution.' },
  'hunt-exceptional-conditions': { tier: 'sonnet',     why: 'Malformed-input fuzzing with an error-differential oracle.' },
  'hunt-brute-force':            { tier: 'sonnet',     why: 'Rate-limit measurement — mostly counting. Must respect programme rate caps.' },
  'hunt-captcha-bypass':         { tier: 'sonnet',     why: 'Known bypass list; do NOT forge bot sensors (see the anti-automation policy).' },
  'hunt-subdomain':              { tier: 'sonnet',     why: 'Takeover fingerprinting is a lookup against a known signature list.' },
  'hunt-cloud-misconfig':        { tier: 'sonnetHigh', why: 'Needs care to prove access without touching data; the checks themselves are standard.' },
  'hunt-k8s':                    { tier: 'sonnet',     why: 'Standard exposed-API checks.' },
  'hunt-cicd':                   { tier: 'sonnet',     why: 'Known-exposure checklist over CI endpoints.' },
  'hunt-mobile-backend':         { tier: 'sonnet',     why: 'Replay endpoints recovered from the app; standard web classes from there.' },
  'hunt-android-client':         { tier: 'sonnet',     why: 'Static-analysis checklist over the APK.' },
  'hunt-ios-client':             { tier: 'sonnet',     why: 'Static-analysis checklist over the IPA.' },
  'hunt-nextjs':                 { tier: 'sonnet',     why: 'Framework-specific known-issue checklist.' },
  'hunt-nodejs':                 { tier: 'sonnet',     why: 'Framework-specific known-issue checklist.' },
  'hunt-laravel':                { tier: 'sonnet',     why: 'Framework-specific known-issue checklist.' },
  'hunt-aspnet':                 { tier: 'sonnet',     why: 'Framework-specific known-issue checklist.' },
  'hunt-springboot':             { tier: 'sonnet',     why: 'Actuator/endpoint exposure checklist.' },
  'hunt-sharepoint':             { tier: 'sonnet',     why: 'Known-CVE and exposure checklist.' },
  'hunt-ldap':                   { tier: 'sonnet',     why: 'Finite injection set.' },
  'hunt-saml-info':              { tier: 'sonnet',     why: 'Metadata inspection only.' },

  // ── MECHANICAL: binary oracle over many endpoints. Volume beats reasoning. ──
  'hunt-clickjacking': { tier: 'haiku', why: 'Header present or absent, plus one real-browser frame test with a yes/no answer. Severity is capped at Low, so there is little judgment to buy.' },
  'hunt-tls-network':  { tier: 'haiku', why: 'Configuration scan against a fixed list of weak settings.' },
  'hunt-ntlm-info':    { tier: 'haiku', why: 'Single info-disclosure probe with a fixed parse.' },
  'hunt-misc':         { tier: 'haiku', why: 'Grab-bag of low-severity binary checks.' },
  'recon-scope-triage':{ tier: 'haiku', why: 'Sorting and filtering hosts against scope rules — no judgment, just volume.' },
  'hunt-dispatch':     { tier: 'haiku', why: 'Routing decision already computed by dispatch.mjs; the agent only reads it out.' },
};

export const DEFAULT_TIER = 'sonnet';

/** Resolve an agent name to {model, effort, why, floor}. Unknown agents get the safe default. */
export function tierFor(agent) {
  const key = String(agent || '').replace(/^hunt-/, 'hunt-');
  const entry = AGENT_TIER[key] || AGENT_TIER[`hunt-${key}`];
  const tierName = entry ? entry.tier : DEFAULT_TIER;
  const t = TIERS[tierName] || TIERS[DEFAULT_TIER];
  return { ...t, tier: tierName, why: entry ? entry.why : 'not in the tier map — defaults to sonnet/medium', floor: !!(entry && entry.floor) };
}

/** How hunt.mjs would print it next to each specialist in the spawn instruction. */
export const spawnHint = (agent) => {
  const t = tierFor(agent);
  return `model=${t.model} effort=${t.effort}${t.floor ? ' (FLOOR — do not cheapen)' : ''}`;
};
