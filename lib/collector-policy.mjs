/**
 * collector-policy.mjs — decide whether to fall back from the browser collector to
 * http-crawl after a surface-mapper pass.
 *
 * This matters because the fallback is DESTRUCTIVE: http-crawl writes the same
 * roles/<role>/surface-map.json, so running it over a browser pass that already found
 * surface throws that surface away and replaces it with a weaker map. The historical bug
 * was "0 tagged surfaces triggers fallback", which also wiped good data and left a
 * stats-less map that made the downstream yield gate report ZERO forever.
 *
 * The rules:
 *   - usable browser map            → no fallback (nothing to gain)
 *   - PARTIAL but productive pass   → no fallback; it is real data that merely stopped at
 *                                     its time budget. The fix is more budget, not a worse
 *                                     collector. Overwriting it loses findings.
 *   - COLLECTOR=browser pinned      → never fall back (operator's explicit choice)
 *   - anything else (nothing usable, killed, cert interstitial, non-rendering) → fall back,
 *                                     but preserve the browser map first.
 */

/**
 * @param {object} o
 * @param {boolean} o.collectedOk   browser pass produced a usable surface map
 * @param {object|null} o.runInfo   parsed roles/<role>/_run.json, if any
 * @param {string} o.collector      COLLECTOR env: 'auto' | 'browser' | 'http'
 * @returns {{fallback: boolean, preserve: boolean, reason: string}}
 */
export function fallbackDecision({ collectedOk, runInfo, collector = 'auto' }) {
  const c = String(collector || 'auto').toLowerCase();
  if (c === 'browser') return { fallback: false, preserve: false, reason: 'COLLECTOR=browser pinned by the operator' };
  if (collectedOk) return { fallback: false, preserve: false, reason: 'browser pass produced a usable surface map' };

  const partial = !!(runInfo && (runInfo.status === 'partial' || runInfo.partial));
  const productive = !!(runInfo && ((runInfo.surfaces || 0) > 0 || (runInfo.pages || 0) > 0));
  if (partial && productive) {
    return {
      fallback: false, preserve: false,
      reason: `pass is PARTIAL but productive (${runInfo.pages || 0} page(s), ${runInfo.surfaces || 0} surface(s)) — more budget, not a weaker collector`,
    };
  }
  // Nothing usable. Falling back is right, but keep whatever the browser wrote.
  const why = !runInfo ? 'browser pass left no run marker (killed before stamping)'
    : runInfo.status === 'running' ? 'browser pass was killed mid-crawl'
    : partial ? 'browser pass stopped at its budget with nothing collected'
    : 'browser pass produced no usable surface (cert interstitial / non-rendering site)';
  return { fallback: true, preserve: true, reason: why };
}
