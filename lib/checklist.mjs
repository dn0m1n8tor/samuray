// checklist.mjs — parse a specialist coverage checklist (markdown). Shared by run-specialists.mjs
// (resume: is a specialist's checklist complete?) and checklist-verify.mjs (the coverage gate).
//
// A checklist line is:   - [ ] GET /path ?param  — Result: <evidence>
//   [x] = tested, Result must carry evidence (status/observation)   → DONE
//   [~] = genuinely couldn't test, Result carries the reason        → BLOCKED (allowed)
//   [ ] = not done, OR [x] with an empty/placeholder Result         → OPEN (gate fails)
const weak = (r) => !r || /^[_\s.\-–—]*$/.test(r);   // empty or just placeholder chars = no evidence

export function parseChecklist(text) {
  const items = [];
  const lines = (text || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    const m = ln.match(/^\s*[-*]\s*\[( |x|X|~)\]\s*(.*)$/);
    if (!m) continue;
    const mark = m[1].toLowerCase();
    const body = m[2];
    const rm = body.match(/(?:—|-|:)\s*Result:\s*(.*)$/i);
    let result = rm ? rm[1].trim() : '';
    // collect indented continuation lines as evidence (agents write multi-line results,
    // or put Result: on the next indented line entirely)
    if (weak(result)) {
      const cont = [];
      for (let j = i + 1; j < lines.length; j++) {
        const next = lines[j];
        if (/^\s*[-*]\s*\[/.test(next) || (/^\s*$/.test(next) && cont.length)) break;
        if (/^\s+\S/.test(next)) {
          const rl = next.match(/^\s+(?:—|-|:)?\s*Result:\s*(.+)$/i);
          if (rl) { cont.push(rl[1].trim()); continue; }
          if (cont.length || rm) cont.push(next.trim());
          else break;
        }
        else break;
      }
      if (cont.length) result = cont.join(' ');
    }
    items.push({ mark, body: body.trim(), result, raw: ln });
  }
  const blocked = items.filter(i => i.mark === '~');
  const tickedOk = items.filter(i => i.mark === 'x' && !weak(i.result));
  const tickedWeak = items.filter(i => i.mark === 'x' && weak(i.result));   // ticked but no evidence
  const unticked = items.filter(i => i.mark === ' ');
  const open = [...unticked, ...tickedWeak];
  return {
    total: items.length,
    done: tickedOk.length,
    blocked: blocked.length,
    open: open.length,
    // the REASON a job was waived, not just the count — coverage-debt reports these to the
    // operator, and "3 blocked" with no reason is indistinguishable from "we gave up".
    blockedLines: blocked.map(i => i.raw.trim()),
    blockedReasons: blocked.map(i => ({ job: i.body.replace(/\s*(?:—|-|:)\s*Result:.*$/i, '').trim(), reason: i.result || '(no reason given)' })),
    openLines: open.map(i => i.raw.trim()),
    tickedWeakLines: tickedWeak.map(i => i.raw.trim()),
    complete: open.length === 0,     // every item tested-with-evidence or explicitly blocked
  };
}
