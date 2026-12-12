// agent-kinds.mjs — which hunt-* names are INSTALLED SKILLS and which are only briefing prompts.
//
// WHY THIS EXISTS
// core/dispatch.mjs already knew the answer, in a private const:
//   const ALWAYS_OK = new Set([...]);   // agents that are prompts, not skills
// but core/pipeline.mjs and core/hunt.mjs kept printing `agent: load hunt-comprehend` /
// `load hunt-chain` for exactly those names. Every orchestrator session burned a turn trying to
// load a skill that does not exist before falling back to a general agent. The /hunt skill doc
// warns about it — which means the workaround got documented instead of the bug getting fixed.
//
// There is no skill package for these four. They are a briefing file plus a general-purpose agent.
export const PROMPT_ONLY_AGENTS = new Set(['hunt-chain', 'hunt-comprehend', 'hunt-login', 'hunt-register']);

export const isPromptOnly = (name) => PROMPT_ONLY_AGENTS.has(String(name || '').trim());

/** What to actually spawn for a given agent name. */
export const agentFor = (name) => (isPromptOnly(name) ? 'general-purpose' : String(name || '').trim());

/** A single human-readable instruction line that is true for both kinds. */
export const spawnLine = (name, promptPath) => (isPromptOnly(name)
  ? `agent: general-purpose (no '${name}' skill exists — it is a prompt) · prompt = ${promptPath}`
  : `agent: load ${name} · prompt = ${promptPath}`);
