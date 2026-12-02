// render-base.js — the policy every rendered capture runs under. A captured body
// is shown via iframe srcdoc, so its relative URLs would resolve against the
// control UI origin: a capture with <img src="/api/..."> would make the tester's
// browser call the control API. A <base href> cannot fix that — the control UI
// sends base-uri 'self', the srcdoc frame inherits it, and the browser drops the
// injected tag — so the frame loads nothing at all. No DOM access.

// RENDER_CSP is the policy every rendered capture runs under. It must be the
// first thing in the srcdoc document: browsers ignore a <meta> policy that
// follows other content.
export const RENDER_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'none'";

// withRenderPolicy(body) puts RENDER_CSP in front of body as a meta tag and
// changes nothing else. A policy the captured page declares itself stays in the
// document but cannot move in front of ours, so it never wins.
export function withRenderPolicy(body) {
  return `<meta http-equiv="Content-Security-Policy" content="${RENDER_CSP}">` + String(body ?? '');
}
