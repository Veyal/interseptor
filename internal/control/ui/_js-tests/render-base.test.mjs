import test from 'node:test';
import assert from 'node:assert/strict';
import { RENDER_CSP, withRenderPolicy } from '../js/render-base.js';

const META = `<meta http-equiv="Content-Security-Policy" content="${RENDER_CSP}">`;
const FULL = '<!doctype html><html><head><title>t</title></head><body><img src="/logo.png"></body></html>';
const BODIES = [FULL, '<p>fragment</p>', '', null];

test('the policy tag is the very first thing in the document', () => {
  // A <meta> policy that follows other content is ignored by the browser, so
  // the position is the whole point: the frame must start with ours.
  for (const body of BODIES) {
    const out = withRenderPolicy(body);
    assert.ok(out.startsWith(META), `missing leading policy for ${JSON.stringify(body)}: ${out}`);
  }
});

test('the captured body follows unchanged, byte for byte', () => {
  for (const body of BODIES) {
    assert.equal(withRenderPolicy(body).slice(META.length), body ?? '');
  }
});

test('no base tag is added, whatever the body', () => {
  for (const body of BODIES) {
    assert.ok(!/<base\b/i.test(withRenderPolicy(body)), `base added for ${JSON.stringify(body)}`);
  }
});

test('the policy blocks every load and allows inline style only', () => {
  assert.equal(RENDER_CSP, "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'none'");
});

test('a captured page cannot put its own policy or base in front of ours', () => {
  const hostile = '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src *">'
    + '<base href="https://evil.example/"></head><body>x</body></html>';
  const out = withRenderPolicy(hostile);
  assert.equal(out, META + hostile);
  assert.equal(out.indexOf(META), 0);
});
