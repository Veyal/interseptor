import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FLOW_TABS, tabsForFlow, nextTab, isWebSocketFlow, flowUrl, wsOpcodeName, wsFramesHTML, timelineHTML, authHTML, renderFlowBody,
  MAX_RENDER_BYTES, escapeHTML, clampDrawerWidth, clampDrawerHeight, normalizeFlowDrawerLayout, stepSibling,
  hasOriginalSide, hasOriginalFlow, normalizeFlowVariant, flowSideMethod, flowSidePath, flowSideStatus, flowSideHeaders, flowSideLen,
} from '../js/flowbody.js';

const detail = { id: 7, method: 'GET', scheme: 'https', host: 'example.com', port: 443, path: '/a?b=1', status: 200, reqLen: 10, resLen: 20, flags: 0 };

test('tabsForFlow hides WS for non-WS flows and keeps order', () => {
  assert.deepEqual(tabsForFlow(detail).map((t) => t.id), ['request', 'response', 'timeline', 'auth']);
  assert.deepEqual(tabsForFlow({ ...detail, flags: 32 }).map((t) => t.id), ['request', 'response', 'timeline', 'auth', 'ws']);
  assert.equal(isWebSocketFlow({ flags: 32 }), true);
  assert.equal(isWebSocketFlow(null), false);
  assert.equal(FLOW_TABS.length, 5);
});

test('nextTab implements roving tabindex keys', () => {
  const tabs = tabsForFlow(detail);
  assert.equal(nextTab(tabs, 'request', 'ArrowRight'), 'response');
  assert.equal(nextTab(tabs, 'auth', 'ArrowRight'), 'request');
  assert.equal(nextTab(tabs, 'request', 'ArrowLeft'), 'auth');
  assert.equal(nextTab(tabs, 'response', 'Home'), 'request');
  assert.equal(nextTab(tabs, 'response', 'End'), 'auth');
  assert.equal(nextTab(tabs, 'response', 'x'), 'response');
});

test('flowUrl omits default ports and escapes nothing', () => {
  assert.equal(flowUrl(detail), 'https://example.com/a?b=1');
  assert.equal(flowUrl({ ...detail, port: 8443 }), 'https://example.com:8443/a?b=1');
  assert.equal(flowUrl(null), '');
});

test('escapeHTML neutralises markup', () => {
  assert.equal(escapeHTML('<img src=x onerror="a">&\''), '&lt;img src=x onerror=&quot;a&quot;&gt;&amp;&#39;');
});

test('wsOpcodeName and frames list are escaped and capped', () => {
  assert.equal(wsOpcodeName(1), 'text');
  assert.equal(wsOpcodeName(0x3), '0x3');
  const html = wsFramesHTML([{ dir: 'send', opcode: 1, length: 3, preview: '<b>x</b>' }, { dir: 'recv', opcode: 2, length: 9, preview: '' }]);
  assert.ok(html.includes('&lt;b&gt;x&lt;/b&gt;'));
  assert.ok(!html.includes('<b>x</b>'));
  assert.ok(html.includes('send') && html.includes('recv'));
  assert.ok(wsFramesHTML([]).includes('No frames'));
  const many = Array.from({ length: 600 }, () => ({ dir: 'send', opcode: 1, length: 1, preview: 'a' }));
  assert.ok(wsFramesHTML(many, 500).includes('500 of 600'));
});

test('timelineHTML renders the redirect chain and transitions, escaping values', () => {
  const html = timelineHTML({ flows: [{ id: 1, method: 'GET', scheme: 'https', host: 'example.com', path: '/<x>', status: 302, redirect: '/next' }], transitions: [{ flowId: 1, kind: 'cookie-set', message: 'Set <sid>', confidence: 'observed' }] });
  assert.ok(html.includes('302') && html.includes('/next'));
  assert.ok(html.includes('&lt;x&gt;') && html.includes('Set &lt;sid&gt;'));
  assert.ok(timelineHTML(null).includes('No timeline'));
  assert.ok(timelineHTML({ flows: [], transitions: [] }).includes('No timeline'));
});

test('authHTML marks hypotheses and the loss point', () => {
  const html = authHTML({ steps: [{ flowId: 3, method: 'POST', host: 'example.com', path: '/login', status: 401, events: [{ kind: 'csrf', detail: 'token', confidence: 'hypothesis' }] }], lostAt: { flowId: 3, confidence: 'hypothesis', reason: 'no cookie' }, mfaState: 'none', mfaConfidence: 'observed' });
  assert.ok(html.includes('hypothesis'));
  assert.ok(html.includes('no cookie'));
  assert.ok(authHTML({ steps: [] }).includes('No captured'));
});

test('renderFlowBody: raw tabs use the injected highlighter and truncate above 1 MB', () => {
  const seen = [];
  const deps = { highlight: (raw, side) => { seen.push(side); return escapeHTML(raw); }, downloadHref: (id, side) => `/api/flows/${id}/body?side=${side}` };
  const html = renderFlowBody({ id: 7, detail, raw: { req: 'GET / HTTP/1.1', res: 'HTTP/1.1 200 OK' } }, 'request', deps);
  assert.ok(html.includes('GET / HTTP/1.1'));
  assert.deepEqual(seen, ['req']);
  const big = 'a'.repeat(MAX_RENDER_BYTES + 10);
  const cut = renderFlowBody({ id: 7, detail, raw: { req: big } }, 'request', deps);
  assert.ok(cut.includes('Truncated at 1 MB'));
  assert.ok(!cut.includes('a'.repeat(MAX_RENDER_BYTES + 1)));
  assert.ok(cut.includes('/api/flows/7/body?side=req'));
});

test('renderFlowBody: oversized or binary bodies are never rendered, only offered for download', () => {
  const deps = { highlight: escapeHTML, isBinaryMime: (m) => /image/.test(m), downloadHref: (id, s) => `/b/${id}/${s}`, headerText: () => 'HTTP/1.1 200 OK' };
  const bin = renderFlowBody({ id: 7, detail: { ...detail, resMime: 'image/png' }, raw: {} }, 'response', { ...deps, mimeOf: () => 'image/png' });
  assert.ok(bin.includes('binary') && bin.includes('/b/7/res'));
  const huge = renderFlowBody({ id: 7, detail: { ...detail, resLen: MAX_RENDER_BYTES * 3 }, raw: {} }, 'response', deps);
  assert.ok(huge.includes('not rendered') && huge.includes('/b/7/res'));
});

test('renderFlowBody: the response view offers Browser render only when wired', () => {
  const deps = { highlight: escapeHTML, renderHTML: (raw) => '<iframe>' + raw + '</iframe>', mimeOf: () => 'text/html' };
  const withButton = renderFlowBody({ id: 7, detail, raw: { res: '<html></html>' } }, 'response', { ...deps, browserRender: true });
  assert.ok(withButton.includes('data-fd-browser-render'));
  assert.ok(withButton.includes('Browser render'));
  assert.ok(withButton.includes('flow-res-tools'));
  // The raw/render toggle and the action share one toolbar row.
  assert.ok(withButton.indexOf('data-fd-res-view="raw"') < withButton.indexOf('data-fd-browser-render'));
  // A caller that does not pass the capability (Proxy's static panels) gets no
  // dead action.
  const plain = renderFlowBody({ id: 7, detail, raw: { res: '<html></html>' } }, 'response', deps);
  assert.ok(!plain.includes('data-fd-browser-render'));
  // The request side never offers it, and neither does a response with no body.
  const req = renderFlowBody({ id: 7, detail, raw: { req: 'GET /' } }, 'request', { ...deps, browserRender: true });
  assert.ok(!req.includes('data-fd-browser-render'));
  const empty = renderFlowBody({ id: 7, detail: { ...detail, resLen: 0 }, raw: { res: '' } }, 'response', { ...deps, browserRender: true });
  assert.ok(!empty.includes('data-fd-browser-render'));
});

test('renderFlowBody: a body over the render cap still offers Browser render', () => {
  const html = renderFlowBody({ id: 7, detail: { ...detail, resLen: MAX_RENDER_BYTES * 3 }, raw: {} }, 'response',
    { highlight: escapeHTML, browserRender: true, downloadHref: () => '' });
  assert.ok(html.includes('not rendered'));
  assert.ok(html.includes('data-fd-browser-render'));
});

test('renderFlowBody: missing data yields a loading placeholder, unknown tab yields empty', () => {
  assert.ok(renderFlowBody({ id: 7, detail, raw: {} }, 'request', { highlight: escapeHTML }).includes('Loading'));
  assert.equal(renderFlowBody({ id: 7, detail }, 'nope', {}), '');
  assert.equal(renderFlowBody(null, 'request', {}), '');
});

test('clampDrawerWidth honours min/max and falls back to the default', () => {
  assert.equal(clampDrawerWidth(100), 320);
  assert.equal(clampDrawerWidth(900), 640);
  assert.equal(clampDrawerWidth(500), 500);
  assert.equal(clampDrawerWidth('x'), 420);
  assert.equal(clampDrawerWidth(700, { max: 480 }), 480);
});

test('clampDrawerHeight honours min/max and falls back to the default', () => {
  assert.equal(clampDrawerHeight(100), 200);
  assert.equal(clampDrawerHeight(900), 720);
  assert.equal(clampDrawerHeight(450), 450);
  assert.equal(clampDrawerHeight('x'), 380);
  assert.equal(clampDrawerHeight(500, { max: 400 }), 400);
});

test('normalizeFlowDrawerLayout defaults to bottom and only permits known modes', () => {
  assert.equal(normalizeFlowDrawerLayout('bottom'), 'bottom');
  assert.equal(normalizeFlowDrawerLayout('popup'), 'popup');
  assert.equal(normalizeFlowDrawerLayout('side'), 'side');
  assert.equal(normalizeFlowDrawerLayout('invalid'), 'bottom');
  assert.equal(normalizeFlowDrawerLayout(null), 'bottom');
  assert.equal(normalizeFlowDrawerLayout(undefined), 'bottom');
});

test('stepSibling walks the opener list without wrapping', () => {
  assert.equal(stepSibling([4, 5, 6], 5, 1), 6);
  assert.equal(stepSibling([4, 5, 6], 5, -1), 4);
  assert.equal(stepSibling([4, 5, 6], 6, 1), null);
  assert.equal(stepSibling([4, 5, 6], 4, -1), null);
  assert.equal(stepSibling([], 4, 1), null);
  assert.equal(stepSibling([4, 5], 9, 1), null);
});

test('linkedFindings finds findings referencing the flow through blocks or the flow list', async () => {
  const { linkedFindings } = await import('../js/flowbody.js');
  const out = linkedFindings([
    { id: 1, title: 'A', severity: 'High', blocks: [{ type: 'flow', flowId: 7 }] },
    { id: 2, title: 'B', flows: [{ id: 7 }] },
    { id: 3, title: 'C', blocks: [{ type: 'image', flowId: 7 }, { type: 'flow', flowId: 8 }] },
    null,
  ], 7);
  assert.deepEqual(out.map((f) => f.id), [1, 2]);
  assert.deepEqual(linkedFindings(null, 7), []);
});

test('renderFlowBody: HTML response gets a Raw/Render toggle and renders with the flow URL', () => {
  const calls = [];
  const deps = {
    highlight: escapeHTML,
    mimeOf: (d, side) => (side === 'res' ? 'text/html' : ''),
    renderHTML: (raw, url) => { calls.push([raw, url]); return '<iframe></iframe>'; },
  };
  const flow = { id: 7, detail, raw: { res: '<p>x</p>' } };
  const rawView = renderFlowBody(flow, 'response', deps);
  assert.ok(rawView.includes('data-fd-res-view="render"') && rawView.includes('aria-pressed="true" class="on">Raw'));
  assert.ok(rawView.includes('flow-raw') && calls.length === 0);
  const rendered = renderFlowBody({ ...flow, resView: 'render' }, 'response', deps);
  assert.ok(rendered.includes('<iframe></iframe>') && !rendered.includes('flow-raw'));
  assert.deepEqual(calls, [['<p>x</p>', 'https://example.com/a?b=1']]);
  // Not HTML, or no renderer injected: no toggle.
  assert.ok(!renderFlowBody(flow, 'response', { ...deps, mimeOf: () => 'application/json' }).includes('data-fd-res-view'));
  assert.ok(!renderFlowBody(flow, 'response', { highlight: escapeHTML, mimeOf: deps.mimeOf }).includes('data-fd-res-view'));
  assert.ok(!renderFlowBody({ id: 7, detail, raw: { req: 'x' } }, 'request', deps).includes('data-fd-res-view'));
});

// The Render view prints the same 1 MB cut as Raw, so a partial page is never
// presented as the whole response (it used to show the prefix with no notice).
// The cut path is reached when the fetched raw outgrows the cap even though the
// flow's length metadata does not say so (an unknown/0 resLen); a body the
// server already reports as oversized is not rendered at all.
test('flowUrl brackets an IPv6 host so Render uses a valid base URL', () => {
  assert.equal(flowUrl({ scheme: 'http', host: '::1', port: 8080, path: '/a?b=1' }), 'http://[::1]:8080/a?b=1');
  assert.equal(flowUrl({ scheme: 'https', host: '2001:db8::1', port: 443, path: '/' }), 'https://[2001:db8::1]/');
  // Bracketed input from a caller is left alone and never double-bracketed.
  assert.equal(flowUrl({ scheme: 'http', host: '[::1]', port: 80, path: '/' }), 'http://[::1]/');
});

test('renderFlowBody: the Render view states the 1 MB truncation too', () => {
  const deps = {
    highlight: escapeHTML,
    mimeOf: (d, side) => (side === 'res' ? 'text/html' : ''),
    downloadHref: (id, side) => `/api/flows/${id}/body?side=${side}`,
    renderHTML: (raw, url) => `<iframe data-src="${escapeHTML(url)}"></iframe>`,
  };
  const html = 'x'.repeat(MAX_RENDER_BYTES) + '<p>lost</p>';
  const big = { id: 7, detail: { ...detail, resMime: 'text/html' }, raw: { res: html }, resView: 'render' };
  const out = renderFlowBody(big, 'response', deps);
  assert.ok(out.includes('<iframe'), out.slice(0, 80));
  assert.ok(out.includes('Truncated at 1 MB'), 'the truncated Render view must say so');
  assert.ok(out.includes('/api/flows/7/body?side=res'), 'and still offer the download');
  assert.ok(!out.includes('<p>lost</p>'), 'the body past the cut is not rendered');
  // A small page keeps its Render view clean.
  const small = renderFlowBody({ ...big, raw: { res: '<p>x</p>' } }, 'response', deps);
  assert.ok(small.includes('<iframe') && !small.includes('Truncated'));
});

test('original/modified helpers and renderFlowBody handle original variants cleanly', () => {
  const edited = {
    id: 42,
    method: 'POST',
    originalMethod: 'GET',
    path: '/after?a=2',
    originalPath: '/before?a=1',
    status: 200,
    originalStatus: 403,
    reqHeaders: { Host: ['example.com'], 'X-Step': ['after'], 'Content-Type': ['application/json'] },
    originalReqHeaders: { Host: ['example.com'], 'X-Step': ['before'] },
    resHeaders: { 'Content-Type': ['image/png'] },
    originalResHeaders: { 'Content-Type': ['image/jpeg'] },
    reqLen: 20,
    originalReqLen: 0,
    resLen: 4096,
    originalResLen: 512,
    flags: 3,
  };
  assert.equal(hasOriginalSide(edited, 'req'), true);
  assert.equal(hasOriginalSide(edited, 'res'), true);
  assert.equal(hasOriginalSide({ method: 'GET' }, 'req'), false);
  assert.equal(hasOriginalFlow({ originalMethod: 'GET' }), true);
  assert.equal(normalizeFlowVariant('original'), 'original');
  assert.equal(normalizeFlowVariant('anything'), 'modified');

  assert.equal(flowSideMethod(edited, 'original'), 'GET');
  assert.equal(flowSideMethod(edited, 'modified'), 'POST');
  assert.equal(flowSidePath(edited, 'original'), '/before?a=1');
  assert.equal(flowSidePath(edited, 'modified'), '/after?a=2');
  assert.equal(flowSideStatus(edited, 'original'), 403);
  assert.equal(flowSideStatus(edited, 'modified'), 200);
  assert.deepEqual(flowSideHeaders(edited, 'req', 'original')['X-Step'], ['before']);
  assert.equal(flowSideLen(edited, 'req', 'original'), 0);
  assert.equal(flowSideLen(edited, 'res', 'original'), 512);

  const deps = {
    highlight: escapeHTML,
    mimeOf: (d, side, variant) => (flowSideHeaders(d, side, variant)['Content-Type'] || [''])[0],
    isBinaryMime: (m) => m.startsWith('image/'),
    headerText: (d, side, variant) => `${flowSideMethod(d, variant)} ${flowSidePath(d, variant)}`,
    downloadHref: (id, side, variant) => `/api/flows/${id}/body?side=${side}${variant === 'original' ? '&variant=original' : ''}`,
  };
  const out = renderFlowBody({ id: 42, detail: edited, variant: 'original', raw: {} }, 'response', deps);
  assert.ok(out.includes('image/jpeg'), 'binary original view must report original mime');
  assert.ok(out.includes('512 B'), 'binary original view must report original byte length');
  assert.ok(out.includes('GET /before?a=1'), 'binary header preview must pass variant to headerText');
  assert.ok(out.includes('&amp;variant=original'), 'binary download link must include variant=original');
});
