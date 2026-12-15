import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BROWSER_RENDER_DEFAULTS, positiveFlowId, intIn, renderOptions, browserRenderURL,
  browserRenderPNGURL, browserRenderAttachBody, normalizeEvidence, evidenceSummary,
  dialogRows, consoleRows, consoleLevelClass, exceptionRows, blockedRows, warningsOf,
  dataURL, defaultCaption, screenshotAlt, domBytes, failureText, oneLine, clip,
} from '../js/browserrender-model.js';

test('the render request carries the documented defaults', () => {
  const url = browserRenderURL(9);
  assert.match(url, /^\/api\/flows\/9\/browser-render\?/);
  const q = new URLSearchParams(url.split('?')[1]);
  assert.equal(q.get('format'), 'json');
  assert.equal(q.get('timeoutMs'), String(BROWSER_RENDER_DEFAULTS.timeoutMs));
  assert.equal(q.get('width'), String(BROWSER_RENDER_DEFAULTS.width));
  assert.equal(q.get('height'), String(BROWSER_RENDER_DEFAULTS.height));
  assert.equal(q.get('fullPage'), '1');
  assert.equal(q.get('dom'), '1');
  assert.equal(q.get('console'), '1');
});

test('an invalid flow id never reaches a URL', () => {
  assert.equal(positiveFlowId(0), 0);
  assert.equal(positiveFlowId('x'), 0);
  assert.equal(positiveFlowId(-3), 0);
  assert.throws(() => browserRenderURL(0), /flow id/);
  assert.throws(() => browserRenderAttachBody(NaN), /flow id/);
});

test('options are clamped to the server ranges instead of sent as-is', () => {
  assert.equal(intIn(10, 20000, 1000, 60000), 1000);
  assert.equal(intIn(90000, 20000, 1000, 60000), 60000);
  assert.equal(intIn(undefined, 1280, 200, 4000), 1280);
  const o = renderOptions({ timeoutMs: 1, width: 9999, height: 1, fullPage: false, dom: false, console: false });
  assert.deepEqual(o, { timeoutMs: 1000, width: 4000, height: 200, fullPage: false, dom: false, console: false });
  const q = new URLSearchParams(browserRenderURL(3, { fullPage: false, dom: false, console: false }).split('?')[1]);
  assert.equal(q.get('fullPage'), '0');
  assert.equal(q.get('dom'), '0');
  assert.equal(q.get('console'), '0');
});

test('the PNG representation swaps only the format', () => {
  assert.equal(browserRenderPNGURL(4), browserRenderURL(4).replace('format=json', 'format=png'));
  assert.match(browserRenderPNGURL(4), /format=png/);
});

test('the attach body mirrors the GET knobs and stays bounded', () => {
  const body = browserRenderAttachBody(9, { caption: '  alert fired  ', role: 'result', proof: 'executed', timeoutMs: 5000 });
  assert.deepEqual(body, {
    flowId: 9, timeoutMs: 5000, width: 1280, height: 900, fullPage: true, dom: true, console: true,
    caption: 'alert fired', role: 'result', proof: 'executed',
  });
  assert.equal(browserRenderAttachBody(9, { caption: 'x'.repeat(400) }).caption.length, 300);
  assert.equal(browserRenderAttachBody(9, { caption: '   ' }).caption, undefined);
});

test('hostile text is reduced to one printable line', () => {
  assert.equal(oneLine('a\nb\r\nc\td\u0000e'), 'a b c de');
  assert.equal(oneLine('<img onerror=alert(1)>'), '<img onerror=alert(1)>');
  assert.equal(clip('abcdef', 3), 'abc…');
  assert.equal(clip('abc', 10), 'abc');
});

test('evidence is normalized so a sparse reply cannot print undefined', () => {
  const ev = normalizeEvidence({
    png: 'iVBORw0KGgo=',
    bytes: 12,
    dialogs: [{ type: 'ALERT', message: 'XSS-PROOF\nnext', url: 'https://example.com/x' }],
    console: [{ level: 'error', text: 'boom', source: 'browser' }],
    exceptions: [{ text: 'ReferenceError', url: 'https://example.com/app.js', lineNumber: 7 }],
    blocked: [{ host: 'cdn.example.org', count: 2 }],
    warnings: ['decoded gzip'],
    renderedDom: '<html></html>',
    title: 'Example',
    finalUrl: 'https://example.com/',
    timings: { renderMs: 1234 },
  });
  assert.equal(ev.dialogs[0].type, 'alert');
  assert.equal(ev.dialogs[0].message, 'XSS-PROOF next');
  assert.equal(ev.console[0].cls, 'br-level-error');
  assert.equal(ev.exceptions[0].line, 7);
  assert.equal(ev.blocked[0].host, 'cdn.example.org');
  assert.equal(ev.renderMs, 1234);
  assert.equal(ev.bytes, 12);

  const empty = normalizeEvidence(null);
  assert.deepEqual(empty.dialogs, []);
  assert.deepEqual(empty.console, []);
  assert.deepEqual(empty.exceptions, []);
  assert.deepEqual(empty.warnings, []);
  assert.equal(empty.title, '');
  assert.equal(empty.navigationError, '');
  assert.equal(empty.png, '');
  assert.equal(evidenceSummary(empty), '0 dialogs · 0 console entries · 0 exceptions');
});

test('an unknown dialog type is labelled as a dialog, not trusted as CSS', () => {
  const rows = dialogRows({ dialogs: [{ type: 'evil"><script>', message: 'm' }] });
  assert.equal(rows[0].type, 'dialog');
  assert.deepEqual(dialogRows({}), []);
});

test('console levels map to style classes', () => {
  assert.equal(consoleLevelClass('error'), 'br-level-error');
  assert.equal(consoleLevelClass('warning'), 'br-level-warn');
  assert.equal(consoleLevelClass('warn'), 'br-level-warn');
  assert.equal(consoleLevelClass('info'), 'br-level-info');
  assert.equal(consoleLevelClass('debug'), 'br-level-debug');
  assert.equal(consoleLevelClass('log'), 'br-level-log');
  assert.equal(consoleLevelClass(''), 'br-level-log');
  assert.deepEqual(consoleRows({}), []);
  assert.deepEqual(exceptionRows({}), []);
  assert.deepEqual(blockedRows({}), []);
  assert.deepEqual(warningsOf({}), []);
});

test('the data URL only appears with base64 bytes', () => {
  assert.equal(dataURL('iVBORw0KGgo='), 'data:image/png;base64,iVBORw0KGgo=');
  assert.equal(dataURL(''), '');
  assert.equal(dataURL(undefined), '');
});

test('the default caption records the first dialog that fired', () => {
  assert.equal(defaultCaption(9, {}), 'Browser render of flow 9');
  const ev = normalizeEvidence({ dialogs: [{ type: 'alert', message: 'XSS-PROOF' }] });
  assert.equal(defaultCaption(9, ev), 'Browser render of flow 9 — alert(): XSS-PROOF');
});

test('screenshot alt text and DOM size describe the evidence', () => {
  assert.equal(screenshotAlt(9, { bytes: 12 }), 'Browser screenshot of flow 9');
  assert.equal(screenshotAlt(9, { bytes: 0 }), 'No browser screenshot for flow 9');
  assert.equal(screenshotAlt(9, normalizeEvidence({ bytes: 1, dialogs: [{ type: 'alert', message: 'm' }] })),
    'Browser screenshot of flow 9, with 1 dialog(s) fired');
  assert.equal(domBytes({ renderedDom: '<html></html>' }), 13);
  assert.equal(domBytes({}), 0);
});

test('failure guidance names the next action per status', () => {
  assert.match(failureText({ status: 503, message: 'cannot render in browser: no headless Chrome found; run interseptor install-chrome or set INTERSEPTOR_CHROME' }), /install-chrome/);
  assert.match(failureText({ status: 503, message: 'render timed out; retry' }), /timed out.*Retry|Retry/);
  assert.match(failureText({ status: 413, message: 'too large' }), /24 MiB/);
  assert.match(failureText({ status: 404, message: 'flow not found' }), /no stored response body/);
  assert.match(failureText({ status: 422, message: 'the browser produced no screenshot' }), /no screenshot/);
  assert.equal(failureText({ status: 500, message: 'boom' }), 'boom');
  assert.match(failureText({ status: 503, message: 'cannot render in browser: no headless Chrome found' }), /Run interseptor install-chrome/);
});
