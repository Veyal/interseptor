// repeater-wire-model.js — what a normal Repeater send changes about the
// request a tester typed.
//
// The sender builds the request with net/http (internal/sender/sender.go), so
// header names are canonicalised and sorted, a User-Agent is added when none was
// typed, and the body is framed by net/http instead of by the typed
// Content-Length. The Repeater says so instead of sending a different request
// silently, and offers the headers-as-typed path (POST /api/repeater/send with
// rawHeaders:true) that writes the typed block as it stands.
//
// Every claim here is asserted against a raw-socket origin in
// internal/sender/raw_headers_verbatim_test.go and
// internal/control/repeater_raw_test.go. The module is DOM-free so those
// promises run as unit tests under Node.

// A header field name is an RFC 9110 token; net/http canonicalises only names
// made of these bytes and rejects the rest.
const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

// Methods for which net/http writes Content-Length even when the body is empty.
const LENGTH_METHODS = new Set(['POST', 'PUT', 'PATCH']);

// canonicalHeaderName mirrors Go's http.CanonicalHeaderKey: upper-case the
// first letter and every letter after a dash, lower-case the rest. A name with
// a byte outside the token set is returned unchanged by Go, so it is here too.
export function canonicalHeaderName(name) {
  const raw = String(name == null ? '' : name);
  if (!TOKEN_RE.test(raw)) return raw;
  return raw.toLowerCase().replace(/(^|-)([a-z])/g, (_, dash, ch) => dash + ch.toUpperCase());
}

// parseTypedHeaderLines splits a "Name: Value" block keeping order, case and
// duplicates — the shape the editor holds. Empty lines are ignored; a line
// without a colon is reported as malformed instead of being dropped, because
// the two modes treat it differently.
export function parseTypedHeaderLines(block) {
  const out = [];
  String(block == null ? '' : block)
    .split('\n')
    .forEach((rawLine, index) => {
      const line = rawLine.replace(/\r$/, '');
      if (!line.trim()) return;
      const colon = line.indexOf(':');
      if (colon < 0) {
        out.push({ line: index + 1, name: line.trim(), value: '', malformed: true });
        return;
      }
      out.push({ line: index + 1, name: line.slice(0, colon).trim(), value: line.slice(colon + 1).trim() });
    });
  return out;
}

// bodyByteLength is the wire length of a typed body in UTF-8, which is what
// Content-Length must state.
export function bodyByteLength(body) {
  const text = String(body == null ? '' : body);
  if (typeof TextEncoder === 'function') return new TextEncoder().encode(text).length;
  return Buffer.byteLength(text, 'utf8'); // Node without TextEncoder in older versions
}

// looksChunkFramed reports whether a typed body already carries chunked framing
// (…"5\r\nhello\r\n0\r\n\r\n"). The sender writes such a body as-is on either
// path, so the Transfer-Encoding promise below would be wrong for it.
export function looksChunkFramed(body) {
  const text = String(body == null ? '' : body);
  if (!text) return false;
  let rest = text;
  while (rest.length) {
    const eol = rest.indexOf('\r\n');
    if (eol < 0) return false;
    const sizeText = rest.slice(0, eol).split(';')[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeText)) return false;
    const size = parseInt(sizeText, 16);
    rest = rest.slice(eol + 2);
    if (size === 0) return rest === '\r\n' || rest === '';
    if (rest.length < size + 2) return false;
    rest = rest.slice(size + 2);
  }
  return false; // a body that ends without the terminating chunk is not framed
}

function parseContentLength(headers) {
  let typed = null;
  for (const h of headers) {
    if (h.malformed || canonicalHeaderName(h.name) !== 'Content-Length') continue;
    const value = h.value.trim();
    if (!/^\d+$/.test(value)) return { typed: 'invalid', value };
    typed = Number(value);
  }
  return typed === null ? null : { typed, value: String(typed) };
}

function hasHeader(headers, canonical) {
  return headers.some((h) => !h.malformed && canonicalHeaderName(h.name) === canonical);
}

function listNames(names, max = 5) {
  const shown = names.slice(0, max).join(', ');
  return names.length > max ? `${shown} and ${names.length - max} more` : shown;
}

// repeaterWireDifferences describes what the normal mode will change. view:
//   { method, headers (line block or [{name,value}] list), body (final wire
//     body string, or null when a codec re-encodes it on send),
//     identity (saved Authz identity name, or '') }
// Returns { items: [{id, text, verdict}], canSendAsTyped }.
// verdict: 'rewritten' (the wire differs from the typed request),
//          'refused' (the normal send is rejected; headers-as-typed sends it),
//          'blocked' (both modes refuse),
//          'no-verbatim' (works normally, but headers-as-typed cannot run).
export function repeaterWireDifferences(view = {}) {
  const method = String(view.method || 'GET').toUpperCase();
  const identity = String(view.identity || '').trim();
  const headers = Array.isArray(view.headers)
    ? view.headers.map((h) => ({ name: String(h && h.name ? h.name : ''), value: String(h && h.value != null ? h.value : '') }))
    : parseTypedHeaderLines(view.headers);
  const items = [];
  // A blank tab has nothing to warn about: whatever Go adds to an empty request
  // is not a surprise the tester needs on every new tab.
  if (headers.length === 0 && !String(view.body == null ? '' : view.body) && !identity) {
    return { items, canSendAsTyped: true };
  }

  for (const h of headers) {
    if (!h.malformed && !TOKEN_RE.test(h.name)) {
      items.push({
        id: 'header-name',
        verdict: 'refused',
        text: `Header name "${h.name}" is not a valid field name: a normal send is refused, headers-as-typed sends it.`,
      });
    }
    if (!h.malformed && h.value.includes('\u0000')) {
      items.push({
        id: 'nul',
        verdict: 'refused',
        text: `A NUL byte in header "${h.name}": a normal send is refused, headers-as-typed sends it.`,
      });
    }
    if (h.malformed) {
      items.push({
        id: 'malformed-line',
        verdict: 'rewritten',
        text: `Line ${h.line} has no colon: a normal send drops it, headers-as-typed refuses the send.`,
      });
    }
  }

  for (const h of headers) {
    if (h.malformed) continue;
    const canonical = canonicalHeaderName(h.name);
    if (canonical !== h.name) {
      items.push({
        id: 'header-case',
        verdict: 'rewritten',
        text: `Header spellings change: ${h.name} → ${canonical}.`,
      });
    }
  }

  // Duplicates spelled differently are one header to net/http, and the values
  // of different spellings land in map-iteration order.
  const spellings = new Map();
  for (const h of headers) {
    if (h.malformed) continue;
    const key = h.name.toLowerCase();
    if (!spellings.has(key)) spellings.set(key, new Set());
    spellings.get(key).add(h.name);
  }
  for (const [, set] of spellings) {
    if (set.size < 2) continue;
    const names = [...set];
    items.push({
      id: 'duplicate-merge',
      verdict: 'rewritten',
      text: `${listNames(names)} merge into one header (${canonicalHeaderName(names[0])}); their value order is not kept.`,
    });
  }

  // net/http writes the header map sorted by name, one line per value.
  const typedOrder = [];
  for (const h of headers) {
    if (h.malformed) continue;
    const canonical = canonicalHeaderName(h.name);
    if (!typedOrder.includes(canonical)) typedOrder.push(canonical);
  }
  if (typedOrder.length > 1) {
    const sorted = [...typedOrder].sort();
    if (sorted.join('\u0000') !== typedOrder.join('\u0000')) {
      const counts = new Map();
      for (const h of headers) {
        if (h.malformed) continue;
        const canonical = canonicalHeaderName(h.name);
        counts.set(canonical, (counts.get(canonical) || 0) + 1);
      }
      const order = sorted.map((name) => (counts.get(name) > 1 ? `${name} ×${counts.get(name)}` : name));
      items.push({
        id: 'header-order',
        verdict: 'rewritten',
        text: `Headers are sent sorted, not as typed: ${order.join(', ')}.`,
      });
    }
  }

  if (!hasHeader(headers, 'User-Agent')) {
    items.push({
      id: 'user-agent',
      verdict: 'rewritten',
      text: 'No User-Agent typed: Go adds "User-Agent: Go-http-client/1.1".',
    });
  }

  const typedLength = parseContentLength(headers);
  const chunkFramed = looksChunkFramed(view.body);
  if (hasHeader(headers, 'Transfer-Encoding') && !chunkFramed) {
    items.push({
      id: 'transfer-encoding',
      verdict: 'rewritten',
      text: 'Transfer-Encoding is dropped: a normal send frames the body by Content-Length.',
    });
  }
  if (view.body != null && !chunkFramed) {
    const length = bodyByteLength(view.body);
    if (typedLength === null) {
      if (length > 0) {
        items.push({ id: 'content-length', verdict: 'rewritten', text: `No Content-Length typed: Go adds ${length}.` });
      } else if (LENGTH_METHODS.has(method)) {
        items.push({ id: 'content-length', verdict: 'rewritten', text: `${method} with an empty body: Go adds Content-Length: 0.` });
      }
    } else if (typedLength.typed === 'invalid') {
      items.push({
        id: 'content-length',
        verdict: 'rewritten',
        text: `Content-Length "${typedLength.value}" is not a number: Go frames the ${length}-byte body itself.`,
      });
    } else if (typedLength.typed !== length) {
      const text = length > 0
        ? `Content-Length: ${typedLength.typed} does not match the ${length}-byte body: Go sends ${length}.`
        : `Content-Length: ${typedLength.typed} is dropped: a ${length}-byte body carries ${LENGTH_METHODS.has(method) ? 'Content-Length: 0' : 'no Content-Length'}.`;
      items.push({ id: 'content-length', verdict: 'rewritten', text });
    }
  }

  if (identity) {
    items.push({
      id: 'identity',
      verdict: 'no-verbatim',
      text: `Identity @${identity} replaces the typed Authorization/Cookie headers; headers-as-typed cannot run with an identity.`,
    });
  }

  if (/\s/.test(method) || /[\u0000-\u001f]/.test(method)) {
    items.push({
      id: 'method',
      verdict: 'blocked',
      text: `The method "${method}" contains a space or control character: both modes refuse it.`,
    });
  }

  const canSendAsTyped = !items.some((item) => item.verdict === 'blocked' || item.verdict === 'no-verbatim');
  return { items, canSendAsTyped };
}
