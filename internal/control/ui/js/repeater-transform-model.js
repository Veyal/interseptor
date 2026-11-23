// Pure GET <-> POST request transformation helpers for Repeater.
// Kept DOM-free so unit tests run directly under Node.

function splitHeaderLines(headers) {
  return String(headers || '')
    .split(/\r?\n/)
    .map((line) => line.trimEnd())
    .filter((line) => line.trim() !== '');
}

function headerKey(line) {
  const idx = line.indexOf(':');
  return idx > 0 ? line.slice(0, idx).trim().toLowerCase() : '';
}

function headerValue(line) {
  const idx = line.indexOf(':');
  return idx > 0 ? line.slice(idx + 1).trim() : '';
}

function findHeaderValue(lines, targetKey) {
  for (const line of lines) {
    if (headerKey(line) === targetKey) return headerValue(line);
  }
  return '';
}

function stripHeaders(lines, keys) {
  return lines.filter((line) => !keys.has(headerKey(line)));
}

function hasBinaryControlChars(s) {
  // Reject NUL and non-whitespace ASCII control bytes.
  return /[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(s);
}

function looksLikeFormUrlEncoded(body) {
  const s = body.trim();
  if (!s) return true;
  if (/[\r\n\s]/.test(s)) return false;
  if (s.startsWith('{') || s.startsWith('[') || s.startsWith('<') || s.startsWith('--')) return false;
  const parts = s.split('&');
  return parts.length > 0 && parts.every((part) => /^[^=&\s]+=[^&\s]*$/.test(part));
}

function splitUrlFragment(rawUrl) {
  const s = String(rawUrl || '');
  const hashIdx = s.indexOf('#');
  if (hashIdx < 0) return { main: s, fragment: '' };
  return { main: s.slice(0, hashIdx), fragment: s.slice(hashIdx) };
}

function appendQueryToUrl(rawUrl, query) {
  if (!query) return String(rawUrl || '');
  const { main, fragment } = splitUrlFragment(rawUrl);
  const cleanQuery = query.replace(/^[?&]+/, '');
  if (!cleanQuery) return main + fragment;
  const qIdx = main.indexOf('?');
  let sep = '?';
  if (qIdx >= 0) {
    sep = (main.endsWith('?') || main.endsWith('&')) ? '' : '&';
  }
  return main + sep + cleanQuery + fragment;
}

export function toggleGetPost({ method, url, headers, body } = {}) {
  const upper = String(method || 'GET').trim().toUpperCase() || 'GET';
  const lines = splitHeaderLines(headers);
  const rawBody = String(body || '');
  const rawUrl = String(url || '');

  if (upper === 'GET') {
    const { main, fragment } = splitUrlFragment(rawUrl);
    const qIdx = main.indexOf('?');
    const baseUrl = (qIdx >= 0 ? main.slice(0, qIdx) : main) + fragment;
    const query = qIdx >= 0 ? main.slice(qIdx + 1) : '';
    const nextBody = query && rawBody ? `${query}&${rawBody}` : (query || rawBody);
    const outLines = stripHeaders(lines, new Set(['content-length']));
    if (!findHeaderValue(outLines, 'content-type')) {
      outLines.push('Content-Type: application/x-www-form-urlencoded');
    }
    return {
      ok: true,
      method: 'POST',
      url: baseUrl,
      headers: outLines.join('\n'),
      body: nextBody,
    };
  }

  if (upper === 'POST') {
    if (hasBinaryControlChars(rawBody)) {
      return { ok: false, reason: 'Cannot convert a binary POST body to GET query parameters' };
    }
    const ct = findHeaderValue(lines, 'content-type');
    const mediaType = ct.split(';')[0].trim().toLowerCase();
    if (mediaType && mediaType !== 'application/x-www-form-urlencoded') {
      return { ok: false, reason: `Cannot convert ${mediaType} POST body to GET` };
    }
    if (!mediaType && rawBody && !looksLikeFormUrlEncoded(rawBody)) {
      return { ok: false, reason: 'POST body does not look like URL-encoded form data' };
    }
    const query = rawBody.trim();
    const outLines = stripHeaders(lines, new Set(['content-type', 'content-length']));
    return {
      ok: true,
      method: 'GET',
      url: appendQueryToUrl(rawUrl, query),
      headers: outLines.join('\n'),
      body: '',
    };
  }

  return {
    ok: false,
    reason: `Convert GET \u2194 POST only supports GET and POST (not ${upper})`,
  };
}
