// quick-decode-model.js — pure, DOM-free selection decoder & quick encoder.
// Detects JWTs, URL-encoded values, Base64/Base64URL (including JSON payloads),
// Hex strings, HTML entities, and Unix timestamps (10-digit s / 13-digit ms)
// with strict false-positive suppression for plain prose.

export const QUICK_DECODE_PREF = 'interseptor.quickDecode';

const MIN_LEN = 2;
const MAX_LEN = 8192;
const MIN_TS_MS = Date.UTC(2000, 0, 1);
const MAX_TS_MS = Date.UTC(2100, 11, 31, 23, 59, 59, 999);

const B64_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHA.length; i++) B64_LOOKUP[B64_ALPHA.charCodeAt(i)] = i;

const utf8Decoder = new TextDecoder('utf-8', { fatal: true });
const utf8Encoder = new TextEncoder();

const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;
const PCT_RE = /%[0-9A-Fa-f]{2}/;
const B64_STD_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const B64_URL_RE = /^[A-Za-z0-9_-]+={0,2}$/;
const PLAIN_WORD_RE = /^(?:[a-z]+|[A-Z][a-z]+|[A-Z]+|[a-z]+(?:-[a-z]+)+|[a-z]+(?:_[a-z]+)+)$/;
const HEX_PURE_RE = /^[0-9a-fA-F]+$/;
const HTML_ENTITY_RE = /&(?:#(\d+)|#x([0-9a-fA-F]+)|([A-Za-z][A-Za-z0-9]{1,31}));/g;

const NAMED_HTML_ENTITIES = {
  amp: '&',
  AMP: '&',
  lt: '<',
  LT: '<',
  gt: '>',
  GT: '>',
  quot: '"',
  QUOT: '"',
  apos: "'",
  nbsp: '\u00a0',
  copy: '\u00a9',
  COPY: '\u00a9',
  reg: '\u00ae',
  REG: '\u00ae',
  trade: '\u2122',
  hellip: '\u2026',
  mdash: '\u2014',
  ndash: '\u2013',
  lsquo: '\u2018',
  rsquo: '\u2019',
  ldquo: '\u201c',
  rdquo: '\u201d',
  laquo: '\u00ab',
  raquo: '\u00bb',
  bull: '\u2022',
  middot: '\u00b7',
  euro: '\u20ac',
  pound: '\u00a3',
  yen: '\u00a5',
  cent: '\u00a2',
  sect: '\u00a7',
  deg: '\u00b0',
  plusmn: '\u00b1',
  times: '\u00d7',
  divide: '\u00f7',
  frac12: '\u00bd',
  frac14: '\u00bc',
  frac34: '\u00be',
  larr: '\u2190',
  rarr: '\u2192',
  uarr: '\u2191',
  darr: '\u2193',
  harr: '\u2194',
  crarr: '\u21b5',
  ensp: '\u2002',
  emsp: '\u2003',
  thinsp: '\u2009',
  sol: '/',
  bsol: '\\',
  colon: ':',
  semi: ';',
  comma: ',',
  period: '.',
  lpar: '(',
  rpar: ')',
  lsqb: '[',
  rsqb: ']',
  lcub: '{',
  rcub: '}',
  equals: '=',
  plus: '+',
  num: '#',
  commat: '@',
  dollar: '$',
  percnt: '%',
  ast: '*',
  lowbar: '_',
  grave: '`',
  tilde: '~',
  vert: '|',
  newline: '\n',
  NewLine: '\n',
  tab: '\t',
  Tab: '\t',
};

export function readQuickDecodePref(storage) {
  try {
    return (storage || globalThis.localStorage).getItem(QUICK_DECODE_PREF) !== 'off';
  } catch (e) {
    return true;
  }
}

export function writeQuickDecodePref(on, storage) {
  try {
    (storage || globalThis.localStorage).setItem(QUICK_DECODE_PREF, on ? 'on' : 'off');
    return true;
  } catch (e) {
    return false;
  }
}

function isPrintableText(str) {
  if (!str || !str.trim()) return false;
  for (const ch of str) {
    const cp = ch.codePointAt(0);
    if (cp === 0xfffd) return false;
    if (cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) return false;
    if (cp >= 0x7f && cp <= 0x9f) return false;
  }
  return true;
}

function formatDuration(absSec) {
  if (absSec < 60) return `${absSec}s`;
  const mins = Math.floor(absSec / 60);
  if (mins < 60) return `${mins}m`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) return remMins > 0 ? `${hours}h ${remMins}m` : `${hours}h`;
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
}

function formatRelative(ms, nowMs) {
  const diffMs = ms - nowMs;
  const absSec = Math.round(Math.abs(diffMs) / 1000);
  if (absSec === 0) return 'just now';
  const dur = formatDuration(absSec);
  return diffMs < 0 ? `${dur} ago` : `in ${dur}`;
}

function decodeBase64Bytes(str, { strictBits = true } = {}) {
  const hasPad = str.includes('=');
  if (hasPad && str.length % 4 !== 0) return null;
  const unpadded = str.replace(/=+$/, '');
  const rem = unpadded.length % 4;
  if (rem === 1) return null;

  const vals = new Uint8Array(unpadded.length);
  for (let i = 0; i < unpadded.length; i++) {
    let code = unpadded.charCodeAt(i);
    if (code === 45) code = 43; // '-' -> '+'
    else if (code === 95) code = 47; // '_' -> '/'
    const v = code < 128 ? B64_LOOKUP[code] : -1;
    if (v < 0) return null;
    vals[i] = v;
  }
  if (strictBits && rem === 2 && (vals[vals.length - 1] & 0x0f) !== 0) return null;
  if (strictBits && rem === 3 && (vals[vals.length - 1] & 0x03) !== 0) return null;

  const outLen = Math.floor((unpadded.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let oi = 0;
  let i = 0;
  while (i + 3 < vals.length) {
    const n = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6) | vals[i + 3];
    out[oi++] = (n >> 16) & 0xff;
    out[oi++] = (n >> 8) & 0xff;
    out[oi++] = n & 0xff;
    i += 4;
  }
  if (rem === 2) {
    const n = (vals[i] << 18) | (vals[i + 1] << 12);
    out[oi++] = (n >> 16) & 0xff;
  } else if (rem === 3) {
    const n = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6);
    out[oi++] = (n >> 16) & 0xff;
    out[oi++] = (n >> 8) & 0xff;
  }
  return out;
}

function decodeUtf8Strict(bytes) {
  if (!bytes || bytes.length === 0) return null;
  try {
    return utf8Decoder.decode(bytes);
  } catch (e) {
    return null;
  }
}

function isPlainObject(val) {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function formatJwtClaim(key, rawVal, nowMs) {
  const ms = rawVal > 1e11 ? rawVal : rawVal * 1000;
  const d = new Date(ms);
  if (!Number.isFinite(ms) || Number.isNaN(d.getTime())) return null;
  const iso = d.toISOString();
  const diffMs = ms - nowMs;
  const absSec = Math.round(Math.abs(diffMs) / 1000);
  const dur = formatDuration(absSec);
  if (key === 'exp') {
    const expired = diffMs < 0;
    const relative = expired
      ? (absSec === 0 ? 'expired just now' : `expired ${dur} ago`)
      : (absSec === 0 ? 'expires now' : `expires in ${dur}`);
    return { key, raw: rawVal, ms, iso, relative, expired };
  }
  if (key === 'iat') {
    const relative = diffMs <= 0
      ? (absSec === 0 ? 'issued just now' : `issued ${dur} ago`)
      : `issued in ${dur}`;
    return { key, raw: rawVal, ms, iso, relative };
  }
  const relative = diffMs <= 0
    ? (absSec === 0 ? 'valid now' : `valid since ${dur} ago`)
    : `valid in ${dur}`;
  return { key, raw: rawVal, ms, iso, relative };
}

function tryJwt(text, nowMs, editable) {
  if (!JWT_RE.test(text)) return null;
  const parts = text.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1]) return null;
  const hBytes = decodeBase64Bytes(parts[0], { strictBits: false });
  const pBytes = decodeBase64Bytes(parts[1], { strictBits: false });
  const hText = decodeUtf8Strict(hBytes);
  const pText = decodeUtf8Strict(pBytes);
  if (!hText || !pText) return null;
  let header;
  let payload;
  try {
    header = JSON.parse(hText);
    payload = JSON.parse(pText);
  } catch (e) {
    return null;
  }
  if (!isPlainObject(header) || !isPlainObject(payload)) return null;

  const alg = header.alg != null ? String(header.alg) : '';
  const algNoneWarning = alg.toLowerCase() === 'none';
  const headerPretty = JSON.stringify(header, null, 2);
  const payloadPretty = JSON.stringify(payload, null, 2);
  const timestamps = {};
  const claims = [];
  for (const key of ['exp', 'iat', 'nbf']) {
    if (typeof payload[key] === 'number' && Number.isFinite(payload[key])) {
      const claim = formatJwtClaim(key, payload[key], nowMs);
      if (claim) {
        timestamps[key] = claim;
        claims.push(claim);
      }
    }
  }
  const decoded = `── header ──\n${headerPretty}\n\n── payload ──\n${payloadPretty}`;
  return {
    kind: 'jwt',
    label: 'JWT',
    input: text,
    decoded,
    header,
    payload,
    headerPretty,
    payloadPretty,
    alg,
    algNoneWarning,
    timestamps,
    claims,
    editable,
  };
}

function isQueryLikePlus(text) {
  if (/\s/.test(text) || !text.includes('+')) return false;
  if (!text.includes('=') && !text.includes('&')) return false;
  return /(?:^|[?&=])[^=&\s]*\+/.test(text);
}

function tryUrl(text, editable) {
  const hasPct = PCT_RE.test(text);
  const queryPlus = !text.includes('_') && !text.includes('-') && isQueryLikePlus(text);
  if (!hasPct && !queryPlus) return null;
  const prepared = queryPlus ? text.replace(/\+/g, ' ') : text;
  let decoded;
  try {
    decoded = decodeURIComponent(prepared);
  } catch (e) {
    return null;
  }
  if (decoded === text || !isPrintableText(decoded)) return null;
  return {
    kind: 'url',
    label: 'URL',
    input: text,
    decoded,
    editable,
  };
}

function tryBase64(text, editable) {
  if (text.length < 4 || text.length % 4 === 1) return null;
  const isStd = B64_STD_RE.test(text);
  const isUrl = B64_URL_RE.test(text);
  if (!isStd && !isUrl) return null;
  if (!text.includes('=') && !text.includes('+') && !text.includes('/')) {
    if (PLAIN_WORD_RE.test(text)) return null;
  }
  const bytes = decodeBase64Bytes(text, { strictBits: true });
  const decoded = decodeUtf8Strict(bytes);
  if (!decoded || decoded === text || !isPrintableText(decoded)) return null;

  // Avoid false-positive Base64 decoding of pure hex tokens when Base64 yields non-ASCII noise.
  if (HEX_PURE_RE.test(text) && text.length >= 6 && text.length % 2 === 0 && /[^\x09\x0a\x0d\x20-\x7e]/.test(decoded)) {
    return null;
  }

  // The alphabets overlap; only '-' / '_' distinguish Base64URL from Base64.
  const hasUrlChars = text.includes('-') || text.includes('_');
  const urlSemantic = !text.includes('=') && /^(?:https?:\/\/|wss?:\/\/)/i.test(decoded.trim());
  const trimmed = decoded.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const parsed = JSON.parse(trimmed);
      if (typeof parsed === 'object' && parsed !== null) {
        return {
          kind: 'base64',
          subkind: 'json',
          label: hasUrlChars ? 'Base64URL → JSON' : 'Base64 → JSON',
          input: text,
          decoded: JSON.stringify(parsed, null, 2),
          rawDecoded: decoded,
          editable,
        };
      }
    } catch (e) {
      // Not valid JSON; treat as plain decoded text.
    }
  }

  return {
    kind: 'base64',
    subkind: 'text',
    label: hasUrlChars ? 'Base64URL' : 'Base64',
    input: text,
    decoded,
    editable,
  };
}

function tryHex(text, editable) {
  const hex = (text.startsWith('0x') || text.startsWith('0X')) ? text.slice(2) : text;
  if (hex.length < 6 || hex.length % 2 !== 0 || !HEX_PURE_RE.test(hex)) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  const decoded = decodeUtf8Strict(bytes);
  if (!decoded || decoded === text || !isPrintableText(decoded)) return null;
  return {
    kind: 'hex',
    label: 'Hex',
    input: text,
    decoded,
    editable,
  };
}

function decodeHtmlEntityMatch(full, decStr, hexStr, nameStr) {
  if (decStr || hexStr) {
    const cp = decStr ? Number.parseInt(decStr, 10) : Number.parseInt(hexStr, 16);
    if (!Number.isInteger(cp) || cp <= 0 || cp > 0x10ffff) return full;
    if (cp >= 0xd800 && cp <= 0xdfff) return full;
    if (cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) return full;
    if (cp >= 0x7f && cp <= 0x9f) return full;
    return String.fromCodePoint(cp);
  }
  if (nameStr && Object.prototype.hasOwnProperty.call(NAMED_HTML_ENTITIES, nameStr)) {
    return NAMED_HTML_ENTITIES[nameStr];
  }
  const lower = nameStr ? nameStr.toLowerCase() : '';
  if (lower && Object.prototype.hasOwnProperty.call(NAMED_HTML_ENTITIES, lower)) {
    return NAMED_HTML_ENTITIES[lower];
  }
  return full;
}

function tryHtmlEntities(text, editable) {
  if (!text.includes('&') || !text.includes(';')) return null;
  HTML_ENTITY_RE.lastIndex = 0;
  if (!HTML_ENTITY_RE.test(text)) return null;
  HTML_ENTITY_RE.lastIndex = 0;
  const decoded = text.replace(HTML_ENTITY_RE, decodeHtmlEntityMatch);
  if (decoded === text || !isPrintableText(decoded)) return null;
  return {
    kind: 'html',
    label: 'HTML',
    input: text,
    decoded,
    editable,
  };
}

function tryTimestamp(text, nowMs, editable) {
  let ms = null;
  let unit = '';
  if (/^\d{10}$/.test(text)) {
    ms = Number(text) * 1000;
    unit = 'seconds';
  } else if (/^\d{13}$/.test(text)) {
    ms = Number(text);
    unit = 'milliseconds';
  } else {
    return null;
  }
  if (!Number.isFinite(ms) || ms < MIN_TS_MS || ms > MAX_TS_MS) return null;
  const iso = new Date(ms).toISOString();
  const relative = formatRelative(ms, nowMs);
  return {
    kind: 'timestamp',
    label: 'Timestamp',
    input: text,
    unit,
    ms,
    iso,
    relative,
    decoded: `${iso} (${relative})`,
    editable,
  };
}

export function analyzeSelection(rawText, { editable = false, nowMs = Date.now() } = {}) {
  if (typeof rawText !== 'string') return null;
  const text = rawText.trim();
  if (text.length < MIN_LEN || text.length > MAX_LEN) return null;
  const edit = !!editable;

  return (
    tryJwt(text, nowMs, edit) ||
    tryUrl(text, edit) ||
    tryBase64(text, edit) ||
    tryHex(text, edit) ||
    tryHtmlEntities(text, edit) ||
    tryTimestamp(text, nowMs, edit) ||
    null
  );
}

export function quickEncode(rawText, op) {
  if (typeof rawText !== 'string' || rawText.length === 0 || rawText.length > MAX_LEN) return null;
  if (op === 'urlencode') {
    try {
      return encodeURIComponent(rawText);
    } catch (e) {
      return null;
    }
  }
  if (op === 'base64encode') {
    const bytes = utf8Encoder.encode(rawText);
    let out = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const b0 = bytes[i];
      const has1 = i + 1 < bytes.length;
      const has2 = i + 2 < bytes.length;
      const b1 = has1 ? bytes[i + 1] : 0;
      const b2 = has2 ? bytes[i + 2] : 0;
      const n = (b0 << 16) | (b1 << 8) | b2;
      out += B64_ALPHA[(n >> 18) & 0x3f];
      out += B64_ALPHA[(n >> 12) & 0x3f];
      out += has1 ? B64_ALPHA[(n >> 6) & 0x3f] : '=';
      out += has2 ? B64_ALPHA[n & 0x3f] : '=';
    }
    return out;
  }
  return null;
}
