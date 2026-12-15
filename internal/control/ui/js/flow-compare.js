// flow-compare.js — the "Compare" evidence render: prove that a changed request
// still gets the same response (IDOR / broken access control).
//
// Pure half (top, no DOM, no imports, unit-tested under `node --test`): the PNG
// GET, the attach body fields and the preview entry point.
//
//   GET /api/render/flow-compare.png?a=&b=[&labelA=][&labelB=][&ignore=0][&side=]
//   POST /api/findings/{id}/evidence-render {kind:'flow-compare', flowIdA,
//        flowIdB, labelA?, labelB?, ignoreVolatile, side, caption, role}
//
// Ignoring volatile values (Date, request id, ISO timestamps, csrf) is the
// default — the verdict is about the response, not the clock — so the GET only
// carries `ignore=0` when the operator turns it off, and `side` only when it is
// not the server's 'both'. Labels are operator text and always percent-encoded.
//
// DOM half (bottom): the option row the shared evidence-render modal mounts for
// this one kind. Every string is a text node; nothing here uses innerHTML.

export const COMPARE_LABEL_MAX = 60;
export const COMPARE_SIDES = ['both', 'req', 'res'];

// compareIds validates the pair the way diffPreview does: two different,
// positive, safe flow ids, in the order the caller gave.
export function compareIds(a, b) {
  const x = Number(a), y = Number(b);
  if (![x, y].every((n) => Number.isSafeInteger(n) && n > 0) || x === y) throw new Error('choose two different flows');
  return [x, y];
}

// compareLabel flattens whitespace (a label is drawn on one line) and caps it.
export const compareLabel = (v) => String(v == null ? '' : v).replace(/\s+/g, ' ').trim().slice(0, COMPARE_LABEL_MAX);

// compareSide accepts only the two single-side values; anything else is both.
export const compareSide = (v) => (v === 'req' || v === 'res' ? v : 'both');

// compareURL builds the PNG GET from two ids. Ids are numbers, so they need no
// encoding; labels are operator text and must be encoded.
export function compareURL(a, b, { labelA = '', labelB = '', ignoreVolatile = true, side = 'both' } = {}) {
  const [x, y] = compareIds(a, b);
  let url = '/api/render/flow-compare.png?a=' + x + '&b=' + y;
  const la = compareLabel(labelA), lb = compareLabel(labelB);
  if (la) url += '&labelA=' + encodeURIComponent(la);
  if (lb) url += '&labelB=' + encodeURIComponent(lb);
  if (ignoreVolatile === false) url += '&ignore=0';
  const s = compareSide(side);
  if (s !== 'both') url += '&side=' + s;
  return url;
}

// compareRequestURL turns the preview params back into the GET. The pair comes
// from params (a/b), never from params.url, so a stale url cannot make the
// labels and options describe a different pair of flows than the one drawn.
export const compareRequestURL = (params = {}, opts = {}) => compareURL(
  params.a != null ? params.a : params.flowIdA,
  params.b != null ? params.b : params.flowIdB,
  { labelA: params.labelA, labelB: params.labelB, ignoreVolatile: (opts || {}).ignoreVolatile !== false, side: (opts || {}).side },
);

// compareAttachFields is the extra POST body for this kind: the pair and labels
// travel in params.attach, the two switches travel with the options.
export function compareAttachFields(params = {}, opts = {}) {
  const o = opts || {};
  const out = { ignoreVolatile: o.ignoreVolatile !== false, side: compareSide(o.side) };
  const la = compareLabel(params.labelA), lb = compareLabel(params.labelB);
  if (la) out.labelA = la;
  if (lb) out.labelB = lb;
  return out;
}

// comparePreview opens the proof for two flows: request A beside request B,
// response A beside response B, changed lines highlighted, verdict on top. The
// optional labels name the identities, so the picture reads without the
// surrounding conversation ("User A (owner)" / "User B (other user)").
export const comparePreview = (a, b, { labelA = '', labelB = '' } = {}) => {
  const [x, y] = compareIds(a, b);
  const la = compareLabel(labelA), lb = compareLabel(labelB);
  const params = { id: x + '-' + y, a: x, b: y, url: compareURL(x, y, { labelA: la, labelB: lb }), attach: { flowIdA: x, flowIdB: y } };
  if (la) params.labelA = la;
  if (lb) params.labelB = lb;
  return { kind: 'flow-compare', params };
};

/* ---- DOM: the option row ---- */

const mk = (doc, tag, className, text) => {
  const el = doc.createElement(tag);
  if (className) el.className = className;
  if (text != null) el.textContent = text;
  return el;
};

// createCompareControls builds the group (the volatile-values switch, the side
// selector and the two identity labels) and returns its parts for wiring.
export function createCompareControls(doc) {
  const el = mk(doc, 'div', 'evr-compare');
  el.id = 'evRenderCompare';
  el.hidden = true;

  const ignoreRow = mk(doc, 'label', 'evr-option');
  const ignore = mk(doc, 'input');
  ignore.type = 'checkbox';
  ignore.id = 'evRenderIgnore';
  ignore.checked = true;
  ignoreRow.append(ignore, ' Ignore volatile values (dates, request ids, CSRF)');

  const sideField = mk(doc, 'label', 'evr-field');
  const side = mk(doc, 'select', 'btn btn-field');
  side.id = 'evRenderSide';
  side.setAttribute('aria-label', 'Show requests, responses, or both');
  [['both', 'Requests and responses'], ['req', 'Requests only'], ['res', 'Responses only']].forEach(([value, text]) => {
    const option = mk(doc, 'option', null, text);
    option.value = value;
    side.append(option);
  });
  sideField.append(mk(doc, 'span', null, 'Show'), side);

  const labelFields = [];
  const labelInputs = [];
  [['A', 'User A (owner)'], ['B', 'User B (other user)']].forEach(([tag, placeholder]) => {
    const field = mk(doc, 'label', 'evr-field evr-field-grow');
    const input = mk(doc, 'input', 'btn-field');
    input.type = 'text';
    input.id = 'evRenderLabel' + tag;
    input.maxLength = COMPARE_LABEL_MAX;
    input.placeholder = placeholder;
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.setAttribute('aria-label', 'Label drawn beside flow ' + tag);
    field.append(mk(doc, 'span', null, 'Label ' + tag), input);
    labelFields.push(field);
    labelInputs.push(input);
  });

  el.append(ignoreRow, sideField, ...labelFields);
  return { el, ignore, side, labelA: labelInputs[0], labelB: labelInputs[1] };
}

// mountCompareOptions wires the controls into the shared modal and returns a
// small controller. `onChange` receives {params?, opts?}; the caller applies it
// to its own session and re-renders, so this module never mutates session state.
export function mountCompareOptions({ doc, host, onChange }) {
  const refs = createCompareControls(doc);
  host.append(refs.el);
  let timer = null;
  let last = { labelA: '', labelB: '' };
  const current = () => ({ labelA: refs.labelA.value, labelB: refs.labelB.value });
  const applyLabels = () => {
    clearTimeout(timer);
    timer = null;
    const next = current();
    if (next.labelA === last.labelA && next.labelB === last.labelB) return;
    last = next;
    onChange({ params: next });
  };
  // Typing re-renders after a pause; blur or Enter applies at once.
  const scheduleLabels = () => {
    clearTimeout(timer);
    timer = setTimeout(applyLabels, 300);
  };
  refs.ignore.addEventListener('change', () => onChange({ opts: { ignoreVolatile: refs.ignore.checked } }));
  refs.side.addEventListener('change', () => onChange({ opts: { side: compareSide(refs.side.value) } }));
  for (const input of [refs.labelA, refs.labelB]) {
    input.addEventListener('input', scheduleLabels);
    input.addEventListener('change', applyLabels);
  }
  return {
    el: refs.el,
    refs,
    // sync mirrors the session into the form once per open — never per render,
    // so the re-render a label's own debounce triggers cannot clobber typing.
    sync(params = {}, opts = {}) {
      refs.labelA.value = params.labelA || '';
      refs.labelB.value = params.labelB || '';
      last = current();
      refs.ignore.checked = (opts || {}).ignoreVolatile !== false;
      refs.side.value = compareSide((opts || {}).side);
    },
    dispose() {
      clearTimeout(timer);
      timer = null;
    },
  };
}
