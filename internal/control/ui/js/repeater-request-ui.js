import { defaultRepeaterOptions, normalizeRepeaterOptions, repeaterOptionBadges } from './repeater-options-model.js';
import { toggleGetPost } from './repeater-transform-model.js';

const $ = (selector) => document.querySelector(selector);
const fields = ['identity', 'http2', 'followRedirects', 'maxRedirects', 'verifyTls', 'serverName', 'timeoutMs', 'rawHeaders'];

// The headers-as-typed switch is appended here rather than to index.html: the
// popover is the one place that reads its own fields, and this keeps the
// per-tab option list in a single file.
const RAW_HEADERS_SWITCH = '<label><input type="checkbox" data-option="rawHeaders" aria-label="Send headers as typed"> Send headers as typed</label>'
  + '<p class="rep-option-note hint">Writes your header lines in the order and case you typed, over HTTP/1.1; still adds Host, Content-Length and Connection: close when missing, rebuilds the request line from the URL, and skips session headers, the login macro and an Identity.</p>';

export function wireRepeaterRequestUI({ repCur, repSaveEditor, repPersistDebounced, repRefreshHL, toast, api, onOptionsChange }) {
  const optionsButton = $('#repOptionsBtn');
  const popover = $('#repOptionsPopover');
  const badges = $('#repOptionBadges');
  const transformButton = $('#repToggleMethod');
  if (!optionsButton || !popover || !badges || !transformButton) return null;

  if (!popover.querySelector('[data-option="rawHeaders"]')) {
    popover.insertAdjacentHTML('beforeend', RAW_HEADERS_SWITCH);
  }

  let identitiesPromise;
  async function loadIdentities() {
    if (!identitiesPromise) identitiesPromise = api('/api/authz').then((result) => {
      const list = result.identities || [];
      return list.map((entry) => typeof entry === 'string' ? { name: entry } : entry).filter((entry) => entry && entry.name);
    }).catch(() => []);
    return identitiesPromise;
  }

  function sync(tab) {
    if (!tab) return;
    tab.options = normalizeRepeaterOptions(tab.options);
    badges.replaceChildren(...repeaterOptionBadges(tab.options).map((badge) => {
      const node = document.createElement('span');
      node.className = 'rep-option-badge';
      node.textContent = badge.label;
      node.title = badge.title;
      return node;
    }));
    optionsButton.setAttribute('aria-expanded', String(!popover.hidden));
    for (const key of fields) {
      const input = popover.querySelector(`[data-option="${key}"]`);
      if (!input) continue;
      if (input.type === 'checkbox') input.checked = tab.options[key] === true;
      else if (key !== 'identity' || input.options.length > 1) input.value = String(tab.options[key] ?? '');
    }
    const method = String(tab.method || 'GET').toUpperCase();
    transformButton.hidden = !['GET', 'POST'].includes(method);
    transformButton.title = method === 'GET' ? 'Convert GET to POST' : 'Convert POST to GET';
    transformButton.setAttribute('aria-label', transformButton.title);
    transformButton.textContent = method === 'GET' ? 'GET ↔ POST' : 'POST ↔ GET';
  }

  function saveOptions() {
    const tab = repCur();
    if (!tab) return;
    const next = defaultRepeaterOptions();
    for (const key of fields) {
      const input = popover.querySelector(`[data-option="${key}"]`);
      if (input) next[key] = input.type === 'checkbox' ? input.checked : input.value;
    }
    tab.options = normalizeRepeaterOptions(next);
    sync(tab);
    repPersistDebounced();
    if (onOptionsChange) onOptionsChange(tab);
  }

  // setOption writes one per-tab option and persists it through the same path as
  // the popover, so a control elsewhere (the wire notice) cannot drift from it.
  function setOption(key, value) {
    const tab = repCur();
    if (!tab) return;
    tab.options = normalizeRepeaterOptions({ ...normalizeRepeaterOptions(tab.options), [key]: value });
    sync(tab);
    repPersistDebounced();
    if (onOptionsChange) onOptionsChange(tab);
  }

  popover.addEventListener('change', (event) => {
    if (event.target.matches('[data-option]')) saveOptions();
  });
  optionsButton.addEventListener('click', async () => {
    const opening = popover.hidden;
    popover.hidden = !opening;
    optionsButton.setAttribute('aria-expanded', String(opening));
    if (!opening) return;
    const identities = await loadIdentities();
    const select = popover.querySelector('[data-option="identity"]');
    if (select) {
      const selected = repCur()?.options?.identity || '';
      select.replaceChildren(new Option('Default', ''));
      for (const identity of identities) select.add(new Option(identity.name, identity.name));
      select.value = selected;
    }
  });
  transformButton.addEventListener('click', () => {
    const tab = repCur();
    if (!tab) return;
    repSaveEditor();
    const changed = toggleGetPost({ method: $('#repMethod').value, url: $('#repUrl').value, headers: $('#repHeaders').value, body: $('#repBody').value });
    if (!changed.ok) { toast(changed.reason, 'warn'); return; }
    tab.method = changed.method;
    tab.url = changed.url;
    tab.headers = changed.headers;
    tab.body = changed.body;
    tab.reqView = 'raw';
    $('#repMethod').value = changed.method;
    $('#repUrl').value = changed.url;
    $('#repHeaders').value = changed.headers;
    $('#repBody').value = changed.body;
    repSaveEditor({ operatorEdit: true });
    repRefreshHL();
    sync(tab);
    repPersistDebounced();
    $('#repUrl').focus();
  });

  document.addEventListener('click', (event) => {
    if (!popover.hidden && !popover.contains(event.target) && !optionsButton.contains(event.target)) {
      popover.hidden = true;
      optionsButton.setAttribute('aria-expanded', 'false');
    }
  });
  popover.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      popover.hidden = true;
      optionsButton.setAttribute('aria-expanded', 'false');
      optionsButton.focus();
    }
  });
  return { sync, setOption };
}
