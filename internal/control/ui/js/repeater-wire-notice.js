// repeater-wire-notice.js — the Repeater line that says what a normal send
// changes about the request a tester typed, and offers the headers-as-typed
// path (POST /api/repeater/send with rawHeaders:true).
//
// It is a sibling of the header editor: it lists the differences the pure model
// (js/repeater-wire-model.js) reports, disappears once the tab sends as typed,
// and can be dismissed per tab. It only reports; every promise it shows is
// asserted against a raw-socket origin in internal/sender and
// internal/control.
import { repeaterWireDifferences } from './repeater-wire-model.js';

const $ = (selector) => document.querySelector(selector);

export function wireRepeaterWireNotice({ repCur, setOption, sendBody }) {
  const field = $('#repHeaders') ? $('#repHeaders').closest('.rep-field-headers') : null;
  if (!field || !field.parentNode || $('#repWireNotice')) return null;

  const box = document.createElement('div');
  box.id = 'repWireNotice';
  box.className = 'rep-wire-notice';
  box.setAttribute('role', 'status');
  box.hidden = true;
  box.innerHTML = '<div class="rep-wire-notice-body">'
    + '<p class="rep-wire-notice-title">Go will change this request on the wire:</p>'
    + '<ul class="rep-wire-notice-list"></ul>'
    + '</div>'
    + '<div class="rep-wire-notice-actions">'
    + '<button type="button" class="btn xs" id="repWireUseTyped" title="Send this tab\'s header lines exactly as typed">Send headers as typed</button>'
    + '<button type="button" class="btn xs rep-wire-notice-x" id="repWireDismiss" title="Dismiss this notice" aria-label="Dismiss the wire difference notice"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-close"/></svg></button>'
    + '</div>';
  field.parentNode.insertBefore(box, field);

  const list = box.querySelector('.rep-wire-notice-list');
  const useTyped = box.querySelector('#repWireUseTyped');
  const dismiss = box.querySelector('#repWireDismiss');

  function sync() {
    const tab = repCur();
    if (!tab) {
      box.hidden = true;
      return;
    }
    const verbatim = tab.options && tab.options.rawHeaders === true;
    if (verbatim || tab.wireNoticeDismissed) {
      box.hidden = true;
      return;
    }
    const result = repeaterWireDifferences({
      method: $('#repMethod') ? $('#repMethod').value : tab.method,
      headers: $('#repHeaders') ? $('#repHeaders').value : tab.headers,
      body: sendBody ? sendBody(tab) : null,
      identity: (tab.options && tab.options.identity) || '',
    });
    if (!result.items.length) {
      box.hidden = true;
      return;
    }
    list.replaceChildren(...result.items.map((item) => {
      const li = document.createElement('li');
      li.textContent = item.text;
      if (item.verdict === 'refused' || item.verdict === 'blocked' || item.verdict === 'no-verbatim') {
        li.dataset.verdict = item.verdict;
      }
      return li;
    }));
    useTyped.hidden = !result.canSendAsTyped;
    box.hidden = false;
  }

  useTyped.addEventListener('click', () => {
    const tab = repCur();
    if (!tab || !setOption) return;
    setOption('rawHeaders', true);
    sync();
    useTyped.blur();
  });
  dismiss.addEventListener('click', () => {
    const tab = repCur();
    if (tab) tab.wireNoticeDismissed = true;
    box.hidden = true;
    const send = $('#repSend');
    if (send) send.focus();
  });

  return { sync };
}
