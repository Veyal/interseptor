// proxy-exposure.js — the "open to the network" warning, in the two places that
// carry it: the note under the listener list in Settings → Proxy & network, and
// the row in the Connection popover (through connection.js). Both are fed by
// proxy-exposure-model.js from the server's advisory readiness check, so the
// wording and the decision stay server-owned.
//
// It never blocks and never toasts: phone testing over a LAN is a legitimate
// setup, so an open listener is a caution the operator can accept, not an error.
import { api } from './core.js';
import { proxyExposureModel, proxyExposureWarningText } from './proxy-exposure-model.js';
import { setProxyExposure } from './connection.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
let paintEpoch = 0;

// alertIcon draws the same sprite warning triangle the Settings health chip uses.
function alertIcon() {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', '#i-alert');
  svg.appendChild(use);
  return svg;
}

// focusProxyAuth takes the operator to the one control that closes the listener
// without changing the bind address. Instant scrolling keeps reduced-motion
// preferences intact.
function focusProxyAuth() {
  const toggle = document.getElementById('proxyAuthToggle');
  if (!toggle) return;
  toggle.scrollIntoView({ block: 'center' });
  toggle.focus({ preventScroll: true });
}

function setupButton() {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn xs u-ml-2';
  btn.textContent = 'Set up proxy authentication';
  btn.addEventListener('click', focusProxyAuth);
  return btn;
}

function paintSettingsWarning(model) {
  const host = document.getElementById('proxyExposureWarning');
  if (!host) return;
  host.textContent = '';
  host.hidden = !model.open;
  if (!model.open) return;
  const text = document.createElement('span');
  text.textContent = proxyExposureWarningText(model.addrs);
  // Space text nodes keep the sentence and the button from running together
  // when a screen reader reads the paragraph as one string.
  host.append(alertIcon(), document.createTextNode(' '), text, document.createTextNode(' '), setupButton());
}

// paintProxyExposure renders the verdict everywhere it appears.
export function paintProxyExposure(model) {
  paintSettingsWarning(model);
  setProxyExposure(model);
}

// refreshProxyExposure re-reads the readiness report and repaints. Called after
// settings are applied (boot, listener rebind, proxy-auth save) so the warning
// appears and disappears without a reload.
export async function refreshProxyExposure() {
  const epoch = ++paintEpoch;
  let report;
  try {
    report = await api('/api/readiness');
  } catch (e) {
    return; // keep the last painted state; the next settings load retries
  }
  if (epoch !== paintEpoch) return;
  paintProxyExposure(proxyExposureModel(report));
}
