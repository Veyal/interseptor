// settings-appearance.js — the Appearance section: theme (System / Dark / Light /
// High contrast), density, the single-key shortcuts switch and hint visibility.
// Everything is a per-browser preference; storage is wrapped because it can throw.
import { $, $$, setSeg, setDensity, getDensity } from './core.js';
import { readSingleKeyPref } from './keys.js';
// The switch goes through keyboard.js so its cached state, the shortcut sheet's
// checkbox and every listener of SINGLE_KEY_EVENT stay in step with Settings.
import { setSingleKeyShortcuts, SINGLE_KEY_EVENT } from './keyboard.js';
import {
  normalizeThemeChoice, themeAttribute, themeStoragePlan, normalizeDensityChoice, readHintsPref, writeHintsPref,
  readHexViewPref, writeHexViewPref,
  readJsonViewPref, writeJsonViewPref,
  readParamsViewPref, writeParamsViewPref,
  readQuickDecodePref, writeQuickDecodePref,
  readFlowDrawerLayoutPref, writeFlowDrawerLayoutPref, themeToggleLabel,
} from './settings-model.js';

const INSPECTOR_VIEW_SWITCHES = [
  { id: 'hexViewSwitch', read: readHexViewPref, write: writeHexViewPref, events: ['hexviewchange', 'inspectorviewchange'], on: 'Hex view is on', off: 'Hex view is off' },
  { id: 'jsonViewSwitch', read: readJsonViewPref, write: writeJsonViewPref, events: ['inspectorviewchange'], on: 'JSON view is on', off: 'JSON view is off' },
  { id: 'paramsViewSwitch', read: readParamsViewPref, write: writeParamsViewPref, events: ['inspectorviewchange'], on: 'Params view is on', off: 'Params view is off' },
  { id: 'quickDecodeSwitch', read: readQuickDecodePref, write: writeQuickDecodePref, events: ['quickdecodechange'], on: 'Inline quick-decode on selection is on', off: 'Inline quick-decode on selection is off' },
];

const root = document.documentElement;
const prefersLight = () => { try { return window.matchMedia('(prefers-color-scheme: light)').matches; } catch (e) { return false; } };
const storedTheme = () => { try { return localStorage.getItem('theme'); } catch (e) { return null; } };

export function currentThemeChoice() { return normalizeThemeChoice(storedTheme()); }

function applyThemeChoice(choice) {
  const attr = themeAttribute(choice, prefersLight());
  if (attr) root.setAttribute('data-theme', attr); else root.removeAttribute('data-theme');
  setToggleIcon(attr === 'light' || attr === 'hc' ? attr : 'dark');
}

// The topbar toggle shows the sun in light theme and the moon otherwise. Its
// accessible name and tooltip say which theme is applied, so this is the one
// place a theme change from Settings re-labels it; app.js's boot/toggle path
// writes the same wording (its literal is pinned by ui_review_a11y_test.go).
function setToggleIcon(theme) {
  const toggle = $('#themeToggle');
  if (!toggle) return;
  const name = theme === 'light' ? 'sun' : 'moon';
  const label = themeToggleLabel(theme);
  toggle.setAttribute('aria-label', label);
  toggle.title = label;
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS(NS, 'use');
  use.setAttribute('href', '#i-' + name);
  svg.appendChild(use);
  toggle.replaceChildren(svg);
}

export function setThemeChoice(choice) {
  const plan = themeStoragePlan(choice);
  try { if (plan.action === 'remove') localStorage.removeItem('theme'); else localStorage.setItem('theme', plan.value); } catch (e) { /* not persisted */ }
  applyThemeChoice(choice);
  syncAppearance();
}

function syncSwitch(id, on, onText, offText) {
  const b = $('#' + id);
  if (!b) return;
  b.setAttribute('aria-pressed', on ? 'true' : 'false');
  b.classList.toggle('on', on);
  b.textContent = on ? onText : offText;
}

export function syncAppearance() {
  const theme = currentThemeChoice();
  $$('#themeSeg button').forEach((b) => setSeg(b, b.dataset.themeChoice === theme));
  const density = normalizeDensityChoice(getDensity());
  $$('#densitySeg button').forEach((b) => setSeg(b, b.dataset.densityChoice === density));
  const flowLayout = readFlowDrawerLayoutPref();
  $$('#flowDrawerLayoutSeg button').forEach((b) => setSeg(b, b.dataset.flowLayout === flowLayout));
  syncSwitch('singleKeySwitch', readSingleKeyPref(), 'Single-key shortcuts are on', 'Single-key shortcuts are off');
  syncSwitch('hintsSwitch', readHintsPref(), 'Hints are on', 'Hints are off');
  INSPECTOR_VIEW_SWITCHES.forEach((s) => syncSwitch(s.id, s.read(), s.on, s.off));
}

function applyHints() { root.setAttribute('data-hints', readHintsPref() ? 'on' : 'off'); }

function wire() {
  $$('#themeSeg button').forEach((b) => { b.onclick = () => setThemeChoice(b.dataset.themeChoice); });
  $$('#densitySeg button').forEach((b) => { b.onclick = () => { setDensity(b.dataset.densityChoice); syncAppearance(); }; });
  $$('#flowDrawerLayoutSeg button').forEach((b) => {
    b.onclick = () => {
      writeFlowDrawerLayoutPref(b.dataset.flowLayout);
      syncAppearance();
      window.dispatchEvent(new CustomEvent('flowdrawerlayoutchange', { detail: b.dataset.flowLayout }));
    };
  });
  const keys = $('#singleKeySwitch');
  if (keys) keys.onclick = () => { setSingleKeyShortcuts(!readSingleKeyPref()); syncAppearance(); };
  document.addEventListener(SINGLE_KEY_EVENT, syncAppearance);
  const hints = $('#hintsSwitch');
  if (hints) hints.onclick = () => { writeHintsPref(!readHintsPref()); applyHints(); syncAppearance(); };
  INSPECTOR_VIEW_SWITCHES.forEach((s) => {
    const btn = $('#' + s.id);
    if (!btn) return;
    btn.onclick = () => {
      const next = !s.read();
      s.write(next);
      syncAppearance();
      s.events.forEach((ev) => window.dispatchEvent(new CustomEvent(ev, { detail: next })));
    };
  });
  // System follows the OS live; the topbar toggle and other writers change data-theme.
  try {
    window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => { if (currentThemeChoice() === 'system') applyThemeChoice('system'); syncAppearance(); });
  } catch (e) { /* matchMedia unavailable */ }
  new MutationObserver(syncAppearance).observe(root, { attributes: true, attributeFilter: ['data-theme'] });
  window.addEventListener('densitychange', syncAppearance);
  window.addEventListener('hexviewchange', syncAppearance);
  window.addEventListener('inspectorviewchange', syncAppearance);
}

applyHints();
wire();
syncAppearance();
