// proxy-exposure-model.js — the open-proxy warning, read from the server's
// readiness report. The server decides (the advisory proxy_exposure check) and
// this module only words the verdict, so the Settings chip, the inline note
// under the listener list and the Connection popover cannot disagree about what
// is open to the network.
//
// The check exists only while a listener is reachable without a proxy
// credential; `ok: false` means at least one listener is. `addrs` names the
// reachable listeners, so the UI shows the address the server actually judged
// instead of re-deriving it from the settings form.

export const PROXY_EXPOSURE_CHECK = 'proxy_exposure';

// proxyExposureModel(report) -> {open, text, detail, fix, addrs}.
// A missing check (older server, failed read) is "nothing known": it never
// warns, and it never claims the proxy is closed either.
export function proxyExposureModel(report) {
  const checks = report && Array.isArray(report.checks) ? report.checks : [];
  const check = checks.find((c) => c && c.id === PROXY_EXPOSURE_CHECK) || null;
  const open = !!(check && check.ok === false);
  const addrs = open && check && Array.isArray(check.addrs)
    ? check.addrs.filter((a) => typeof a === 'string' && a.trim() !== '')
    : [];
  return {
    open,
    text: open ? 'open to the network' : '',
    detail: (check && typeof check.detail === 'string' && check.detail) || '',
    fix: (check && typeof check.fix === 'string' && check.fix) || '',
    addrs,
  };
}

// proxyExposureWarningText is the sentence under the listener list. It names the
// reachable addresses the server reported; without one it still says what is
// wrong rather than inventing an address.
export function proxyExposureWarningText(addrs) {
  const list = (Array.isArray(addrs) ? addrs : []).filter((a) => typeof a === 'string' && a.trim() !== '');
  const reach = list.length ? list.join(', ') : 'this listener';
  return 'This listener is reachable from the network without authentication. Anyone who can reach '
    + reach + ' can send requests through this machine.';
}
