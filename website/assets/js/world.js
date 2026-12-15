/* Interseptor world camera engine (public API: window.InterseptorWorld).
   One rAF loop drives everything; only transform / opacity / filter are ever animated, and the
   only style writes are --px/--py/--sy/--po-x/--po-y on .world plus style.transform on
   .world-stage. All cancelable listeners are passive. Under prefers-reduced-motion there is no pointer tilt,
   no parallax and no scroll dolly; flyTo jumps straight to its pose and still fires its event.
   The scroll dolly is normalised to the document height, so depth keeps changing all the way
   down long pages instead of saturating at a fixed pixel cap.

   Camera poses come from an element with [data-cam]:
     --cam-x  px|vw|vh|vmin|vmax|%   camera moves right (world slides left), default 0px
     --cam-y  px|vw|vh|vmin|vmax|%   camera moves down (world slides up), default 0px
     --cam-z  px|vw|vh|vmin|vmax|%   camera dollies in / world grows, default 0px
     --cam-ry deg|rad|turn|grad      camera yaws right (stage rotateY), default 0deg
   Values without a unit are px (or deg for --cam-ry). They are clamped to +-75vw/vh, z in
   [-500, 400] px and ry in [-40, 40] deg. --cam-* are read with getComputedStyle, so they may
   sit on the target or be inherited from an ancestor.

   flyTo(id, opts) resolves the target in this order:
     1. a [data-cam] element whose data-cam attribute equals id;
     2. the element with that id, or its nearest [data-cam] ancestor, or its first [data-cam]
        descendant;
     3. a CSS selector matching an element (with the same nearest/descendant lookup).
   If no target matches, flyTo is a no-op (the returned promise resolves to null).
   opts: { duration?: 800 (clamped to 700..900 ms), instant?: false }. The transition uses
   cubic-bezier(.22,.9,.28,1) and moves the scene root and perspective-origin together.
   Returns a Promise resolved with the event detail (or null) when the flight completes.
   A "world:fly" CustomEvent (detail: { id, target, camera, duration, instant, reason }) is
   dispatched on window when a flight finishes; reset() finishes with reason "reset".
   tilt(x, y): x and y in -1..1, rotates the stage at most 5 deg per axis and takes priority
   over pointer tilt until reset() is called. reset(): animates back to the home pose, drops
   the tilt override and lets pointer tilt resume. */
(function () {
  'use strict';

  var world = document.querySelector('.world');
  var stage = world && world.querySelector('.world-stage');
  if (!world || !stage) return;

  var VERSION = '1.0.0';
  var DEFAULT_MS = 800;
  var EASE = [0.22, 0.9, 0.28, 1];
  var TILT_X = 3.5;           // deg of rotateX at full vertical tilt
  var TILT_Y = 4.5;           // deg of rotateY at full horizontal tilt (<= 6 deg on each axis)
  var TILT_ORIGIN_X = 1.6;    // vw of perspective-origin travel at full horizontal tilt
  var TILT_ORIGIN_Y = 1.2;    // vh of perspective-origin travel at full vertical tilt
  var SCROLL_DOLLY = 0.02;    // camera z px per scrolled px (subtle pull-back)
  var SCROLL_LIMIT = 2000;
  var SMOOTH_MS = 90;
  var DEPTH = 1200;           // keep in sync with --world-perspective in world.css

  var mqReduce = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  var mqHover = window.matchMedia ? window.matchMedia('(hover: hover) and (pointer: fine)') : null;
  function reduced() { return !!(mqReduce && mqReduce.matches); }
  function nowStamp() { return window.performance && performance.now ? performance.now() : Date.now(); }
  function clamp(v, lo, hi) { return v < lo ? lo : v > hi ? hi : v; }
  function finite(v, fallback) { return typeof v === 'number' && isFinite(v) ? v : fallback; }

  function bezier(x1, y1, x2, y2) {
    var cx = 3 * x1, bx = 3 * (x2 - x1) - cx, ax = 1 - cx - bx;
    var cy = 3 * y1, by = 3 * (y2 - y1) - cy, ay = 1 - cy - by;
    function sx(t) { return ((ax * t + bx) * t + cx) * t; }
    function sy(t) { return ((ay * t + by) * t + cy) * t; }
    function dx(t) { return (3 * ax * t + 2 * bx) * t + cx; }
    return function (x) {
      if (x <= 0) return 0;
      if (x >= 1) return 1;
      var t = x, i, err, d;
      for (i = 0; i < 8; i++) {
        err = sx(t) - x;
        if (Math.abs(err) < 1e-5) break;
        d = dx(t);
        if (Math.abs(d) < 1e-6) break;
        t -= err / d;
        if (t < 0) t = 0; else if (t > 1) t = 1;
      }
      return sy(t);
    };
  }
  var ease = bezier(EASE[0], EASE[1], EASE[2], EASE[3]);

  /* ---------- State ---------- */
  var cam = { x: 0, y: 0, z: 0, ry: 0 };       // rendered camera pose
  var flight = null;                            // active transition
  var tilt = { x: 0, y: 0 };                    // rendered tilt, -1..1
  var tiltTo = { x: 0, y: 0 };                  // tilt target, -1..1
  var manualTilt = false;                       // tilt() owns the tilt until reset()
  var raf = 0;
  var lastT = 0;
  var last = { stage: null, po: null, px: null, py: null, sy: null };
  // Scroll-dolly normalisation base, latched (see measureScroll) instead of re-read from
  // document.scrollHeight on every paint, so late-loading content cannot shift the camera
  // mapping mid-scroll.
  var maxScroll = 1;

  function measureScroll() {
    maxScroll = Math.max(1, ((document.documentElement.scrollHeight || 0) - (window.innerHeight || 0)));
  }

  /* ---------- Rendering: camera transform + perspective-origin + layer parallax numbers ---------- */
  function paint() {
    var r = reduced();
    var w = window.innerWidth || 1, h = window.innerHeight || 1;
    var tx = r ? 0 : tilt.x, ty = r ? 0 : tilt.y;
    // Normalise the scroll dolly across the whole document: short pages scroll 1:1 up to
    // SCROLL_LIMIT; longer pages spread the same 0..SCROLL_LIMIT pull-back across their full
    // scroll range, so the depth never freezes partway down a long homepage or guide while
    // the layer parallax (--sy) stays inside the range the world planes were composed for.
    var rawScroll = r ? 0 : clamp(window.scrollY || window.pageYOffset || 0, 0, maxScroll);
    var scroll = maxScroll > SCROLL_LIMIT ? rawScroll * (SCROLL_LIMIT / maxScroll) : rawScroll;
    var tz = cam.z - scroll * SCROLL_DOLLY;

    var stageT =
      'translate3d(' + (-cam.x).toFixed(2) + 'px,' + (-cam.y).toFixed(2) + 'px,' + tz.toFixed(2) + 'px) ' +
      'rotateX(' + (-ty * TILT_X).toFixed(3) + 'deg) ' +
      'rotateY(' + (cam.ry + tx * TILT_Y).toFixed(3) + 'deg)';
    if (stageT !== last.stage) {
      last.stage = stageT;
      stage.style.transform = stageT;
    }

    var poX = cam.x + tx * TILT_ORIGIN_X * w / 100;
    var poY = cam.y + ty * TILT_ORIGIN_Y * h / 100;
    var po = poX.toFixed(1) + 'px ' + poY.toFixed(1) + 'px';
    if (po !== last.po) {
      last.po = po;
      world.style.setProperty('--po-x', poX.toFixed(1) + 'px');
      world.style.setProperty('--po-y', poY.toFixed(1) + 'px');
    }

    var px = tx.toFixed(3), py = ty.toFixed(3), sy = String(Math.round(scroll));
    if (px !== last.px) { last.px = px; world.style.setProperty('--px', px); }
    if (py !== last.py) { last.py = py; world.style.setProperty('--py', py); }
    if (sy !== last.sy) { last.sy = sy; world.style.setProperty('--sy', sy); }
  }

  /* ---------- Flights ---------- */
  function dispatchFly(detail) {
    try {
      window.dispatchEvent(new CustomEvent('world:fly', { detail: detail }));
    } catch (err) {
      var ev = document.createEvent('CustomEvent');
      ev.initCustomEvent('world:fly', false, false, detail);
      window.dispatchEvent(ev);
    }
  }

  function finishFlight(f, instant) {
    if (flight !== f) return;
    flight = null;
    cam.x = f.to.x;
    cam.y = f.to.y;
    cam.z = f.to.z;
    cam.ry = f.to.ry;
    paint();
    var detail = {
      id: f.id,
      target: f.target,
      camera: { x: cam.x, y: cam.y, z: cam.z, ry: cam.ry },
      duration: f.duration,
      instant: !!instant,
      reason: f.reset ? 'reset' : 'flyTo'
    };
    var resolve = f.resolve;
    f.resolve = null;
    if (resolve) resolve(detail);
    dispatchFly(detail);
  }

  function startFlight(to, meta) {
    var i;
    if (flight) {
      var old = flight;
      flight = null;
      if (old.resolve) { var ro = old.resolve; old.resolve = null; ro(null); }
    }
    var f = {
      from: { x: cam.x, y: cam.y, z: cam.z, ry: cam.ry },
      to: { x: to.x, y: to.y, z: to.z, ry: to.ry },
      start: nowStamp(),
      duration: meta.duration,
      id: meta.id,
      target: meta.target,
      reset: !!meta.reset,
      resolve: null
    };
    var promise = typeof Promise === 'function' ? new Promise(function (res) { f.resolve = res; }) : null;
    flight = f;
    if (reduced() || f.duration <= 0) {
      f.duration = 0;
      finishFlight(f, true);
      return promise;
    }
    request();
    return promise;
  }

  function normalizeOpts(opts) {
    var duration = DEFAULT_MS;
    if (typeof opts === 'number') duration = opts;
    else if (opts && typeof opts === 'object') {
      if (opts.instant) duration = 0;
      else if (opts.duration != null) duration = parseFloat(opts.duration);
    }
    duration = finite(duration, DEFAULT_MS);
    if (duration < 0) duration = DEFAULT_MS;
    if (duration > 0) duration = clamp(duration, 700, 900);
    return { duration: duration };
  }

  /* ---------- Reading [data-cam] poses ---------- */
  function parseLength(raw, axis) {
    if (!raw) return 0;
    var s = String(raw).trim().toLowerCase();
    var m = /^(-?(?:\d+\.?\d*|\.\d+))(px|vw|vh|vmin|vmax|%|rem|em)?$/.exec(s);
    if (!m) return 0;
    var n = parseFloat(m[1]), u = m[2] || 'px';
    var w = window.innerWidth || 1, h = window.innerHeight || 1;
    if (u === 'px') return n;
    if (u === 'vw') return n * w / 100;
    if (u === 'vh') return n * h / 100;
    if (u === 'vmin') return n * Math.min(w, h) / 100;
    if (u === 'vmax') return n * Math.max(w, h) / 100;
    if (u === '%') return axis === 'x' ? n * w / 100 : axis === 'y' ? n * h / 100 : n * DEPTH / 100;
    var fs = parseFloat(window.getComputedStyle(document.documentElement).fontSize) || 16;
    return n * fs;
  }

  function parseAngle(raw) {
    if (!raw) return 0;
    var s = String(raw).trim().toLowerCase();
    var m = /^(-?(?:\d+\.?\d*|\.\d+))(deg|rad|turn|grad)?$/.exec(s);
    if (!m) return 0;
    var n = parseFloat(m[1]), u = m[2] || 'deg';
    if (u === 'deg') return n;
    if (u === 'rad') return n * 180 / Math.PI;
    if (u === 'turn') return n * 360;
    return n * 0.9;
  }

  function readPose(el) {
    var cs = window.getComputedStyle(el);
    function raw(name) { return cs.getPropertyValue(name); }
    var w = window.innerWidth || 1, h = window.innerHeight || 1;
    return {
      x: clamp(parseLength(raw('--cam-x'), 'x'), -w * 0.75, w * 0.75),
      y: clamp(parseLength(raw('--cam-y'), 'y'), -h * 0.75, h * 0.75),
      z: clamp(parseLength(raw('--cam-z'), 'z'), -500, 400),
      ry: clamp(parseAngle(raw('--cam-ry')), -40, 40)
    };
  }

  function resolveTarget(id) {
    var i, el;
    if (id == null) return null;
    if (typeof id !== 'string') {
      if (!id || id.nodeType !== 1) return null;
      if (id.hasAttribute && id.hasAttribute('data-cam')) return id;
      var nearNode = id.closest ? id.closest('[data-cam]') : null;
      if (nearNode) return nearNode;
      return id.querySelector ? id.querySelector('[data-cam]') : null;
    }
    var name = id.trim();
    if (!name) return null;
    var nodes = document.querySelectorAll('[data-cam]');
    for (i = 0; i < nodes.length; i++) {
      if (nodes[i].getAttribute('data-cam') === name) return nodes[i];
    }
    el = document.getElementById(name);
    if (el) {
      if (el.hasAttribute('data-cam')) return el;
      var up = el.closest ? el.closest('[data-cam]') : null;
      if (up) return up;
      var inside = el.querySelector ? el.querySelector('[data-cam]') : null;
      return inside || null;
    }
    if (/^[#.[]/.test(name)) {
      try {
        var sel = document.querySelector(name);
        if (sel) {
          if (sel.hasAttribute('data-cam')) return sel;
          var sup = sel.closest ? sel.closest('[data-cam]') : null;
          if (sup) return sup;
          var sin = sel.querySelector ? sel.querySelector('[data-cam]') : null;
          if (sin) return sin;
        }
      } catch (err) { /* invalid selector: no target */ }
    }
    return null;
  }

  /* ---------- Public camera API ---------- */
  function flyTo(id, opts) {
    var target = resolveTarget(id);
    if (!target) return typeof Promise === 'function' ? Promise.resolve(null) : null;
    var pose = readPose(target);
    var o = normalizeOpts(opts);
    var eventId = typeof id === 'string' ? id : (target.id || target.getAttribute('data-cam') || null);
    return startFlight(pose, { duration: o.duration, id: eventId, target: target });
  }

  function setTilt(x, y) {
    var nx = parseFloat(x), ny = parseFloat(y);
    if (!isFinite(nx)) nx = 0;
    if (!isFinite(ny)) ny = 0;
    if (reduced()) return;
    manualTilt = true;
    tiltTo.x = clamp(nx, -1, 1);
    tiltTo.y = clamp(ny, -1, 1);
    request();
  }

  function reset() {
    manualTilt = false;
    tiltTo.x = 0;
    tiltTo.y = 0;
    if (reduced()) { tilt.x = 0; tilt.y = 0; }
    return startFlight({ x: 0, y: 0, z: 0, ry: 0 }, { duration: DEFAULT_MS, id: null, target: null, reset: true });
  }

  window.InterseptorWorld = {
    version: VERSION,
    flyTo: flyTo,
    tilt: setTilt,
    reset: reset
  };

  /* ---------- The single rAF loop ---------- */
  function request() {
    if (!raf) raf = requestAnimationFrame(frame);
  }

  function frame(now) {
    raf = 0;
    if (typeof now !== 'number') now = nowStamp();
    var dt = lastT ? clamp(now - lastT, 0, 64) : 16;
    lastT = now;
    var active = false;
    var r = reduced();

    if (flight) {
      var f = flight;
      if (r) {
        finishFlight(f, true);
      } else {
        var p = f.duration > 0 ? clamp((now - f.start) / f.duration, 0, 1) : 1;
        var e = ease(p);
        cam.x = f.from.x + (f.to.x - f.from.x) * e;
        cam.y = f.from.y + (f.to.y - f.from.y) * e;
        cam.z = f.from.z + (f.to.z - f.from.z) * e;
        cam.ry = f.from.ry + (f.to.ry - f.from.ry) * e;
        if (p >= 1) finishFlight(f, false);
        else active = true;
      }
    }

    if (r) {
      tilt.x = 0; tilt.y = 0;
      tiltTo.x = 0; tiltTo.y = 0;
    } else {
      var dx = tiltTo.x - tilt.x, dy = tiltTo.y - tilt.y;
      if (dx !== 0 || dy !== 0) {
        var k = 1 - Math.exp(-dt / SMOOTH_MS);
        tilt.x += dx * k;
        tilt.y += dy * k;
        if (Math.abs(tiltTo.x - tilt.x) < 0.0008) tilt.x = tiltTo.x;
        if (Math.abs(tiltTo.y - tilt.y) < 0.0008) tilt.y = tiltTo.y;
        if (tilt.x !== tiltTo.x || tilt.y !== tiltTo.y) active = true;
      }
    }

    paint();

    if (active && !r) request();
    else lastT = 0;
  }

  /* ---------- Listeners (all cancelable ones passive) ---------- */
  window.addEventListener('scroll', function () {
    if (reduced()) return;
    request();
  }, { passive: true });

  if (!mqHover || mqHover.matches) {
    window.addEventListener('pointermove', function (e) {
      if (reduced() || manualTilt) return;
      var w = window.innerWidth || 1, h = window.innerHeight || 1;
      tiltTo.x = clamp(e.clientX / w * 2 - 1, -1, 1);
      tiltTo.y = clamp(e.clientY / h * 2 - 1, -1, 1);
      request();
    }, { passive: true });
    var releaseTilt = function () {
      if (manualTilt) return;
      tiltTo.x = 0;
      tiltTo.y = 0;
      if (!reduced()) request();
    };
    document.documentElement.addEventListener('pointerleave', releaseTilt, { passive: true });
    window.addEventListener('blur', releaseTilt);
  }

  var resizeTimer = 0;
  window.addEventListener('resize', function () {
    if (resizeTimer) window.clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(function () {
      resizeTimer = 0;
      measureScroll();
    }, 200);
    if (reduced()) paint();
    else request();
  }, { passive: true });
  window.addEventListener('load', measureScroll, { passive: true });

  function onMotionChange() {
    if (reduced()) {
      manualTilt = false;
      tilt.x = 0; tilt.y = 0;
      tiltTo.x = 0; tiltTo.y = 0;
      if (flight) {
        finishFlight(flight, true);
      } else {
        paint();
      }
      if (raf) { cancelAnimationFrame(raf); raf = 0; }
      lastT = 0;
    } else {
      request();
    }
  }
  if (mqReduce) {
    if (mqReduce.addEventListener) mqReduce.addEventListener('change', onMotionChange);
    else if (mqReduce.addListener) mqReduce.addListener(onMotionChange);
  }

  measureScroll();
  paint();
  request();
})();

/* Docs trail rail: on narrow screens .docs-sidebar becomes a horizontal chip rail. site.js
   only reveals the current stop vertically, so keep the aria-current stop horizontally in
   view on load, after theme flips and whenever the rail's layout changes. Passive and
   reduced-motion aware; runs on every page but does nothing without a .docs-sidebar. */
(function () {
  'use strict';
  var sidebar = document.querySelector('.docs-sidebar');
  if (!sidebar) return;
  var mq = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  var queued = false;
  function sync() {
    queued = false;
    var active = sidebar.querySelector('[aria-current="page"]');
    if (!active) return;
    // Only the horizontal mobile rail needs this; the desktop sidebar scrolls vertically
    // and is handled by site.js.
    if (sidebar.scrollWidth <= sidebar.clientWidth + 1) return;
    var box = sidebar.getBoundingClientRect();
    var link = active.getBoundingClientRect();
    if (link.left >= box.left && link.right <= box.right) return;
    var target = sidebar.scrollLeft + (link.left - box.left) - (sidebar.clientWidth - link.width) / 2;
    var max = sidebar.scrollWidth - sidebar.clientWidth;
    target = Math.max(0, Math.min(max, target));
    if (typeof sidebar.scrollTo === 'function') {
      try {
        sidebar.scrollTo({ left: target, behavior: mq && mq.matches ? 'auto' : 'smooth' });
      } catch (err) {
        sidebar.scrollLeft = target;
      }
    } else {
      sidebar.scrollLeft = target;
    }
  }
  function queue() {
    if (queued) return;
    queued = true;
    if (window.requestAnimationFrame) window.requestAnimationFrame(function () { sync(); });
    else window.setTimeout(sync, 16);
  }
  queue();
  window.addEventListener('load', queue);
  window.addEventListener('resize', queue, { passive: true });
  document.addEventListener('themechange', queue);
  if (window.MutationObserver) {
    new MutationObserver(queue).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'class'] });
  }
  if (window.ResizeObserver) new ResizeObserver(queue).observe(sidebar);
  if (document.fonts && document.fonts.ready && typeof document.fonts.ready.then === 'function') {
    document.fonts.ready.then(queue);
  }
})();
