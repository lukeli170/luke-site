// Visit beacon for the tracker in tracker/. Open the site once with ?me=1 to stop counting your own visits (?me=0 re-enables).
(() => {
  const ENDPOINT = 'https://visits.closemeadow.workers.dev/t';
  const q = new URLSearchParams(location.search);
  if (q.get('me') === '0') localStorage.removeItem('me');
  else if (q.has('me')) localStorage.setItem('me', '1');
  // navigator.webdriver is no longer skipped: it is sent as wd and scored by the report.
  if (localStorage.getItem('me') || /bot|crawl|spider|headless|lighthouse/i.test(navigator.userAgent)) return;

  const isNewSid = !sessionStorage.getItem('sid');
  const id = (store, k) => store.getItem(k) || (store.setItem(k, crypto.randomUUID()), store.getItem(k));
  const vid = id(localStorage, 'vid'), sid = id(sessionStorage, 'sid');
  const base = { vid, sid, page: location.pathname };
  const send = (type, data) => navigator.sendBeacon(ENDPOINT, JSON.stringify({ ...base, type, data }));
  const label = el => (el.getAttribute('aria-label') || el.innerText || el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 60);
  const where = el => el?.closest('[id]')?.id || (el?.closest('header.top') ? 'header' : el?.closest('nav.rail') ? 'rail' : undefined);
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));

  if (isNewSid) {
    localStorage.setItem('visits', String((+localStorage.getItem('visits') || 0) + 1));
    if (!localStorage.getItem('first_ts')) localStorage.setItem('first_ts', String(Date.now()));
  }
  const srcParam = q.get('s') || q.get('utm_source') || q.get('ref');
  if (srcParam) {
    if (!localStorage.getItem('first_src')) localStorage.setItem('first_src', srcParam);
    localStorage.setItem('last_src', srcParam);
  }
  if (document.referrer && !document.referrer.startsWith(location.origin) && !localStorage.getItem('first_ref')) {
    localStorage.setItem('first_ref', document.referrer.slice(0, 200));
  }

  // Deterministic 64-bit FNV-1a hash (two 32-bit lanes) for synchronous hardware/canvas fingerprinting.
  const fnv = str => {
    let h1 = 0x811c9dc5, h2 = 0x9e3779b9;
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193);
      h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b);
    }
    return (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
  };

  const getGPU = () => {
    try {
      const c = document.createElement('canvas');
      const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
      if (!gl) return null;
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      const v = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
      const r = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
      const maxTex = gl.getParameter(gl.MAX_TEXTURE_SIZE);
      gl.getExtension('WEBGL_lose_context')?.loseContext();
      return { v: String(v || '').slice(0, 60), r: String(r || '').slice(0, 120), maxTex };
    } catch { return null; }
  };

  const getCanvasFp = () => {
    try {
      const c = document.createElement('canvas');
      c.width = 220; c.height = 40;
      const g = c.getContext('2d');
      if (!g) return '';
      g.textBaseline = 'top';
      g.fillStyle = '#f60';
      g.fillRect(10, 4, 80, 22);
      g.fillStyle = '#069';
      g.font = '14px Arial, sans-serif';
      g.fillText('Cwm fjordbank 🚀 123', 4, 6);
      g.fillStyle = 'rgba(102, 204, 0, 0.7)';
      g.beginPath();
      g.arc(170, 20, 12, 0, Math.PI * 2);
      g.fill();
      return fnv(c.toDataURL());
    } catch { return ''; }
  };

  const dt = Intl.DateTimeFormat().resolvedOptions();
  const tz = dt.timeZone, locale = dt.locale;
  const langs = (navigator.languages?.length ? navigator.languages : [navigator.language]).filter(Boolean).slice(0, 6).join(',');
  const gpu = getGPU(), canvasFp = getCanvasFp();
  const fp = fnv([
    gpu?.v, gpu?.r, gpu?.maxTex, canvasFp,
    screen.width, screen.height, screen.availWidth, screen.availHeight, screen.colorDepth, devicePixelRatio,
    navigator.hardwareConcurrency, navigator.deviceMemory, navigator.maxTouchPoints,
    navigator.platform, tz, langs,
  ].join('|'));

  const uad = navigator.userAgentData, nc = navigator.connection;
  const navEntry = performance.getEntriesByType?.('navigation')?.[0];
  const mm = q => matchMedia(q).matches;

  send('view', {
    ref: document.referrer,
    src: srcParam || undefined,
    med: q.get('utm_medium') || undefined,
    camp: q.get('utm_campaign') || undefined,
    vis: document.visibilityState,
    firstSrc: localStorage.getItem('first_src') || undefined,
    lastSrc: localStorage.getItem('last_src') || undefined,
    firstRef: localStorage.getItem('first_ref') || undefined,
    visits: +localStorage.getItem('visits') || 1,
    firstTs: +localStorage.getItem('first_ts') || Date.now(),
    hash: location.hash,
    nav: navEntry?.type,
    screen: `${screen.width}x${screen.height}`,
    avail: `${screen.availWidth}x${screen.availHeight}`,
    vp: `${innerWidth}x${innerHeight}`,
    dpr: devicePixelRatio,
    depth: screen.colorDepth,
    gamut: mm('(color-gamut: p3)') ? 'p3' : 'srgb',
    hdr: mm('(dynamic-range: high)') ? 1 : 0,
    tz,
    tzOff: new Date().getTimezoneOffset(),
    locale,
    lang: navigator.language,
    langs,
    plat: navigator.platform,
    uaPlat: uad?.platform,
    uaMob: uad?.mobile,
    cores: navigator.hardwareConcurrency,
    ram: navigator.deviceMemory,
    touch: navigator.maxTouchPoints,
    pointer: mm('(pointer: coarse)') ? 'coarse' : 'fine',
    theme: mm('(prefers-color-scheme: dark)') ? 'dark' : 'light',
    rm: mm('(prefers-reduced-motion: reduce)') ? 1 : 0,
    pdf: navigator.pdfViewerEnabled ? 1 : 0,
    net: nc ? { type: nc.effectiveType, rtt: nc.rtt, down: nc.downlink, save: nc.saveData ? 1 : 0 } : undefined,
    gpu: gpu || undefined,
    canvasFp: canvasFp || undefined,
    fp,
    wd: navigator.webdriver ? 1 : undefined,
  });

  // High-entropy OS version, CPU architecture, device model, and storage quota (resolves asynchronously on Chromium).
  const sendEnv = async () => {
    const env = {};
    try {
      if (uad?.getHighEntropyValues) {
        const h = await uad.getHighEntropyValues(['platform', 'platformVersion', 'architecture', 'bitness', 'model', 'uaFullVersion', 'fullVersionList']);
        Object.assign(env, {
          plat: h.platform || undefined,
          platVer: h.platformVersion || undefined,
          arch: h.architecture || undefined,
          bit: h.bitness || undefined,
          model: h.model || undefined,
          browser: (h.fullVersionList || []).filter(b => !/Not.?A.?Brand/i.test(b.brand)).map(b => `${b.brand} ${b.version}`).join(', ').slice(0, 120) || undefined,
        });
      }
    } catch {}
    try {
      const est = await navigator.storage?.estimate?.();
      if (est?.quota) env.quotaMb = Math.round(est.quota / 1048576);
    } catch {}
    if (Object.keys(env).length) send('env', env);
  };
  sendEnv();

  addEventListener('hashchange', () => send('view', { hash: location.hash }));

  // Links, buttons, and margin notes.
  addEventListener('click', e => {
    const el = e.target.closest('a[href],button,.g');
    if (el) send('click', { href: el.href, text: label(el), where: where(el) });
  }, true);

  // Single-key shortcuts (N and T on creative.html).
  addEventListener('keydown', e => {
    const b = /^[a-z]$/i.test(e.key) && !e.metaKey && !e.ctrlKey && !e.altKey && document.querySelector(`[aria-keyshortcuts="${e.key.toUpperCase()}"]:not([hidden])`);
    if (b) send('click', { text: label(b), where: b.id, key: e.key.toUpperCase() });
  }, true);

  addEventListener('copy', () => send('copy', { text: String(getSelection()).trim().slice(0, 100), where: where(document.activeElement) }));

  // Hover-time tracking on glosses, tiles, cards, and sections.
  const hoverMs = {};
  let curHover = null, hoverEvents = 0;
  const hoverTarget = raw => {
    const el = raw?.nodeType === 1 ? raw : raw?.parentElement;
    if (!el) return null;
    const g = el.closest('.g');
    if (g) {
      const pid = g.closest('.piece')?.id || 'creative';
      const txt = g.textContent.trim().slice(0, 30);
      return { key: `gloss:${pid}:${txt}`, kind: 'gloss', label: txt, where: pid };
    }
    const tile = el.closest('.tile');
    if (tile) return { key: `tile:${label(tile)}`, kind: 'tile', label: label(tile), where: tile.closest('[id]')?.id };
    const card = el.closest('.card[id]');
    if (card) return { key: `#${card.id}`, kind: 'card', label: `#${card.id}`, where: card.id };
    const sec = el.closest('section[id],footer[id]');
    if (sec) return { key: `#${sec.id}`, kind: 'section', label: `#${sec.id}`, where: sec.id };
    return null;
  };
  const endHover = () => {
    if (!curHover) return;
    const ms = Date.now() - curHover.start;
    if (ms >= 250) {
      hoverMs[curHover.key] = (hoverMs[curHover.key] || 0) + ms;
      if (hoverEvents < 40 && ((curHover.kind === 'gloss' && ms >= 400) || (curHover.kind !== 'gloss' && ms >= 1500))) {
        hoverEvents++;
        send('hover', { target: curHover.label, kind: curHover.kind, where: curHover.where, ms });
      }
    }
    curHover = null;
  };
  addEventListener('pointerover', e => {
    if (e.pointerType === 'touch') return;
    const t = hoverTarget(e.target);
    if (t?.key === curHover?.key) return;
    endHover();
    if (t) curHover = { ...t, start: Date.now() };
  }, true);
  addEventListener('pointerout', e => {
    if (!curHover) return;
    const next = e.relatedTarget ? hoverTarget(e.relatedTarget) : null;
    if (next?.key !== curHover.key) endHover();
  }, true);

  // Sampling visible sections, center section, active seconds, and scroll/timeline progress.
  const secs = {}, seen = new Set(), load = crypto.randomUUID().slice(0, 8);
  let total = 0, active = 0, maxPct = 0, lastAct = Date.now(), inputs = 0, touches = 0, untrusted = 0, visChanges = 0;
  // The site never dispatches synthetic events, so any untrusted input came from a script.
  const markAct = e => { lastAct = Date.now(); inputs++; if (e.type === 'touchstart') touches++; if (!e.isTrusted) untrusted++; };
  ['pointermove', 'pointerdown', 'wheel', 'scroll', 'keydown', 'touchstart'].forEach(ev => addEventListener(ev, markAct, { passive: true, capture: true }));

  const currentPct = () => {
    if (document.documentElement.classList.contains('canvas')) {
      const stops = [...document.querySelectorAll('[data-stop]')];
      if (stops.length >= 2) {
        const a = stops[0].getBoundingClientRect(), b = stops[stops.length - 1].getBoundingClientRect();
        const x0 = a.left + a.width / 2, x1 = b.left + b.width / 2;
        if (Math.abs(x1 - x0) > 10) return clamp(Math.round(((innerWidth / 2 - x0) / (x1 - x0)) * 100), 0, 100);
      }
    }
    const maxS = document.documentElement.scrollHeight - innerHeight;
    return maxS <= 20 ? 100 : clamp(Math.round((scrollY / maxS) * 100), 0, 100);
  };

  const sampleView = () => {
    const x = innerWidth / 2, y = innerHeight / 2;
    let center = null;
    for (const s of document.querySelectorAll('section[id],article[id],footer[id],ol#index')) {
      const r = s.getBoundingClientRect();
      if (!r.width || !r.height) continue;
      if (r.bottom > 0 && r.top < innerHeight && r.right > 0 && r.left < innerWidth) seen.add(s.id);
      if (r.left <= x && r.right >= x && r.top <= y && r.bottom >= y) center = s;
    }
    const pct = currentPct();
    if (pct > maxPct) maxPct = pct;
    return { centerId: center?.id, pct };
  };

  setInterval(() => {
    if (document.hidden) return;
    total++;
    if (Date.now() - lastAct < 15000) active++;
    const { centerId } = sampleView();
    if (centerId) secs[centerId] = (secs[centerId] || 0) + 1;
  }, 1000);

  // Drag, wheel/scroll, and arrow-key panning tracking.
  const move = { drags: 0, dragPx: 0, wheels: 0, wheelPx: 0, scrolls: 0, keys: 0 };
  let moveTimer = 0, moveEvents = 0, pendingKind = null, pendingPx = 0, lastMoveAt = null, lastMovePct = -1;
  const emitMove = () => {
    clearTimeout(moveTimer); moveTimer = 0;
    if (!pendingKind || moveEvents >= 40) { pendingKind = null; pendingPx = 0; return; }
    const { centerId, pct } = sampleView();
    const at = centerId || [...seen].pop();
    if (at !== lastMoveAt || Math.abs(pct - lastMovePct) >= 12 || (pendingKind === 'drag' && pendingPx >= 40)) {
      moveEvents++;
      lastMoveAt = at; lastMovePct = pct;
      send('move', { kind: pendingKind, at, pct, px: pendingPx || undefined });
    }
    pendingKind = null; pendingPx = 0;
  };
  const queueMove = (kind, px = 0) => {
    pendingKind = pendingKind === 'drag' ? 'drag' : kind;
    pendingPx += px;
    clearTimeout(moveTimer);
    moveTimer = setTimeout(emitMove, 1100);
  };

  let drag = null;
  addEventListener('pointerdown', e => {
    if (!e.isPrimary || e.target.closest('a,button,input,textarea')) return;
    drag = { x: e.clientX, y: e.clientY, lx: e.clientX, ly: e.clientY, px: 0, moved: false };
  }, true);
  addEventListener('pointermove', e => {
    if (!drag || !e.isPrimary) return;
    drag.px += Math.hypot(e.clientX - drag.lx, e.clientY - drag.ly);
    drag.lx = e.clientX; drag.ly = e.clientY;
    if (!drag.moved && Math.hypot(e.clientX - drag.x, e.clientY - drag.y) >= 14) drag.moved = true;
  }, true);
  const endDrag = () => {
    if (!drag) return;
    if (drag.moved) {
      const px = Math.round(drag.px);
      move.drags++; move.dragPx += px;
      queueMove('drag', px);
    }
    drag = null;
  };
  addEventListener('pointerup', endDrag, true);
  addEventListener('pointercancel', endDrag, true);

  addEventListener('wheel', e => {
    move.wheels++;
    move.wheelPx += Math.round(Math.hypot(e.deltaX, e.deltaY));
    queueMove('scroll');
  }, { passive: true, capture: true });

  addEventListener('scroll', () => {
    move.scrolls++;
    queueMove('scroll');
  }, { passive: true, capture: true });

  addEventListener('keydown', e => {
    if (!document.documentElement.classList.contains('canvas')) return;
    if (/^Arrow(Left|Right|Up|Down)$/.test(e.key) && !e.metaKey && !e.ctrlKey && !e.altKey) {
      move.keys++;
      queueMove('keys');
    }
  }, true);

  let lastFlushTs = 0, lastFlushTotal = -1;
  const flush = () => {
    endHover();
    emitMove();
    sampleView();
    if (Date.now() - lastFlushTs < 100 && lastFlushTotal === total) return;
    lastFlushTs = Date.now(); lastFlushTotal = total;
    const hover = Object.fromEntries(Object.entries(hoverMs).map(([k, v]) => [k, Math.round(v / 100) / 10]));
    const nt = performance.getEntriesByType?.('navigation')?.[0];
    // load 0 means the visitor left before the load event fired.
    const perf = nt && { ttfb: Math.round(nt.responseStart), dcl: Math.round(nt.domContentLoadedEventEnd), load: Math.round(nt.loadEventEnd) };
    send('leave', { load, total, active, inputs, touches, untrusted, visChanges, perf, secs, maxPct, seen: [...seen], hover, move });
  };
  addEventListener('visibilitychange', () => { visChanges++; if (document.hidden) flush(); });
  addEventListener('pagehide', flush);
})();
