// Visit beacon for the tracker in tracker/. Open the site once with ?me=1 to stop counting your own visits on that browser.
(() => {
  const ENDPOINT = 'https://visits.closemeadow.workers.dev/t';
  const q = new URLSearchParams(location.search);
  if (q.has('me')) localStorage.setItem('me', '1');
  if (localStorage.getItem('me') || /bot|crawl|spider|headless|lighthouse/i.test(navigator.userAgent)) return;

  const id = (store, k) => store.getItem(k) || (store.setItem(k, crypto.randomUUID()), store.getItem(k));
  const base = { vid: id(localStorage, 'vid'), sid: id(sessionStorage, 'sid'), page: location.pathname };
  const send = (type, data) => navigator.sendBeacon(ENDPOINT, JSON.stringify({ ...base, type, data }));

  send('view', {
    ref: document.referrer, src: q.get('s') || q.get('utm_source'),
    screen: `${screen.width}x${screen.height}`, tz: Intl.DateTimeFormat().resolvedOptions().timeZone, lang: navigator.language,
  });
  addEventListener('click', e => {
    const a = e.target.closest('a[href]');
    if (a) send('click', { href: a.href, text: a.textContent.trim().slice(0, 60) });
  }, true);

  // Seconds per section: whichever section holds the screen's center, sampled each second while the tab is visible.
  // Works with the camera transform on the home page because it reads on-screen rects.
  const secs = {}; let total = 0;
  setInterval(() => {
    if (document.hidden) return;
    total++;
    const x = innerWidth / 2, y = innerHeight / 2;
    const el = [...document.querySelectorAll('section[id],article[id],footer[id]')].filter(s => {
      const r = s.getBoundingClientRect();
      return r.width && r.left <= x && r.right >= x && r.top <= y && r.bottom >= y;
    }).pop(); // last match is the innermost
    if (el) secs[el.id] = (secs[el.id] || 0) + 1;
  }, 1000);
  // Sent on every hide (tab switch, close, navigate); totals are cumulative, so the report keeps the latest.
  addEventListener('visibilitychange', () => document.hidden && send('leave', { total, secs }));
})();
