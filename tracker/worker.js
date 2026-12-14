// Visit tracker: POST /t stores a beacon from assets/track.js; GET / (basic auth, any username, password = KEY secret) shows the report.
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'POST' && url.pathname === '/t') return collect(req, env);
    if (req.method === 'GET' && url.pathname === '/') {
      let pass;
      try { pass = atob((req.headers.get('authorization') || '').replace(/^Basic /, '')).split(':').slice(1).join(':'); } catch {}
      if (!env.KEY || pass !== env.KEY) return new Response('Login required', { status: 401, headers: { 'www-authenticate': 'Basic realm="visits"' } });
      return report(env, Number(url.searchParams.get('days')) || 30);
    }
    return new Response('Not found', { status: 404 });
  },
};

// shortcut: anyone can post fake events (no origin check, origins are spoofable anyway); add rate limiting if junk shows up.
async function collect(req, env) {
  const body = await req.text();
  if (body.length > 4000) return new Response(null, { status: 413 });
  let e;
  try { e = JSON.parse(body); } catch { return new Response(null, { status: 400 }); }
  if (!['view', 'click', 'leave'].includes(e?.type)) return new Response(null, { status: 400 });
  const cf = req.cf || {};
  await env.DB.prepare('INSERT INTO events (ts, vid, sid, type, page, data, ip, ua, place, org) VALUES (?,?,?,?,?,?,?,?,?,?)').bind(
    Date.now(), String(e.vid).slice(0, 40), String(e.sid).slice(0, 40), e.type, String(e.page).slice(0, 200),
    JSON.stringify(e.data ?? {}), req.headers.get('cf-connecting-ip'), req.headers.get('user-agent'),
    [cf.city, cf.region, cf.country].filter(Boolean).join(', '),
    cf.asOrganization ? `${cf.asOrganization} (AS${cf.asn})` : '',
  ).run();
  return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*' } });
}

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`); // every field is visitor-supplied
const when = ts => new Date(ts).toLocaleString('en-US', { timeZone: 'America/Los_Angeles', dateStyle: 'medium', timeStyle: 'short' });
const pick = (ua, list) => list.find(x => ua.includes(x)); // ordered: Edge/Android UAs also contain Chrome/Linux
export const device = (ua = '') => {
  const app = pick(ua, ['LinkedInApp', 'FBAV', 'Instagram', 'Slack', 'Teams']);
  return [app && `${app} in-app`, pick(ua, ['iPhone', 'iPad', 'Android', 'CrOS', 'Windows', 'Mac OS X', 'Linux']),
    pick(ua, ['Edg/', 'Firefox', 'Chrome', 'Safari'])].filter(Boolean).join(' · ');
};

export async function report(env, days) {
  const { results } = await env.DB.prepare('SELECT * FROM events WHERE ts > ? ORDER BY ts').bind(Date.now() - days * 864e5).all();
  const visitors = new Map();
  for (const r of results) {
    const v = visitors.get(r.vid) ?? visitors.set(r.vid, { last: r, sessions: new Map() }).get(r.vid);
    v.last = r;
    const s = v.sessions.get(r.sid) ?? v.sessions.set(r.sid, { first: r, lines: [], leave: {} }).get(r.sid);
    const d = JSON.parse(r.data);
    if (r.type === 'view') {
      s.lines.push(`${when(r.ts)} viewed ${r.page}${d.ref ? ` from ${d.ref}` : ''}${d.src ? ` [link tag: ${d.src}]` : ''}`);
      s.view ??= d;
    }
    if (r.type === 'click') s.lines.push(`${when(r.ts)} clicked “${d.text}” → ${d.href}`);
    if (r.type === 'leave') s.leave[r.page] = d;
  }
  const cards = [...visitors.values()].sort((a, b) => b.last.ts - a.last.ts).map(v => {
    const sessions = [...v.sessions.values()].reverse().map(s => {
      const r = s.first, d = s.view || {};
      const time = Object.entries(s.leave).map(([page, l]) =>
        `${page}: ${l.total}s on page — ${Object.entries(l.secs || {}).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k} ${n}s`).join(', ') || 'no section'}`);
      return `<h4>${esc(when(r.ts))} · ${esc(r.ip)} · ${esc(r.org)} · ${esc(r.place)}</h4>
<p class="m">${esc(device(r.ua))} · ${esc(d.screen)} · ${esc(d.tz)} · ${esc(d.lang)}</p>
<ul>${[...s.lines, ...time].map(l => `<li>${esc(l)}</li>`).join('')}</ul><p class="m ua">${esc(r.ua)}</p>`;
    }).join('');
    const l = v.last;
    return `<details><summary><b>${esc(l.org || l.ip)}</b> · ${esc(l.place)} · ${esc(device(l.ua))} · ${v.sessions.size} visit${v.sessions.size > 1 ? 's' : ''} · last ${esc(when(l.ts))}</summary>${sessions}</details>`;
  }).join('');
  return new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Visits</title>
<style>body{font:14px/1.5 system-ui;max-width:900px;margin:24px auto;padding:0 16px}details{border-bottom:1px solid #ddd;padding:8px 0}summary{cursor:pointer}h4{margin:12px 0 0}.m{color:#666;margin:0}.ua{font-size:11px}</style>
<h1>${visitors.size} visitors, last ${days} days</h1><p class="m">Org is the network owner: a company name means they browsed from its network; Comcast/AT&amp;T/T-Mobile means home or phone. Add ?days=90 for more.</p>${cards}`,
  { headers: { 'content-type': 'text/html; charset=utf-8' } });
}
