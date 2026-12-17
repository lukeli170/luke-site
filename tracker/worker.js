// Visit tracker: POST /t stores a beacon from assets/track.js; GET / (basic auth, any username, password = KEY secret) shows the report.
export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (req.method === 'POST' && url.pathname === '/t') return collect(req, env, ctx);
    if (req.method === 'GET' && url.pathname === '/') {
      let pass;
      try { pass = atob((req.headers.get('authorization') || '').replace(/^Basic /, '')).split(':').slice(1).join(':'); } catch {}
      if (!env.KEY || pass !== env.KEY) return new Response('Login required', { status: 401, headers: { 'www-authenticate': 'Basic realm="visits"' } });
      return report(env, Number(url.searchParams.get('days')) || 30);
    }
    return new Response('Not found', { status: 404 });
  },
};

const TYPES = new Set(['view', 'env', 'click', 'copy', 'hover', 'move', 'leave']);

// shortcut: anyone can post fake events (no origin check, origins are spoofable anyway); add rate limiting if junk shows up.
async function collect(req, env, ctx) {
  const body = await req.text();
  if (body.length > 16000) return new Response(null, { status: 413 });
  let e;
  try { e = JSON.parse(body); } catch { return new Response(null, { status: 400 }); }
  if (!TYPES.has(e?.type)) return new Response(null, { status: 400 });

  const cf = req.cf || {}, ip = req.headers.get('cf-connecting-ip');
  const data = e.data && typeof e.data === 'object' && !Array.isArray(e.data) ? { ...e.data } : {};
  if (e.type === 'view') {
    const _cf = cleanObj({
      postal: cf.postalCode,
      metro: cf.metroCode,
      lat: cf.latitude,
      lon: cf.longitude,
      eu: cf.isEUCountry,
      http: cf.httpProtocol,
      tls: cf.tlsVersion,
      rtt: cf.clientTcpRtt,
      acceptLang: req.headers.get('accept-language')?.slice(0, 100),
      chUa: req.headers.get('sec-ch-ua')?.slice(0, 120),
      chPlat: req.headers.get('sec-ch-ua-platform')?.replace(/"/g, '').slice(0, 40),
      // Only present with Cloudflare Bot Management (Enterprise); 1 = automated, 99 = human.
      bot: cf.botManagement?.score,
      vbot: cf.botManagement?.verifiedBot || undefined,
    });
    if (Object.keys(_cf).length) data._cf = _cf;
  }

  await env.DB.prepare('INSERT INTO events (ts, vid, sid, type, page, data, ip, ua, place, org) VALUES (?,?,?,?,?,?,?,?,?,?)').bind(
    Date.now(), String(e.vid || '').slice(0, 40), String(e.sid || '').slice(0, 40), e.type, String(e.page || '').slice(0, 200),
    JSON.stringify(data), ip, req.headers.get('user-agent'),
    [cf.city, cf.region, cf.country].filter(Boolean).join(', '),
    cf.asOrganization ? `${cf.asOrganization} (AS${cf.asn})` : '',
  ).run();

  // Claiming ips + ip_meta rows means each unique IP runs lookup() once, while upgrading older cached IPs missing ip_meta.
  if (e.type === 'view' && ip) {
    const insIp = (await env.DB.prepare('INSERT OR IGNORE INTO ips (ip, tz) VALUES (?,?)').bind(ip, cf.timezone || '').run()).meta.changes;
    let insMeta = 0;
    try {
      insMeta = (await env.DB.prepare('INSERT OR IGNORE INTO ip_meta (ip, data) VALUES (?,?)').bind(ip, '{}').run()).meta.changes;
    } catch {
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS ip_meta (ip TEXT PRIMARY KEY, data TEXT)').run();
      insMeta = (await env.DB.prepare('INSERT OR IGNORE INTO ip_meta (ip, data) VALUES (?,?)').bind(ip, '{}').run()).meta.changes;
    }
    if (insIp || insMeta) ctx.waitUntil(lookup(env, ip, cf.asOrganization || ''));
  }
  return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*' } });
}

const cleanObj = o => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== ''));

export const ptrName = (ip = '') => {
  const raw = ip.split('%')[0].trim();
  if (/^[\d.]+$/.test(raw)) return `${raw.split('.').reverse().join('.')}.in-addr.arpa`;
  if (!raw.includes(':')) return '';
  const [head, tail = ''] = raw.split('::');
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const mid = Array(Math.max(0, 8 - h.length - t.length)).fill('0000');
  const full = [...h, ...mid, ...t].map(g => g.padStart(4, '0')).join('');
  return full.length === 32 ? `${[...full].reverse().join('.')}.ip6.arpa` : '';
};

const RIR_DOMAINS = /^(arin|ripe|apnic|lacnic|afrinic)\.(net|org)$/i;

export function extractRdap(rdap = {}) {
  const flat = [];
  const walk = list => {
    for (const ent of list || []) {
      flat.push(ent);
      if (ent.entities?.length) walk(ent.entities);
    }
  };
  walk(rdap.entities);

  const fnOf = ent => ent?.vcardArray?.[1]?.find(x => x[0] === 'fn')?.[3] || '';
  const reg = flat.find(x => x.roles?.includes('registrant') && fnOf(x))
    || flat.find(x => !x.roles?.every(r => r === 'abuse') && fnOf(x))
    || flat.find(x => fnOf(x));
  const remark = rdap.remarks?.flatMap(r => r.description || []).find(Boolean) || '';
  const net = fnOf(reg) || rdap.name || remark || '';

  let abuseDomain = '';
  for (const ent of flat) {
    for (const row of ent.vcardArray?.[1] || []) {
      if (row[0] !== 'email' || typeof row[3] !== 'string') continue;
      const dom = row[3].split('@')[1]?.trim().toLowerCase();
      if (dom && !RIR_DOMAINS.test(dom)) { abuseDomain = dom; break; }
    }
    if (abuseDomain) break;
  }

  const c0 = rdap.cidr0_cidrs?.[0];
  const cidr = c0
    ? `${c0.v4prefix || c0.v6prefix}/${c0.length}`
    : (rdap.startAddress && rdap.endAddress ? `${rdap.startAddress}–${rdap.endAddress}` : '');

  return { net: String(net).slice(0, 200), handle: String(rdap.handle || '').slice(0, 80), cidr: String(cidr).slice(0, 100), abuseDomain };
}

export function classifyNet({ company = '', rdapNet = '', org = '', host = '', asnType = '', companyType = '', flags = [], domain = '' }) {
  const hay = `${company} ${rdapNet} ${org} ${host} ${domain}`.toLowerCase();
  if (flags.includes('crawler')) return 'crawler';
  if (flags.some(f => f === 'vpn' || f === 'proxy' || f === 'tor')
    || /zscaler|netskope|paloalto|globalprotect|cloudflare.*warp|nordvpn|mullvad|expressvpn|\bvpn\b/.test(hay)) return 'vpn';
  if (flags.includes('datacenter') || asnType === 'hosting' || companyType === 'hosting') return 'cloud';
  if (asnType === 'education' || companyType === 'education' || /university|college|school district|\.edu\b/.test(hay)) return 'edu';
  if (asnType === 'government' || companyType === 'government' || /\.(gov|mil)\b/.test(domain + ' ' + host)) return 'gov';
  if (asnType === 'isp' || companyType === 'isp'
    || /comcast|at&t|verizon|t-mobile|charter|spectrum|cox communications|frontier|centurylink|starlink|vodafone|rogers|telus/.test(hay)) return 'isp';
  if (company || asnType === 'business' || companyType === 'business' || (rdapNet && !/^(arin|ripe|apnic|lacnic|afrinic)/i.test(rdapNet))) return 'company';
  return 'unknown';
}

// Combines RDAP block ownership, IPv4/IPv6 reverse DNS, and ipapi.is (plus optional IPinfo token) into ips + ip_meta.
async function lookup(env, ip, cfOrg = '') {
  const get = (u, headers) => fetch(u, { headers, signal: AbortSignal.timeout(4500) }).then(r => (r.ok ? r.json() : {})).catch(() => ({}));
  const ptr = ptrName(ip);
  const reqs = [
    get(`https://rdap.org/ip/${encodeURIComponent(ip)}`),
    ptr ? get(`https://cloudflare-dns.com/dns-query?name=${ptr}&type=PTR`, { accept: 'application/dns-json' }) : Promise.resolve({}),
    get(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`),
    env.IPINFO_TOKEN ? get(`https://ipinfo.io/${encodeURIComponent(ip)}/json?token=${encodeURIComponent(env.IPINFO_TOKEN)}`) : Promise.resolve({}),
  ];
  const [rdap, dns, api, ipinfo] = await Promise.all(reqs);

  const rdapInfo = extractRdap(rdap);
  const host = dns.Answer?.find(a => a.type === 12)?.data?.replace(/\.$/, '') || '';

  const company = api.company?.name || ipinfo.company?.name || '';
  const domain = api.company?.domain || ipinfo.company?.domain || rdapInfo.abuseDomain || '';
  const companyType = api.company?.type || ipinfo.company?.type || '';
  const asnType = api.asn?.type || ipinfo.asn?.type || '';
  const flags = [
    (api.is_vpn || ipinfo.privacy?.vpn) && 'vpn',
    (api.is_proxy || ipinfo.privacy?.proxy) && 'proxy',
    (api.is_datacenter || ipinfo.privacy?.hosting) && 'datacenter',
    (api.is_tor || ipinfo.privacy?.tor) && 'tor',
    api.is_crawler && 'crawler',
    api.is_abuser && 'abuser',
  ].filter(Boolean);
  const vpnService = api.vpn?.service || ipinfo.privacy?.service || '';
  const kind = classifyNet({ company, rdapNet: rdapInfo.net, org: cfOrg, host, asnType, companyType, flags, domain });

  await env.DB.prepare('UPDATE ips SET net = ?, host = ? WHERE ip = ?').bind(rdapInfo.net.slice(0, 200), host.slice(0, 200), ip).run();

  const meta = cleanObj({
    company,
    domain,
    companyType,
    asnType,
    kind,
    flags: flags.length ? flags : undefined,
    vpnService,
    rdapNet: rdapInfo.net,
    cidr: rdapInfo.cidr,
    handle: rdapInfo.handle,
    abuseDomain: rdapInfo.abuseDomain,
  });
  try {
    await env.DB.prepare('INSERT OR REPLACE INTO ip_meta (ip, data) VALUES (?, ?)').bind(ip, JSON.stringify(meta)).run();
  } catch {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS ip_meta (ip TEXT PRIMARY KEY, data TEXT)').run();
    await env.DB.prepare('INSERT OR REPLACE INTO ip_meta (ip, data) VALUES (?, ?)').bind(ip, JSON.stringify(meta)).run();
  }
}

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`); // every field is visitor-supplied
const safeId = s => String(s ?? '').replace(/[^a-zA-Z0-9_-]/g, '');
const when = ts => new Date(ts).toLocaleString('en-US', { timeZone: 'America/Los_Angeles', dateStyle: 'medium', timeStyle: 'medium' });
const dayKey = ts => new Date(ts).toLocaleDateString('en-CA', { timeZone: 'America/Los_Angeles' });
const pick = (ua, list) => list.find(x => ua.includes(x)); // ordered: Edge/Android UAs also contain Chrome/Linux

export const device = (ua = '') => {
  const app = pick(ua, ['LinkedInApp', 'FBAV', 'Instagram', 'Slack', 'Teams']);
  return [app && `${app} in-app`, pick(ua, ['iPhone', 'iPad', 'Android', 'CrOS', 'Windows', 'Mac OS X', 'Linux']),
    pick(ua, ['Edg/', 'Firefox', 'Chrome', 'Safari'])].filter(Boolean).join(' · ');
};

export function deviceDetail(ua = '', view = {}, env = {}) {
  const app = pick(ua, ['LinkedInApp', 'FBAV', 'Instagram', 'Slack', 'Teams']);
  let os = '';
  if (env.plat) {
    if (env.plat === 'Windows' && env.platVer) {
      const maj = parseInt(env.platVer, 10);
      os = `${maj >= 13 ? 'Windows 11' : maj >= 1 ? 'Windows 10' : 'Windows'} (${env.platVer})`;
    } else {
      os = `${env.plat}${env.platVer ? ` ${env.platVer}` : ''}`;
    }
    if (env.arch) os += ` (${env.arch}${env.bit ? ` ${env.bit}-bit` : ''})`;
  } else {
    const ios = ua.match(/(iPhone|iPad).*?OS ([\d_]+)/);
    const mac = ua.match(/Mac OS X ([\d_]+)/);
    const and = ua.match(/Android ([\d.]+)/);
    const win = ua.match(/Windows NT ([\d.]+)/);
    if (ios) os = `${ios[1] === 'iPad' ? 'iPadOS' : 'iOS'} ${ios[2].replace(/_/g, '.')}`;
    else if (and) os = `Android ${and[1]}`;
    else if (mac) os = `macOS ${mac[1].replace(/_/g, '.')}`;
    else if (win) os = `Windows ${win[1] === '10.0' ? '10/11' : win[1]}`;
    else os = pick(ua, ['CrOS', 'Linux']) || view.uaPlat || view.plat || '';
  }
  const model = env.model ? ` · ${env.model}` : '';
  const br = env.browser
    || (() => {
      const m = ua.match(/(Edg|OPR|Firefox|Chrome)\/([\d.]+)/);
      if (m) return `${m[1] === 'Edg' ? 'Edge' : m[1]} ${m[2]}`;
      const saf = ua.includes('Safari') && ua.match(/Version\/([\d.]+)/);
      return saf ? `Safari ${saf[1]}` : pick(ua, ['Safari']);
    })();
  return [app && `${app} in-app`, os + model, br].filter(Boolean).join(' · ');
}

const BADGE_LABEL = {
  company: 'Company',
  edu: 'Edu',
  gov: 'Gov',
  vpn: 'VPN / Proxy',
  cloud: 'Cloud / Bot',
  crawler: 'Crawler',
  isp: 'Home / Mobile',
  unknown: 'Network',
};

// Bot scoring: weights follow the detection priorities (very high 3, high 2, medium 1); a session scoring BOT_AT or more is a likely bot.
const BOT_AT = 3, CF_BOT_BELOW = 30, BURST_N = 5, BURST_MS = 5 * 60000, REPEAT_N = 3, SHORT_SECS = 3;
// Pure hosting ASNs: AWS, Google Cloud, DigitalOcean, OVH, Hetzner, Linode, Vultr, Oracle, Alibaba, Tencent, Contabo, Scaleway, Leaseweb, M247, Datacamp.
// Microsoft 8075 and Google 15169 are left out on purpose: they also carry staff traffic.
const HOSTING_ASNS = new Set([16509, 14618, 396982, 14061, 16276, 24940, 63949, 20473, 31898, 45102, 132203, 51167, 12876, 60781, 9009, 60068, 212238]);
const asnOf = org => Number(/\(AS(\d+)\)$/.exec(org || '')?.[1]) || 0;

// Claims in the UA that the rest of the browser contradicts.
export const fpMismatches = (ua = '', d = {}) => [
  /iPhone|iPad|Android/.test(ua) && d.touch === 0 && 'mobile UA without touch',
  /Windows NT/.test(ua) && d.plat && !/^Win/.test(d.plat) && `Windows UA on ${d.plat}`,
  /Macintosh/.test(ua) && d.plat && !/^Mac/.test(d.plat) && `Mac UA on ${d.plat}`,
  // d.fp marks views from beacons that send langs and uaPlat; the first beacon version sent neither.
  /Chrome\//.test(ua) && !/; wv\)/.test(ua) && d.fp && !d.uaPlat && 'Chrome UA without client hints',
  d.fp && !d.langs && 'no navigator.languages',
].filter(Boolean);

// Returns [weight, reason] pairs for one session.
export function botSignals({ ua = '', asn = 0, kind = '', view: d = {}, left = false, total = 0, activity = 0, untrusted = 0, burst = 0, repeats = 0 }) {
  const out = [], cf = d._cf || {};
  if (cf.bot != null && cf.bot < CF_BOT_BELOW) out.push([3, `Cloudflare bot score ${cf.bot}`]);
  if (cf.vbot) out.push([3, 'Cloudflare verified bot']);
  if (burst) out.push([3, `burst: ${burst} sessions from same network + device within ${BURST_MS / 60000} min`]);
  if (d.wd) out.push([2, 'navigator.webdriver']);
  if (untrusted) out.push([2, `${untrusted} untrusted (scripted) input events`]);
  // VPN egress often sits in datacenters and is already badged VPN, so only cloud/crawler kinds or a hosting ASN off-VPN count.
  if (kind === 'cloud' || kind === 'crawler' || (HOSTING_ASNS.has(asn) && kind !== 'vpn')) out.push([2, 'hosting/datacenter network']);
  const bad = fpMismatches(ua, d);
  if (bad.length) out.push([2, `inconsistent fingerprint: ${bad.join(', ')}`]);
  if (repeats) out.push([2, `navigation path repeated in ${repeats} sessions`]);
  if (/swiftshader|llvmpipe/i.test(d.gpu?.r || '')) out.push([1, 'software GPU renderer']);
  if (!left) out.push([1, 'no leave beacon']);
  else if (total < SHORT_SECS) out.push([1, `${total}s session`]);
  if (!activity) out.push([1, 'no scroll/pointer/key activity']);
  return out;
}

const fmtDur = secs => {
  const s = Math.round(secs || 0);
  return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
};

export async function report(env, days) {
  const since = Date.now() - days * 864e5;
  const { results } = await env.DB.prepare('SELECT * FROM events WHERE ts > ? ORDER BY ts').bind(since).all();
  const ips = Object.fromEntries((await env.DB.prepare('SELECT * FROM ips WHERE ip IN (SELECT ip FROM events WHERE ts > ?)').bind(since).all())
    .results.map(r => [r.ip, r]));
  let ipMeta = {};
  try {
    ipMeta = Object.fromEntries((await env.DB.prepare('SELECT * FROM ip_meta WHERE ip IN (SELECT ip FROM events WHERE ts > ?)').bind(since).all())
      .results.map(r => [r.ip, JSON.parse(r.data || '{}')]));
  } catch {}

  const visitors = new Map();
  const fpVids = new Map();
  const ipVids = new Map();

  for (const r of results) {
    const v = visitors.get(r.vid) ?? visitors.set(r.vid, {
      vid: r.vid, first: r, last: r, sessions: new Map(), days: new Set(), fps: new Set(), ips: new Set(), pages: new Set(), srcs: new Set(),
    }).get(r.vid);
    v.last = r;
    v.days.add(dayKey(r.ts));
    if (r.ip) {
      v.ips.add(r.ip);
      (ipVids.get(r.ip) ?? ipVids.set(r.ip, new Set()).get(r.ip)).add(r.vid);
    }
    if (r.page) v.pages.add(r.page);

    const s = v.sessions.get(r.sid) ?? v.sessions.set(r.sid, { first: r, lastTs: r.ts, lines: [], leave: {}, env: {}, steps: [], acts: 0, clicks: [] }).get(r.sid);
    s.lastTs = r.ts;
    let d = {};
    try { d = JSON.parse(r.data || '{}'); } catch {}

    if (r.type === 'view') s.steps.push(`${r.page}${d.hash || ''}`);
    if (r.type === 'click') {
      s.steps.push(`click ${d.text}`);
      s.clicks.push(d.href ? String(d.href).replace(/^https?:\/\/(www\.)?/, '').replace(/\?.*$/, '') : `“${d.text}”`);
    }
    if (['click', 'copy', 'hover', 'move'].includes(r.type)) s.acts++;
    if (r.type === 'view') {
      const src = d.src || d.lastSrc || d.firstSrc;
      if (src) v.srcs.add(src);
      if (d.fp) {
        v.fps.add(d.fp);
        (fpVids.get(d.fp) ?? fpVids.set(d.fp, new Set()).get(d.fp)).add(r.vid);
      }
      s.lines.push(`${when(r.ts)} viewed ${r.page}${d.hash || ''}${d.ref ? ` from ${d.ref}` : ''}${d.src || d.camp ? ` [link tag: ${[d.src, d.med, d.camp].filter(Boolean).join(' / ')}]` : ''}${d.nav && d.nav !== 'navigate' ? ` (${d.nav})` : ''}${d.vis === 'hidden' ? ' (background tab)' : ''}${d.visits > 1 ? ` (visit #${d.visits})` : ''}`);
      if (!s.view || (!s.view.screen && d.screen)) s.view = d;
    }
    if (r.type === 'env') Object.assign(s.env, d);
    if (r.type === 'click') s.lines.push(`${when(r.ts)} ${d.key ? `pressed ${d.key} for` : 'clicked'} “${d.text}”${d.where ? ` in #${d.where}` : ''}${d.href ? ` → ${d.href}` : ''}`);
    if (r.type === 'copy') s.lines.push(`${when(r.ts)} copied “${d.text}”${d.where ? ` in #${d.where}` : ''}`);
    if (r.type === 'hover') {
      const target = d.kind === 'gloss' ? `gloss “${d.target}”` : d.target;
      const loc = d.where && !String(d.target || '').includes(d.where) ? ` in #${d.where}` : '';
      s.lines.push(`${when(r.ts)} hovered ${target}${loc} (${(Number(d.ms || 0) / 1000).toFixed(1)}s)`);
    }
    if (r.type === 'move') {
      const act = d.kind === 'drag' ? `dragged ${Number(d.px) || 0}px` : d.kind === 'keys' ? 'arrow-panned' : 'scrolled';
      s.lines.push(`${when(r.ts)} ${act}${d.at ? ` → #${d.at}` : ''}${d.pct != null ? ` (${d.pct}%)` : ''}`);
    }
    if (r.type === 'leave') s.leave[r.page + (d.load ?? '')] = { ...d, page: r.page };
  }

  // Cross-session signals: bursts of sessions from one network + device, and navigation paths replayed across sessions.
  const byKey = new Map(), bySig = new Map();
  for (const v of visitors.values()) {
    for (const s of v.sessions.values()) {
      const k = `${asnOf(s.first.org)}|${s.view?.fp || s.first.ua}`;
      (byKey.get(k) ?? byKey.set(k, []).get(k)).push(s);
      const sig = s.steps.length >= 2 ? s.steps.join(' → ') : '';
      if (sig) (bySig.get(sig) ?? bySig.set(sig, []).get(sig)).push(s);
    }
  }
  for (const list of byKey.values()) {
    list.sort((a, b) => a.first.ts - b.first.ts);
    for (let i = 0, j = 0; j < list.length; j++) {
      while (list[j].first.ts - list[i].first.ts > BURST_MS) i++;
      if (j - i + 1 >= BURST_N) for (let k = i; k <= j; k++) list[k].burst = Math.max(list[k].burst || 0, j - i + 1);
    }
  }
  for (const list of bySig.values()) if (list.length >= REPEAT_N) for (const s of list) s.repeats = list.length;

  const summarizeSession = s => {
    const pages = {};
    for (const l of Object.values(s.leave)) {
      const p = pages[l.page] ??= {
        total: 0, active: 0, inputs: 0, touches: 0, untrusted: 0, visChanges: 0, perf: null, maxPct: 0, secs: {}, hover: {}, seen: [],
        move: { drags: 0, dragPx: 0, wheels: 0, wheelPx: 0, scrolls: 0, keys: 0 },
      };
      p.total += Number(l.total) || 0;
      p.active += Number(l.active) || 0;
      p.inputs += Number(l.inputs) || 0;
      for (const k of ['touches', 'untrusted', 'visChanges']) p[k] += Number(l[k]) || 0;
      if (l.perf) p.perf = l.perf;
      p.maxPct = Math.max(p.maxPct, Number(l.maxPct) || 0);
      for (const [k, n] of Object.entries(l.secs || {})) p.secs[k] = (p.secs[k] || 0) + (Number(n) || 0);
      for (const [k, n] of Object.entries(l.hover || {})) p.hover[k] = Math.round(((p.hover[k] || 0) + (Number(n) || 0)) * 10) / 10;
      for (const id of l.seen || []) if (!p.seen.includes(id)) p.seen.push(id);
      if (l.move) {
        for (const k of Object.keys(p.move)) p.move[k] += Number(l.move[k]) || 0;
      }
    }
    return pages;
  };

  const visitorMeta = v => {
    const l = v.last, ipi = ips[l.ip] || {}, meta = ipMeta[l.ip] || {};
    const kind = meta.kind || classifyNet({ rdapNet: ipi.net || '', org: l.org || '', host: ipi.host || '' });
    const title = meta.company || ipi.net || l.org || l.ip || 'Unknown';
    const fpPeers = [...new Set([...v.fps].flatMap(f => [...(fpVids.get(f) || [])]).filter(id => id !== v.vid))];
    const ipPeers = [...new Set([...v.ips].flatMap(ip => [...(ipVids.get(ip) || [])]).filter(id => id !== v.vid))];
    let totalSecs = 0, activeSecs = 0;
    for (const s of v.sessions.values()) {
      for (const p of Object.values(summarizeSession(s))) {
        totalSecs += p.total;
        activeSecs += p.active;
      }
    }
    const orderedSessions = [...v.sessions.values()].sort((a, b) => a.first.ts - b.first.ts);
    const lastSession = orderedSessions[orderedSessions.length - 1];
    const maxVisits = Math.max(v.sessions.size, Number(lastSession?.view?.visits) || 1);
    const returning = v.sessions.size > 1 || v.days.size > 1 || maxVisits > 1 || fpPeers.length > 0 || ipPeers.length > 0;
    return { ipi, meta, kind, title, fpPeers, ipPeers, totalSecs, activeSecs, maxVisits, returning, lastSession, orderedSessions };
  };

  const sortedVisitors = [...visitors.values()].sort((a, b) => b.last.ts - a.last.ts);
  let companyCount = 0, botCount = 0;
  const returningRows = [];

  const cards = sortedVisitors.map(v => {
    const m = visitorMeta(v);
    if (m.kind === 'company' || m.kind === 'edu' || m.kind === 'gov') companyCount++;

    if (m.returning) {
      const reasons = [];
      if (m.maxVisits > 1) reasons.push(`${m.maxVisits} visits`);
      if (v.days.size > 1) reasons.push(`${v.days.size} days`);
      if (m.fpPeers.length) reasons.push(`same hardware fp as ${m.fpPeers.length} other ID${m.fpPeers.length > 1 ? 's' : ''}`);
      if (m.ipPeers.length) reasons.push(`same IP as ${m.ipPeers.length} other ID${m.ipPeers.length > 1 ? 's' : ''}`);
      const lv = m.lastSession?.view || {}, le = m.lastSession?.env || {};
      const gpuTxt = lv.gpu?.r ? ` · ${lv.gpu.r}` : '';
      const timeTxt = m.totalSecs ? `${fmtDur(m.totalSecs)}${m.activeSecs ? ` (${fmtDur(m.activeSecs)} active)` : ''}` : '0s';
      const srcTxt = v.srcs.size ? ` · tags: ${[...v.srcs].join(', ')}` : '';
      returningRows.push(
        `<tr>`
        + `<td><span class="badge b-${esc(m.kind)}">${esc(BADGE_LABEL[m.kind] || 'Network')}</span> <b>${esc(m.title)}</b>${m.meta.domain ? ` <span class="m">(${esc(m.meta.domain)})</span>` : ''}<div class="m">${esc(v.last.place || v.last.ip)}</div></td>`
        + `<td><b>${esc(reasons.join(' · '))}</b><div class="m">${esc(when(v.first.ts))} → ${esc(when(v.last.ts))}</div></td>`
        + `<td>${esc(deviceDetail(v.last.ua, lv, le) || device(v.last.ua))}${esc(gpuTxt)}<div class="m">fp:${esc([...v.fps][0] || '?')}</div></td>`
        + `<td>${esc(timeTxt)}<div class="m">${esc([...v.pages].join(', '))}${esc(srcTxt)}</div></td>`
        + `<td><a class="jump" href="#v-${safeId(v.vid)}">Inspect ↓</a></td>`
        + `</tr>`,
      );
    }

    let botMax = 0;
    const sessions = [...m.orderedSessions].reverse().map(s => {
      const r = s.first, d = s.view || {}, ev = s.env || {}, cf = d._cf || {};
      const ipi = ips[r.ip] || {}, meta = ipMeta[r.ip] || {};
      const pages = summarizeSession(s);
      const pl = Object.values(pages);
      s.pages = pages;
      const signals = botSignals({
        ua: r.ua || '', asn: asnOf(r.org), kind: meta.kind || classifyNet({ rdapNet: ipi.net || '', org: r.org || '', host: ipi.host || '' }),
        view: d, left: pl.length > 0, untrusted: pl.reduce((n, p) => n + p.untrusted, 0), total: pl.reduce((n, p) => n + p.total, 0), burst: s.burst, repeats: s.repeats,
        activity: s.acts + pl.reduce((n, p) => n + p.inputs + p.move.drags + p.move.wheels + p.move.scrolls + p.move.keys, 0),
      });
      const score = signals.reduce((n, [w]) => n + w, 0);
      botMax = Math.max(botMax, score);

      const time = [];
      for (const [page, l] of Object.entries(pages)) {
        const mv = [];
        if (l.move.drags) mv.push(`${l.move.drags} drag${l.move.drags > 1 ? 's' : ''} (${l.move.dragPx}px)`);
        const sc = l.move.wheels + l.move.scrolls;
        if (sc) mv.push(`${sc} scroll${sc > 1 ? 's' : ''}`);
        if (l.move.keys) mv.push(`${l.move.keys} arrow key${l.move.keys > 1 ? 's' : ''}`);
        const actPart = l.active ? ` (${l.active}s active)` : '';
        const pctPart = l.maxPct ? ` · max ${l.maxPct}%` : '';
        const mvPart = mv.length ? ` · ${mv.join(', ')}` : '';
        const seenPart = l.seen.length ? ` · seen: ${l.seen.join(', ')}` : '';
        const loadPart = !l.perf ? '' : l.perf.load ? ` · load ${(l.perf.load / 1000).toFixed(1)}s (TTFB ${l.perf.ttfb}ms)` : ' · left before load';
        const ioPart = `${l.touches ? ` · ${l.touches} touches` : ''}${l.visChanges ? ` · ${l.visChanges} tab switches` : ''}`;
        const secList = Object.entries(l.secs).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k} ${n}s`).join(', ') || 'no section';
        time.push(`${page}: ${l.total}s on page${actPart} — ${secList}${pctPart}${mvPart}${ioPart}${loadPart}${seenPart}`);

        const hovList = Object.entries(l.hover).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k} ${n}s`).join(', ');
        if (hovList) time.push(`hover (${page}): ${hovList}`);
      }

      const vpnMismatch = d.tz && ipi.tz && d.tz !== ipi.tz ? ` · clock ${d.tz} vs IP ${ipi.tz} (VPN/proxy?)` : '';
      const cfExtra = [
        cf.postal && `ZIP ${cf.postal}`,
        cf.lat && cf.lon && `${cf.lat},${cf.lon}`,
        cf.http,
        cf.tls,
        cf.rtt != null && `${cf.rtt}ms TCP`,
        cf.bot != null && `CF bot score ${cf.bot}`,
      ].filter(Boolean).join(' · ');

      const ipDetails = [
        meta.company && `Company: ${meta.company}${meta.domain ? ` (${meta.domain})` : ''}${meta.companyType ? ` [${meta.companyType}]` : ''}`,
        `Block: ${meta.rdapNet || ipi.net || '?'}${meta.cidr ? ` (${meta.cidr})` : ''}`,
        meta.abuseDomain && `Abuse domain: ${meta.abuseDomain}`,
        `PTR: ${ipi.host || 'none'}`,
        meta.flags?.length && `Flags: ${meta.flags.join(', ')}${meta.vpnService ? ` (${meta.vpnService})` : ''}`,
      ].filter(Boolean).join(' · ');

      const hwParts = [
        d.gpu?.r && `GPU: ${d.gpu.r}${d.gpu.maxTex ? ` (${d.gpu.maxTex}px)` : ''}`,
        d.cores && `${d.cores} cores`,
        d.ram && `${d.ram}GB RAM`,
        d.screen && `screen ${d.screen}${d.avail ? ` (avail ${d.avail})` : ''}`,
        d.vp && `window ${d.vp}`,
        d.dpr && `${d.dpr}x DPR`,
        d.gamut && `${d.gamut}${d.hdr ? ' HDR' : ''}`,
        d.touch != null && `${d.touch} touch (${d.pointer || '?'})`,
      ].filter(Boolean).join(' · ');

      const idParts = [
        d.fp && `fp:${d.fp}`,
        d.canvasFp && `canvas:${d.canvasFp}`,
        ev.quotaMb && `storage:${ev.quotaMb >= 1024 ? `${(ev.quotaMb / 1024).toFixed(1)}GB` : `${ev.quotaMb}MB`}`,
        d.net && `net:${d.net.type || '?'} (${d.net.rtt ?? '?'}ms, ${d.net.down ?? '?'}Mbps)`,
        d.theme && `prefers:${d.theme}`,
        d.tz,
        d.langs || d.lang,
        d.firstSrc && `first-tag:${d.firstSrc}`,
      ].filter(Boolean).join(' · ');

      return `<h4>${esc(when(r.ts))} · ${esc(r.ip)} · ${esc(r.org)} · ${esc(r.place)}${cfExtra ? ` · ${esc(cfExtra)}` : ''}</h4>`
        + `<p class="m">${esc(ipDetails)}${esc(vpnMismatch)}</p>`
        + `<p class="m">${esc(deviceDetail(r.ua, d, ev) || device(r.ua))}${hwParts ? ` · ${esc(hwParts)}` : ''}</p>`
        + (idParts ? `<p class="m">${esc(idParts)}</p>` : '')
        + (signals.length ? `<p class="m"><b>Bot signals (score ${score}):</b> ${esc(signals.map(([, why]) => why).join(' · '))}</p>` : '')
        + `<ul>${[...s.lines, ...time].map(l => `<li>${esc(l)}</li>`).join('')}</ul>`
        + `<p class="m ua">${esc(r.ua)}</p>`;
    }).join('');

    const isBot = botMax >= BOT_AT;
    if (isBot) botCount++;
    v.isBot = isBot;
    const l = v.last, lv = m.lastSession?.view || {}, le = m.lastSession?.env || {};
    const peerLinks = [
      ...m.fpPeers.map(id => `fp matches <a class="jump" href="#v-${safeId(id)}">${esc(id.slice(0, 8))}</a>`),
      ...m.ipPeers.map(id => `same IP as <a class="jump" href="#v-${safeId(id)}">${esc(id.slice(0, 8))}</a>`),
    ];
    const peerBanner = peerLinks.length ? `<p class="m"><b>Cross-session match:</b> ${peerLinks.join(' · ')}</p>` : '';
    const gpuShort = lv.gpu?.r ? ` · ${lv.gpu.r}` : '';
    const searchBlob = `${m.title} ${m.meta.domain || ''} ${l.org} ${l.place} ${l.ip} ${lv.gpu?.r || ''} ${[...v.srcs].join(' ')} ${[...v.pages].join(' ')} ${lv.fp || ''}`.toLowerCase();

    return `<details id="v-${safeId(v.vid)}" class="vcard" data-kind="${esc(m.kind)}" data-ret="${m.returning ? '1' : '0'}" data-bot="${isBot ? '1' : '0'}" data-q="${esc(searchBlob)}">`
      + `<summary>${isBot ? `<span class="badge b-bot">Likely bot</span> ` : ''}<span class="badge b-${esc(m.kind)}">${esc(BADGE_LABEL[m.kind] || 'Network')}</span> `
      + `<b>${esc(m.title)}</b>${m.meta.domain ? ` <span class="m">(${esc(m.meta.domain)})</span>` : ''} · `
      + `${esc(l.place || l.ip)} · ${esc(deviceDetail(l.ua, lv, le) || device(l.ua))}${esc(gpuShort)} · `
      + `${m.maxVisits} visit${m.maxVisits > 1 ? 's' : ''}${v.days.size > 1 ? ` (${v.days.size}d)` : ''}`
      + `${m.fpPeers.length ? ' · hw match' : ''} · last ${esc(when(l.ts))}</summary>`
      + `${peerBanner}${sessions}</details>`;
  }).join('');

  // Human-only overview (likely bots excluded): how people found the site, what they clicked and read, and how fast it loaded.
  const tally = Object.fromEntries(['Referrers', 'Link tags / campaigns', 'Navigation', 'Link clicks', 'Section attention (s)', 'Scroll depth', 'Page load'].map(t => [t, {}]));
  const bump = (t, k, n = 1) => { tally[t][k] = (tally[t][k] || 0) + n; };
  const refHost = ref => { try { return new URL(ref).hostname.replace(/^www\./, ''); } catch { return ref ? 'other' : 'direct / none'; } };
  for (const v of visitors.values()) {
    if (v.isBot) continue;
    for (const s of v.sessions.values()) {
      const d = s.view || {};
      bump('Referrers', refHost(d.ref));
      if (d.src || d.camp) bump('Link tags / campaigns', [d.src, d.med, d.camp].filter(Boolean).join(' / '));
      if (d.nav) bump('Navigation', d.nav + (d.vis === 'hidden' ? ' (background tab)' : ''));
      for (const c of s.clicks) bump('Link clicks', c);
      for (const [page, p] of Object.entries(s.pages || {})) {
        for (const [id, n] of Object.entries(p.secs)) bump('Section attention (s)', id, n);
        bump('Scroll depth', `${page} ${['0–24', '25–49', '50–74', '75–100'][Math.min(3, Math.floor(p.maxPct / 25))]}%`);
        if (p.perf) bump('Page load', !p.perf.load ? 'left before load' : p.perf.load < 1000 ? 'under 1s' : p.perf.load < 3000 ? '1–3s' : 'over 3s');
      }
    }
  }
  const overview = `<section class="ret"><h2>Overview (likely bots excluded)</h2><div class="ov">`
    + Object.entries(tally).filter(([, o]) => Object.keys(o).length).map(([t, o]) => `<div><h3>${esc(t)}</h3><ol>`
      + Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, n]) => `<li>${esc(k)} <span class="m">${n}</span></li>`).join('')
      + `</ol></div>`).join('')
    + `</div></section>`;

  const returningSection = `<section class="ret"><h2>Returning &amp; consistent visitors (${returningRows.length})</h2>`
    + (returningRows.length
      ? `<table><thead><tr><th>Organization / Network</th><th>Consistency</th><th>Device &amp; Hardware</th><th>Total Activity</th><th></th></tr></thead><tbody>${returningRows.join('')}</tbody></table>`
      : `<p class="m">No repeat visits, multi-day visitors, or matching device fingerprints yet in the last ${days} days.</p>`)
    + `</section>`;

  return new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Visits</title>
<style>
body{font:14px/1.5 system-ui;max-width:1040px;margin:24px auto;padding:0 16px;color:#111}
h1{margin:0 0 4px}h2{font-size:16px;margin:18px 0 8px}h4{margin:12px 0 2px}
.m{color:#666;margin:0}.ua{font-size:11px;word-break:break-all}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:14px 0}
.bar button{padding:5px 10px;border:1px solid #ccc;border-radius:6px;background:#fff;cursor:pointer;font:inherit}
.bar button.on{background:#111;color:#fff;border-color:#111}
.bar input{margin-left:auto;padding:5px 10px;border:1px solid #ccc;border-radius:6px;font:inherit;min-width:220px}
.ret{background:#f8f9fb;border:1px solid #e2e5ea;border-radius:8px;padding:12px 14px;margin:14px 0 18px}
.ret h2{margin-top:0}
.ov{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:4px 18px}.ov h3{font-size:13px;margin:6px 0 2px}.ov ol{margin:0;padding-left:20px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-top:1px solid #e5e7eb;vertical-align:top}
th{color:#555;font-weight:600;border-top:0}
details{border-bottom:1px solid #ddd;padding:9px 0}
summary{cursor:pointer}
.badge{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:600;vertical-align:1px}
.b-company{background:#dcfce7;color:#166534}.b-edu{background:#dbeafe;color:#1e40af}.b-gov{background:#e0e7ff;color:#3730a3}
.b-vpn{background:#fef3c7;color:#92400e}.b-cloud,.b-crawler,.b-bot{background:#fee2e2;color:#991b1b}.b-isp,.b-unknown{background:#f3f4f6;color:#4b5563}
.jump{color:#2563eb;text-decoration:none;white-space:nowrap}.jump:hover{text-decoration:underline}
[hidden]{display:none!important}
</style>
<h1>${visitors.size} visitors · ${returningRows.length} returning/matched · ${companyCount} companies/edu · ${botCount} likely bots · last ${days} days</h1>
<p class="m">Bold name uses company lookup (ipapi.is) → RDAP block registrant → ASN org. Cross-session matches link Incognito/cleared browsers via hardware fingerprint (fp) or shared office IP. Add ?days=90 for more.</p>
${overview}
${returningSection}
<div class="bar">
  <button type="button" class="on" data-f="all">All (${visitors.size})</button>
  <button type="button" data-f="org">Companies &amp; Edu (${companyCount})</button>
  <button type="button" data-f="ret">Returning (${returningRows.length})</button>
  <button type="button" data-f="human">Hide Cloud / Bots</button>
  <input type="search" id="q" placeholder="Filter company, city, GPU, tag, fp...">
</div>
<div id="list">${cards}</div>
<script>
const cards=[...document.querySelectorAll('.vcard')],btns=[...document.querySelectorAll('.bar button')],q=document.getElementById('q');
let f='all';
const apply=()=>{const s=q.value.trim().toLowerCase();cards.forEach(c=>{const k=c.dataset.kind,r=c.dataset.ret==='1',ok=(f==='all'||(f==='org'&&(k==='company'||k==='edu'||k==='gov'))||(f==='ret'&&r)||(f==='human'&&k!=='cloud'&&k!=='crawler'&&c.dataset.bot!=='1'))&&(!s||c.dataset.q.includes(s));c.hidden=!ok;});};
btns.forEach(b=>b.onclick=()=>{f=b.dataset.f;btns.forEach(x=>x.classList.toggle('on',x===b));apply();});
q.oninput=apply;
document.addEventListener('click',e=>{const a=e.target.closest('a.jump');if(!a)return;const t=document.getElementById(a.getAttribute('href').slice(1));if(t){t.hidden=false;t.open=true;}});
</script>`,
  { headers: { 'content-type': 'text/html; charset=utf-8' } });
}
