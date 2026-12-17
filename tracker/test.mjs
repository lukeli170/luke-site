// Self-check: node tracker/test.mjs. Runs the worker against node:sqlite standing in for D1.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import worker, { botSignals, classifyNet, device, deviceDetail, extractRdap, fpMismatches, ptrName } from './worker.js';

const db = new DatabaseSync(':memory:');
db.exec(readFileSync(new URL('schema.sql', import.meta.url), 'utf8'));
const DB = {
  prepare: sql => ({
    bind: (...a) => ({
      run: async () => ({ meta: db.prepare(sql).run(...a) }),
      all: async () => ({ results: db.prepare(sql).all(...a) }),
    }),
  }),
};
const env = { DB, KEY: 'k:ey' };
const waits = [], ctx = { waitUntil: p => waits.push(p) };
const fetched = [];
globalThis.fetch = async u => {
  const s = String(u);
  fetched.push(s);
  if (s.includes('9.9.9.')) return Response.json({}); // bot fleet IPs: no RDAP/PTR/ipapi data
  if (s.includes('rdap')) {
    return Response.json({
      name: 'LVLT-ACME',
      handle: 'NET-1-2-3-0-1',
      cidr0_cidrs: [{ v4prefix: '1.2.3.0', length: 24 }],
      entities: [
        { roles: ['abuse'], vcardArray: ['vcard', [['fn', {}, 'text', 'Abuse Desk'], ['email', {}, 'text', 'noc@acme.com']]] },
        { roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Acme Capital LLC']]] },
      ],
    });
  }
  if (s.includes('cloudflare-dns')) return Response.json({ Answer: [{ type: 12, data: 'vpn.acme.com.' }] });
  if (s.includes('ipapi.is')) {
    return Response.json({
      company: { name: 'Acme Capital Partners', domain: 'acme.com', type: 'business' },
      asn: { type: 'business' },
      is_vpn: true,
      vpn: { service: 'Corporate VPN' },
    });
  }
  return Response.json({});
};

const ua = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 [LinkedInApp]/9.31';
const winUa = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36';
const macUa = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const post = (body, { ip = '1.2.3.4', userAgent = macUa, cfExtra = {} } = {}) => {
  const r = new Request('https://x/t', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'user-agent': userAgent, 'cf-connecting-ip': ip, 'accept-language': 'en-US,en;q=0.9' },
  });
  Object.defineProperty(r, 'cf', {
    value: {
      city: 'Seattle', region: 'Washington', country: 'US', postalCode: '98101',
      latitude: '47.6062', longitude: '-122.3321', httpProtocol: 'HTTP/3', tlsVersion: 'TLSv1.3', clientTcpRtt: 14,
      asOrganization: 'Amazon.com, Inc.', asn: 16509, timezone: 'America/New_York', ...cfExtra,
    },
  });
  return worker.fetch(r, env, ctx);
};

// Unit checks for helpers
assert.equal(ptrName('1.2.3.4'), '4.3.2.1.in-addr.arpa');
assert.equal(ptrName('2001:db8::1'), '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa');
assert.equal(device('Mozilla/5.0 (Windows NT 10.0) AppleWebKit Chrome/130 Safari/537.36 Edg/130'), 'Windows · Edg/');
assert.equal(deviceDetail(winUa, {}, { plat: 'Windows', platVer: '15.0.0', arch: 'x86', bit: '64', browser: 'Google Chrome 131.0.0.0' }),
  'Windows 11 (15.0.0) (x86 64-bit) · Google Chrome 131.0.0.0');
assert.equal(deviceDetail(ua, {}, {}), 'LinkedInApp in-app · iOS 18.0');
assert.equal(classifyNet({ company: 'Stanford University', asnType: 'education' }), 'edu');
assert.equal(classifyNet({ company: 'Sequoia Capital', asnType: 'business' }), 'company');
assert.equal(classifyNet({ flags: ['vpn'] }), 'vpn');
assert.deepEqual(extractRdap({
  name: 'FALLBACK',
  entities: [{ roles: ['technical'], entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Nested Bio Inc']]] }] }],
}), { net: 'Nested Bio Inc', handle: '', cidr: '', abuseDomain: '' });
const human = { screen: '1728x1117', langs: 'en-US', uaPlat: 'macOS', plat: 'MacIntel', touch: 0 };
assert.deepEqual(fpMismatches(macUa, human), []);
assert.deepEqual(fpMismatches(macUa, { screen: '1440x900' }), [], 'first-version beacons lacked langs/uaPlat');
assert.deepEqual(fpMismatches(macUa, { fp: 'f', screen: '1440x900' }), ['Chrome UA without client hints', 'no navigator.languages']);
assert.deepEqual(fpMismatches(ua, human), ['mobile UA without touch']);
assert.deepEqual(fpMismatches(winUa, { screen: '1x1', langs: 'en', uaPlat: 'Linux', plat: 'Linux x86_64' }), ['Windows UA on Linux x86_64']);
assert.deepEqual(botSignals({ ua: macUa, asn: 7922, kind: 'isp', view: human, left: true, total: 40, activity: 30 }), []);
assert.deepEqual(botSignals({ ua: macUa, asn: 16509, kind: 'vpn', view: human, left: true, total: 40, activity: 30 }), [], 'VPN on AWS is not hosting');

// Visitor 1, Session 1
const ev = { vid: 'v1', sid: 's1', page: '/' };
assert.equal((await post({
  ...ev,
  type: 'view',
  data: {
    ref: 'https://www.linkedin.com/',
    src: 'linkedin',
    med: 'social',
    camp: 'fall-outreach',
    nav: 'reload',
    vis: 'visible',
    screen: '1728x1117',
    avail: '1728x1080',
    vp: '1512x880',
    dpr: 2,
    gamut: 'p3',
    hdr: 1,
    cores: 10,
    ram: 8,
    touch: 0,
    pointer: 'fine',
    tz: 'America/Los_Angeles',
    lang: 'en-US',
    langs: 'en-US',
    plat: 'MacIntel',
    uaPlat: 'macOS',
    gpu: { v: 'Apple', r: 'Apple M3 Pro <img src=x>', maxTex: 16384 },
    canvasFp: 'cafebabe12345678',
    fp: 'deadbeef00001111',
  },
})).status, 204);
await post({ ...ev, type: 'env', data: { plat: 'macOS', platVer: '15.2.0', arch: 'arm', bit: '64', model: '', browser: 'Google Chrome 131', quotaMb: 20480 } });
await post({ ...ev, type: 'view', data: { hash: '#slow-play' } }); // cached IP: no second lookup
await Promise.all(waits);
assert.deepEqual(fetched, [
  'https://rdap.org/ip/1.2.3.4',
  'https://cloudflare-dns.com/dns-query?name=4.3.2.1.in-addr.arpa&type=PTR',
  'https://api.ipapi.is/?q=1.2.3.4',
]);

await post({ ...ev, type: 'move', data: { kind: 'drag', at: 'experience', pct: 42, px: 380 } });
await post({ ...ev, type: 'hover', data: { target: '#columbia', kind: 'card', where: 'columbia', ms: 3400 } });
await post({ ...ev, type: 'hover', data: { target: 'flush', kind: 'gloss', where: 'slow-play', ms: 2100 } });
await post({ ...ev, type: 'click', data: { text: 'Notes', where: 'notesbtn', key: 'N' } });
await post({ ...ev, type: 'copy', data: { text: 'lukeli@berkeley.edu', where: 'contact' } });
await post({ ...ev, type: 'click', data: { href: 'https://github.com/x', text: '<img src=x onerror=alert(1)>' } });
await post({ ...ev, type: 'leave', data: { load: 'a', total: 5, active: 4, maxPct: 20, seen: ['start'], secs: { experience: 3 } } });
await post({
  ...ev,
  type: 'leave',
  data: {
    load: 'a',
    total: 40,
    active: 36,
    maxPct: 75,
    seen: ['start', 'everest', 'experience', 'awards'],
    secs: { experience: 30, awards: 8 },
    hover: { '#columbia': 3.4, '#everest': 2.1 },
    move: { drags: 2, dragPx: 640, wheels: 9, wheelPx: 1200, scrolls: 0, keys: 1 },
    touches: 3,
    visChanges: 2,
    perf: { ttfb: 180, dcl: 600, load: 1520 },
  },
});
await post({ ...ev, type: 'leave', data: { load: 'b', total: 9, active: 8, maxPct: 80, secs: { experience: 4 } } });
await post({ ...ev, type: 'leave', data: { load: 'b', total: 10, active: 9, maxPct: 85, secs: { experience: 5 } } });

// Visitor 1, Session 2 on an earlier/different day -> tests multi-session returning user log
await post({ vid: 'v1', sid: 's2', page: '/creative.html', type: 'view', data: { visits: 2, fp: 'deadbeef00001111', screen: '1728x1117', tz: 'America/Los_Angeles', langs: 'en-US', uaPlat: 'macOS' } });
await post({ vid: 'v1', sid: 's2', page: '/creative.html', type: 'leave', data: { load: 'c', total: 22, active: 20, inputs: 12, perf: { ttfb: 90, dcl: 300, load: 0 }, maxPct: 100, secs: { 'slow-play': 18 } } });
// Move one event's timestamp back 2 days so distinct-days count = 2
db.prepare("UPDATE events SET ts = ts - 172800000 WHERE sid = 's2'").run();

// Visitor 2 (different vid, e.g. Incognito) with matching hardware fp + same IP
await post({
  vid: 'v2-incog',
  sid: 's3',
  page: '/',
  type: 'view',
  data: { fp: 'deadbeef00001111', screen: '1728x1117', tz: 'America/Los_Angeles', langs: 'en-US', uaPlat: 'macOS', gpu: { v: 'Apple', r: 'Apple M3 Pro' } },
});

// Bot fleet: 5 fresh headless sessions from DigitalOcean within seconds, same fp, same 2-page path, 1s each.
const botUa = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
for (let i = 0; i < 5; i++) {
  const o = { ip: `9.9.9.${i}`, userAgent: botUa, cfExtra: { asOrganization: 'DigitalOcean, LLC', asn: 14061, botManagement: i === 0 ? { score: 2 } : undefined } };
  const b = { vid: `bot${i}`, sid: `bs${i}` };
  await post({ ...b, page: '/', type: 'view', data: { wd: 1, fp: 'b0b0b0b0b0b0b0b0', screen: '800x600', plat: 'Linux x86_64', gpu: { r: 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)' } } }, o);
  await post({ ...b, page: '/creative.html', type: 'view', data: {} }, o);
  await post({ ...b, page: '/creative.html', type: 'leave', data: { load: 'x', total: 1, active: 1, inputs: 0, untrusted: i === 1 ? 7 : 0, perf: { ttfb: 5, dcl: 9, load: 12 } } }, o);
}
await Promise.all(waits);

// Validation & auth checks
assert.equal((await post({ ...ev, type: 'nope' })).status, 400);
assert.equal((await worker.fetch(new Request('https://x/t', { method: 'POST', body: '{bad' }), env)).status, 400);
assert.equal((await worker.fetch(new Request('https://x/'), env)).status, 401);
assert.equal((await worker.fetch(new Request('https://x/', { headers: { authorization: 'Basic !!!' } }), env)).status, 401);

const html = await (await worker.fetch(new Request('https://x/', { headers: { authorization: 'Basic ' + btoa('me:k:ey') } }), env)).text();
for (const s of [
  '7 visitors · 7 returning/matched · 0 companies/edu · 5 likely bots',
  'Bot signals (score 14):</b> burst: 5 sessions from same network + device within 5 min · navigator.webdriver · hosting/datacenter network · inconsistent fingerprint: Chrome UA without client hints, no navigator.languages · navigation path repeated in 5 sessions · software GPU renderer · 1s session · no scroll/pointer/key activity',
  '<span class="badge b-bot">Likely bot</span>',
  'Amazon.com, Inc. (AS16509)',
  'Seattle, Washington, US',
  'ZIP 98101',
  'HTTP/3 · TLSv1.3 · 14ms TCP',
  'Company: Acme Capital Partners (acme.com) [business]',
  'Block: Acme Capital LLC (1.2.3.0/24)',
  'Abuse domain: acme.com',
  'PTR: vpn.acme.com',
  'Flags: vpn (Corporate VPN)',
  'clock America/Los_Angeles vs IP America/New_York (VPN/proxy?)',
  'macOS 15.2.0 (arm 64-bit) · Google Chrome 131',
  'GPU: Apple M3 Pro &#60;img src=x&#62; (16384px)',
  '10 cores · 8GB RAM',
  'fp:deadbeef00001111 · canvas:cafebabe12345678 · storage:20.0GB',
  'link tag: linkedin / social / fall-outreach] (reload)',
  'left before load',
  'Bot signals (score 17):</b> Cloudflare bot score 2 · burst',
  'navigator.webdriver · 7 untrusted (scripted) input events',
  'CF bot score 2',
  'Overview (likely bots excluded)',
  '<h3>Referrers</h3><ol><li>direct / none <span class="m">2</span></li><li>linkedin.com <span class="m">1</span></li></ol>',
  '<h3>Link tags / campaigns</h3><ol><li>linkedin / social / fall-outreach <span class="m">1</span></li>',
  '<li>github.com/x <span class="m">1</span></li>',
  '<li>experience <span class="m">35</span></li>',
  '<li>1–3s <span class="m">1</span></li>',
  '<li>left before load <span class="m">1</span></li>',
  'viewed /#slow-play',
  'dragged 380px → #experience (42%)',
  'hovered #columbia (3.4s)',
  'hovered gloss “flush” in #slow-play (2.1s)',
  'pressed N for “Notes” in #notesbtn',
  'copied “lukeli@berkeley.edu” in #contact',
  '/: 50s on page (45s active) — experience 35s, awards 8s · max 85% · 2 drags (640px), 9 scrolls, 1 arrow key · 3 touches · 2 tab switches · load 1.5s (TTFB 180ms) · seen: start, everest, experience, awards',
  'hover (/): #columbia 3.4s, #everest 2.1s',
  '&#60;img src=x',
  'Returning &amp; consistent visitors (7)',
  '2 visits · 2 days · same hardware fp as 1 other ID · same IP as 1 other ID',
  'fp matches <a class="jump" href="#v-v2-incog">v2-incog</a>',
]) {
  assert.ok(html.includes(s), `report missing: ${s}`);
}
assert.ok(!html.includes('<img'), 'visitor text must be escaped');
assert.equal(html.split('data-bot="1"').length - 1, 5, 'only the fleet is flagged');
assert.ok(!html.includes('under 1s') && !html.includes('/creative.html 0–24%'), 'bot sessions stay out of the overview');
assert.ok(html.includes('Bot signals (score 2):</b> no leave beacon · no scroll/pointer/key activity'), 'incognito peer stays below threshold');
assert.ok(!html.includes('59s on page') && !html.includes('/: 40s'), 'latest leave per load, loads summed');

console.log('ok');
