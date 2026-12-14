// Self-check: node tracker/test.mjs. Runs the worker against node:sqlite standing in for D1.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import worker, { device } from './worker.js';

const db = new DatabaseSync(':memory:');
db.exec(readFileSync(new URL('schema.sql', import.meta.url), 'utf8'));
const DB = { prepare: sql => ({ bind: (...a) => ({ run: async () => db.prepare(sql).run(...a), all: async () => ({ results: db.prepare(sql).all(...a) }) }) }) };
const env = { DB, KEY: 'k:ey' };
const ua = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 [LinkedInApp]/9.31';
const post = body => { const r = new Request('https://x/t', { method: 'POST', body: JSON.stringify(body), headers: { 'user-agent': ua, 'cf-connecting-ip': '1.2.3.4' } });
  Object.defineProperty(r, 'cf', { value: { city: 'Seattle', region: 'Washington', country: 'US', asOrganization: 'Amazon.com, Inc.', asn: 16509 } }); return worker.fetch(r, env); };

const ev = { vid: 'v1', sid: 's1', page: '/' };
assert.equal((await post({ ...ev, type: 'view', data: { ref: 'https://www.linkedin.com/', src: 'linkedin', screen: '390x844' } })).status, 204);
await post({ ...ev, type: 'click', data: { href: 'https://github.com/x', text: '<img src=x onerror=alert(1)>' } });
await post({ ...ev, type: 'leave', data: { total: 5, secs: { experience: 3 } } });
await post({ ...ev, type: 'leave', data: { total: 40, secs: { experience: 30, awards: 8 } } });
assert.equal((await post({ ...ev, type: 'nope' })).status, 400);
assert.equal((await worker.fetch(new Request('https://x/t', { method: 'POST', body: '{bad' }), env)).status, 400);

assert.equal((await worker.fetch(new Request('https://x/'), env)).status, 401);
assert.equal((await worker.fetch(new Request('https://x/', { headers: { authorization: 'Basic !!!' } }), env)).status, 401);
const html = await (await worker.fetch(new Request('https://x/', { headers: { authorization: 'Basic ' + btoa('me:k:ey') } }), env)).text();
for (const s of ['1 visitors', 'Amazon.com, Inc. (AS16509)', 'Seattle, Washington, US', 'LinkedInApp in-app · iPhone', 'link tag: linkedin',
  '/: 40s on page — experience 30s, awards 8s', '&#60;img src=x'])
  assert.ok(html.includes(s), `report missing: ${s}`);
assert.ok(!html.includes('<img'), 'visitor text must be escaped');
assert.ok(!html.includes('5s on page'), 'only the latest leave counts');
assert.equal(device('Mozilla/5.0 (Windows NT 10.0) AppleWebKit Chrome/130 Safari/537.36 Edg/130'), 'Windows · Edg/');
console.log('ok');
