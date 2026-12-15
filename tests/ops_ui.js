// Run the console's actual operations-tab functions with a minimal DOM, no browser/network.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const source = require('node:fs').readFileSync(0, 'utf8');
const nodes = new Map();
const document = {
  hidden: false,
  querySelector(s) {
    if (!nodes.has(s)) nodes.set(s, {value: '', checked: true, dataset: {}});
    return nodes.get(s);
  },
  addEventListener(name, listener) { this[name] = listener; }
};
let mode = 'ok', calls = 0;
const fixtures = {
  '/api/backends': {enabled: true, services: [{service: 'example', image: '<img>', running: true}]},
  '/api/real': {containers: [{name: 'hp-lumen', kind: 'lumen', image: 'image', status: 'Up'}]},
  '/api/audit': {actions: [{ts: 10, action: '<unsafe>'}]}
};
async function fetch(path, opts) {
  calls++;
  if (mode === 'block') return new Promise((resolve, reject) => opts.signal.addEventListener('abort', reject));
  const ok = mode === 'ok' || path !== '/api/real';
  return {ok, status: ok ? 200 : 503, json: async () => fixtures[path]};
}
const context = vm.createContext({document, fetch, setTimeout, clearTimeout, AbortController});
vm.runInContext(source.slice(0, source.indexOf('function kv(')) +
    source.slice(source.indexOf('function backendTag('), source.indexOf('function renderAI(')) +
    "currentTab='real';", context);
const el = name => document.querySelector('#' + name);
async function main() {
  el('backend-filter').value = 'all';
  await context.loadReal();
  assert.match(el('backends').innerHTML, /&lt;img&gt;/);
  assert.match(el('audit').innerHTML, /&lt;unsafe&gt;/);
  assert.doesNotMatch(el('real').innerHTML, /href=/);
  el('backend-search').value = 'missing';
  el('backend-search').oninput();
  assert.match(el('backend-count').textContent, /0 \/ 1/);
  const original = el('real').innerHTML;
  mode = 'error';
  await context.loadReal();
  assert.equal(el('real').innerHTML, original);
  assert.match(el('real-error').textContent, /503/);
  assert.equal(el('audit-error').textContent, '');
  mode = 'block';
  const active = context.loadReal();
  await context.loadReal();
  assert.equal(calls, 9);
  document.hidden = true;
  document.visibilitychange();
  await active;
  assert.equal(el('real-refresh').disabled, false);
  await context.loadReal();
  assert.equal(calls, 9);
  mode = 'ok';
  document.hidden = false;
  await context.loadReal();
  assert.equal(el('real-error').textContent, '');
}
main().catch(err => { console.error(err); process.exitCode = 1; });
