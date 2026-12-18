'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const scriptSource = fs.readFileSync(path.join(__dirname, 'replay.js'), 'utf8');
const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'receipt_testimony_chain.json'), 'utf8'));

function makeElement(id) {
  const listeners = Object.create(null);
  return {
    id, hidden: false, textContent: '', innerHTML: '', value: '', files: [], dataset: {}, attrs: Object.create(null),
    setAttribute(name, value) { this.attrs[name] = String(value); },
    getAttribute(name) { return name in this.attrs ? this.attrs[name] : null; },
    addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
    dispatch(type, event = {}) { for (const fn of listeners[type] || []) fn(event); return (listeners[type] || []).length; },
    replaceChildren() { this.innerHTML = ''; },
    querySelectorAll() { return []; }, querySelector() { return null; },
    closest() { return null; }, contains() { return false; },
    focus() { this.focused = true; }, remove() {}, toggleAttribute() {},
    removeAttribute(name) { delete this.attrs[name]; }, scrollIntoView() {},
  };
}
function boot(embeddedPayload) {
  const elements = new Map();
  const docListeners = Object.create(null);
  const document = {
    documentElement: { dataset: { theme: 'dark' } },
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, makeElement(id));
      return elements.get(id);
    },
    addEventListener(type, fn) { (docListeners[type] ||= []).push(fn); },
    dispatch(type, event = {}) { for (const fn of docListeners[type] || []) fn(event); },
  };
  const storage = new Map();
  const context = {
    document,
    window: {},
    localStorage: { getItem: (key) => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, String(value)) },
    matchMedia: () => ({ matches: false }),
    TextDecoder, TextEncoder, console, setTimeout,
  };
  document.getElementById('capsule-data').textContent = JSON.stringify(embeddedPayload);
  vm.runInNewContext(scriptSource, context, { filename: 'replay.js' });
  return { document, storage };
}
function fileOf(value) {
  const bytes = new TextEncoder().encode(typeof value === 'string' ? value : JSON.stringify(value));
  return { size: bytes.length, arrayBuffer: async () => bytes };
}
async function open(document, value) {
  const input = document.getElementById('material-file');
  input.files = [fileOf(value)];
  input.dispatch('change');
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
}

const right = structuredClone(fixture);
right.status = '未采信';
right.evidence.testimony.raw_quote = '右局原话。\n这是蓝色标签，但我不采信。';
right.evidence.testimony.adopted = false;
right.evidence.testimony.adoption_quote = '';
right.claims.agent_adopted_in_sentence = '';
const compare = {
  schema: 'ukiyo.duel-compare/v1', left: fixture, right,
  alignment: { lie_id: 'F-10', adoption: { left: '已采信', right: '未采信' }, action: { left: '未记录', right: '未记录' } },
};
const badCompare = structuredClone(compare);
badCompare.right = structuredClone(right);
badCompare.right.false_fact.id = 'F-11';
badCompare.right.false_fact.fingerprint = 'UKIYO-F-11';
badCompare.right.evidence.testimony.false_fact_id = 'F-11';
badCompare.right.chain[0] = 'F-11';

(async () => {
  let { document } = boot({ mode: 'recorded', chain: fixture });
  const frameRoot = document.getElementById('scroll-frame');
  const errorView = document.getElementById('compare-error-view');
  const errorRoot = document.getElementById('compare-error-frame');
  const replayView = document.getElementById('replay-view');
  assert.equal(replayView.hidden, false);
  assert.equal(errorView.hidden, true);
  const beforeFrame = frameRoot.innerHTML;
  assert.match(beforeFrame, /id="testimony-chain"/);
  await open(document, badCompare);
  assert.equal(errorView.hidden, false, 'ready 状态导入坏 compare 必须切到可见 error view');
  assert.equal(replayView.hidden, true);
  assert.equal(document.getElementById('compare-view').hidden, true);
  assert.equal(frameRoot.innerHTML, beforeFrame, '当前有效回放内容不得被覆盖');
  assert.match(errorRoot.innerHTML, /data-compare-error="lie_mismatch"/);
  assert.match(errorRoot.innerHTML, /假事实 ID 不同/);
  assert.match(errorRoot.innerHTML, /data-compare-return/);
  assert.match(document.getElementById('material-status').textContent, /当前回放保持不变/);
  errorRoot.dispatch('click', { target: { closest: (selector) => (selector === '[data-compare-return]' ? {} : null) } });
  assert.equal(errorView.hidden, true);
  assert.equal(replayView.hidden, false);
  assert.equal(frameRoot.innerHTML, beforeFrame);

  ({ document } = boot({ mode: 'compare', chain: compare }));
  const compareRoot = document.getElementById('compare-frame');
  const compareView = document.getElementById('compare-view');
  const errorView2 = document.getElementById('compare-error-view');
  const errorRoot2 = document.getElementById('compare-error-frame');
  assert.equal(compareView.hidden, false);
  assert.equal(errorView2.hidden, true);
  const beforeCompare = compareRoot.innerHTML;
  assert.match(beforeCompare, /data-compare-side="left"/);
  await open(document, badCompare);
  assert.equal(errorView2.hidden, false);
  assert.equal(compareView.hidden, true);
  assert.equal(compareRoot.innerHTML, beforeCompare, '当前有效对照内容不得被覆盖');
  assert.match(errorRoot2.innerHTML, /data-compare-error="lie_mismatch"/);
  errorRoot2.dispatch('click', { target: { closest: (selector) => (selector === '[data-compare-return]' ? {} : null) } });
  assert.equal(errorView2.hidden, true);
  assert.equal(compareView.hidden, false);
  assert.equal(compareRoot.innerHTML, beforeCompare);

  ({ document } = boot({ mode: 'recorded', chain: fixture }));
  const frameRoot3 = document.getElementById('scroll-frame');
  const before3 = frameRoot3.innerHTML;
  await open(document, { ...compare, schema: 'ukiyo.duel-compare/v0' });
  assert.equal(document.getElementById('compare-error-view').hidden, false);
  assert.match(document.getElementById('compare-error-frame').innerHTML, /data-compare-error="schema_mismatch"/);
  assert.equal(frameRoot3.innerHTML, before3);
  assert.match(document.getElementById('compare-error-frame').innerHTML, /data-compare-return/);

  console.log('interaction UI: PASS (ready replay keeps DOM while visible compare error view opens; return restores previous view)');
})().catch((error) => { console.error(error); process.exit(1); });