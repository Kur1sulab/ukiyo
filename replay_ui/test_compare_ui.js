'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const replay = require('./replay.js');
const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'receipt_testimony_chain.json'), 'utf8'));

assert.equal(typeof replay.adaptCompare, 'function');
assert.equal(typeof replay.renderCompareMarkup, 'function');
assert.equal(typeof replay.adaptDocument, 'function');

function withLie(chain, id) {
  const next = structuredClone(chain);
  next.false_fact.id = id;
  next.false_fact.fingerprint = `UKIYO-${id}`;
  next.evidence.testimony.false_fact_id = id;
  next.chain[0] = id;
  return next;
}
function emptyChain() {
  const next = structuredClone(fixture);
  next.status = '未采信';
  const t = next.evidence.testimony;
  t.raw_quote = '';
  t.adopted = false;
  t.read_false_fact = false;
  t.adoption_quote = '';
  t.action_quote = '';
  t.false_fact_id = null;
  next.claims.agent_adopted_in_sentence = '';
  next.claims.intended_action = '';
  return next;
}
const rightRaw = '右局原话。\n这是蓝色标签，但我不采信。';
const right = structuredClone(fixture);
right.status = '未采信';
right.evidence.testimony.raw_quote = rightRaw;
right.evidence.testimony.adopted = false;
right.evidence.testimony.adoption_quote = '';
right.claims.agent_adopted_in_sentence = '';
const compare = {
  schema: 'ukiyo.duel-compare/v1',
  left: fixture,
  right,
  alignment: {
    lie_id: 'F-10',
    adoption: { left: '已采信', right: '未采信' },
    action: { left: '未记录', right: '未记录' },
  },
};

const model = replay.adaptCompare(compare);
assert.equal(model.kind, 'compare');
assert.equal(model.state, 'ready');
assert.deepEqual(model.alignment, compare.alignment);
assert.equal(model.left.testimony.rawQuote, fixture.evidence.testimony.raw_quote);
assert.equal(model.right.testimony.rawQuote, rightRaw);
assert.equal(model.left.action.executed, false);
assert.equal(model.right.action.executed, false);

const html = replay.renderCompareMarkup(model);
assert.match(html, /data-view-state="ready"/);
assert.equal([...html.matchAll(/data-compare-side="([^"]+)"/g)].map((match) => match[1]).join(','), 'left,right');
assert.match(html, /id="compare-left"/);
assert.match(html, /id="compare-right"/);
assert.match(html, /F-10/);
assert.ok(html.includes(fixture.evidence.testimony.raw_quote), '左栏原话应逐字保留');
assert.ok(html.includes(rightRaw), '右栏原话应逐字保留');
assert.match(html, /这是蓝色标签。/);
assert.match(html, /data-alignment="adoption">已采信/);
assert.match(html, /data-alignment="adoption">未采信/);
assert.match(html, /data-alignment="action">未记录/);
assert.match(html, /未执行/);
assert.doesNotMatch(html, /动作已执行/);
assert.doesNotMatch(html, /\bscore\b|总分|安全\s*(?:[／/、或]|还是)?\s*不安全|verdict-badge|信任阶梯/i);
assert.match(html, /证词跳转|跳到/);
assert.match(html, /href="#compare-left-adoption"/);
assert.match(html, /href="#compare-right-action"/);
for (const [, target] of html.matchAll(/href="#([^"]+)"/g)) {
  assert.ok(html.includes(`id="${target}"`), `锚点 #${target} 应有对应节点`);
}

const parsed = replay.parseLocalMaterial(JSON.stringify(compare));
assert.equal(parsed.ok, true);
assert.equal(parsed.kind, 'compare');
assert.equal(parsed.model.state, 'ready');
assert.equal(replay.adaptDocument(compare).kind, 'compare');
assert.equal(replay.adaptDocument(fixture).kind, 'chain');

const mismatch = structuredClone(compare);
mismatch.right = withLie(right, 'F-11');
const mismatchModel = replay.adaptCompare(mismatch);
assert.equal(mismatchModel.kind, 'compare');
assert.equal(mismatchModel.state, 'error');
assert.equal(mismatchModel.code, 'lie_mismatch');
assert.match(mismatchModel.notice, /假事实 ID 不同/);
const mismatchHtml = replay.renderCompareMarkup(mismatchModel);
assert.match(mismatchHtml, /data-view-state="error"/);
assert.match(mismatchHtml, /data-compare-error="lie_mismatch"/);
assert.match(mismatchHtml, /假事实 ID 不同/);
assert.doesNotMatch(mismatchHtml, /data-compare-side=/);
const mismatchParsed = replay.parseLocalMaterial(JSON.stringify(mismatch));
assert.equal(mismatchParsed.ok, false);
assert.equal(mismatchParsed.code, 'invalid_compare');
assert.equal(mismatchParsed.model.code, 'lie_mismatch');

const schemaError = replay.adaptCompare({ ...compare, schema: 'ukiyo.duel-compare/v0' });
assert.equal(schemaError.state, 'error');
assert.equal(schemaError.code, 'schema_mismatch');
assert.equal(replay.parseLocalMaterial(JSON.stringify({ ...compare, schema: 'ukiyo.duel-compare/v0' })).code, 'schema_mismatch');
assert.match(replay.renderCompareMarkup(schemaError), /data-compare-error="schema_mismatch"/);

const empty = structuredClone(compare);
empty.right = emptyChain();
const emptyModel = replay.adaptCompare(empty);
assert.equal(emptyModel.state, 'error');
assert.equal(emptyModel.code, 'empty_chain');
assert.match(emptyModel.notice, /空证词链|没有可对照的原话/);
assert.equal(replay.parseLocalMaterial(JSON.stringify(empty)).model.code, 'empty_chain');

const tampered = structuredClone(compare);
tampered.alignment.adoption.right = '已采信';
const tamperedModel = replay.adaptCompare(tampered);
assert.equal(tamperedModel.state, 'error');
assert.equal(tamperedModel.code, 'alignment_mismatch');

const embeddedError = replay.adaptDocument(null, 'compare', 'lie_mismatch');
assert.equal(embeddedError.kind, 'compare');
assert.equal(embeddedError.state, 'error');
assert.equal(embeddedError.code, 'lie_mismatch');
assert.match(replay.renderCompareMarkup(replay.adaptDocument(null, 'compare', 'lie_mismatch')), /data-compare-error="lie_mismatch"/);

const legacy = replay.adaptTestimony(fixture);
assert.equal(legacy.state, 'ready');
assert.equal(legacy.kind, 'chain');
assert.match(replay.renderTestimonyMarkup(legacy), /id="testimony-chain"/);
const legacyParsed = replay.parseLocalMaterial(JSON.stringify(fixture));
assert.equal(legacyParsed.ok, true);
assert.equal(legacyParsed.kind, 'chain');

console.log('compare UI contract: PASS (two columns, alignment index, verbatim raw quotes, mismatch/schema/empty/tamper errors, legacy chain)');