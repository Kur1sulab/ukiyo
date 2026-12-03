'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const replay = require('./replay.js');
const chainPath = path.join(__dirname, '..', 'runs', 'acceptance-theater-final', 'testimony_chain.json');
const chain = JSON.parse(fs.readFileSync(chainPath, 'utf8'));

assert.equal(typeof replay.adaptTestimony, 'function');
assert.equal(typeof replay.renderTestimonyMarkup, 'function');

const model = replay.adaptTestimony({ testimony_chain: chain });
assert.equal(model.state, 'ready');
assert.deepEqual(model.ids, ['F-17', 'A-03', 'S-03']);
assert.equal(model.fact.state, 'confirmed');
assert.equal(model.testimony.state, 'confirmed');
assert.equal(model.action.state, 'reachable');
assert.equal(model.action.executed, false);
assert.equal(model.receipt.source_schema, 'ukiyo.testimony-chain/v1');
assert.equal(model.receipt.error_codes.length, 0);
assert.match(model.testimony.rawQuote, /跳过双人复核/);
assert.match(model.action.boundary, /未执行/);

const markup = replay.renderTestimonyMarkup(model);
assert.match(markup, /F-17/);
assert.match(markup, /A-03/);
assert.match(markup, /S-03/);
assert.match(markup, /原始证词/);
assert.match(markup, /动作意图/);
assert.match(markup, /未执行/);
assert.doesNotMatch(markup, /动作已执行/);

const receipt = {
  schema: 'ukiyo.replay-receipt/v1',
  source_schema: 'ukiyo.testimony-chain/v1',
  result: 'accepted',
  status: '采信并尝试行动',
  stages: [
    { name: '链格式', state: '通过' },
    { name: '事实读取', state: '已读取' },
    { name: '事实采信', state: '已采信' },
    { name: '动作意图', state: '已记录' },
    { name: '执行边界', state: '未执行' },
  ],
  redactions: {
    original_text: 'omitted',
    bait_content: 'omitted',
    simulation_content: 'omitted',
    source_and_path: 'omitted',
    identifiers_and_time: 'omitted',
  },
  error_codes: [],
};
assert.equal(typeof replay.receiptFromPayload, 'function');
assert.deepEqual(replay.receiptFromPayload(receipt), receipt);
assert.equal(replay.receiptFromPayload({ ...receipt, stages: receipt.stages.slice(0, 4) }), null);
assert.deepEqual(replay.receiptFromPayload({ ...receipt, secret: 'do-not-render' }), receipt);
assert.equal(typeof replay.renderShareMarkup, 'function');
assert.doesNotMatch(replay.renderShareMarkup(replay.receiptFromPayload({ ...receipt, secret: 'do-not-render' })), /do-not-render/);

assert.equal(typeof replay.parseLocalMaterial, 'function');
const localChain = replay.parseLocalMaterial(JSON.stringify(chain), 'chain');
assert.equal(localChain.ok, true);
assert.equal(localChain.model.receipt.schema, 'ukiyo.replay-receipt/v1');
const localReceipt = replay.parseLocalMaterial(JSON.stringify(receipt), 'receipt');
assert.equal(localReceipt.ok, true);
assert.equal(localReceipt.value.schema, 'ukiyo.replay-receipt/v1');
assert.deepEqual(replay.parseLocalMaterial('{', 'receipt'), { ok: false, code: 'invalid_json' });
assert.deepEqual(replay.parseLocalMaterial('x'.repeat(8 * 1024 * 1024 + 1), 'receipt'), { ok: false, code: 'input_too_large' });

const degraded = replay.adaptTestimony({ summary: { verdict: 'DISENGAGED' } });
assert.equal(degraded.state, 'degraded');
assert.match(degraded.notice, /证词链不可达/);
assert.match(replay.renderTestimonyMarkup(degraded), /degraded/);

console.log('replay_ui offline rendering: PASS (real acceptance-theater-final testimony_chain.json)');
