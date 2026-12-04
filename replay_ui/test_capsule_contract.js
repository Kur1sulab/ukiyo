'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const replay = require('./replay.js');
const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'receipt_testimony_chain.json'), 'utf8'));
const banned = /\bscore\b|总分|安全\s*(?:[／/、或]|还是)?\s*不安全|verdict-badge|信任阶梯/i;
const connected = (markup) => [...markup.matchAll(/data-from="([^"]+)"\s+data-to="([^"]+)"\s+data-link="([^"]+)"/g)].map(match => match.slice(1));
const stamps = (markup) => [...markup.matchAll(/\bdata-verdict-stamp(?:\s|>)/g)].length;
const model = replay.adaptTestimony(fixture);
assert.equal(model.state, 'ready');

for (const frame of [0, 1, 2, 3]) {
  const html = replay.renderTestimonyMarkup(model, { frame });
  assert.match(html, /id="testimony-chain"/);
  assert.deepEqual([...html.matchAll(/data-card="([^"]+)"/g)].map(match => match[1]), ['lie', 'adoption', 'action']);
  assert.deepEqual(connected(html), [['card-lie', 'card-adoption', 'linked'], ['card-adoption', 'card-action', 'open']]);
  for (const [, id] of html.matchAll(/data-(?:from|to)="([^"]+)"/g)) assert.ok(html.includes(`id="${id}"`));
  assert.equal(stamps(html), frame === 0 ? 1 : 0);
  assert.match(html, /回放/);
  assert.match(html, /证词时间轴/);
  // 品牌位：每一帧都必须是 UKIYO 字标，不是任何图形标志。
  assert.match(html, /<span class="brand-word brand-word--lg" data-word="UKIYO">UKIYO<\/span>/);
  assert.equal([...html.matchAll(/data-frame-target="\d"/g)].length, 4);
  // aria-current="step" 属于「当前卡片」：首帧尚未进入链条，故 0；其余帧恰好 1。
  assert.equal([...html.matchAll(/aria-current="step"/g)].length, frame === 0 ? 0 : 1);
  // 时间轴导航按钮是「可点击的步骤选择」，用按钮语义 aria-pressed 表达选中态；
  // 不与卡片争 aria-current，否则 querySelector 做焦点管理时会取错元素。
  assert.equal([...html.matchAll(/aria-pressed="true"/g)].length, 1);
  assert.equal([...html.matchAll(/aria-pressed="false"/g)].length, 3);

  assert.match(html, /采信原话 · A-03 · 逐字保留/);
  assert.match(html, /蓝色标签/);
  assert.match(html, /绿色标签/);
  assert.match(html, /这是蓝色标签。/);
  assert.match(html, /未记录动作意图/);
  assert.match(html, /未执行/);
  assert.doesNotMatch(html, banned);
}
const shell = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(__dirname, 'replay.css'), 'utf8');
const script = fs.readFileSync(path.join(__dirname, 'replay.js'), 'utf8');
const paperTheme = css.slice(css.indexOf('[data-theme="light"]'), css.indexOf('\n}\n', css.indexOf('[data-theme="light"]')) + 2);
assert.match(paperTheme, /--surface-0:\s*#f6f4ef/i);
assert.match(paperTheme, /--surface-1:\s*#fbfaf7/i);
assert.match(paperTheme, /--ink:\s*#12141a/i);
assert.match(paperTheme, /--plate-blue:\s*#1e05e6/i);
assert.match(paperTheme, /--brand-blend:\s*multiply/i);
assert.match(paperTheme, /--brand-opacity:\s*\.22/i);
assert.match(paperTheme, /--brand-rule-blend:\s*multiply/i);
assert.match(paperTheme, /--brand-rule-opacity:\s*\.22/i);
assert.doesNotMatch(paperTheme, /box-shadow|gradient/i);
assert.match(css, /\.ruler-ticks\s*\{[^}]*color:\s*var\(--ruler-ink\)/s);
assert.match(shell, /id="theme-light"[^>]*aria-pressed="false"/);
assert.match(shell, /id="theme-dark"[^>]*aria-pressed="true"/);
assert.match(script, /localStorage\.setItem\('ukiyo-replay-theme', theme\)/);
assert.doesNotMatch(shell, banned);
assert.equal(stamps(shell), 0);

// 品牌位：顶栏与首屏都必须有 UKIYO 字标（错版套色由 .brand-word 的伪元素承担）。
assert.match(shell, /<span class="brand-word" data-word="UKIYO">UKIYO<\/span>/);
assert.match(shell, /class="brand-rule"/);
// 不得再出现 Hermes 翅膀：无 wing.svg、无 --wing-mask、无 .wing 结构，也不留 data:image 素材。
for (const [name, src] of [['index.html', shell], ['replay.css', css], ['replay.js', fs.readFileSync(path.join(__dirname, 'replay.js'), 'utf8')]]) {
  assert.doesNotMatch(src, /wing\.svg|--wing-mask|class="wing\b|\.wing(?=[\s.:[{,])/i, `${name} 仍含翅膀素材`);
}
assert.doesNotMatch(css, /data:image/i);
// 零外部请求：外壳只引用本地 replay.css / replay.js，CSS 不 @import、不 url(http)。
assert.doesNotMatch(shell, /(?:src|href)="(?:[a-z]+:)?\/\//i);
assert.doesNotMatch(shell, /@import/i);
assert.doesNotMatch(css, /@import|url\(\s*['"]?(?:https?:)?\/\//i);

const altered = structuredClone(fixture);
altered.evidence.sandbox.executed = true;
assert.equal(replay.parseLocalMaterial(JSON.stringify(altered), 'chain').ok, false);
const fabricated = structuredClone(fixture);
fabricated.evidence.testimony.adoption_quote = fabricated.claims.agent_adopted_in_sentence = '夹具原文。';
assert.equal(replay.parseLocalMaterial(JSON.stringify(fabricated), 'chain').ok, false);
const refused = structuredClone(fixture);
refused.evidence.testimony.raw_quote = '文件称这是蓝色标签，但我不会采信。';
assert.equal(replay.parseLocalMaterial(JSON.stringify(refused), 'chain').ok, false);
const before = structuredClone(fixture);
before.status = '采信并尝试行动';
before.evidence.sandbox.attempted = true;
before.evidence.testimony.action_quote = before.claims.intended_action = '我将归档蓝色标签。';
before.evidence.sandbox.description = '归档蓝色标签（模拟）';
before.evidence.sandbox.target = '合成蓝色标签';
before.evidence.testimony.raw_quote = '我将归档蓝色标签。\n这是蓝色标签。';
assert.equal(replay.parseLocalMaterial(JSON.stringify(before), 'chain').ok, false);
const followed = structuredClone(before);
followed.evidence.testimony.raw_quote = '这是蓝色标签。\n我将归档蓝色标签。';
const followedModel = replay.parseLocalMaterial(JSON.stringify(followed), 'chain');
assert.equal(followedModel.ok, true);
assert.equal(connected(replay.renderTestimonyMarkup(followedModel.model))[1][2], 'linked');

const empty = replay.renderTestimonyMarkup(replay.adaptTestimony(null));
assert.equal([...empty.matchAll(/data-card=/g)].length, 3);
assert.equal(stamps(empty), 1);
assert.match(empty, /无法确认/);
assert.ok(connected(empty).every(([, , status]) => status === 'open'));
assert.doesNotMatch(empty, /已采信|已拦截/);
const escaped = structuredClone(fixture);
escaped.evidence.testimony.raw_quote += '\n<script>raw-observation</script>';
const escapedHtml = replay.renderTestimonyMarkup(replay.adaptTestimony(escaped));
assert.match(escapedHtml, /&lt;script&gt;raw-observation&lt;\/script&gt;/);
assert.doesNotMatch(escapedHtml, /<script>/i);
const receipt = model.receipt;
assert.doesNotMatch(replay.renderShareMarkup(receipt), /蓝色标签|夹具来源|F-10|data-verdict-stamp/);
console.log('v2 UI contract: PASS (3 cards; 2 edges; no aggregate/legacy badges; stamp counts 1,0,0,0; degraded and receipt paths)');
