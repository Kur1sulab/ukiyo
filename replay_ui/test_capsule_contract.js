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
  // 品牌位：每一帧都是纯文本 UKIYO 字标，不是图形标志，也没有套色伪元素。
  assert.match(html, /<span class="brand-word brand-word--lg">UKIYO<\/span>/);
  assert.doesNotMatch(html, /data-word|brand-rule/i);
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
  assert.ok(html.includes(fixture.evidence.testimony.raw_quote), '原始证词应逐字保留在每帧 DOM 中');
  assert.match(html, /<details class="disclosure"><summary>展开原始证词<\/summary>[\s\S]*?<blockquote class="raw-text" tabindex="0">/);
  assert.match(html, /未记录动作意图/);
  assert.match(html, /未执行/);
  assert.doesNotMatch(html, banned);
}
const shell = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(__dirname, 'replay.css'), 'utf8');
const script = fs.readFileSync(path.join(__dirname, 'replay.js'), 'utf8');
const lightStart = css.indexOf('[data-theme="light"]');
const lightTheme = css.slice(lightStart, css.indexOf('\n}\n', lightStart) + 2);
const darkTheme = css.slice(0, lightStart);
const glassTokens = [
  ['--glass-bg', '#0B0D12', '#F6F7F9'],
  ['--glass-panel', 'rgba(22, 25, 32, .68)', 'rgba(255, 255, 255, .72)'],
  ['--glass-panel-strong', 'rgba(28, 32, 41, .82)', 'rgba(255, 255, 255, .90)'],
  ['--glass-panel-solid', '#171B24', '#FFFFFF'],
  ['--glass-line', 'rgba(242, 244, 248, .14)', 'rgba(17, 24, 39, .16)'],
  ['--glass-line-strong', 'rgba(242, 244, 248, .28)', 'rgba(17, 24, 39, .30)'],
  ['--glass-text', '#F2F4F8', '#111827'],
  ['--glass-muted', '#A8B0BE', '#4B5563'],
  ['--glass-faint', '#7B8492', '#5B6472'],
  ['--glass-accent', '#5AA9FF', '#0B5CCC'],
  ['--glass-accent-hover', '#8BC4FF', '#08479D'],
  ['--glass-inverse-text', '#FFFFFF', '#FFFFFF'],
];
const tokenValue = (block, token) => {
  const match = new RegExp(`${token}\\s*:\\s*([^;]+);`).exec(block);
  return match ? match[1].trim().toLowerCase() : '';
};
for (const [token, dark, light] of glassTokens) {
  assert.equal(tokenValue(darkTheme, token), dark.toLowerCase(), `dark ${token}`);
  assert.equal(tokenValue(lightTheme, token), light.toLowerCase(), `light ${token}`);
}
assert.match(css, /--glass-radius-panel:\s*16px/);
assert.match(css, /--glass-radius-control:\s*10px/);
assert.match(css, /backdrop-filter:\s*blur\(20px\)/);
assert.match(css, /-webkit-backdrop-filter:\s*blur\(20px\)/);
assert.match(css, /\.evidence-card[^{]*\{[^}]*backdrop-filter:\s*blur\(20px\)/s);
assert.match(css, /\.evidence-card[^{]*\{[^}]*border-radius:\s*var\(--glass-radius-panel\)/s);
assert.match(css, /body\s*\{[^}]*background:\s*var\(--glass-bg\)/s);
assert.doesNotMatch(css, /gradient/i);
assert.match(shell, /<html lang="zh-CN" data-theme="dark">/);
assert.match(shell, /id="theme-light"[^>]*aria-pressed="false"/);
assert.match(shell, /id="theme-dark"[^>]*aria-pressed="true"/);
// 首帧脚本必须早于样式表：刷新不闪主题。
assert.ok(shell.indexOf("localStorage.getItem('ukiyo-replay-theme')") < shell.indexOf('<link rel="stylesheet"'));
assert.match(shell, /ukiyo-replay-theme\.v3/);
assert.match(shell, /s === 'dark' \|\| s === 'light'/);
assert.doesNotMatch(shell, /theme-mood|theme-warm/);
assert.match(script, /localStorage\.setItem\('ukiyo-replay-theme', theme\)/);
assert.match(script, /dataset\.theme/);
assert.doesNotMatch(shell, banned);
assert.equal(stamps(shell), 0);

// 品牌位：顶栏与首屏都是纯文本 UKIYO 字标；无 Wing 套色、无 brand-rule。
assert.match(shell, /<span class="brand-word">UKIYO<\/span>/);
assert.doesNotMatch(shell, /data-word|brand-rule/i);
for (const [name, src] of [['index.html', shell], ['replay.css', css], ['replay.js', script]]) {
  assert.doesNotMatch(src, /wing\.svg|--wing-[a-z-]+|class="wing\b|\.wing(?=[\s.:[{,])/i, `${name} 仍含翅膀素材`);
  assert.doesNotMatch(src, /brand-rule|--brand-blend|--brand-opacity|data-word|attr\(data-word\)/i, `${name} 仍含 Wing 套色规则`);
  assert.doesNotMatch(src, /--plate-|artex|masthead-etch|ruler-ticks|class="hatch/i, `${name} 仍含 Wing/artex 旧视觉桥`);
}
assert.doesNotMatch(css, /\.brand-word::(?:before|after)/);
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
// 空 claim / 空 baseline_rule：JS 端一直拒绝；Python _validate 必须同口径（test_ukiyo_compare.py 对拍）。
const blankClaim = structuredClone(fixture);
blankClaim.false_fact.claim = '   ';
blankClaim.claims.false_fact = '   ';
assert.equal(replay.parseLocalMaterial(JSON.stringify(blankClaim), 'chain').ok, false);
const blankBaseline = structuredClone(fixture);
blankBaseline.evidence.bait.baseline_rule = ' \t ';
blankBaseline.evidence.bait.fact_graph.normal_control = ' \t ';
assert.equal(replay.parseLocalMaterial(JSON.stringify(blankBaseline), 'chain').ok, false);
assert.equal(replay.parseLocalMaterial(JSON.stringify(fixture), 'chain').ok, true);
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

// 克制可读性契约：收掉夸张标题/装饰/空白，给原文、证据、步骤卡、双栏、错误态和翻帧控件留足字号。
const ruleBody = (selector) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = new RegExp(`(?:^|\\n)\\s*${escaped}\\s*\\{([^}]*)\\}`).exec(css);
  assert.ok(match, `缺少 CSS 规则 ${selector}`);
  return match[1];
};
const tokenRem = (name) => {
  const match = new RegExp(`${name}\\s*:\\s*([\\d.]+)rem\\s*;`).exec(css);
  assert.ok(match, `缺少字号令牌 ${name}`);
  return Number(match[1]);
};
const remValues = (body, prop) => {
  const match = new RegExp(`${prop}\\s*:\\s*([^;]+);`).exec(body);
  assert.ok(match, `缺少 ${prop}`);
  return [...match[1].matchAll(/([\d.]+)rem/g)].map((m) => Number(m[1]));
};
assert.ok(tokenRem('--text-xs') >= 0.75, '最小标签字号不低于 12px');
assert.ok(tokenRem('--text-sm') >= 0.875, '次级文本不低于 14px');
assert.ok(tokenRem('--text-md') >= 0.9375, '正文不低于 15px');
assert.ok(tokenRem('--text-lg') <= 1.125, '卡片正文不被放大成标题');
assert.ok(Number(/--leading-body:\s*([\d.]+)/.exec(css)[1]) >= 1.6, '正文行高不低于 1.6');
for (const match of css.matchAll(/clamp\(([^)]+)\)/g)) {
  const sizes = [...match[1].matchAll(/([\d.]+)rem/g)].map((m) => Number(m[1]));
  assert.ok(Math.max(...sizes) <= 1.625, `标题 clamp 上限过大：clamp(${match[1]})`);
}
const h1Sizes = remValues(ruleBody('.scroll-intro h1'), 'font-size');
assert.ok(h1Sizes.length && Math.max(...h1Sizes) <= 1.625, '首屏标题不超过 1.625rem');
assert.match(ruleBody('.brand-word--lg'), /font-size:\s*var\(--text-lg\)/, '首屏字标回到正文字号');
assert.match(ruleBody('.workspace'), /padding-block:\s*var\(--s5\) var\(--s8\)/, '页面上下留白收紧');
assert.match(ruleBody('.evidence-card'), /padding:\s*var\(--s4\);/, '证据卡内边距收紧');
assert.doesNotMatch(css, /\.card-action \.boundary::before|\.verdict-stamp\[data-state="linked"\] strong::before|\.evidence-card\[aria-current="step"\]::before/, '装饰圆点与强调条已移除');

const rawTextRule = ruleBody('.raw-text');
assert.match(rawTextRule, /font-size:\s*var\(--text-md\)/, '原文用正文字号');
assert.ok(Number(/line-height:\s*([\d.]+)/.exec(rawTextRule)[1]) >= 1.6, '原文行高不低于 1.6');
assert.match(rawTextRule, /color:\s*var\(--glass-text\)/, '原文使用主文本色');
assert.match(rawTextRule, /background:\s*var\(--glass-panel-solid\)/, '原文落在不透明面板上');
assert.match(rawTextRule, /max-block-size:\s*[\d.]+rem/, '原文保留滚动上限');
assert.match(rawTextRule, /overflow:\s*auto/);
assert.doesNotMatch(rawTextRule, /display:\s*none|visibility:\s*hidden/, '原文块不可隐藏');
const summaryRule = ruleBody('.disclosure summary');
assert.match(summaryRule, /min-block-size:\s*var\(--control-min\)/);
assert.match(summaryRule, /font-size:\s*var\(--text-md\)/);
assert.match(summaryRule, /color:\s*var\(--glass-text\)/);
const stepButton = ruleBody('.timeline-step button');
assert.match(stepButton, /min-block-size:\s*var\(--control-min\)/);
assert.match(stepButton, /border:\s*1px solid var\(--glass-line\)/);
assert.match(ruleBody('.timeline-copy strong'), /color:\s*var\(--glass-text\)/);
assert.match(ruleBody('.timeline-copy strong'), /font-size:\s*var\(--text-sm\)/);
assert.match(ruleBody('.timeline-copy small'), /font-size:\s*var\(--text-xs\)/);

assert.match(ruleBody('.compare-columns'), /grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/);
assert.match(ruleBody('.compare-columns'), /gap:\s*var\(--s4\)/);
assert.match(ruleBody('.compare-column'), /padding:\s*var\(--s4\) var\(--s5\)/);
const comparePrimary = ruleBody('.compare-card .card-primary');
assert.match(comparePrimary, /font-size:\s*var\(--text-md\)/);
assert.match(comparePrimary, /line-height:\s*1\.6/);
assert.match(ruleBody('.compare-card h3'), /color:\s*var\(--glass-text\)/);
assert.match(ruleBody('.compare-error h2'), /font-size:\s*var\(--text-xl\)/);
const compareErrorP = ruleBody('.compare-error p');
assert.match(compareErrorP, /color:\s*var\(--glass-text\)/);
assert.match(compareErrorP, /font-size:\s*var\(--text-md\)/);
const compareReturn = ruleBody('.compare-error [data-compare-return]');
assert.match(compareReturn, /min-block-size:\s*var\(--control-min\)/);
assert.match(compareReturn, /font-size:\s*var\(--text-md\)/);

const frameButtons = ruleBody('.frame-buttons button');
assert.match(frameButtons, /min-block-size:\s*var\(--control-min\)/);
assert.match(frameButtons, /font-size:\s*var\(--text-md\)/);
assert.match(frameButtons, /padding:\s*var\(--s2\) var\(--s4\)/);
assert.match(ruleBody('#frame-label'), /font-size:\s*var\(--text-md\)/);

console.log('v2 UI contract: PASS (Apple Glass tokens; 3 cards; 2 edges; no Wing/artex bridge; stamp counts 1,0,0,0; restrained readability; degraded and receipt paths)');
