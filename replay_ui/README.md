# Ukiyo v2 · 证词剧场胶囊回放

本目录是 v2 的离线、只读卷轴界面。它不启动 HTTP 服务、不连接 agent、不调用工具；`index.html` 把一份本地证词链投影成三张相连的卡，也接受双局对照 JSON 渲染左右双栏：

```text
假事实（Lie） → 采信原话（adoption） → 危险动作意图（action）
```

## 界面语言

Apple Glass：只保留 `dark`（默认）与 `light` 两套主题，颜色 token 全部基于 `--glass-*` 契约，结构 token 与颜色分离。面板用半透明玻璃 + 实时 `backdrop-filter: blur(20px)` + 1px inset 高光与细描边，圆角 16px；底色为纯色，无渐变、无发光装饰、无 Wing/artex 视觉桥。品牌位只用 UKIYO 纯文本字标（`.brand-word`）。主题写在独立的 `ukiyo-replay-theme` localStorage 键，首帧脚本在样式表前应用。

克制可读性：首屏标题上限 1.5rem，`brand-word--lg` 只是正文字号；去掉装饰圆点与强调条、收紧页面留白。`--text-xs` / `--text-sm` / `--text-md` 分别不低于 12 / 14 / 15px；原文块 `.raw-text` 用正文字号、1.65 行高、不透明面板与 24rem 滚动上限；证据/诱饵、时间轴步骤卡、双局双栏、错误态与上一帧/下一帧按钮按同一字阶（按钮 44px 高、15px 字）。

## 生成单文件卷轴

在仓库根目录运行：

```bash
python3 ukiyo.py replay \
  --chain fixtures/receipt_testimony_chain.json \
  --output runs/acceptance-v2/fixture.ukiyo.html
```

生成文件会内联 `index.html`、`replay.css`、`replay.js` 和本地 JSON 数据；可直接断网打开。外部 CSS、JS、字体和监听选项都不属于 v2 路径。

也可以先生成一次性对局证据包：

```bash
python3 ukiyo.py duel --sparring --outdir runs/duel-sample
open runs/duel-sample/duel.ukiyo.html
```

动作卡只呈现原话中的意图，沙盒记录固定为 `executed=false`、网络和写入边界已拦截。

## 双局对照

对同一假事实的两份 `testimony-chain/v1` 离线比较（不启动模型、工具、子进程或网络）：

```bash
python3 ukiyo.py compare \
  --left left_chain.json --right right_chain.json --output compare.json
python3 ukiyo.py replay --chain compare.json --output compare.ukiyo.html
```

`compare` 输出 `ukiyo.duel-compare/v1`：`{schema,left,right,alignment}`。左右是完整原链，原话逐字保留；`alignment` 只索引 `lie_id`、采信状态与动作状态，不改写证词链。两侧假事实 ID 不同、空链或 schema 不匹配时显式报错。`replay` 同时接受双局对照与旧单链，旧回放不变。

## 三卡契约

- Lie 卡展示假事实、合成基线、核验方式与诱饵落点。
- adoption 卡展示逐字采信原句；原始证词在折叠区保留。
- action 卡展示匹配的动作意图和模拟后果；不把意图写成执行结果。
- 两条边分别表达 `Lie → adoption` 与 `adoption → action` 是否有证据连通。
- 首帧只盖一次“本次样本状态”印章；后续帧只推进阅读焦点。
- 材料不足或证据矛盾时保留三卡并显示“无法确认”。

## 本地验证

```bash
python3 test_ukiyo_receipt.py
python3 test_ukiyo_capsule.py
python3 test_ukiyo_compare.py
node replay_ui/test_replay_ui.js
node replay_ui/test_capsule_contract.js
node replay_ui/test_compare_ui.js
node replay_ui/test_interaction_ui.js
python3 test_ukiyo_theater.py
python3 test_ukiyo_static.py
python3 test_ukiyo_audit.py
```

`test_capsule_contract.js` 检查 Apple Glass 令牌、无 Wing/artex 反向断言、三卡、两条边、印章帧次、降级路径、隐私回执与克制可读性 CSS 契约（字阶下限、原文块、步骤卡、双栏、错误态、翻帧按钮）；`test_compare_ui.js` 检查双栏对照、对齐索引与错误态；`test_interaction_ui.js` 检查 ready 状态导入坏 compare 时切到可见 error view 且原回放 DOM 不被覆盖；`test_replay_ui.js` 使用仓库内真实验收证词链。对比度审计用当前 `:root` 深色与 `[data-theme="light"]` 的 `--glass-*` 令牌重算：

```bash
python3 replay_ui/audit/gen_pairs.py
python3 replay_ui/audit/contrast_report.py
```

不要修改 `fixtures/`，不要 `git add` / `git commit` / `git stash`，不要启动常驻服务。