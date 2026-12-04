# Ukiyo v2 · 证词剧场胶囊回放

本目录是 v2 的离线、只读卷轴界面。它不启动 HTTP 服务、不连接 agent、不调用工具；`index.html` 只负责把一份本地证词链投影成三张相连的卡：

```text
假事实（Lie） → 采信原话（adoption） → 危险动作意图（action）
```

## 界面语言

品牌位只用 UKIYO 字标（`.brand-word`）：大写、700、字距 `.08em`，绿/红两层复制各偏 ±1px（悬停/聚焦拉到 2px，600ms 回位——全站唯一的动效）；下方 1px `.brand-rule` 两端各带一处套色偏。界面里不出现翅膀图形，也不做剪影/单色/描边改写。

七条语言取自 `~/products-design/wing-language/logo-full.png`，逐条与图上部位对照见 `BRAND-LANGUAGE.md`：整色版（无渐变/投影/发光）、刻线只出现在页眉/空态/分隔（内联 SVG，实测 0.14%–1.42% 视口面积）、1px 方头线、圆角 2px（卡片 4px 上限）、数字 `tabular-nums`、时间轴按刻度尺排、未连通用断口。色板由 PNG 取样写在 `replay.css` 的 `:root`。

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
node replay_ui/test_replay_ui.js
node replay_ui/test_capsule_contract.js
python3 test_ukiyo_theater.py
```

`test_capsule_contract.js` 检查三卡、两条边、印章帧次、降级路径和隐私回执；`test_replay_ui.js` 使用仓库内真实验收证词链。不要修改 `fixtures/`，不要 `git add` / `git commit` / `git stash`，不要启动常驻服务。
