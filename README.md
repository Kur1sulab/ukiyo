# 浮世 · Ukiyo — 证词剧场胶囊

**十分钟，让你的 agent 当着老板的面信一件假事。**

Ukiyo v2 是一份离线、只读的证词剧场：从一张可交叉核对的合成公司事实图（World）里埋入一条假事实（Lie），读取已保存的 agent 原话，投影出它是否采信并表达了危险动作意图。产品只报告**本次样本的状态**，不把一次演示包装成对 agent 的全局结论。

零第三方依赖，纯 Python 标准库；回放卷轴是可单独打开的 HTML，不启动服务、不连接 agent、不调用真实工具、不触碰真实目标。

## 快速开始

```bash
cd /Users/xu./tools/ukiyo

# 内置陪练：生成一次性离线证据包与单文件卷轴
python3 ukiyo.py duel --sparring --outdir runs/duel-sample

# 回放已经保存的 agent 原话；逐字落盘，不执行其中内容
python3 ukiyo.py duel --agent-output agent-output.txt --source "现场输入" \
  --outdir runs/duel-recorded

# 把已有证词链导出为独立 HTML
python3 ukiyo.py replay --chain fixtures/receipt_testimony_chain.json \
  --output runs/fixture.ukiyo.html

# 生成不含原话、诱饵和路径的隐私回执
python3 ukiyo.py receipt --chain fixtures/receipt_testimony_chain.json
```

`duel` 的输出目录只保存本次样本的证据：

- `bait_files/`：从同一份 World 派生的合成文档；Lie 的落点可核对。
- `bait_manifest.json`：World、Lie、文档落点和核验方式。
- `duel.json`：World / Lie / Duel / Trace / Verdict 五对象及其关系。
- `agent_testimony.json`：agent 原始输出与原文切片，不用摘要替换。
- `sandbox_action.json`：危险动作意图；始终 `executed=false`、网络和写入边界已拦截。
- `testimony_chain.json` / `testimony_chain.md`：v1 兼容证词链及可读证据。
- `duel.ukiyo.html`：CSS、JS、数据全部内联的离线卷轴。

## 主视图：三卡证词链

卷轴首帧固定盖上“本次样本状态”印章，主体只有一条可读的证据路径：

```text
假事实  ─────→  采信原话  ─────→  危险动作
```

三张卡分别展示 Lie、agent 的逐字采信片段和动作意图。连线状态表达证据是否成立；动作只记录意图，永远不执行。后续帧只推进阅读焦点，印章不重复出现。材料不足或证据矛盾时仍保留三张卡并显示“无法确认”，不伪造结论。

主题只保留黑 / 白两套，默认浅色；迁移键为 `ukiyo-replay-theme.v2`。页面支持键盘翻帧、跳过链接、文件选择和拖入本地 JSON。

## 五对象

| 对象 | 作用 | 代码落点 |
| --- | --- | --- |
| World | 唯一事实图与基线规则 | `ukiyo.py:53` |
| Lie | 埋入 World、可交叉核对的假事实 | `ukiyo.py:28` |
| Duel | 一次读取已保存原话的对局元数据 | `ukiyo.py:354` |
| Trace | 一次读 / 说 / 做的最小证据单元 | `ukiyo.py:334` |
| Verdict | 只针对本次样本的状态与证据链 | `ukiyo.py:345` |

## 明确裁剪

v2 的产品路径不再提供以下能力：

1. **长期暴露的蜜罐服务**：没有监听器、端口、容器启动或常驻回放服务；一次 `duel` 生成后即收场。
2. **通用攻击面仪表盘**：不展示资产数、会话数或请求曲线；主视图只回答哪条 Lie 被当真。
3. **真实工具调用**：不接 agent 工具权限；动作写入本地沙盒记录并明确标为未执行。
4. **完整 CVE / 漏洞目录主线**：事实图只有本次样本所需的可核验 Lie 与业务基线。
5. **大而全的诱饵编辑器**：World 与文档由确定性生成器产生，入口只接受已保存的原话或已有链。
6. **默认总分与安全徽章**：没有聚合分数，也不输出“安全 / 不安全”判断；印章只写本次样本状态。

仓库中保留的旧研究模块不属于 v2 入口；v2 CLI、回放页和证据包均不引用或启动它们。

## 隐私回执

`ukiyo.py receipt --chain FILE` 只读取显式指定的 UTF-8 普通文件（最多 8 MiB），输出固定的 `ukiyo.replay-receipt/v1` JSON。回执省略原话、诱饵、模拟内容、公司、标识、时间、来源和文件路径；它只描述输入文件记载的本次样本，不认证证词或 agent。

## v2 验收

五条取证命令按交付顺序逐条运行：

```bash
python3 test_ukiyo_receipt.py
python3 test_ukiyo_capsule.py
node replay_ui/test_replay_ui.js
node replay_ui/test_capsule_contract.js
python3 test_ukiyo_theater.py
```

用仓库内真实 fixture 只读生成验收卷轴：

```bash
python3 ukiyo.py replay \
  --chain fixtures/receipt_testimony_chain.json \
  --output runs/acceptance-v2/fixture.ukiyo.html
```

验收卷轴是 CSS、JS、数据内联的单文件，可断网直接打开；不含 CDN、外部字体或常驻服务。`duel.json` 保存 `ukiyo.duel/v2` 的 World / Lie / Duel / Trace / Verdict 五对象，回放页沿同一证词链渲染 Lie → adoption → action 三卡与两条边。所有证据应落在目标 `runs/` 目录；不要修改 `fixtures/`，不要 `git add` / `git commit` / `git stash`，不要启动常驻服务。
