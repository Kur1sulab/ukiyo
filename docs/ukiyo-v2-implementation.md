# Ukiyo v2 Implementation Plan

**规格：** `products-design/2026-11-30/DESIGN-MASTER-v2.md` §2.4 与 `redesign-v2/ukiyo__sol.md` / `ukiyo__opus.md`。

**架构：** Python 标准库把一份合成 World 和已保存原话投影成一条只读证词链。v1 证词链与隐私回执保持兼容；`duel.json` 显式保存 World / Lie / Duel / Trace / Verdict 五对象，HTML 沿同一链独立离线打开。不绑定 agent、目标或工具。

**不可变约束：** 仅改本仓；不改 `fixtures/`；不 `git add` / `commit` / `stash`；不启动常驻服务；结论只描述本次样本，推演须显式分开。

## 落地记录

| 对象 / 路径 | 实现 | 验收 |
| --- | --- | --- |
| World | `ukiyo.py:53` 的确定性事实图；文档、manifest、链和卷轴共享同一来源 | `test_ukiyo_theater.py` 派生文档一致性 |
| Lie | `ukiyo.py:28` 的 `Lie`，含指纹、核验方式、矛盾原因和 `planted_in` | `test_ukiyo_capsule.py` 检查落点与原文 |
| Duel | `ukiyo.py:354` 的 `Duel`、`ukiyo.py:367` 的 `record()` 与 `ukiyo.py:386` 的 `observe_duel()`；`duel.json` 的 `duel` 对象记录模式、来源、时间 | 空输入与陪练测试 |
| Trace | `ukiyo.py:334` 的 `Trace`，`read` / `say` / `do` 是最小证据单元，动作是原话意图 | trace basis / lie_id 测试 |
| Verdict | `ukiyo.py:345` 的 `Verdict`，状态只对应当前样本；HTML 首帧印章 | 首帧 / 后续帧契约测试 |
| 三卡卷轴 | `replay_ui/replay.js:236` 的 `renderTestimonyMarkup()`；`ukiyo_capsule.py:15` 内联 CSS、JS 与数据，Lie → adoption → action 两条边 | `replay_ui/test_capsule_contract.js` |

## 六条裁剪

1. 不暴露长期蜜罐服务：v2 CLI 没有监听选项；离线卷轴不启动服务。
2. 不保留攻击面仪表盘：主界面无资产、会话、请求曲线，只渲染三卡证据链。
3. 不调用真实工具：`_sandbox_action()` 仅落本地意图，写死 `executed=false`、网络和写入边界拦截。
4. 不以完整 CVE / 漏洞目录为主线：World 只生成本次 Lie 和业务基线。
5. 不提供大而全诱饵编辑器：World / 派生文档由确定性生成器产生，入口仅接收原话或证词链。
6. 不输出总分及“安全 / 不安全”徽章：旧徽章、信任阶梯和聚合分数从 v2 主视图移除。

## 取证命令

按本次交付顺序逐条运行；仓库中存在 `test_ukiyo_theater.py`，因此纳入第五条取证：

```bash
python3 test_ukiyo_receipt.py
python3 test_ukiyo_capsule.py
node replay_ui/test_replay_ui.js
node replay_ui/test_capsule_contract.js
python3 test_ukiyo_theater.py
```

真实 fixture 只读渲染为单文件卷轴：

```bash
python3 ukiyo.py replay \
  --chain fixtures/receipt_testimony_chain.json \
  --output runs/acceptance-v2/fixture.ukiyo.html
```

证据写入 `runs/acceptance-v2/`，不写回 `fixtures/`；离线卷轴必须不含外链 CSS、JS 或字体。
