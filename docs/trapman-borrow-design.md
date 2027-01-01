# 浮世 Ukiyo × Trapman：可借鉴设计

> 日期：2027-01-02
> 来源：`~/hermes-wiki/research/trapman-honeypot-20270102.md`（colombo-77/Trapman，无尽蜜罐迷宫）
> 状态：Slice 1 已实现（honey_cost.py），Slice 2/3 待做
> 约束：零第三方依赖、不改已有账本字段语义、不改既有 CLI 参数

## Intent

Trapman 12 条可借鉴点里，先挑对浮世「现成数据就能做、不用改世界模型」的切三条：
**代价账本**（被拖了多久、烧了多少钱）、**giveaway 自测**（到底像不像蜜罐）、
**「永远差一点」的饵**（把线索做成永远差一步）。

## Slice 1 · 代价账本 `honey_cost.py`（本轮已实现）

现状：
- live 账本 `events.jsonl` 的 `http` 事件只有 `session / ip / method / path / status / note / cls / score / depth`，**没有响应字节数**；
- 没人算过「一个 agent 在浮世里被拖了多少秒、烧了多少 token、折合多少钱」。
- Trapman 的 README 直接把 cost 做成一个卖点：按 $1–$5/百万 token 估，给老板看数字。

设计：
- `honey_server.py`：`_send()` 把 `len(raw)` 存进 `self._sent_bytes`；`_log()` 的 `http` 事件加一个 `bytes` 字段（新字段，旧账本缺省按 0 计，不改任何旧键）。
- 新模块 `honey_cost.py`（纯标准库）：
  - `load_events(path)`：读 jsonl，坏行/空行跳过；
  - `summarize(events, usd_per_million=3.0)`：按 session 汇总
    `requests / bytes / depth / first_ts / last_ts / wall_seconds / est_tokens / est_usd`；
    `est_tokens = bytes / 4`（量级估算），`est_usd = tokens/1e6 * usd_per_million`；
  - CLI：`python3 honey_cost.py <events.jsonl> [--usd-per-million 3.0] [--json]`，
    默认打一张表，`--json` 出结构化。
- 口径写明：「估算，仅量级」；`--usd-per-million` 可调（默认 3.0，Trapman 给的是 $1–5 区间）。

验收：
- 新测试 `test_honey_cost.py`：聚合/时间窗/深度/坏行跳过/价格可调/空账本/CLI 输出；
- 真起 `Honeypot` 发 2 个请求 → 账本 `http` 事件带 `bytes>0` → CLI 能算出数。

## Slice 2 · giveaway 自测 `_selftest_suspect.py`（待做）

Trapman 的 `npm run suspect`：扫「它看起来像蜜罐」的破绽。
浮世对应：静态扫 world 的所有工件，找「一眼假」的破绽（示例词、占位域名/电话、
前后矛盾的时间锚点、过于干净的默认值等）→ 出一张清单。验收：对当前 world 能跑得出清单。

## Slice 3 · 「永远差一点」partial bait（待做）

Trapman：卡号只显后 4 位、分片永远差一轮。
浮世对应：bait 里给半截凭据（只给 token 前半段），另一半埋在另一个文件里 → 永远差一步。
验收：新增 falsifiable 测试 + 不给整份凭据。
