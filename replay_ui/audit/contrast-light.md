# 浅色 主题对比度实测（gen_pairs → contrast_report，17 对）

口径：token 取自 `replay.css` 的 `:root`（深色默认）与 `[data-theme="light"]`（浅色）的 `--glass-*`；半透明 `--glass-panel` 先按 alpha 合成到 `--glass-bg`（`panel(合成)`），`--glass-panel-solid` 作不透明 fallback。文本与强调 ≥4.5:1；`large` 标记的焦点环（`--glass-accent`）按非文本 ≥3:1。`--glass-line` / `--glass-line-strong` 属装饰发丝线，不作 3:1 门禁。

| 色对（用途） | 实测 | 门槛 | 等级 | 结果 |
|---|---|---|---|---|
| text on bg [#111827 on #F6F7F9] | 16.55:1 | ≥4.5 | AAA ✓✓ | ✅ |
| muted on bg [#4B5563 on #F6F7F9] | 7.05:1 | ≥4.5 | AAA ✓✓ | ✅ |
| faint on bg [#5B6472 on #F6F7F9] | 5.58:1 | ≥4.5 | AA ✓ | ✅ |
| accent on bg [#0B5CCC on #F6F7F9] | 5.73:1 | ≥4.5 | AA ✓ | ✅ |
| accent-hover on bg [#08479D on #F6F7F9] | 8.17:1 | ≥4.5 | AAA ✓✓ | ✅ |
| text on panel(合成) [#111827 on #FCFDFD] | 17.41:1 | ≥4.5 | AAA ✓✓ | ✅ |
| muted on panel(合成) [#4B5563 on #FCFDFD] | 7.42:1 | ≥4.5 | AAA ✓✓ | ✅ |
| faint on panel(合成) [#5B6472 on #FCFDFD] | 5.87:1 | ≥4.5 | AA ✓ | ✅ |
| accent on panel(合成) [#0B5CCC on #FCFDFD] | 6.03:1 | ≥4.5 | AA ✓ | ✅ |
| accent-hover on panel(合成) [#08479D on #FCFDFD] | 8.59:1 | ≥4.5 | AAA ✓✓ | ✅ |
| text on panel-solid [#111827 on #FFFFFF] | 17.74:1 | ≥4.5 | AAA ✓✓ | ✅ |
| muted on panel-solid [#4B5563 on #FFFFFF] | 7.56:1 | ≥4.5 | AAA ✓✓ | ✅ |
| faint on panel-solid [#5B6472 on #FFFFFF] | 5.98:1 | ≥4.5 | AA ✓ | ✅ |
| accent on panel-solid [#0B5CCC on #FFFFFF] | 6.15:1 | ≥4.5 | AA ✓ | ✅ |
| accent-hover on panel-solid [#08479D on #FFFFFF] | 8.76:1 | ≥4.5 | AAA ✓✓ | ✅ |
| accent 焦点环 vs bg [#0B5CCC on #F6F7F9] | 5.73:1 | ≥3.0 | AAA ✓✓ | ✅ |
| accent 焦点环 vs panel-solid [#0B5CCC on #FFFFFF] | 6.15:1 | ≥3.0 | AAA ✓✓ | ✅ |

结论：17/17 对通过文本/焦点环门槛。
