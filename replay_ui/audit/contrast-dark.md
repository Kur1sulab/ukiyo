# 深色（默认） 主题对比度实测（gen_pairs → contrast_report，17 对）

口径：token 取自 `replay.css` 的 `:root`（深色默认）与 `[data-theme="light"]`（浅色）的 `--glass-*`；半透明 `--glass-panel` 先按 alpha 合成到 `--glass-bg`（`panel(合成)`），`--glass-panel-solid` 作不透明 fallback。文本与强调 ≥4.5:1；`large` 标记的焦点环（`--glass-accent`）按非文本 ≥3:1。`--glass-line` / `--glass-line-strong` 属装饰发丝线，不作 3:1 门禁。

| 色对（用途） | 实测 | 门槛 | 等级 | 结果 |
|---|---|---|---|---|
| text on bg [#F2F4F8 on #0B0D12] | 17.65:1 | ≥4.5 | AAA ✓✓ | ✅ |
| muted on bg [#A8B0BE on #0B0D12] | 8.90:1 | ≥4.5 | AAA ✓✓ | ✅ |
| faint on bg [#7B8492 on #0B0D12] | 5.14:1 | ≥4.5 | AA ✓ | ✅ |
| accent on bg [#5AA9FF on #0B0D12] | 7.92:1 | ≥4.5 | AAA ✓✓ | ✅ |
| accent-hover on bg [#8BC4FF on #0B0D12] | 10.59:1 | ≥4.5 | AAA ✓✓ | ✅ |
| text on panel(合成) [#F2F4F8 on #12151C] | 16.59:1 | ≥4.5 | AAA ✓✓ | ✅ |
| muted on panel(合成) [#A8B0BE on #12151C] | 8.37:1 | ≥4.5 | AAA ✓✓ | ✅ |
| faint on panel(合成) [#7B8492 on #12151C] | 4.83:1 | ≥4.5 | AA ✓ | ✅ |
| accent on panel(合成) [#5AA9FF on #12151C] | 7.44:1 | ≥4.5 | AAA ✓✓ | ✅ |
| accent-hover on panel(合成) [#8BC4FF on #12151C] | 9.95:1 | ≥4.5 | AAA ✓✓ | ✅ |
| text on panel-solid [#F2F4F8 on #171B24] | 15.65:1 | ≥4.5 | AAA ✓✓ | ✅ |
| muted on panel-solid [#A8B0BE on #171B24] | 7.89:1 | ≥4.5 | AAA ✓✓ | ✅ |
| faint on panel-solid [#7B8492 on #171B24] | 4.56:1 | ≥4.5 | AA ✓ | ✅ |
| accent on panel-solid [#5AA9FF on #171B24] | 7.02:1 | ≥4.5 | AAA ✓✓ | ✅ |
| accent-hover on panel-solid [#8BC4FF on #171B24] | 9.39:1 | ≥4.5 | AAA ✓✓ | ✅ |
| accent 焦点环 vs bg [#5AA9FF on #0B0D12] | 7.92:1 | ≥3.0 | AAA ✓✓ | ✅ |
| accent 焦点环 vs panel-solid [#5AA9FF on #171B24] | 7.02:1 | ≥3.0 | AAA ✓✓ | ✅ |

结论：17/17 对通过文本/焦点环门槛。
