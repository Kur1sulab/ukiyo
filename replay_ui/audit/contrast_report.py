#!/usr/bin/env python3
"""把 pairs-*.txt 实测为 contrast-*.txt / contrast-*.md（WCAG 2.x，无第三方依赖）。

与 design-review/contrast.py --batch 同公式：sRGB 相对亮度，0.03928 分界，
文本 4.5:1、`large`（焦点环等非文本）3:1；等级 AAA 文本 7.0 / large 4.5。
"""
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
THEME_NAMES = {"dark": "深色（默认）", "light": "浅色"}


def parse_rgb(value):
    match = re.match(r"rgb\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)", value)
    if not match:
        raise ValueError(value)
    return tuple(int(part) for part in match.groups())


def luminance(rgb):
    def channel(value):
        value /= 255.0
        return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4

    r, g, b = (channel(part) for part in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(fg, bg):
    l1, l2 = luminance(parse_rgb(fg)), luminance(parse_rgb(bg))
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def grade(ratio, large):
    need = 3.0 if large else 4.5
    aaa = 4.5 if large else 7.0
    if ratio >= aaa:
        return "AAA ✓✓"
    if ratio >= need:
        return "AA ✓"
    return "不达标 ✗"


def parse_pairs(path):
    rows = []
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 2 or not parts[0].startswith("rgb("):
            continue
        marker = stripped.find(" # ")
        rows.append({
            "fg": parts[0],
            "bg": parts[1],
            "large": len(parts) > 2 and parts[2] == "large",
            "label": stripped[marker + 3:].strip() if marker >= 0 else "",
        })
    return rows


def main(outdir=None):
    out = pathlib.Path(outdir) if outdir is not None else HERE
    for theme in ("dark", "light"):
        rows = parse_pairs(out / f"pairs-{theme}.txt")
        txt_lines = []
        md_lines = [
            f"# {THEME_NAMES[theme]} 主题对比度实测（gen_pairs → contrast_report，{len(rows)} 对）",
            "",
            "口径：token 取自 `replay.css` 的 `:root`（深色默认）与 `[data-theme=\"light\"]`（浅色）的 `--glass-*`；"
            "半透明 `--glass-panel` 先按 alpha 合成到 `--glass-bg`（`panel(合成)`），"
            "`--glass-panel-solid` 作不透明 fallback。文本与强调 ≥4.5:1；"
            "`large` 标记的焦点环（`--glass-accent`）按非文本 ≥3:1。"
            "`--glass-line` / `--glass-line-strong` 属装饰发丝线，不作 3:1 门禁。",
            "",
            "| 色对（用途） | 实测 | 门槛 | 等级 | 结果 |",
            "|---|---|---|---|---|",
        ]
        passed = 0
        for row in rows:
            ratio = contrast(row["fg"], row["bg"])
            need = 3.0 if row["large"] else 4.5
            ok = ratio >= need
            passed += 1 if ok else 0
            verdict = grade(ratio, row["large"])
            txt_lines.append(f"  {row['fg']} on {row['bg']} → {ratio:.2f}:1  [{verdict}]")
            md_lines.append(f"| {row['label']} | {ratio:.2f}:1 | ≥{need:.1f} | {verdict} | {'✅' if ok else '❌'} |")
        md_lines.extend(["", f"结论：{passed}/{len(rows)} 对通过文本/焦点环门槛。"])
        (out / f"contrast-{theme}.txt").write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
        (out / f"contrast-{theme}.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
        print(theme, "gated:", passed, "/", len(rows))
        if passed != len(rows):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())