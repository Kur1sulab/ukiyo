#!/usr/bin/env python3
"""从 replay.css 当前 Apple Glass 令牌生成 contrast 批量色对表（深/浅各一份）。

token 来源：
- 深色默认取 `:root` 里的 `--glass-*`；
- 浅色取 `[data-theme="light"]` 里的 `--glass-*`。

口径：
- 半透明 `--glass-panel` 先按 alpha 合成到 `--glass-bg`，记为 `panel(合成)`；
- 文本承载面只门禁三档：`bg`（纯底）、`panel(合成)`、`panel-solid`（不透明 fallback）。
  文字承载的强调/内嵌面在组件里一律落到 `--glass-panel-solid`，不把 `--glass-panel-strong`
  的合成色当文字底。
- 文本/强调（含 10px 标签）≥4.5:1；焦点环 `--glass-accent` 按非文本 ≥3:1（`large` 标记）。
- `--glass-line` / `--glass-line-strong` 属装饰发丝线，不作 3:1 门禁。

配套 `contrast_report.py` 生成 contrast-*.txt / contrast-*.md。
"""
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
CSS = (HERE.parent / "replay.css").read_text(encoding="utf-8")


def tokens(theme, css=CSS):
    pattern = r":root\s*\{(.*?)\}" if theme == "dark" else r'\[data-theme="light"\]\s*\{(.*?)\}'
    match = re.search(pattern, css, re.S)
    if match is None:
        raise ValueError(f"missing token block: {theme}")
    return {m.group(1): m.group(2).strip()
            for m in re.finditer(r"--([\w-]+):\s*([^;]+);", match.group(1))}


def parse(value):
    value = value.strip()
    match = re.match(r"rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*(?:,\s*([\d.]+))?\s*\)", value)
    if match:
        r, g, b = (float(match.group(i)) for i in (1, 2, 3))
        return r, g, b, float(match.group(4)) if match.group(4) else 1.0
    hex_value = value.lstrip("#")
    return int(hex_value[0:2], 16), int(hex_value[2:4], 16), int(hex_value[4:6], 16), 1.0


def hexs(rgb):
    return "#%02X%02X%02X" % tuple(int(round(v)) for v in rgb[:3])


def blend(fg, over):
    f, o = parse(fg), parse(over)
    alpha = f[3]
    return hexs(tuple(f[i] * alpha + o[i] * (1 - alpha) for i in range(3)))


def surfaces(t):
    bg = t["glass-bg"]
    return {
        "bg": bg,
        "panel(合成)": blend(t["glass-panel"], bg),
        "panel-solid": t["glass-panel-solid"],
    }


def build_pairs(theme, t=None):
    t = tokens(theme) if t is None else t
    faces = surfaces(t)
    pairs = []

    def add(label, fg, bg, large=False):
        pairs.append((label, fg, bg, large))

    for face, bg in faces.items():
        for role in ("text", "muted", "faint", "accent"):
            add(f"{role} on {face}", t[f"glass-{role}"], bg)
        add(f"accent-hover on {face}", t["glass-accent-hover"], bg)
    for face in ("bg", "panel-solid"):
        add(f"accent 焦点环 vs {face}", t["glass-accent"], faces[face], True)
    return pairs


def rgb_text(value):
    r, g, b, _ = parse(value)
    return "rgb(%d,%d,%d)" % tuple(int(round(v)) for v in (r, g, b))


def main(outdir=None):
    out = pathlib.Path(outdir) if outdir is not None else HERE
    out.mkdir(parents=True, exist_ok=True)
    for theme in ("dark", "light"):
        pairs = build_pairs(theme)
        block_name = ":root 深色默认" if theme == "dark" else "[data-theme=\"light\"] 浅色"
        lines = [f"# ===== {theme} 主题（{block_name} · --glass-*；半透明面板已合成到 --glass-bg） ====="]
        for label, fg, bg, large in pairs:
            lines.append(f"{rgb_text(fg)} {rgb_text(bg)}" + (" large" if large else "")
                         + f"   # {label} [{fg} on {bg}]")
        (out / f"pairs-{theme}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(theme, "pairs:", len(pairs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())