"""Write a portable, offline view of one locally recorded testimony chain."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from ukiyo_receipt import _ReceiptError, _load_chain, _validate


_UI = Path(__file__).resolve().parent / "replay_ui"


def write_scroll(output: Path, chain: dict | None, *, mode: str = "recorded") -> None:
    """Inline the viewer and its data, keeping imported text inert in HTML."""
    shell = (_UI / "index.html").read_text(encoding="utf-8")
    css = (_UI / "replay.css").read_text(encoding="utf-8")
    script = (_UI / "replay.js").read_text(encoding="utf-8")
    payload = json.dumps({"mode": mode, "chain": chain}, ensure_ascii=False)
    payload = payload.translate({ord("<"): r"\u003c", ord(">"): r"\u003e", ord("&"): r"\u0026"})
    shell = shell.replace('<link rel="stylesheet" href="replay.css">', lambda_placeholder := f"<style>\n{css}\n</style>", 1)
    # Escape the literal end tag in first-party JS, as required by HTML's raw-text parser.
    script = re.sub(r"</script", lambda match: r"<\/" + match[0][2:], script, flags=re.I)
    shell = shell.replace('<script src="replay.js"></script>',
                          f'<script id="capsule-data" type="application/json">{payload}</script>\n'
                          f'<script>\n{script}\n</script>', 1)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(shell, encoding="utf-8")


def cmd_replay(path: str, output: str) -> int:
    source = Path(path).expanduser()
    destination = Path(output).expanduser()
    try:
        if source.resolve() == destination.resolve() or (
            source.exists() and destination.exists() and source.samefile(destination)
        ):
            print("卷轴目标不能覆盖输入证词链。", file=sys.stderr)
            return 2
        chain = _load_chain(str(source))
        _validate(chain)
    except _ReceiptError:
        chain = None
    except OSError:
        print("无法读取卷轴的输入或目标位置。", file=sys.stderr)
        return 2

    try:
        write_scroll(destination, chain, mode="recorded" if chain is not None else "unavailable")
    except OSError:
        print("无法写入卷轴文件。", file=sys.stderr)
        return 2
    print(f"证词卷轴：{destination}")
    if chain is None:
        print("本次样本状态：无法确认（没有通过核对的证词链）")
        return 2
    print("来源：本地证词链 · 回放")
    return 0
