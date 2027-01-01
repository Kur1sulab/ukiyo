"""Write a portable, offline view of one locally recorded testimony chain."""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

from ukiyo import (
    CompareError,
    _COMPARE_SCHEMA,
    _compare_message,
    _paths_alias,
    validate_duel_compare,
)
from ukiyo_receipt import _ReceiptError, _load_chain, _validate


_UI = Path(__file__).resolve().parent / "replay_ui"


class ScrollWriteError(OSError):
    """The scroll destination would follow a link or replace another name."""


def report_scroll_write_error(exc: OSError) -> None:
    """Emit the shared readable stderr message for a failed scroll write."""
    print("无法写入卷轴文件。", file=sys.stderr)
    detail = str(exc).strip().rstrip("。")
    if detail:
        print(f"写入错误：{detail}。", file=sys.stderr)


def _refuse_unsafe_destination(output: Path) -> None:
    """Refuse links and non-regular destinations without opening them."""
    try:
        info = os.lstat(output)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise ScrollWriteError("目标路径是符号链接，拒绝跟随或替换")
    if stat.S_ISDIR(info.st_mode):
        raise ScrollWriteError("目标路径是目录")
    if not stat.S_ISREG(info.st_mode):
        raise ScrollWriteError("目标路径不是普通文件")
    if info.st_nlink > 1:
        raise ScrollWriteError("目标文件存在其他硬链接，拒绝覆盖")


def _write_scroll_file(output: Path, text: str) -> None:
    """Finish one same-directory temp file, sync it, then replace atomically."""
    _refuse_unsafe_destination(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".tmp", dir=str(output.parent)
    )
    temporary = Path(name)
    owned = True
    try:
        try:
            stream = os.fdopen(descriptor, "wb")
        except BaseException:
            os.close(descriptor)
            raise
        with stream:
            stream.write(text.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        # Re-check immediately before replacing so a late link is still refused.
        _refuse_unsafe_destination(output)
        os.replace(temporary, output)
        owned = False
    finally:
        if owned:
            try:
                temporary.unlink()
            except OSError:
                pass


def write_scroll(
    output: Path,
    chain: dict | None,
    *,
    mode: str = "recorded",
    compare_error: str | None = None,
) -> None:
    """Inline the viewer and its data, keeping imported text inert in HTML."""
    shell = (_UI / "index.html").read_text(encoding="utf-8")
    css = (_UI / "replay.css").read_text(encoding="utf-8")
    script = (_UI / "replay.js").read_text(encoding="utf-8")
    payload_value: dict[str, object] = {"mode": mode, "chain": chain}
    if compare_error is not None:
        payload_value = {"mode": "compare", "chain": None, "compare_error": compare_error}
    payload = json.dumps(payload_value, ensure_ascii=False)
    payload = payload.translate({ord("<"): r"\u003c", ord(">"): r"\u003e", ord("&"): r"\u0026"})
    shell = shell.replace('<link rel="stylesheet" href="replay.css">', lambda_placeholder := f"<style>\n{css}\n</style>", 1)
    # Escape the literal end tag in first-party JS, as required by HTML's raw-text parser.
    script = re.sub(r"</script", lambda match: r"<\/" + match[0][2:], script, flags=re.I)
    shell = shell.replace('<script src="replay.js"></script>',
                          f'<script id="capsule-data" type="application/json">{payload}</script>\n'
                          f'<script>\n{script}\n</script>', 1)
    _write_scroll_file(output, shell)


def cmd_replay(path: str, output: str) -> int:
    source = Path(path).expanduser()
    destination = Path(output).expanduser()
    document: dict | None = None
    compare_error: str | None = None
    error_code = "input_unavailable"
    out_mode = "unavailable"
    if _paths_alias(destination, source):
        print("卷轴目标不能覆盖输入证词链。", file=sys.stderr)
        return 2
    try:
        value = _load_chain(str(source))
    except _ReceiptError as exc:
        value = None
        error_code = str(exc)

    if isinstance(value, dict) and value.get("schema") == _COMPARE_SCHEMA:
        out_mode = "compare"
        try:
            validate_duel_compare(value)
        except CompareError as exc:
            compare_error = error_code = exc.code
        else:
            document = value
    elif isinstance(value, dict) and str(value.get("schema", "")).startswith("ukiyo.duel-compare/"):
        out_mode = "compare"
        compare_error = error_code = "schema_mismatch"
    elif value is not None:
        try:
            _validate(value)
        except _ReceiptError as exc:
            document = None
            error_code = str(exc)
        else:
            document = value
            out_mode = "recorded"
    if document is None and compare_error is None:
        out_mode = "unavailable"

    try:
        write_scroll(destination, document, mode=out_mode, compare_error=compare_error)
    except OSError as exc:
        report_scroll_write_error(exc)
        return 2
    if compare_error is not None:
        print(f"无法回放双局对照：{_compare_message(compare_error)}（{compare_error}）。", file=sys.stderr)
        return 2
    if document is None:
        print(f"无法回放证词链：输入未通过核对（{error_code}）。", file=sys.stderr)
        return 2
    print(f"证词卷轴：{destination}")
    if out_mode == "compare":
        print("来源：本地双局对照 · 只读回放")
    else:
        print("来源：本地证词链 · 回放")
    return 0